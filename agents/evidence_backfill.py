"""Durable 30-day CVE cohorts and bounded primary-source discovery/extraction."""
from datetime import date, datetime, timedelta, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import time
from urllib.parse import urljoin, urlsplit

import requests

from agents.sync_agent import get_state,set_state
from agents.scoring_agent import score_cves,scoring_lock
from core.evidence import observe,record_run
from core.primary_assertions import VERSION,SOURCE,ArticleText,primary_url,extract_assertions

STATE='primary_backfill:'+VERSION+':'
HN='https://hn.algolia.com/api/v1/search'


class FetchError(Exception):
    def __init__(self,code,retry=True,delay=60):
        self.code,self.retry,self.delay=code,retry,delay
        super().__init__(code)


class BudgetExceeded(Exception):
    pass


def utcnow():
    return datetime.now(timezone.utc)


class Client:
    def __init__(self,conn,*,session=None,cache=None,max_requests=80,max_seconds=180,delay=2.5):
        self.conn=conn
        self.http=session or requests.Session()
        self.cache=Path(cache or os.getenv('PRIMARY_BACKFILL_CACHE','data/evidence-backfill'))
        self.cache.mkdir(parents=True,exist_ok=True)
        self.remaining=max_requests
        self.deadline=time.monotonic()+max_seconds
        self.delay=delay
        self.last_request=0
        self.cache_used=conn.execute('SELECT COALESCE(sum(n),0) FROM (SELECT max(cache_bytes) AS n FROM primary_backfill_documents GROUP BY source_sha256) sizes').fetchone()[0]

    def request(self,url,**kwargs):
        if self.remaining<1 or time.monotonic()>=self.deadline:
            raise BudgetExceeded('batch_budget')
        host=urlsplit(url).hostname
        cooldown=get_state(self.conn,STATE+'cooldown:'+host)
        if cooldown and datetime.fromisoformat(cooldown)>utcnow():
            raise FetchError('publisher_cooldown',delay=max(60,int((datetime.fromisoformat(cooldown)-utcnow()).total_seconds())+1))
        self.conn.commit()  # Never hold a DB transaction across network I/O.
        pause=max(0,self.delay-(time.monotonic()-self.last_request))
        if pause:time.sleep(pause)
        timeout=min(12,max(0.1,self.deadline-time.monotonic()))
        self.remaining-=1
        self.last_request=time.monotonic()
        try:
            response=self.http.get(url,timeout=timeout,allow_redirects=False,
                                   headers={'User-Agent':'VulnRadar primary-source backfill/1'},**kwargs)
        except requests.RequestException:
            raise FetchError('network_error') from None
        if response.status_code in (403,429,503):
            try:seconds=min(3600,max(60,int(response.headers.get('Retry-After','60'))))
            except ValueError:seconds=60
            if response.status_code==403:seconds=3600
            set_state(self.conn,STATE+'cooldown:'+host,(utcnow()+timedelta(seconds=seconds)).isoformat())
            self.conn.commit()
        return response

    def discover(self,cve):
        response=self.request(HN,params={'query':cve,'hitsPerPage':10},stream=True)
        try:
            if response.status_code!=200:raise FetchError('discovery_http_'+str(response.status_code),delay=3600 if response.status_code==403 else 60)
            raw=[];size=0
            for chunk in response.iter_content(65536):
                size+=len(chunk)
                if size>512*1024:raise FetchError('discovery_output_limit',False)
                raw.append(chunk)
            try:data=json.loads(b''.join(raw))
            except ValueError:raise FetchError('discovery_invalid_json') from None
            if not isinstance(data.get('hits'),list):raise FetchError('discovery_invalid_contract')
            return [hit['url'] for hit in data['hits'] if isinstance(hit,dict) and isinstance(hit.get('url'),str)]
        finally:response.close()

    def document(self,url):
        cached=self.conn.execute('SELECT * FROM primary_backfill_documents WHERE url=?',(url,)).fetchone()
        if cached and not cached['error'] and utcnow()-cached['fetched_at']<timedelta(days=7):
            return dict(cached)
        current=url
        for _ in range(5):
            allowed=primary_url(current)
            if not allowed:raise FetchError('redirect_not_primary',False)
            current=allowed[0]
            response=self.request(current,stream=True)
            try:
                if response.status_code in (301,302,303,307,308):
                    current=urljoin(current,response.headers.get('Location',''))
                    continue
                if response.status_code!=200:
                    raise FetchError('document_http_'+str(response.status_code),response.status_code not in (404,410),delay=3600 if response.status_code==403 else 60)
                mime=response.headers.get('Content-Type','').lower()
                if not any(t in mime for t in ('text/html','application/xhtml','text/plain')):
                    raise FetchError('unsupported_document_type',False)
                chunks=[];size=0
                for chunk in response.iter_content(65536):
                    size+=len(chunk)
                    if size>2*1024*1024:raise FetchError('document_too_large',False)
                    if time.monotonic()>self.deadline:raise BudgetExceeded('batch_deadline')
                    chunks.append(chunk)
                raw=b''.join(chunks)
            finally:response.close()
            break
        else:raise FetchError('redirect_limit',False)
        sha=hashlib.sha256(raw).hexdigest()
        parser=ArticleText()
        try:parser.feed(raw.decode('utf-8','replace'))
        except ValueError:raise FetchError('document_structure_limit',False) from None
        text=parser.result()
        if len(text)>200000:raise FetchError('text_too_large',False)
        compressed=gzip.compress(raw)
        target=self.cache/(sha+'.html.gz')
        if not target.exists():
            if self.cache_used+len(compressed)>2*1024**3 or shutil.disk_usage(self.cache).free<1024**3:
                raise BudgetExceeded('cache_budget')
            with tempfile.NamedTemporaryFile(dir=self.cache,delete=False,suffix='.tmp') as staged:
                staged.write(compressed)
            Path(staged.name).replace(target)
            self.cache_used+=len(compressed)
        self.conn.execute('''INSERT INTO primary_backfill_documents(url,final_url,source_sha256,text_content,published,body_bytes,cache_bytes)
            VALUES (?,?,?,?,?,?,?) ON CONFLICT(url) DO UPDATE SET final_url=excluded.final_url,
            source_sha256=excluded.source_sha256,text_content=excluded.text_content,published=excluded.published,
            body_bytes=excluded.body_bytes,cache_bytes=excluded.cache_bytes,error=NULL,fetched_at=CURRENT_TIMESTAMP''',
            (url,current,sha,text,parser.published,len(raw),len(compressed)))
        self.conn.commit()
        return dict(self.conn.execute('SELECT * FROM primary_backfill_documents WHERE url=?',(url,)).fetchone())


def _valid_floor(conn,today):
    rows=conn.execute("SELECT DISTINCT left(published,10) AS day FROM cves WHERE record_state='PUBLISHED' AND published ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}' ORDER BY day LIMIT 100").fetchall()
    for row in rows:
        try:
            day=date.fromisoformat(row[0])
            if day<=today:return day
        except ValueError:pass
    raise ValueError('No valid published CVE dates available')


def seed_window(conn,window):
    conn.execute('''INSERT INTO primary_backfill_tasks(window_id,cve_id,extractor_version,priority)
        SELECT ?,c.cve_id,?,CASE WHEN COALESCE(e.in_kev,0)<>0 OR COALESCE(e.wild_confirmation,0)<>0 THEN 0
          WHEN COALESCE(s.hype,0)>=6 OR COALESCE(e.poc_count,0)>0 THEN 1 ELSE 2 END
        FROM cves c LEFT JOIN enrichments e USING(cve_id) LEFT JOIN scores s USING(cve_id)
        WHERE c.record_state='PUBLISHED' AND c.published>=? AND c.published<?
          AND NOT EXISTS (SELECT 1 FROM primary_backfill_tasks t WHERE t.cve_id=c.cve_id AND t.extractor_version=?)
        ON CONFLICT(cve_id,extractor_version) DO NOTHING''',
        (window['id'],VERSION,window['from_date'].isoformat(),window['until_date'].isoformat(),VERSION))


def ensure_windows(conn,*,today=None):
    today=today or utcnow().date()
    anchor=get_state(conn,STATE+'anchor')
    if anchor is None:
        anchor=(today+timedelta(days=1)).isoformat()
        set_state(conn,STATE+'anchor',anchor)
        set_state(conn,STATE+'history_end',anchor)
        set_state(conn,STATE+'floor',_valid_floor(conn,today).isoformat())
    anchor=date.fromisoformat(anchor)
    live=conn.execute("SELECT * FROM primary_backfill_windows WHERE kind='live' AND extractor_version=? ORDER BY id LIMIT 1",(VERSION,)).fetchone()
    if live:
        conn.execute('UPDATE primary_backfill_windows SET until_date=GREATEST(until_date,?) WHERE id=?',(today+timedelta(days=1),live['id']))
        live=conn.execute('SELECT * FROM primary_backfill_windows WHERE id=?',(live['id'],)).fetchone()
    else:
        live=conn.execute("INSERT INTO primary_backfill_windows(kind,from_date,until_date,extractor_version) VALUES ('live',?,?,?) RETURNING *",(anchor,max(anchor,today+timedelta(days=1)),VERSION)).fetchone()
    seed_window(conn,live)
    history=conn.execute("SELECT * FROM primary_backfill_windows WHERE kind='history' AND extractor_version=? AND state='running' ORDER BY until_date DESC LIMIT 1",(VERSION,)).fetchone()
    if history is None:
        end=date.fromisoformat(get_state(conn,STATE+'history_end'))
        floor=date.fromisoformat(get_state(conn,STATE+'floor'))
        if end>floor:
            start=max(floor,end-timedelta(days=30))
            history=conn.execute("INSERT INTO primary_backfill_windows(kind,from_date,until_date,extractor_version) VALUES ('history',?,?,?) RETURNING *",(start,end,VERSION)).fetchone()
    if history:seed_window(conn,history)
    conn.commit()
    return dict(live),dict(history) if history else None


def _claim(conn,window_id):
    row=conn.execute('''UPDATE primary_backfill_tasks SET state='running',attempts=attempts+1,
        last_attempt_at=CURRENT_TIMESTAMP,lease_until=CURRENT_TIMESTAMP+INTERVAL '5 minutes'
        WHERE id=(SELECT id FROM primary_backfill_tasks WHERE window_id=?
          AND state IN ('pending','retry') AND next_attempt_at<=CURRENT_TIMESTAMP
          ORDER BY priority,last_attempt_at NULLS FIRST,cve_id FOR UPDATE SKIP LOCKED LIMIT 1)
        RETURNING *''',(window_id,)).fetchone()
    conn.commit()
    return dict(row) if row else None


def _update(conn,task,progress,state,*,error=None,delay=0,reset=False):
    conn.execute('''UPDATE primary_backfill_tasks SET progress=?::jsonb,state=?,error=?,
        lease_until=CASE WHEN ?='running' THEN CURRENT_TIMESTAMP+INTERVAL '5 minutes' ELSE NULL END,
        attempts=CASE WHEN ? THEN 0 ELSE attempts END,
        next_attempt_at=CURRENT_TIMESTAMP+(? * INTERVAL '1 second'),
        finished_at=CASE WHEN ? IN ('done','needs_review','no_source') THEN CURRENT_TIMESTAMP ELSE NULL END WHERE id=?''',
        (json.dumps(progress,default=str),state,error,state,reset,delay,state,task['id']))


def _initial_urls(conn,cve):
    row=conn.execute('SELECT raw_json FROM cves WHERE cve_id=?',(cve,)).fetchone()
    try:raw=json.loads(row['raw_json'] or '{}')
    except (ValueError,TypeError):raw={}
    if not isinstance(raw,dict):raw={}
    containers=raw.get('containers') or {}
    if not isinstance(containers,dict):containers={}
    blocks=[containers.get('cna') or {},*(containers.get('adp') or [])]
    urls=[r.get('url') for b in blocks if isinstance(b,dict) for r in (b.get('references') or []) if isinstance(r,dict)]
    urls.extend(r[0] for r in conn.execute('SELECT url FROM media_mentions WHERE cve_id=?',(cve,)).fetchall())
    urls.extend(r[0] for r in conn.execute('SELECT url FROM evidence WHERE cve_id=? AND active AND url IS NOT NULL',(cve,)).fetchall())
    return urls


def _process(conn,task,client,*,discover=True):
    progress=task['progress'] or {'urls':[],'next_url':0,'accepted':0,'candidates':0,'errors':[],'inspected':0}
    cve=task['cve_id']
    record=conn.execute('SELECT record_state FROM cves WHERE cve_id=?',(cve,)).fetchone()
    if not record or record['record_state']!='PUBLISHED':
        progress['errors'].append({'code':'record_not_published'})
        _update(conn,task,progress,'needs_review',error='record_not_published');conn.commit();return
    if 'discovery_done' not in progress:
        urls=_initial_urls(conn,cve)
        progress['urls']=sorted({p[0] for u in urls if isinstance(u,str) and (p:=primary_url(u))})
        progress['discovery_done']=not discover
        progress['discovery_attempts']=0
        _update(conn,task,progress,'running');conn.commit()
    lookup_ready=not progress['discovery_done'] and (not progress.get('discovery_retry_at') or datetime.fromisoformat(progress['discovery_retry_at'])<=utcnow())
    if lookup_ready:
        try:
            urls=client.discover(cve)
            progress['urls']+=sorted({p[0] for u in urls if isinstance(u,str) and (p:=primary_url(u))}-set(progress['urls']))
            progress['discovery_done']=True
        except FetchError as exc:
            progress['discovery_attempts']+=1
            if progress['discovery_attempts']>=3 or not exc.retry:
                progress['discovery_done']=True
                progress['errors'].append({'phase':'discovery','code':exc.code})
            else:
                progress['discovery_retry_at']=(utcnow()+timedelta(seconds=max(exc.delay,60*2**progress['discovery_attempts']))).isoformat()
        _update(conn,task,progress,'running');conn.commit()
    if not progress['urls'] and progress['discovery_done']:
        if not any(err.get('code')=='no_primary_reference' for err in progress['errors']):
            progress['errors'].append({'code':'no_primary_reference'})
    for _ in range(3):
        if progress['next_url']>=len(progress['urls']):break
        url=progress['urls'][progress['next_url']]
        try:document=client.document(url)
        except FetchError as exc:
            if exc.retry and task['attempts']<3:
                _update(conn,task,progress,'retry',error=exc.code,delay=max(exc.delay,min(3600,60*2**task['attempts'])));conn.commit();return
            progress['errors'].append({'url':url,'code':exc.code})
            progress['next_url']+=1
            continue
        text=document['text_content'] or ''
        facts,candidates=extract_assertions(cve,text,asof=utcnow().date())
        if cve.upper() not in text.upper():
            progress['errors'].append({'url':url,'code':'cve_not_in_document'})
        try:future=bool(document['published'] and date.fromisoformat(document['published'][:10])>utcnow().date())
        except ValueError:future=False
        if future:
            facts=[];candidates=[{'quote':'','reason':'future_publication'}]
        with scoring_lock(conn):
            # Outages/markup changes preserve history. An explicit retraction
            # quarantines only this automatic source until operator review.
            conn.execute('INSERT INTO enrichments(cve_id) VALUES (?) ON CONFLICT DO NOTHING',(cve,))
            if any(c.get('reason')=='document_retraction' for c in candidates):
                conn.execute('UPDATE evidence SET active=false WHERE cve_id=? AND source=? AND url=?',(cve,SOURCE,document['final_url']))
            for trusted,items in ((True,facts),(False,candidates)):
                for fact in items:
                    kind=fact.get('kind') if trusted else 'report-candidate'
                    key=hashlib.sha256((document['final_url']+'\n'+kind+'\n'+fact['quote']).encode()).hexdigest()
                    label={'campaign':'campaign exploitation','exploited':'exploitation in attacks','exploit-verified':'a technical exploit demonstration'}.get(kind,'an unverified assertion')
                    payload={'publisher':primary_url(document['final_url'])[1],
                             'summary':f'Automatic extraction found a source statement about {label} naming {cve}.',
                             'statement':fact['quote'],'public_excerpt':' '.join(fact['quote'].split()[:25]),
                             'scope':'Only the cited paragraph and its stated conditions; not a prevalence estimate.',
                             'source_sha256':document['source_sha256'],'extraction_method':VERSION,
                             'extracted_at':str(document['fetched_at']),
                             'activity_date_basis':fact.get('activity_date_basis'),'candidate_reason':fact.get('reason')}
                    observe(conn,cve,SOURCE,kind,key,url=document['final_url'],event_date=document['published'],
                            trusted=trusted,payload=payload,activity_date=fact.get('activity_date') if trusted else None)
            progress['accepted']+=len(facts);progress['candidates']+=len(candidates)
            progress['inspected']+=1;progress['next_url']+=1
            _update(conn,task,progress,'running')
            score_cves(conn,[cve])
            conn.commit()
    remaining=progress['next_url']<len(progress['urls'])
    if not remaining and not progress['discovery_done']:
        delay=max(1,int((datetime.fromisoformat(progress['discovery_retry_at'])-utcnow()).total_seconds())+1)
        _update(conn,task,progress,'retry',error='discovery_pending',delay=delay);conn.commit();return
    if remaining:
        _update(conn,task,progress,'pending',reset=True)
    else:
        state,error=_outcome(progress)
        _update(conn,task,progress,state,error=error)
    conn.commit()


def _outcome(progress):
    """Terminal state after discovery and the document cursor are finished.

    A CVE with no allowlisted reference and an empty HN sample is `no_source`.
    That is terminal: there is nothing to review and the next batch must not
    claim it. Candidates and every other error stay `needs_review`.
    """
    errors=progress.get('errors') or []
    codes=[err.get('code') for err in errors if isinstance(err,dict)]
    if progress.get('candidates') or any(code!='no_primary_reference' for code in codes):
        return 'needs_review',None
    if (progress.get('discovery_done') and not progress.get('urls') and not progress.get('accepted')
            and not progress.get('inspected') and 'no_primary_reference' in codes):
        return 'no_source','no_primary_reference'
    return 'done',None


_NO_SOURCE_WHERE = """
    state='needs_review'
    AND COALESCE(CASE WHEN (progress->>'candidates') ~ '^[0-9]+$' THEN (progress->>'candidates')::int ELSE 0 END, 0)=0
    AND COALESCE(CASE WHEN (progress->>'accepted') ~ '^[0-9]+$' THEN (progress->>'accepted')::int ELSE 0 END, 0)=0
    AND COALESCE(CASE WHEN (progress->>'inspected') ~ '^[0-9]+$' THEN (progress->>'inspected')::int ELSE 0 END, 0)=0
    AND COALESCE(jsonb_array_length(CASE WHEN jsonb_typeof(progress->'urls')='array' THEN progress->'urls' ELSE '[]'::jsonb END),0)=0
    AND NOT EXISTS (
        SELECT 1 FROM jsonb_array_elements(
            CASE WHEN jsonb_typeof(progress->'errors')='array' THEN progress->'errors' ELSE '[]'::jsonb END
        ) err
        WHERE COALESCE(err->>'code','') <> 'no_primary_reference'
    )
    AND (
        error='no_primary_reference'
        OR EXISTS (
            SELECT 1 FROM jsonb_array_elements(
                CASE WHEN jsonb_typeof(progress->'errors')='array' THEN progress->'errors' ELSE '[]'::jsonb END
            ) err
            WHERE err->>'code'='no_primary_reference'
        )
    )
"""


def reclassify_no_source(conn, *, batch=5000):
    """Move historical needs_review rows that only lack a primary source.

    One-off for rows written before `no_source` existed. Idempotent.
    """
    total=0
    while True:
        rows=conn.execute(
            f"""UPDATE primary_backfill_tasks SET state='no_source', error='no_primary_reference',
                finished_at=COALESCE(finished_at, CURRENT_TIMESTAMP)
                WHERE id IN (
                    SELECT id FROM primary_backfill_tasks
                    WHERE {_NO_SOURCE_WHERE}
                    LIMIT ? FOR UPDATE SKIP LOCKED
                )
                RETURNING id""",
            (batch,),
        ).fetchall()
        conn.commit()
        total+=len(rows)
        if len(rows)<batch:
            break
    return {'reclassified':total}


def run_batch(conn,*,batch_size=20,today=None,client=None,discover=True,require_catalog=False):
    if require_catalog and not (get_state(conn,'cvelist_head') or get_state(conn,'lab_mirror_complete')):
        conn.commit()
        return {'waiting_for_catalog':True}
    locked=conn.execute("SELECT pg_try_advisory_lock(hashtext(current_schema()||'.vulnradar.primary-backfill'))").fetchone()[0]
    if not locked:
        conn.rollback();return {'busy':True}
    started=time.monotonic()
    owned_client=client is None
    try:
        conn.execute("UPDATE primary_backfill_tasks SET state='retry',lease_until=NULL,next_attempt_at=CURRENT_TIMESTAMP,error='lease_expired' WHERE state='running' AND lease_until<CURRENT_TIMESTAMP")
        live,history=ensure_windows(conn,today=today)
        client=client or Client(conn)
        processed=[];budget=None
        for step in range(batch_size):
            if time.monotonic()>=getattr(client,'deadline',float('inf')):
                budget='batch_deadline';break
            window=live if step<max(1,batch_size//4) else history
            task=_claim(conn,window['id']) if window else None
            if task is None:
                other=history if window is live else live
                task=_claim(conn,other['id']) if other else None
            if task is None:break
            try:_process(conn,task,client,discover=discover)
            except BudgetExceeded as exc:
                conn.rollback()
                # Preserve a committed document checkpoint; never consume retries for a batch budget.
                current=conn.execute('SELECT progress FROM primary_backfill_tasks WHERE id=?',(task['id'],)).fetchone()[0]
                _update(conn,task,current,'pending',error=str(exc),delay=60,reset=True);conn.commit()
                budget=str(exc);break
            except Exception as exc:
                conn.rollback()
                current=conn.execute('SELECT progress FROM primary_backfill_tasks WHERE id=?',(task['id'],)).fetchone()[0]
                terminal=task['attempts']>=3
                _update(conn,task,current,'needs_review' if terminal else 'retry',error='processing_error:'+type(exc).__name__,delay=300)
                conn.commit()
            processed.append(task['cve_id'])
        if history:
            counts={r[0]:r[1] for r in conn.execute('SELECT state,count(*) FROM primary_backfill_tasks WHERE window_id=? GROUP BY state',(history['id'],)).fetchall()}
            if not any(counts.get(k,0) for k in ('pending','running','retry')):
                state='partial' if counts.get('needs_review') else 'complete'
                conn.execute('UPDATE primary_backfill_windows SET state=?,finished_at=CURRENT_TIMESTAMP,summary=? WHERE id=?',(state,json.dumps(counts),history['id']))
                set_state(conn,STATE+'history_end',history['from_date'].isoformat())
        result={'steps':len(processed),'cves':len(set(processed)),'seconds':round(time.monotonic()-started,2),
                'history_from':str(history['from_date']) if history else None,
                'history_until_exclusive':str(history['until_date']) if history else None,'budget_stop':budget}
        outcomes={r[0]:r[1] for r in conn.execute('SELECT state,count(*) FROM primary_backfill_tasks WHERE cve_id=ANY(?) AND extractor_version=? GROUP BY state',(list(set(processed)),VERSION)).fetchall()} if processed else {}
        result['outcomes']=outcomes
        record_run(conn,SOURCE,'PARTIAL' if budget or outcomes.get('needs_review') or outcomes.get('retry') else 'SUCCESS',result,version=VERSION)
        conn.commit()
        return result
    except Exception as exc:
        conn.rollback()
        record_run(conn,SOURCE,'ERROR',{'phase':'batch','error':type(exc).__name__},version=VERSION)
        conn.commit()
        raise
    finally:
        if owned_client and client is not None:client.http.close()
        conn.rollback()
        conn.execute("SELECT pg_advisory_unlock(hashtext(current_schema()||'.vulnradar.primary-backfill'))")
        conn.commit()


def status(conn):
    windows=[dict(r) for r in conn.execute('''SELECT w.id,w.kind,w.from_date,w.until_date,w.state,
        count(t.id) AS cves,count(t.id) FILTER(WHERE t.state='done') AS processed,
        count(t.id) FILTER(WHERE t.state='needs_review') AS needs_review,
        count(t.id) FILTER(WHERE t.state='no_source') AS no_source,
        count(t.id) FILTER(WHERE t.state IN ('pending','retry','running')) AS pending
        FROM primary_backfill_windows w LEFT JOIN primary_backfill_tasks t ON t.window_id=w.id
        WHERE w.extractor_version=? GROUP BY w.id ORDER BY w.until_date DESC,w.kind LIMIT 12''',(VERSION,)).fetchall()]
    evidence=dict(conn.execute('''SELECT count(*) FILTER(WHERE trusted AND kind<>'report-candidate') AS accepted,
        count(*) FILTER(WHERE NOT trusted) AS candidates,count(DISTINCT cve_id) AS cves
        FROM evidence WHERE source=? AND active''',(SOURCE,)).fetchone())
    return {'extractor_version':VERSION,'windows':windows,'evidence':evidence,
            'anchor_until_exclusive':get_state(conn,STATE+'anchor'),
            'next_history_until_exclusive':get_state(conn,STATE+'history_end'),
            'oldest_publication_date':get_state(conn,STATE+'floor'),
            'scope':'Known primary references and sampled HN discovery; processing is not evidence of absence of attacks.'}
