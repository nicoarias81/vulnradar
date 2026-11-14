from datetime import datetime,timedelta,timezone
import gzip
import json
import threading
import pytest
from core.db import init_db,get_db
from core.evidence import observe
from core.primary_assertions import VERSION,SOURCE,primary_url
from agents.evidence_backfill import (run_batch,ensure_windows,status,FetchError,BudgetExceeded,Client,STATE,reclassify_no_source)
from agents.sync_agent import get_state
from agents.scoring_agent import scoring_lock,score_all
from dashboard.data import load_score
from dashboard.assessment import assessment_html

TODAY=datetime.now(timezone.utc).date()
CVE='CVE-2026-10001'
URL='https://unit42.paloaltonetworks.com/test-primary-report/'


def add_cve(conn,cve,day,urls=()):
    raw={'containers':{'cna':{'references':[{'url':url} for url in urls]}}}
    conn.execute("INSERT INTO cves(cve_id,published,description,raw_json) VALUES (?,?,'Test CVE',?)",(cve,day.isoformat(),json.dumps(raw)))
    conn.commit()


@pytest.fixture
def conn(tmp_path):
    key=tmp_path/'backfill'
    init_db(key);conn=get_db(key);conn.test_path=key
    add_cve(conn,'CVE-2026-10099',TODAY-timedelta(days=80))
    yield conn
    conn.close()


class FakeClient:
    def __init__(self,text=None,error=None):
        self.text=text or f'We observed active exploitation of {CVE} in attacks on {TODAY.isoformat()}.'
        self.error=error;self.calls=[];self.discoveries=0
    def discover(self,cve):
        self.discoveries+=1
        return []
    def document(self,url):
        self.calls.append(url)
        if self.error:raise self.error
        return {'url':url,'final_url':url,'source_sha256':'a'*64,'text_content':self.text,
                'published':None,'fetched_at':datetime.now(timezone.utc)}


def test_thirty_day_boundaries_are_disjoint_resumable_and_not_a_sliding_cursor(conn):
    add_cve(conn,CVE,TODAY)
    add_cve(conn,'CVE-2026-10002',TODAY-timedelta(days=29))
    add_cve(conn,'CVE-2026-10003',TODAY-timedelta(days=30))
    first=run_batch(conn,batch_size=10,today=TODAY,client=FakeClient(),discover=False)
    assert first['cves']==2
    assert first['history_from']==(TODAY-timedelta(days=29)).isoformat()
    assert first['history_until_exclusive']==(TODAY+timedelta(days=1)).isoformat()
    assert get_state(conn,STATE+'history_end')==first['history_from']
    second=run_batch(conn,batch_size=10,today=TODAY,client=FakeClient(),discover=False)
    assert second['history_until_exclusive']==first['history_from']
    assert second['cves']==1
    assert conn.execute('SELECT count(*) FROM primary_backfill_tasks').fetchone()[0]==3
    assert conn.execute("SELECT state FROM primary_backfill_windows WHERE kind='history' ORDER BY id LIMIT 1").fetchone()[0]=='complete'


def test_service_waits_for_initial_catalog_import_instead_of_skipping_empty_months(conn):
    assert run_batch(conn,client=FakeClient(),require_catalog=True)=={'waiting_for_catalog':True}
    assert conn.execute('SELECT count(*) FROM primary_backfill_windows').fetchone()[0]==0


def test_record_rejected_after_seeding_is_not_fetched_or_confirmed(conn):
    add_cve(conn,CVE,TODAY,[URL]);ensure_windows(conn)
    conn.execute("UPDATE cves SET record_state='REJECTED' WHERE cve_id=?",(CVE,));conn.commit()
    client=FakeClient()
    run_batch(conn,batch_size=1,client=client)
    assert not client.calls and client.discoveries==0
    assert not conn.execute('SELECT 1 FROM evidence WHERE cve_id=?',(CVE,)).fetchone()


def test_new_head_cves_are_processed_while_historical_cohort_remains_pending(conn):
    add_cve(conn,CVE,TODAY)
    ensure_windows(conn,today=TODAY)
    new='CVE-2026-10002';add_cve(conn,new,TODAY+timedelta(days=1))
    run_batch(conn,batch_size=1,today=TODAY+timedelta(days=1),client=FakeClient(),discover=False)
    task=conn.execute('SELECT state,error FROM primary_backfill_tasks WHERE cve_id=?',(new,)).fetchone()
    assert task[0]=='no_source' and task[1]=='no_primary_reference'
    assert conn.execute('SELECT state FROM primary_backfill_tasks WHERE cve_id=?',(CVE,)).fetchone()[0]=='pending'
    assert get_state(conn,STATE+'anchor')==(TODAY+timedelta(days=1)).isoformat()


def test_public_progress_note_is_gone_from_the_ui(conn,monkeypatch):
    """La UI no muestra contadores de cobertura ni de backfill: es estado interno."""
    import dashboard.screens as screens
    add_cve(conn,CVE,TODAY)
    add_cve(conn,'CVE-2026-10002',TODAY)
    run_batch(conn,batch_size=1,client=FakeClient(),discover=False)
    monkeypatch.setattr(screens,'get_db',lambda:get_db(conn.test_path))
    html=screens.overview({'q':CVE})
    assert 'Global evidence backfill' not in html
    assert 'CVEs processed' not in html


def test_grounded_assertion_reaches_scoring_snapshot_without_manual_cve_exceptions(conn):
    add_cve(conn,CVE,TODAY,[URL])
    client=FakeClient()
    result=run_batch(conn,batch_size=1,client=client,discover=False)
    row=load_score(conn,CVE)
    assert row['reality']==7.6 and row['exploitation_state']=='confirmed-exploitation'
    signals=json.loads(row['input_snapshot'])['signals']
    assert signals['independent_confirmations']==0
    assert row['wild_confirmation']==1
    html=assessment_html(row,[])
    assert 'automatic extraction' in html and 'not independently reviewed' in html and primary_url(URL)[0] in html
    assert result['outcomes']=={'done':1}


def test_explicit_retraction_quarantines_only_automatic_claims_from_that_url(conn):
    add_cve(conn,CVE,TODAY,[URL])
    run_batch(conn,batch_size=1,client=FakeClient(),discover=False)
    observe(conn,CVE,'other-trusted-source','exploited','keep',trusted=True);conn.commit()
    conn.execute("UPDATE primary_backfill_tasks SET state='pending',progress='{}',attempts=0");conn.commit()
    conn.execute("UPDATE primary_backfill_windows SET state='running' WHERE kind='history'");conn.commit()
    text=f'Update: we retract the earlier attribution.\nWe observed exploitation of {CVE} in attacks.'
    run_batch(conn,batch_size=1,client=FakeClient(text=text),discover=False)
    assert not conn.execute('SELECT 1 FROM evidence WHERE source=? AND trusted AND active',(SOURCE,)).fetchone()
    assert conn.execute("SELECT active FROM evidence WHERE source='other-trusted-source'").fetchone()[0]
    assert load_score(conn,CVE)['reality']==7


def test_document_steps_checkpoint_and_resume_without_repeating_discovery(conn):
    urls=[URL+str(i) for i in range(4)]
    add_cve(conn,CVE,TODAY,urls)
    client=FakeClient()
    run_batch(conn,batch_size=1,client=client)
    assert len(client.calls)==3 and client.discoveries==1
    assert conn.execute('SELECT state FROM primary_backfill_tasks WHERE cve_id=?',(CVE,)).fetchone()[0]=='pending'
    run_batch(conn,batch_size=1,client=client)
    assert len(client.calls)==4 and len(set(client.calls))==4 and client.discoveries==1


def test_discovery_outage_does_not_cancel_known_primary_references(conn):
    add_cve(conn,CVE,TODAY,[URL])
    class UnavailableDiscovery(FakeClient):
        def discover(self,cve):raise FetchError('discovery_down')
    run_batch(conn,batch_size=1,client=UnavailableDiscovery())
    assert load_score(conn,CVE)['reality']==7.6
    row=conn.execute('SELECT state,progress FROM primary_backfill_tasks WHERE cve_id=?',(CVE,)).fetchone()
    assert row['state']=='retry' and row['progress']['inspected']==1
    assert row['progress']['discovery_done'] is False


def test_second_backfill_executor_cannot_claim_same_work(conn):
    conn.execute("SELECT pg_advisory_lock(hashtext(current_schema()||'.vulnradar.primary-backfill'))");conn.commit()
    other=get_db(conn.test_path)
    try:
        assert run_batch(other,client=FakeClient())=={'busy':True}
    finally:
        other.close()
        conn.execute("SELECT pg_advisory_unlock(hashtext(current_schema()||'.vulnradar.primary-backfill'))");conn.commit()


def test_retries_do_not_advance_window_then_exhaust_as_explicit_coverage_gap(conn):
    add_cve(conn,CVE,TODAY,[URL])
    client=FakeClient(error=FetchError('network_error'))
    first=run_batch(conn,batch_size=1,client=client,discover=False)
    assert get_state(conn,STATE+'history_end')==first['history_until_exclusive']
    for _ in range(2):
        conn.execute('UPDATE primary_backfill_tasks SET next_attempt_at=CURRENT_TIMESTAMP');conn.commit()
        run_batch(conn,batch_size=1,client=client,discover=False)
    row=conn.execute('SELECT state,progress FROM primary_backfill_tasks WHERE cve_id=?',(CVE,)).fetchone()
    assert row['state']=='needs_review' and row['progress']['errors'][0]['code']=='network_error'
    assert get_state(conn,STATE+'history_end')==first['history_from']


def test_expired_lease_is_recovered_and_budget_never_completes_an_uninspected_case(conn):
    add_cve(conn,CVE,TODAY,[URL]);ensure_windows(conn)
    conn.execute("UPDATE primary_backfill_tasks SET state='running',lease_until=CURRENT_TIMESTAMP-INTERVAL '1 minute'");conn.commit()
    run_batch(conn,batch_size=1,client=FakeClient(error=BudgetExceeded('batch_budget')),discover=False)
    row=conn.execute('SELECT state,progress FROM primary_backfill_tasks').fetchone()
    assert row['state']=='pending' and row['progress']['next_url']==0
    conn.execute('UPDATE primary_backfill_tasks SET next_attempt_at=CURRENT_TIMESTAMP');conn.commit()
    run_batch(conn,batch_size=1,client=FakeClient(),discover=False)
    assert load_score(conn,CVE)['reality']==7.6


def test_scoring_mutex_serializes_regular_scoring_with_committed_source_update(conn):
    add_cve(conn,CVE,TODAY)
    conn.execute('INSERT INTO enrichments(cve_id) VALUES (?)',(CVE,));conn.commit()
    started=threading.Event();done=threading.Event();errors=[]
    def regular_scorer():
        other=get_db(conn.test_path)
        try:
            started.set();score_all(other);done.set()
        except Exception as exc:errors.append(exc)
        finally:other.close()
    with scoring_lock(conn):
        thread=threading.Thread(target=regular_scorer);thread.start();assert started.wait(2)
        assert not done.wait(0.1)
        observe(conn,CVE,SOURCE,'campaign','new',trusted=True)
        conn.commit()
    thread.join(10)
    assert done.is_set() and not errors
    assert load_score(conn,CVE)['reality']==7.4


class Response:
    def __init__(self,text='',status=200,headers=None):
        self.body=text.encode();self.status_code=status
        self.headers=headers or {'Content-Type':'text/html'};self.closed=False
    def iter_content(self,size):
        for i in range(0,len(self.body),size):yield self.body[i:i+size]
    def close(self):self.closed=True


class HTTP:
    def __init__(self,responses):self.responses=list(responses);self.urls=[]
    def get(self,url,**kwargs):
        self.urls.append(url)
        return self.responses.pop(0)


def test_document_redirect_is_revalidated_and_never_contacts_private_destination(conn,tmp_path):
    http=HTTP([Response(status=302,headers={'Location':'https://127.0.0.1/private'})])
    client=Client(conn,session=http,cache=tmp_path/'cache',delay=0)
    with pytest.raises(FetchError,match='redirect_not_primary'):client.document(URL)
    assert http.urls==[primary_url(URL)[0]]


def test_body_cache_is_bounded_deduplicated_and_reconstructs_original_bytes(conn,tmp_path):
    response=Response('<article><p>We observed exploitation of '+CVE+' in attacks.</p></article>')
    http=HTTP([response]);client=Client(conn,session=http,cache=tmp_path/'cache',delay=0)
    first=client.document(URL);second=client.document(URL)
    assert len(http.urls)==1 and first['source_sha256']==second['source_sha256'] and response.closed
    path=tmp_path/'cache'/(first['source_sha256']+'.html.gz')
    assert gzip.decompress(path.read_bytes())==response.body


def test_missing_primary_reference_is_terminal_and_not_retried(conn):
    add_cve(conn,CVE,TODAY)
    first=FakeClient()
    run_batch(conn,batch_size=1,client=first,discover=True)
    assert first.discoveries==1 and not first.calls
    row=conn.execute('SELECT state,error FROM primary_backfill_tasks WHERE cve_id=?',(CVE,)).fetchone()
    assert row['state']=='no_source' and row['error']=='no_primary_reference'
    second=FakeClient()
    run_batch(conn,batch_size=5,client=second,discover=True)
    assert second.discoveries==0 and second.calls==[]
    assert conn.execute('SELECT state FROM primary_backfill_tasks WHERE cve_id=?',(CVE,)).fetchone()[0]=='no_source'


def test_trailing_slash_references_are_fetched_once(conn):
    bare='https://www.mandiant.com/resources/blog/uat-example'
    add_cve(conn,CVE,TODAY,[bare+'/',bare])
    client=FakeClient()
    run_batch(conn,batch_size=1,client=client,discover=False)
    assert client.calls==[bare]


def test_reclassify_no_source_leaves_candidates_and_other_errors(conn):
    other,gap='CVE-2026-10002','CVE-2026-10003'
    add_cve(conn,CVE,TODAY);add_cve(conn,other,TODAY);add_cve(conn,gap,TODAY)
    ensure_windows(conn,today=TODAY)
    conn.execute("""UPDATE primary_backfill_tasks SET state='needs_review', error='no_primary_reference',
        progress='{"urls":[],"candidates":0,"accepted":0,"inspected":0,"errors":[{"code":"no_primary_reference"}]}'::jsonb
        WHERE cve_id=?""",(CVE,))
    conn.execute("""UPDATE primary_backfill_tasks SET state='needs_review', error=NULL,
        progress='{"urls":["https://unit42.paloaltonetworks.com/x"],"candidates":1,"accepted":0,"inspected":1,"errors":[]}'::jsonb
        WHERE cve_id=?""",(other,))
    conn.execute("""UPDATE primary_backfill_tasks SET state='needs_review', error='network_error',
        progress='{"urls":[],"candidates":0,"accepted":0,"inspected":0,"errors":[{"code":"network_error"}]}'::jsonb
        WHERE cve_id=?""",(gap,))
    conn.commit()
    assert reclassify_no_source(conn)=={'reclassified':1}
    states={row['cve_id']:row['state'] for row in conn.execute('SELECT cve_id,state FROM primary_backfill_tasks')}
    assert states[CVE]=='no_source' and states[other]=='needs_review' and states[gap]=='needs_review'
    assert reclassify_no_source(conn)=={'reclassified':0}


def test_oversized_document_is_not_cached_or_interpreted(conn,tmp_path):
    http=HTTP([Response('x'*(2*1024*1024+1))])
    client=Client(conn,session=http,cache=tmp_path/'cache',delay=0)
    with pytest.raises(FetchError,match='document_too_large'):client.document(URL)
    assert conn.execute('SELECT count(*) FROM primary_backfill_documents').fetchone()[0]==0
