from copy import deepcopy
from datetime import datetime,timedelta,timezone
import json
import pytest
from agents.reviewed_reports import load_bundle,sync_reviewed_reports
from agents.scoring_agent import score_all
from core.db import init_db,get_db
from core.evidence import observe
from dashboard.data import load_score
from dashboard.assessment import assessment_html


@pytest.fixture
def conn(tmp_path):
    key=tmp_path/'reviewed'
    init_db(key)
    conn=get_db(key)
    conn.test_path=key
    yield conn
    conn.close()


def support(row):
    return json.loads(row['input_snapshot'])['assessment']['reality']


def install_cves(conn,bundle):
    for cve in {c for r in bundle['reports'] for f in r['facts'] for c in f['cves']}:
        conn.execute("INSERT INTO cves(cve_id,description,published) VALUES (?,'Reference case','2024-01-01') ON CONFLICT DO NOTHING",(cve,))


def test_real_bundle_reaches_scores_and_exposes_source_links(conn):
    bundle,_=load_bundle()
    install_cves(conn,bundle)
    result=sync_reviewed_reports(conn)
    assert result['reports']==6 and result['cves']==5
    assert score_all(conn)==5
    kernel=load_score(conn,'CVE-2026-98432')
    assert (support(kernel),kernel['exploitation_state'],kernel['category'])==(4,'corroborated-exploit','Watch')
    php=load_score(conn,'CVE-2026-109618')
    recent=0<=(datetime.now(timezone.utc).date()-datetime.fromisoformat('2026-10-29').date()).days<=30
    assert support(php)==8+int(recent) and php['exploitation_state']=='documented-campaign'
    snapshot=json.loads(php['input_snapshot'])
    assert snapshot['signals']['independent_confirmations']==1  # Dream and Unit 42 share artifacts
    html=assessment_html(php,[])
    assert 'Primary reports used by this score' in html and 'unit42.paloaltonetworks.com' in html
    assert 'PAN-OS management interfaces' in html and 'not a measurement' in html
    assert support(load_score(conn,'CVE-2021-44228'))==9
    assert support(load_score(conn,'CVE-2023-34362'))==8


def test_bundle_is_idempotent_and_scores_are_not_overridden(conn):
    bundle,_=load_bundle();install_cves(conn,bundle)
    sync_reviewed_reports(conn);score_all(conn)
    before=conn.execute('SELECT count(*) FROM evidence').fetchone()[0]
    assert sync_reviewed_reports(conn)['skipped']
    assert score_all(conn)==0
    assert conn.execute('SELECT count(*) FROM evidence').fetchone()[0]==before
    for report in bundle['reports']:
        for fact in report['facts']:
            assert not {'reality','score','points'} & fact.keys()


def test_release_gate_rejects_empty_new_dimensions(conn):
    from scripts.verify_reviewed_scoring import verify
    report=verify(conn)
    assert report['failures'] and report['coverage']['reports']==0


def test_release_gate_requires_real_cases_to_reach_current_scores(conn):
    from scripts.verify_reviewed_scoring import verify
    bundle,_=load_bundle();install_cves(conn,bundle)
    sync_reviewed_reports(conn)
    assert verify(conn)['failures']
    score_all(conn)
    assert verify(conn)['failures']==[]


def test_bad_reviewed_source_does_not_cancel_unrelated_scoring(conn,monkeypatch):
    from agents import scoring_agent
    from agents import reviewed_reports
    conn.execute("INSERT INTO cves(cve_id,description) VALUES ('CVE-2024-10001','Test')")
    conn.execute("INSERT INTO enrichments(cve_id,in_kev) VALUES ('CVE-2024-10001',1)")
    conn.commit()
    def broken(*args,**kwargs):
        raise ValueError('Bad source bundle')
    monkeypatch.setattr(reviewed_reports,'sync_reviewed_reports',broken)
    result=scoring_agent.run(conn.test_path)
    assert result['recalculated']==1 and result['reviewed_reports']['error']=='ValueError'
    assert load_score(conn,'CVE-2024-10001')['reality']==7
    assert conn.execute("SELECT status FROM source_runs WHERE source='reviewed-public-report'").fetchone()[0]=='ERROR'


def test_catalog_is_not_assumed_to_be_independent_original_telemetry(conn):
    cve='CVE-2024-10001'
    conn.execute("INSERT INTO cves(cve_id,description) VALUES (?,'Test')",(cve,))
    conn.execute('INSERT INTO enrichments(cve_id,in_kev) VALUES (?,1)',(cve,))
    observe(conn,cve,'cisa-kev','exploited',cve,trusted=True)
    observe(conn,cve,'reporter','exploited','one',trusted=True,independence_key='one-origin')
    score_all(conn)
    row=load_score(conn,cve)
    assert row['reality']==7
    assert json.loads(row['input_snapshot'])['signals']['independent_confirmations']==1


def test_removal_retires_only_managed_observation(conn,tmp_path):
    bundle,_=load_bundle();install_cves(conn,bundle)
    path=tmp_path/'bundle.json';path.write_text(json.dumps(bundle),encoding='utf-8')
    sync_reviewed_reports(conn,path=path)
    cve='CVE-2026-98432'
    observe(conn,cve,'unrelated-source','public-poc','keep',trusted=True)
    revised=deepcopy(bundle)
    revised['reports']=[r for r in revised['reports'] if r['id']!='aws-linux-tcp-rce-2026-160']
    path.write_text(json.dumps(revised),encoding='utf-8')
    sync_reviewed_reports(conn,path=path);score_all(conn)
    assert load_score(conn,cve)['reality']==0
    assert conn.execute("SELECT active FROM evidence WHERE source='unrelated-source'").fetchone()[0]


@pytest.mark.parametrize('mutation', ['future_attack','technical_attack','unapproved','insecure_url','unreviewed_independence'])
def test_bad_bundle_fails_before_writing(conn,tmp_path,mutation):
    bundle,_=load_bundle()
    report=bundle['reports'][0];fact=report['facts'][0]
    if mutation=='future_attack':fact['activity_date']=(datetime.now(timezone.utc).date()+timedelta(days=1)).isoformat()
    elif mutation=='technical_attack':fact['kind']='exploit-verified'
    elif mutation=='unapproved':report['approved']=False
    elif mutation=='insecure_url':report['url']='javascript:alert(1)'
    else:fact['independence_review']=None
    path=tmp_path/'bad.json';path.write_text(json.dumps(bundle),encoding='utf-8')
    with pytest.raises(ValueError):sync_reviewed_reports(conn,path=path)
    assert conn.execute('SELECT count(*) FROM evidence').fetchone()[0]==0
