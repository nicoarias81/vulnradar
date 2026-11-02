from datetime import datetime, timedelta, timezone
import json
import pytest
from core.scoring import score_cve, evidence_assessment
from core.evidence import observe
from core.db import init_db, get_db
from agents.scoring_agent import score_all
from agents.enrichment_agent import upsert_pocs, refresh_validated_poc_count
from dashboard.data import load_actionables, count_actionables, load_score


@pytest.mark.parametrize('signals,expected',[
    ({'epss':1,'cvss':10},0),
    ({'poc_score':10},1),
    ({'public_poc':True},2),
    ({'corroborated_exploit':True},4),
    ({'in_kev':True,'ransomware_use':True},7),
    ({'in_kev':True,'independent_confirmations':2},8),
    ({'in_kev':True,'recent_exploitation':True},8),
    ({'documented_campaign':True},8),
    ({'documented_campaign':True,'recent_exploitation':True,'independent_confirmations':2},10),
    ({'public_poc':True,'recent_exploitation':True,'independent_confirmations':100},2),
])
def test_rubric_has_explicit_non_predictive_components(signals,expected):
    view=evidence_assessment(signals)
    assert view['reality']==expected==sum(c['points'] for c in view['components'])
    if expected<7:
        assert score_cve(signals)['category'] not in ('Sleeper','Earned the hype')


@pytest.fixture
def conn(tmp_path):
    key=tmp_path/'v5'
    init_db(key)
    conn=get_db(key)
    for cve in ('CVE-2024-10001','CVE-2024-10002'):
        conn.execute("INSERT INTO cves(cve_id,published,description) VALUES (?,'2024-01-01','Test case')",(cve,))
        conn.execute('INSERT INTO enrichments(cve_id) VALUES (?)',(cve,))
    conn.commit()
    yield conn
    conn.close()


def support(row):
    return json.loads(row['input_snapshot'])['assessment']['reality']


def test_stars_and_legacy_validated_counter_never_verify_an_exploit(conn):
    cve='CVE-2024-10001'
    upsert_pocs(conn,cve,[{'repo':'org/exploit','stars':10000,'forks':999}])
    conn.execute('UPDATE enrichments SET validated_poc_count=999,poc_count=10 WHERE cve_id=?',(cve,))
    score_all(conn)
    row=load_score(conn,cve)
    assert row['exploitation_state']=='candidate-poc'
    assert support(row)==1 and row['reality']==0
    assert row['validated_poc_count']==0
    assert refresh_validated_poc_count(conn,cve)==0
    assert not load_actionables(conn)


def test_trusted_verification_is_watch_without_epss_or_attacks(conn):
    cve='CVE-2024-10001'
    observe(conn,cve,'technical-review','exploit-verified','report',trusted=True,url='https://vendor.test/verification')
    score_all(conn)
    row=load_score(conn,cve)
    assert (support(row),row['category'],row['exploitation_state'])==(4,'Watch','corroborated-exploit')
    assert count_actionables(conn)==1


def test_independence_requires_reviewed_keys_and_attack_dates_are_not_import_dates(conn):
    cve='CVE-2024-10001'
    today=datetime.now(timezone.utc).date()
    conn.execute('UPDATE enrichments SET in_kev=1 WHERE cve_id=?',(cve,))
    for i in range(3):
        observe(conn,cve,'reporter','exploited',str(i),trusted=True,event_date=today.isoformat(),independence_key='same-origin')
    score_all(conn)
    assert support(load_score(conn,cve))==7
    observe(conn,cve,'reporter2','exploited','1',trusted=True,independence_key='second-origin',activity_date=today)
    score_all(conn)
    assert support(load_score(conn,cve))==9
    conn.execute("UPDATE evidence SET activity_date=? WHERE source='reporter2'",(today-timedelta(days=31),))
    assert score_all(conn)==1
    assert support(load_score(conn,cve))==8
    conn.execute("UPDATE evidence SET active=false WHERE source='reporter2'")
    score_all(conn)
    assert support(load_score(conn,cve))==7


def test_recent_attacks_outrank_higher_epss_and_snapshot_is_replayable(conn):
    recent,old='CVE-2024-10001','CVE-2024-10002'
    today=datetime.now(timezone.utc).date()
    conn.execute('UPDATE enrichments SET in_kev=1,epss_date=?,epss=0.99',(today.isoformat(),))
    conn.execute('UPDATE enrichments SET epss=0.01 WHERE cve_id=?',(recent,))
    observe(conn,recent,'trusted-reporter','exploited','sighting',trusted=True,activity_date=today)
    score_all(conn)
    assert [r['cve_id'] for r in load_actionables(conn)]==[recent,old]
    assert count_actionables(conn)==2
    row=load_score(conn,recent)
    snapshot=json.loads(row['input_snapshot'])
    assert score_cve(snapshot['signals'])['reality']==row['reality']
    assert snapshot['assessment']['priority_band']==0


def test_future_or_untrusted_activity_does_not_increase_support(conn):
    cve='CVE-2024-10001'
    today=datetime.now(timezone.utc).date()
    conn.execute('UPDATE enrichments SET in_kev=1 WHERE cve_id=?',(cve,))
    observe(conn,cve,'trusted','exploited','future',trusted=True,activity_date=today+timedelta(days=1))
    observe(conn,cve,'unknown','campaign','fake',trusted=False,activity_date=today,independence_key='unknown')
    score_all(conn)
    assert support(load_score(conn,cve))==7


def test_real_cisa_reference_facts_do_not_manufacture_attack_dates():
    from pathlib import Path
    fixture=json.loads((Path(__file__).resolve().parents[1]/'config/scoring_v5_cases.json').read_text())
    assert len(fixture['cases'])>=4 and fixture['sha256']
    for case in fixture['cases']:
        view=evidence_assessment({'in_kev':True,'ransomware_use':case['knownRansomwareCampaignUse']=='Known'})
        assert view['reality']==7
        assert view['priority_band']==1
        assert view['scale']=='Not quantified'


def test_reviewed_attack_observation_confirms_without_legacy_flags(conn):
    cve='CVE-2024-10001'
    observe(conn,cve,'reviewed-telemetry','exploited','report',trusted=True,
            activity_date=datetime.now(timezone.utc).date())
    score_all(conn)
    row=load_score(conn,cve)
    assert support(row)==8 and row['reality']==7.6 and row['exploitation_state']=='confirmed-exploitation'
    assert row['wild_confirmation']==1
    assert load_actionables(conn)[0]['cve_id']==cve
    assert count_actionables(conn)==1
