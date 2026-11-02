from datetime import datetime,timezone
import json
import pytest
from core.db import init_db,get_db
from scripts.migrate_priority import prepare,publish
from agents.scoring_agent import SCORING_VERSION


def test_candidate_is_private_until_atomic_publish_and_history_retains_both_definitions(tmp_path):
    key=tmp_path/'migration';init_db(key)
    conn=get_db(key);observer=get_db(key)
    try:
        cve='CVE-2026-111497'
        conn.execute("INSERT INTO cves(cve_id,description,cvss_score) VALUES (?,'Brotli-shaped reference case',9.2)",(cve,))
        conn.execute('INSERT INTO enrichments(cve_id,in_kev,epss,epss_date) VALUES (?,1,0.82641,?)',(cve,datetime.now(timezone.utc).date().isoformat()))
        conn.execute("INSERT INTO scores(cve_id,hype,reality,category,algorithm_version) VALUES (?,0,7,'Sleeper','v5.1-reviewed-sources')",(cve,))
        conn.execute("INSERT INTO score_history(cve_id,hype,reality,category,algorithm_version) VALUES (?,0,7,'Sleeper','v5.1-reviewed-sources')",(cve,))
        conn.commit()
        report=prepare(conn)
        assert report['staged']==1 and report['invalid']==0
        assert observer.execute('SELECT reality FROM scores').fetchone()[0]==7
        observer.commit()
        publish(conn,report['schema'])
        current=observer.execute('SELECT reality,algorithm_version FROM scores').fetchone()
        assert tuple(current)==(8.8,SCORING_VERSION)
        history=observer.execute('SELECT algorithm_version FROM score_history ORDER BY id').fetchall()
        assert [r[0] for r in history]==['v5.1-reviewed-sources',SCORING_VERSION]
        observer.commit()
        publish(conn,report['schema'])
        assert observer.execute('SELECT count(*) FROM score_history').fetchone()[0]==2
        snapshot=observer.execute('SELECT input_snapshot FROM score_evaluations').fetchone()[0]
        assert json.loads(snapshot)['priority']['reality']==8.8
        assert json.loads(snapshot)['assessment']['reality']==7
    finally:
        observer.close();conn.close()


def test_unavailable_priority_is_omitted_from_numeric_averages(tmp_path):
    from agents.scoring_agent import score_all
    from dashboard.data import load_daily_averages
    key=tmp_path/'missing';init_db(key);conn=get_db(key)
    try:
        for cve,cvss in [('CVE-2026-10001',None),('CVE-2026-10002',10)]:
            conn.execute("INSERT INTO cves(cve_id,published,description,cvss_score) VALUES (?,'2026-11-01','Test',?)",(cve,cvss))
            conn.execute('INSERT INTO enrichments(cve_id) VALUES (?)',(cve,))
        score_all(conn)
        assert load_daily_averages(conn)[0]['reality']==3.5
    finally:conn.close()
