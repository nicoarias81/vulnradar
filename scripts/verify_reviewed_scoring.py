"""Read-only release gates for the reviewed-source bundle, not just arithmetic."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from core.db import get_db
from agents.scoring_agent import SCORING_VERSION
from agents.reviewed_reports import load_bundle


def verify(conn):
    bundle,_=load_bundle()
    coverage=dict(conn.execute("""SELECT count(*) AS observations,
        count(DISTINCT external_id) AS reports,count(DISTINCT cve_id) AS cves,
        count(*) FILTER(WHERE activity_date IS NOT NULL) AS dated_attacks,
        count(*) FILTER(WHERE independence_key IS NOT NULL) AS reviewed_origins,
        count(*) FILTER(WHERE kind='campaign') AS campaigns,
        count(*) FILTER(WHERE kind='exploit-verified') AS technical_verifications
        FROM evidence WHERE source='reviewed-public-report' AND active AND trusted""").fetchone())
    cves=sorted({cve for report in bundle['reports'] for fact in report['facts'] for cve in fact['cves']})
    rows=conn.execute('''SELECT s.cve_id,s.reality,s.category,s.exploitation_state,s.algorithm_version,ev.input_snapshot
        FROM scores s LEFT JOIN score_evaluations ev ON ev.cve_id=s.cve_id AND ev.input_hash=s.input_hash
        WHERE s.cve_id=ANY(?) ORDER BY s.cve_id''',(cves,)).fetchall()
    samples=[dict(row) for row in rows]
    for row in samples:
        snapshot=json.loads(row.pop('input_snapshot') or '{}')
        row['evidence_support']=snapshot.get('assessment',{}).get('reality',0)
        row['priority_range']=[row['reality'],snapshot.get('priority',{}).get('upper_bound',row['reality'])]
    versions=[dict(r) for r in conn.execute('SELECT algorithm_version,count(*) AS n FROM scores GROUP BY 1').fetchall()]
    failures=[]
    if any(coverage[k]==0 for k in ('reports','cves','dated_attacks','reviewed_origins','campaigns','technical_verifications')):
        failures.append('New evidence dimensions are empty')
    if len(samples)!=len(cves) or any(s['algorithm_version']!=SCORING_VERSION for s in samples):
        failures.append('Reviewed source cases have missing/stale scores')
    if any(v['algorithm_version']!=SCORING_VERSION for v in versions):
        failures.append('Old scorer version remains in the database')
    by_cve={row['cve_id']:row for row in samples}
    for report in bundle['reports']:
        for fact in report['facts']:
            for cve in fact['cves']:
                row=by_cve.get(cve)
                if row is None:
                    continue
                if fact['kind']=='campaign' and (row['exploitation_state']!='documented-campaign' or row['evidence_support']<8):
                    failures.append(cve+': documented campaign did not reach scoring')
                if fact['kind']=='exploit-verified' and row['evidence_support']<4:
                    failures.append(cve+': technical verification did not reach scoring')
    return {'captured_at':datetime.now(timezone.utc).isoformat(),'version':SCORING_VERSION,
            'coverage':coverage,'sample_scores':samples,'versions':versions,'failures':failures,
            'scope':'Finite reviewed-source coverage; remaining cases can legitimately tie. Not predictive calibration.'}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report',type=Path,required=True)
    args=parser.parse_args()
    conn=get_db()
    try:
        report=verify(conn)
    finally:
        conn.close()
    args.report.parent.mkdir(parents=True,exist_ok=True)
    args.report.write_text(json.dumps(report,indent=2,default=str)+'\n',encoding='utf-8')
    print(json.dumps(report,default=str))
    raise SystemExit(1 if report['failures'] else 0)
