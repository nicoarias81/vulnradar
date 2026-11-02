"""Read-only full-volume v4.5 replay vs v5, independent of persisted scores."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.db import get_db
from core.normalizer import build_signals
from core.scoring import score_cve, evidence_assessment, priority_assessment
from core.scoring_legacy import score_v45
from agents.scoring_agent import SELECT_ENRICHED, SCORING_VERSION


def compare(conn,*,baseline='v45'):
    start = time.monotonic()
    conn.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
    query = SELECT_ENRICHED.split('\n      AND (s.input_hash')[0]
    old_categories, new_categories, transitions, states = Counter(), Counter(), Counter(), Counter()
    old_values, new_values = Counter(), Counter()
    count = changed = removed_false_sleepers = violations = numeric_missing = 0
    confirmed_priorities=Counter()
    sample = []
    reference_ids = {'CVE-2021-44228','CVE-2022-26134','CVE-2024-4577',
                     'CVE-2022-42889','CVE-2014-0160','CVE-2026-109618','CVE-2026-109619','CVE-2026-98432','CVE-2026-111497'}
    cursor = conn._raw.cursor(name='v5_readonly_comparison')
    cursor.execute(query+' ORDER BY c.cve_id')
    while True:
        rows = cursor.fetchmany(2000)
        if not rows:
            break
        for row in rows:
            signals = build_signals(row,row)
            legacy = dict(signals,public_poc=bool(row['exploitdb_poc_count'] or row['validated_poc_count']),
                          wild_confirmation=bool(row['wild_confirmation']))
            old, new, view = score_v45(legacy), score_cve(signals), evidence_assessment(signals)
            if baseline=='evidence-support':old=dict(new,reality=view['reality'])
            priority=priority_assessment(signals)
            numeric_missing+=bool(priority['missing'])
            count += 1
            changed += old != new
            old_categories[old['category']] += 1
            new_categories[new['category']] += 1
            transitions[old['category']+' -> '+new['category']] += 1
            old_values[str(old['reality'])] += 1
            new_values[str(new['reality'])] += 1
            states[view['state']] += 1
            confirmed = view['state'] in ('confirmed-exploitation','documented-campaign')
            if confirmed:confirmed_priorities[str(new['reality'])]+=1
            removed_false_sleepers += not confirmed and old['category'] in ('Sleeper','Earned the hype') and new['category']=='Watch'
            violations += (not confirmed and new['category'] in ('Sleeper','Earned the hype')) or (confirmed and new['reality']<7)
            if row['cve_id'] in reference_ids:
                sample.append({'cve_id':row['cve_id'],'baseline':old,'proposed':new,'assessment':view,'priority':priority,
                               'signals':signals})
    cursor.close()
    conn.rollback()
    return {'captured_at':datetime.now(timezone.utc).isoformat(),'baseline':'v5.1 evidence support (different metric definition)' if baseline=='evidence-support' else 'v4.5 replay on same current inputs',
            'proposed':SCORING_VERSION,'scope':'Read-only policy/volume comparison; not predictive validation or a ground-truth attack dataset.',
            'rows':count,'changed':changed,'baseline_categories':dict(old_categories),'proposed_categories':dict(new_categories),
            'transitions':dict(transitions),'baseline_reality':dict(old_values),'proposed_reality':dict(new_values),
            'evidence_states':dict(states),'poc_only_false_confirmed_categories_removed':removed_false_sleepers,
            'confirmed_priority_distribution':dict(confirmed_priorities),'rows_with_missing_numeric_inputs':numeric_missing,
            'safety_violations':violations,'reference_samples':sample,'seconds':round(time.monotonic()-start,2)}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--baseline',choices=['v45','evidence-support'],default='v45')
    args=parser.parse_args()
    conn=get_db()
    try:
        report=compare(conn,baseline=args.baseline)
    finally:
        conn.close()
    args.report.parent.mkdir(parents=True,exist_ok=True)
    args.report.write_text(json.dumps(report,indent=2,default=str)+'\n',encoding='utf-8')
    print(json.dumps({k:v for k,v in report.items() if k not in ('reference_samples','baseline_reality')},default=str))
    raise SystemExit(1 if report['safety_violations'] or not report['rows'] else 0)
