"""Stage a complete score definition in temp tables, then publish atomically.

Run with ingestion/scoring workers stopped. Default is a dry run. Source data,
backfill windows/tasks and previous evaluation/history rows are preserved.
"""
import argparse
import json
from pathlib import Path
import sys
import time
from psycopg import sql

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from core.db import get_db,init_db
from agents.scoring_agent import score_all,SCORING_VERSION,scoring_lock


def prepare(conn):
    schema=conn.execute('SELECT current_schema()').fetchone()[0]
    qualified=sql.Identifier(schema).as_string(conn._raw)
    conn.commit()
    for table in ('scores','score_history','score_evaluations'):
        conn.execute(f'CREATE TEMP TABLE {table} (LIKE {qualified}.{table} INCLUDING ALL)')
    conn.commit()
    started=time.monotonic()
    count=score_all(conn)
    unsupported=conn.execute(f'''SELECT count(*) FROM {qualified}.scores old
        LEFT JOIN pg_temp.scores staged USING(cve_id) WHERE staged.cve_id IS NULL''').fetchone()[0]
    invalid=conn.execute("SELECT count(*) FROM pg_temp.scores WHERE NOT(hype BETWEEN 0 AND 10 AND reality BETWEEN 0 AND 10) OR algorithm_version IS DISTINCT FROM ?",(SCORING_VERSION,)).fetchone()[0]
    report={'schema':schema,'algorithm_version':SCORING_VERSION,'staged':count,
            'unsupported_existing_scores':unsupported,'invalid':invalid,'prepare_seconds':round(time.monotonic()-started,2)}
    if not count or unsupported or invalid:
        raise ValueError('Candidate scoring failed validation: '+json.dumps(report))
    return report


def publish(conn,schema):
    qualified=sql.Identifier(schema).as_string(conn._raw)
    with scoring_lock(conn):
        conn.execute(f'''INSERT INTO {qualified}.score_evaluations
            (cve_id,input_hash,algorithm_version,evaluated_at,input_snapshot,hype,reality,category)
            SELECT cve_id,input_hash,algorithm_version,evaluated_at,input_snapshot,hype,reality,category
            FROM pg_temp.score_evaluations ON CONFLICT(cve_id) DO UPDATE SET input_hash=excluded.input_hash,
            algorithm_version=excluded.algorithm_version,evaluated_at=excluded.evaluated_at,input_snapshot=excluded.input_snapshot,
            hype=excluded.hype,reality=excluded.reality,category=excluded.category''')
        conn.execute(f'''INSERT INTO {qualified}.score_history
            (cve_id,hype,reality,category,captured_at,algorithm_version,input_snapshot,input_hash,exploitation_state)
            SELECT h.cve_id,h.hype,h.reality,h.category,h.captured_at,h.algorithm_version,h.input_snapshot,h.input_hash,h.exploitation_state
            FROM pg_temp.score_history h WHERE NOT EXISTS (SELECT 1 FROM {qualified}.score_history old
                WHERE old.cve_id=h.cve_id AND old.input_hash=h.input_hash AND old.algorithm_version=h.algorithm_version)''')
        conn.execute(f'''INSERT INTO {qualified}.scores
            (cve_id,hype,reality,category,calculated_at,input_hash,exploitation_state,completeness,algorithm_version)
            SELECT cve_id,hype,reality,category,calculated_at,input_hash,exploitation_state,completeness,algorithm_version
            FROM pg_temp.scores ON CONFLICT(cve_id) DO UPDATE SET hype=excluded.hype,reality=excluded.reality,
                category=excluded.category,calculated_at=excluded.calculated_at,input_hash=excluded.input_hash,
                exploitation_state=excluded.exploitation_state,completeness=excluded.completeness,algorithm_version=excluded.algorithm_version''')
        conn.commit()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--publish',action='store_true')
    parser.add_argument('--report',type=Path,required=True)
    args=parser.parse_args()
    init_db()
    conn=get_db()
    try:
        report=prepare(conn)
        print(json.dumps(report),flush=True)
        if args.publish:
            started=time.monotonic();publish(conn,report['schema'])
            report['publish_seconds']=round(time.monotonic()-started,2)
        report['published']=args.publish
        args.report.parent.mkdir(parents=True,exist_ok=True)
        args.report.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    finally:conn.close()
