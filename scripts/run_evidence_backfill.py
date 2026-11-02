"""Resume one 30-day primary-evidence cohort, or keep processing in a service."""
import argparse
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from core.db import get_db,init_db
from agents.evidence_backfill import run_batch,status


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--status',action='store_true')
    parser.add_argument('--loop',action='store_true')
    parser.add_argument('--batch-size',type=int,default=int(os.getenv('PRIMARY_BACKFILL_BATCH','20')))
    parser.add_argument('--interval',type=int,default=int(os.getenv('PRIMARY_BACKFILL_INTERVAL','60')))
    parser.add_argument('--no-discovery',action='store_true',help='Inspect only known CNA/media references')
    parser.add_argument('--allow-partial-catalog',action='store_true',help='Operator override for intentionally partial source imports')
    args=parser.parse_args()
    if not 1<=args.batch_size<=100 or args.interval<10:parser.error('batch-size 1-100; interval at least 10 seconds')
    init_db()
    while True:
        conn=get_db()
        try:
            result=status(conn) if args.status else {'batch':run_batch(conn,batch_size=args.batch_size,discover=not args.no_discovery,require_catalog=not args.allow_partial_catalog),'status':status(conn)}
            print(json.dumps(result,default=str),flush=True)
        except Exception as exc:
            print(json.dumps({'error':type(exc).__name__,'phase':'primary-backfill'}),flush=True)
            if not args.loop:raise
        finally:conn.close()
        if args.status or not args.loop:return 0
        time.sleep(args.interval)


if __name__=='__main__':
    raise SystemExit(main())
