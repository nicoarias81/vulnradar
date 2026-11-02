"""Record an explicitly reviewed technical/attack report. Dry-run by default."""
import argparse
from datetime import date, datetime, timezone
import json
from pathlib import Path
import sys
from urllib.parse import urlsplit

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from core.db import get_db
from core.evidence import observe
from agents.scoring_agent import score_cves, scoring_lock


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cve')
    parser.add_argument('--kind',choices=['exploit-verified','exploited','campaign'],required=True)
    parser.add_argument('--source',required=True)
    parser.add_argument('--report-id',required=True)
    parser.add_argument('--url',required=True)
    parser.add_argument('--review-note',required=True)
    parser.add_argument('--activity-date',type=date.fromisoformat)
    parser.add_argument('--independence-key',help='Reviewed original evidence origin; reposts must share a key')
    parser.add_argument('--apply',action='store_true',help='Attest review and persist trusted evidence')
    args=parser.parse_args()
    if urlsplit(args.url).scheme!='https' or not urlsplit(args.url).hostname:
        parser.error('A public HTTPS source URL is required')
    if args.activity_date and args.activity_date>datetime.now(timezone.utc).date():
        parser.error('An attack observation cannot have a future date')
    if args.activity_date and args.kind=='exploit-verified':
        parser.error('Technical verification is not an attack observation')
    print(json.dumps(vars(args),default=str,indent=2))
    if not args.apply:
        return 0
    conn=get_db()
    try:
        if not conn.execute("SELECT 1 FROM cves WHERE cve_id=? AND record_state='PUBLISHED'",(args.cve,)).fetchone():
            parser.error('Expected an existing published CVE')
        with scoring_lock(conn):
            observe(conn,args.cve,args.source,args.kind,args.report_id,url=args.url,trusted=True,
                    activity_date=args.activity_date,independence_key=args.independence_key,
                    payload={'review_note':args.review_note,'review_method':'explicit-operator-review'})
            score_cves(conn,[args.cve])
            conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()
    return 0


if __name__=='__main__':
    raise SystemExit(main())
