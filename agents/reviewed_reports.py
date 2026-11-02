"""Deterministic feeder for reviewed primary-source statements, not CVE scores.

The versioned bundle is approved source data. It has no numeric scoring values.
Loading is offline/idempotent; fetching and reviewing a new edition is separate.
"""
from datetime import date, datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

from core.db import ensure_cve_stub
from core.evidence import observe
from agents.sync_agent import get_state, set_state

PATH = Path(__file__).resolve().parents[1]/'config'/'reviewed_reports.json'
SOURCE = 'reviewed-public-report'
STATE_KEY = 'reviewed_public_reports_bundle_sha256'


def load_bundle(path=PATH):
    raw=Path(path).read_bytes()
    bundle=json.loads(raw)
    today=datetime.now(timezone.utc).date()
    if bundle.get('version')!=1 or not bundle.get('reports'):
        raise ValueError('Expected a nonempty reviewed report bundle v1')
    report_ids=set()
    for report in bundle['reports']:
        if report.get('approved') is not True or report['id'] in report_ids:
            raise ValueError('Expected unique, explicitly approved reports')
        report_ids.add(report['id'])
        url=urlsplit(report['url'])
        if url.scheme!='https' or not url.hostname or url.username:
            raise ValueError('Expected a public primary-source HTTPS URL')
        if not re.fullmatch(r'[a-f0-9]{64}',report['source_sha256']):
            raise ValueError('Missing captured source SHA-256')
        if date.fromisoformat(report['reviewed_on'])>today:
            raise ValueError('Future source review')
        if report.get('published_on') and date.fromisoformat(report['published_on'])>today:
            raise ValueError('Future source publication')
        if not report.get('assertion_anchor') or not report.get('publisher'):
            raise ValueError('Expected reviewed statement and publisher')
        for fact in report['facts']:
            if fact['kind'] not in ('campaign','exploited','exploit-verified'):
                raise ValueError('Unsupported reviewed evidence kind')
            if not fact.get('scope') or not fact.get('summary'):
                raise ValueError('Every assertion must declare its scope')
            if fact.get('independence_key') and not fact.get('independence_review'):
                raise ValueError('Independence requires an explicit provenance review')
            if any(not re.fullmatch(r'CVE-\d{4}-\d{4,}',cve) for cve in fact['cves']) or not fact['cves']:
                raise ValueError('Expected explicit CVE IDs')
            if fact.get('activity_date'):
                if fact['kind']=='exploit-verified' or not fact.get('activity_date_basis'):
                    raise ValueError('A technical test/publication date is not an attack date')
                if date.fromisoformat(fact['activity_date'])>today:
                    raise ValueError('Future attack observation')
    return bundle,hashlib.sha256(raw).hexdigest()


def sync_reviewed_reports(conn, *, path=PATH, force=False):
    bundle,digest=load_bundle(path)
    if not force and get_state(conn,STATE_KEY)==digest:
        return {'skipped':True,'bundle_sha256':digest}
    affected=set()
    for report in bundle['reports']:
        for index,fact in enumerate(report['facts']):
            identity=f'{report["id"]}:{index}'
            payload={'publisher':report['publisher'],'summary':fact['summary'],'scope':fact['scope'],
                     'reviewed_on':report['reviewed_on'],'source_sha256':report['source_sha256'],
                     'activity_date_basis':fact.get('activity_date_basis'),
                     'independence_review':fact.get('independence_review'),
                     'assertion_anchor':report['assertion_anchor']}
            for cve in fact['cves']:
                ensure_cve_stub(conn,cve)
                conn.execute('INSERT INTO enrichments(cve_id) VALUES (?) ON CONFLICT DO NOTHING',(cve,))
                observe(conn,cve,SOURCE,fact['kind'],identity,url=report['url'],
                        event_date=report.get('published_on'),activity_date=fact.get('activity_date'),
                        independence_key=fact.get('independence_key'),trusted=True,payload=payload)
                affected.add(cve)
    # Only this feeder's records are retired; other sources keep ownership.
    # Compare exact (CVE, report, kind) membership, including an edited fact's IDs.
    keep={(cve,f'{report["id"]}:{i}',fact['kind']) for report in bundle['reports']
          for i,fact in enumerate(report['facts']) for cve in fact['cves']}
    for row in conn.execute('SELECT cve_id,external_id,kind FROM evidence WHERE source=? AND active',(SOURCE,)).fetchall():
        if tuple(row) not in keep:
            conn.execute('UPDATE evidence SET active=false WHERE source=? AND cve_id=? AND external_id=? AND kind=?',
                         (SOURCE,*tuple(row)))
            affected.add(row[0])
    set_state(conn,STATE_KEY,digest)
    result={'reports':len(bundle['reports']),'cves':len(affected),'bundle_sha256':digest}
    return result
