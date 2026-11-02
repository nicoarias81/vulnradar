"""Snapshot-backed evidence explanation, separate from operational ordering."""
import json
from datetime import date, datetime, timezone
from core.normalizer import build_signals
from core.scoring import evidence_assessment, priority_assessment

STATE_LABELS = {
    'unknown': 'Insufficient evidence',
    'candidate-poc': 'Repository candidate',
    'public-poc': 'PoC published; attacks unconfirmed',
    'corroborated-exploit': 'Exploit corroborated; attacks unconfirmed',
    'confirmed-exploitation': 'Exploitation recorded',
    'documented-campaign': 'Campaign documented',
}


def evidence_view(row):
    snapshot = json.loads(row.get('input_snapshot') or '{}')
    if snapshot.get('assessment'):
        return snapshot['assessment']
    signals = snapshot.get('signals') or build_signals(row, row)
    return evidence_assessment(signals)


def fresh_epss(row):
    try:
        stamp = date.fromisoformat(str(row.get('epss_date') or '')[:10])
    except ValueError:
        return None
    if not 0 <= (datetime.now(timezone.utc).date() - stamp).days <= 7:
        return None
    return row.get('epss')


def priority_view(row):
    snapshot=json.loads(row.get('input_snapshot') or '{}')
    if snapshot.get('priority'):return snapshot['priority']
    value=float(row.get('reality') or 0)
    return {'policy':'legacy','reality':value,'upper_bound':value,'available':False,
            'missing':[],'components':[],'reason':'Legacy metric; priority recalculation pending.',
            'note':'Earlier score definition; not comparable to threat priority.'}
