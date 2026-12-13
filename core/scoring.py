"""Scoring v6: general threat priority plus separate evidence confidence."""
from __future__ import annotations
import math
from decimal import Decimal, ROUND_HALF_UP
PRIORITY_POLICY='v6-threat-priority'


def bounded(value, high=10.0, default=0.0):
    try:
        value = float(value)
    except (ValueError, TypeError):
        return default
    return min(high, max(0.0, value)) if math.isfinite(value) else default


def exploit_ease(vector: str | None) -> float:
    if not isinstance(vector, str):
        return 0.0
    parts = vector.upper().split('/')
    if parts[0] not in ('CVSS:3.0', 'CVSS:3.1', 'CVSS:4.0'):
        return 0.0
    try:
        pairs = [part.split(':') for part in parts[1:]]
        if any(len(p) != 2 for p in pairs):
            return 0.0
        metrics = dict(pairs)
        if len(metrics) != len(pairs):
            return 0.0
    except (ValueError, TypeError):
        return 0.0
    allowed = {'AV': 'NALP', 'AC': 'LH', 'PR': 'NLH', 'UI': 'NPA' if parts[0] == 'CVSS:4.0' else 'NR'}
    if parts[0] == 'CVSS:4.0':
        allowed.update({'AT': 'NP', **{k: 'HLN' for k in ('VC','VI','VA','SC','SI','SA')}})
    else:
        allowed.update({'S': 'UC', 'C': 'HLN', 'I': 'HLN', 'A': 'HLN'})
    if any(metrics.get(k) not in list(v) for k, v in allowed.items()):
        return 0.0
    ease = 4.0 if metrics['AC'] == 'H' or metrics.get('AT') == 'P' else 10.0
    if metrics['AV'] != 'N':
        ease = min(ease, 5.0)
    if metrics['PR'] == 'H':
        ease = min(ease, 6.0)
    if metrics['PR'] == 'L':
        ease = min(ease, 8.0)
    if metrics['UI'] != 'N':
        ease = min(ease, 6.0 if metrics['UI'] == 'A' else 7.0)
    return ease


def exploitation_state(signals: dict) -> str:
    if signals.get('documented_campaign'):
        return 'documented-campaign'
    if signals.get('in_kev') or signals.get('wild_confirmation'):
        return 'confirmed-exploitation'
    if signals.get('corroborated_exploit'):
        return 'corroborated-exploit'
    if signals.get('public_poc'):
        return 'public-poc'
    if bounded(signals.get('poc_score')) > 0:
        return 'candidate-poc'
    return 'unknown'


def evidence_assessment(signals: dict) -> dict:
    """Policy rubric, not fitted risk or probability. Ties reflect equal evidence."""
    state = exploitation_state(signals)
    confirmed = state in ('confirmed-exploitation', 'documented-campaign')
    components = []
    if confirmed:
        components.append(('Trusted exploitation confirmation', 7))
        if bounded(signals.get('independent_confirmations'), 100) >= 2:
            components.append(('At least two explicitly independent confirmations', 1))
        if signals.get('recent_exploitation'):
            components.append(('Dated attack observation in the last 30 days', 1))
        if signals.get('documented_campaign'):
            components.append(('Trusted documented campaign', 1))
    elif state == 'corroborated-exploit':
        components.append(('Explicit trusted technical verification', 4))
    elif state == 'public-poc':
        components.append(('Published PoC artifact; functionality unverified', 2))
    elif state == 'candidate-poc':
        components.append(('Repository candidate; functionality unverified', 1))
    epss = probability(signals.get('epss'))
    if confirmed:
        priority = 0 if signals.get('recent_exploitation') else 1
        reason = 'Recent observed exploitation' if priority == 0 else 'Recorded exploitation; current activity not established'
    elif state == 'corroborated-exploit':
        priority, reason = 2, 'Technically corroborated exploit; attacks unconfirmed'
    elif epss is not None and epss >= 0.70:
        priority, reason = 3, 'High fresh EPSS prediction; attacks unconfirmed'
    elif state == 'public-poc':
        priority, reason = 4, 'Published PoC; attacks unconfirmed'
    else:
        priority, reason = 5, 'Insufficient exploitation evidence; review source coverage'
    return {'state': state, 'reality': math.fsum(points for _, points in components),
            'components': [{'label': label, 'points': points} for label, points in components],
            'priority_band': priority, 'priority_reason': reason,
            'scale': 'Not quantified', 'rubric': 'v5-evidence-support'}


def probability(value):
    try:
        value = float(value)
    except (ValueError, TypeError):
        return None
    return value if math.isfinite(value) and 0 <= value <= 1 else None


def _round_priority(value):
    return float(Decimal(str(value)).quantize(Decimal('0.1'),rounding=ROUND_HALF_UP))


def priority_assessment(signals: dict) -> dict:
    """General review priority, separate from confidence. Explicit policy, not risk calibration.

    Confirmed: 7 + 1.5*CVSS/10 + .5*EPSS + .4*campaign + .6*recent.
    Unconfirmed: 3.5*CVSS/10 + 2.5*EPSS + .9 working / .4 published exploit.
    Unknown numeric inputs produce a disclosed range rather than a claim of zero.
    """
    state=exploitation_state(signals)
    confirmed=state in ('confirmed-exploitation','documented-campaign')
    try:
        cvss=float(signals.get('cvss'))
        if not math.isfinite(cvss) or not 0<=cvss<=10:cvss=None
    except (ValueError,TypeError):cvss=None
    if signals.get('cvss_available') is False:cvss=None
    epss=probability(signals.get('epss'))
    impact_weight,prediction_weight=(1.5,0.5) if confirmed else (3.5,2.5)
    components=[]
    if confirmed:components.append({'key':'observed','label':'Recorded exploitation baseline','points':7.0})
    if cvss is not None:components.append({'key':'cvss','label':f'Technical severity: CVSS {cvss:g}','points':impact_weight*cvss/10})
    if epss is not None:components.append({'key':'epss','label':f'Fresh EPSS: {epss*100:.2f}%','points':prediction_weight*epss})
    if confirmed:
        if signals.get('documented_campaign'):components.append({'key':'campaign','label':'Documented campaign','points':0.4})
        if signals.get('recent_exploitation'):components.append({'key':'recent','label':'Explicitly dated attack in the last 30 days','points':0.6})
    elif state=='corroborated-exploit':
        components.append({'key':'artifact','label':'Technically corroborated exploit','points':0.9})
    elif state=='public-poc':
        components.append({'key':'artifact','label':'Published PoC; attacks unconfirmed','points':0.4})
    missing=[]
    if cvss is None:missing.append({'key':'cvss','label':'Technical severity unavailable','max_points':impact_weight})
    if epss is None:missing.append({'key':'epss','label':'Fresh prediction unavailable','max_points':prediction_weight})
    # fsum, not sum: Python 3.12 changed float summation (Neumaier), so plain
    # `sum` gave 7.6499999 on 3.11 (the Docker image) and 7.65 on 3.12 for the
    # same inputs, and the half-up rounding below split 7.6 / 7.7.
    total=math.fsum(c['points'] for c in components)
    cap=10.0 if confirmed else 6.9
    lower=_round_priority(min(cap,total))
    upper=_round_priority(min(cap,total+math.fsum(m['max_points'] for m in missing)))
    available=bool(confirmed or cvss is not None or epss is not None or state in ('public-poc','corroborated-exploit'))
    reason=('Recorded exploitation' if confirmed else 'Exploitation in attacks unconfirmed')
    reason+=f'; CVSS {cvss:g}' if cvss is not None else '; severity unavailable'
    reason+=f'; EPSS {epss*100:.1f}%' if epss is not None else '; fresh prediction unavailable'
    return {'policy':PRIORITY_POLICY,'reality':lower,'upper_bound':upper,'available':available,
            'numeric_coverage':(int(cvss is not None)+int(epss is not None))/2,
            'components':components,'missing':missing,'reason':reason,
            'note':'General review priority, not probability, victim count or asset-specific risk. A range covers missing CVSS/EPSS inputs within the current evidence state.'}


def calculate_reality(signals: dict) -> float:
    return priority_assessment(signals)['reality']


def calculate_hype(signals: dict) -> float:
    """Attention index: 60% recent media, 25% aggregate tone, 15% grounded brand.

    No CVSS or repository count: technical severity and candidate exploit
    popularity remain separate dimensions. The index is not measured exaggeration.
    """
    return round(0.60 * bounded(signals.get('media_score'))
                 + 0.25 * bounded(signals.get('tone_score'))
                 + (1.5 if signals.get('branding') else 0.0), 2)


def get_category(hype: float, reality: float) -> str:
    if reality >= 7:
        return 'Earned the hype' if hype >= 6 else 'Sleeper'
    if hype >= 7 and reality < 5:
        return 'Overhyped'
    return 'Quiet'


def score_cve(signals: dict) -> dict:
    hype, reality = calculate_hype(signals), calculate_reality(signals)
    state = exploitation_state(signals)
    if state in ('confirmed-exploitation', 'documented-campaign'):
        category = 'Earned the hype' if hype >= 6 else 'Sleeper'
    elif state in ('public-poc', 'corroborated-exploit'):
        category = 'Watch'
    elif probability(signals.get('epss')) is None:
        category = 'Unknown'
    elif probability(signals.get('epss')) >= 0.70:
        category = 'Watch'
    else:
        category = 'Overhyped' if hype >= 7 else 'Quiet'
    return {'hype': hype, 'reality': reality, 'category': category}
