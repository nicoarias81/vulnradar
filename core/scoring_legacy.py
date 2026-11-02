"""Frozen v4.5 replay for comparison only; never writes current scores."""
from core.scoring import bounded, probability, calculate_hype


def score_v45(signals):
    hype = calculate_hype(signals)
    epss = probability(signals.get('epss')) or 0
    confirmed = bool(signals.get('in_kev') or signals.get('wild_confirmation'))
    if confirmed:
        reality = 8.0 if signals.get('ransomware_use') else 7.0
    elif signals.get('public_poc'):
        reality = 6.0
    else:
        reality = round(min(5.9, 5*epss + min(0.5, round(0.05*bounded(signals.get('poc_score')),2))),2)
    category = ('Earned the hype' if hype>=6 else 'Sleeper') if reality>=6 else ('Overhyped' if hype>=7 and reality<5 else 'Quiet')
    if probability(signals.get('epss')) is None and not reality:
        category = 'Unknown'
    elif not confirmed and reality<6 and epss>=0.70:
        category = 'Watch'
    return {'hype':hype,'reality':reality,'category':category}
