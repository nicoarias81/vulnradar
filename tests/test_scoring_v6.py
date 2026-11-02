import math
import pytest
from core.scoring import score_cve,evidence_assessment,priority_assessment
from dashboard.screens import _timeline_html


def test_reported_brotli_case_is_priority_not_kev_membership_as_a_score():
    inputs={'in_kev':True,'cvss':9.2,'epss':0.82641}
    assert score_cve(inputs)['reality']==8.8
    assert evidence_assessment(inputs)['reality']==7
    assessment=priority_assessment(inputs)
    assert assessment['upper_bound']==8.8 and not assessment['missing']
    assert {c['key'] for c in assessment['components']}=={'observed','cvss','epss'}


def test_same_confirmation_has_different_priority_for_impact_and_prediction():
    assert score_cve({'in_kev':True,'cvss':4,'epss':0.1})['reality']==7.7
    assert score_cve({'in_kev':True,'cvss':9.8,'epss':0.99})['reality']==9.0
    assert evidence_assessment({'in_kev':True,'cvss':4,'epss':0.1})['state']=='confirmed-exploitation'


def test_corroboration_increases_confidence_without_manufacturing_more_threat():
    base={'in_kev':True,'cvss':9.2,'epss':0.82641}
    corroborated=dict(base,independent_confirmations=20)
    assert priority_assessment(base)['reality']==priority_assessment(corroborated)['reality']
    assert evidence_assessment(corroborated)['reality']>evidence_assessment(base)['reality']


def test_missing_severity_and_forecast_are_disclosed_as_ranges_not_zero_risk():
    missing=priority_assessment({'in_kev':True})
    assert missing['reality']==7 and missing['upper_bound']==9
    assert {m['key'] for m in missing['missing']}=={'cvss','epss'}
    zero=priority_assessment({'in_kev':True,'cvss':0,'epss':0})
    assert zero['reality']==7 and zero['upper_bound']==7 and not zero['missing']
    assert priority_assessment({'cvss':0,'cvss_available':False})['available'] is False


def test_potential_critical_rce_is_separate_from_observed_exploitation():
    signals={'cvss':9.8,'epss':0.01,'corroborated_exploit':True}
    result=score_cve(signals)
    assert result['reality']==4.4 and result['category']=='Watch'
    assert evidence_assessment(signals)['state']=='corroborated-exploit'


def test_unconfirmed_maximum_stays_below_observed_floor():
    assert score_cve({'cvss':10,'epss':1,'corroborated_exploit':True})['reality']==6.9
    assert score_cve({'in_kev':True,'cvss':0,'epss':0})['reality']==7
    assert score_cve({'in_kev':True,'cvss':10,'epss':1,'documented_campaign':True,'recent_exploitation':True})['reality']==10


def test_attention_branding_candidate_popularity_and_ransomware_flag_do_not_inflate_priority():
    base={'in_kev':True,'cvss':9.2,'epss':0.82641}
    changed=dict(base,media_score=10,tone_score=10,branding=True,poc_score=100,ransomware_use=True)
    assert score_cve(base)['reality']==score_cve(changed)['reality']


@pytest.mark.parametrize('invalid',[float('nan'),float('inf'),-1,100,'bad',None])
def test_unknown_inputs_remain_finite_with_bounded_ranges(invalid):
    view=priority_assessment({'cvss':invalid,'epss':invalid,'in_kev':True})
    assert all(math.isfinite(view[k]) and 0<=view[k]<=10 for k in ('reality','upper_bound'))
    assert view['upper_bound']>=view['reality']


def test_history_does_not_join_legacy_confidence_and_priority_as_the_same_metric():
    series=[{'date':'2026-11-01','hype':2,'reality':7,'algorithm_version':'v5.1-reviewed-sources'},
            {'date':'2026-11-02','hype':2,'reality':8.8,'algorithm_version':'v6-threat-priority'}]
    html=_timeline_html(series,algorithm_version='v6-threat-priority')
    assert 'current priority definition' in html and '8.8' in html
    assert '<svg' not in html  # One baseline point, no fake trend across metric definitions.


def test_unavailable_priority_is_not_plotted_as_a_zero_score():
    series=[{'date':'2026-11-02','hype':8,'reality':0,'algorithm_version':'v6-threat-priority','priority_available':False}]
    assert 'reality 0.0' not in _timeline_html(series,algorithm_version='v6-threat-priority')
