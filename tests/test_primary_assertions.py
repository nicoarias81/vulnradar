from datetime import date
import pytest
from core.primary_assertions import ArticleText,extract_assertions,primary_url

CVE='CVE-2026-10001'


@pytest.mark.parametrize('url',[
    'https://unit42.paloaltonetworks.com.evil.test/report',
    'https://unit42.paloaltonetworks.com@127.0.0.1/report',
    'http://unit42.paloaltonetworks.com/report',
    'https://unit42.paloaltonetworks.com:444/report',
    'https://unit42.paloaltonetworks.com/report?api_key=private',
    'https://answers.microsoft.com/report',
    'https://www.microsoft.com/en-us/other-user-content/report',
])
def test_only_declared_primary_paths_are_eligible(url):
    assert primary_url(url) is None


def test_canonical_url_drops_only_tracking_and_fragment():
    result=primary_url('https://unit42.paloaltonetworks.com/report?utm_source=x&cve=10001#section')
    assert result[0]=='https://unit42.paloaltonetworks.com/report?cve=10001'


def test_trailing_slash_does_not_change_the_canonical_url():
    bare='https://www.mandiant.com/resources/blog/uat-example'
    assert primary_url(bare+'/')[0]==primary_url(bare)[0]==bare


def test_identified_actor_who_exploited_is_not_a_first_party_observation():
    """Owner decision: the witness verbs stay observed/confirmed/detected/demonstrated/successfully exploited."""
    text='Cisco Talos has identified UAT-11473, a threat actor who exploited CVE-2026-20127 in attacks.'
    facts,candidates=extract_assertions('CVE-2026-20127', text)
    assert not facts
    assert candidates[0]['reason']=='original_observation_not_established'


@pytest.mark.parametrize('statement',[
    f'We have not observed exploitation of {CVE} in attacks.',
    f'We observed scanning attempts against {CVE} in the wild.',
    f'We observed that {CVE} could allow remote code execution in attacks.',
    f'According to another vendor, we observed exploitation of {CVE} in attacks.',
    f'We observed a campaign exploiting {CVE} and CVE-2026-10002.',
    f'We observed an exploitation campaign against {CVE} in our honeypot.',
    f'We observed simulated attacks exploiting {CVE}.',
    f'An exploit for {CVE} is popular on GitHub.',
])
def test_ambiguous_potential_and_attempts_are_candidates_not_confirmation(statement):
    facts,candidates=extract_assertions(CVE,statement)
    assert not facts and candidates


def test_exact_first_party_attack_and_date_can_be_grounded():
    text=f'We observed active exploitation of {CVE} in attacks since May 27, 2023.'
    facts,_=extract_assertions(CVE,text,asof=date(2026,11,2))
    assert facts[0]['kind']=='exploited'
    assert facts[0]['quote']==text
    assert facts[0]['activity_date']=='2023-05-27'
    assert 'independence_key' not in facts[0]


def test_campaign_and_technical_demonstration_are_distinct():
    campaign=f'We confirmed a campaign exploiting {CVE} in attacks.'
    technical=f'We successfully exploited {CVE} in our lab and achieved remote code execution.'
    assert extract_assertions(CVE,campaign)[0][0]['kind']=='campaign'
    assert extract_assertions(CVE,technical)[0][0]['kind']=='exploit-verified'
    assert extract_assertions(CVE,technical)[0][0]['activity_date'] is None


def test_future_attack_or_patch_date_is_not_recent_attack_evidence():
    future=f'We observed exploitation of {CVE} in attacks on 2030-01-01.'
    assert not extract_assertions(CVE,future,asof=date(2026,11,2))[0]
    patch=f'We observed exploitation of {CVE} in attacks; the patch was released on 2026-10-29.'
    assert extract_assertions(CVE,patch,asof=date(2026,11,2))[0][0]['activity_date'] is None


def test_code_comments_quotes_navigation_and_user_comments_are_not_narrative():
    claim=f'We observed active exploitation of {CVE} in attacks.'
    parser=ArticleText()
    parser.feed(f'<nav>{claim}</nav><script>{claim}</script><pre>{claim}</pre><blockquote>{claim}</blockquote><div id="comments"><p>{claim}</p></div><article><p>Real advisory {CVE}</p></article>')
    assert parser.result()=='Real advisory '+CVE
    assert not extract_assertions(CVE,parser.result())[0]


def test_retraction_and_document_level_exercise_do_not_validate_old_attack_prose():
    claim=f'We observed active exploitation of {CVE} in attacks.'
    facts,candidates=extract_assertions(CVE,'Update: we retract the earlier attribution.\n'+claim)
    assert not facts and candidates[0]['reason']=='document_retraction'
    assert not extract_assertions(CVE,'This is a training exercise.\n'+claim)[0]
