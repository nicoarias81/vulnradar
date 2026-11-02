"""Evidence dimensions for the public view. No inference of victim counts."""
from datetime import datetime, timedelta, timezone
import json
from html import escape
from urllib.parse import urlsplit

from core.reference_cases import case_for_cve
from core.scoring import exploit_ease


def _day(value):
    try:
        return datetime.fromisoformat(str(value).replace('Z','+00:00')).date()
    except (ValueError,TypeError):
        return None


def assessment(row, mentions, *, asof=None):
    today=_day(asof) if asof else datetime.now(timezone.utc).date()
    if today is None:
        raise ValueError('Invalid assessment date')
    recent=[m for m in mentions if m.get('kind')=='press' and (day:=_day(m.get('published'))) is not None
            and today-timedelta(days=30)<=day<=today]
    stories={m.get('story_key') or m.get('url') for m in recent}
    domains={str(m.get('domain') or urlsplit(m.get('url') or '').hostname or '').lower().removeprefix('www.') for m in recent}
    domains.discard('')
    if row.get('in_kev'):
        activity='Exploitation recorded in CISA KEV.'
    elif row.get('wild_confirmation'):
        activity='An exploitation observation from a configured trusted reporter is present.'
    elif row.get('corroborated_exploit_count'):
        activity='A trusted technical verification is recorded; exploitation in attacks is unconfirmed.'
    elif row.get('exploitdb_poc_count'):
        activity='Public PoC evidence is present.'
    elif row.get('poc_count'):
        activity='Public exploit repositories reference this CVE; none is corroborated.'
    else:
        activity='No exploitation observation is recorded.'
    vector=row.get('cvss_vector') or ''
    conditions=[]
    if exploit_ease(vector):
        metrics=dict(p.split(':') for p in vector.upper().split('/')[1:])
        conditions.append({'N':'network access','A':'adjacent access','L':'local access','P':'physical access'}[metrics['AV']])
        conditions.append({'N':'no prior privileges','L':'low privileges','H':'high privileges'}[metrics['PR']])
        conditions.append({'N':'no user interaction','R':'user interaction','P':'passive user interaction','A':'active user interaction'}[metrics['UI']])
        if metrics.get('AC')=='H' or metrics.get('AT')=='P':
            conditions.append('additional attack conditions')
    reference=case_for_cve(row.get('cve_id'),asof=today.isoformat())
    coverage_gap=bool(reference and not row.get('in_kev') and not row.get('wild_confirmation') and
                      any(n['kind'] in ('catalog_confirmation','confirmed_campaign') for n in reference['notes']))
    return {
        'asof':today.isoformat(),
        'attention':{'stories':len(stories),'documents':len(recent),'domains':sorted(domains)},
        'technical_conditions':', '.join(conditions) if conditions else 'Not available as a validated CVSS vector.',
        'activity':activity,
        'scope':'Not quantified.',
        'score_evaluated':str(row.get('calculated_at') or 'not available'),
        'epss_date':str(row.get('epss_date') or 'not available'),
        'reference':reference,
        'reference_coverage_gap':coverage_gap,
    }


def assessment_html(row, mentions, *, asof=None):
    from dashboard.evidence_view import evidence_view, priority_view, STATE_LABELS
    support = evidence_view(row)
    priority=priority_view(row)
    view=assessment(row,mentions,asof=asof)
    attention=view['attention']
    dimensions=[
        ('Confidence in exploitation evidence', STATE_LABELS.get(support['state'],support['state'])),
        ('Priority basis', priority['reason']),
        ('Attention, last 30 days',f"{attention['stories']} distinct story titles; {attention['documents']} press documents; {len(attention['domains'])} publisher domains."),
        ('Technical potential',view['technical_conditions']+'.'),
        ('Observed activity',view['activity']),
        ('Known scale',view['scope']),
    ]
    body=''.join(f'<div><dt>{escape(label)}</dt><dd class="muted">{escape(text)}</dd></div>' for label,text in dimensions)
    body += '<div><dt>Evidence confidence basis</dt><dd>' + ('; '.join(
        escape(component['label']) for component in support['components'])
        or 'Insufficient evidence') + '</dd></div>'
    reference=view['reference']
    notes=''
    reports=json.loads(row.get('input_snapshot') or '{}').get('reviewed_reports') or []
    if reports:
        items=[]
        seen_urls=set()
        decoded=[]
        for report in reports:
            payload=report.get('payload') or '{}'
            try:payload=json.loads(payload) if isinstance(payload,str) else payload
            except ValueError:payload={}
            decoded.append((report,payload if isinstance(payload,dict) else {}))
        # Prefer an operator-reviewed statement over an automatic duplicate.
        for report,payload in sorted(decoded,key=lambda pair:(bool(pair[1].get('extraction_method')),{'campaign':0,'exploited':1,'exploit-verified':2}.get(pair[0].get('kind'),3))):
            url=report.get('url') or ''
            if urlsplit(url).scheme!='https':
                continue
            if url in seen_urls:continue
            seen_urls.add(url)
            activity=report.get('activity_date')
            items.append(
                f'<li><a class="link" href="{escape(url)}" target="_blank" rel="noopener">{escape(payload.get("publisher","Primary report"))}</a>'
                f'<p>{escape(payload.get("summary",""))}</p>'
                + (f'<blockquote>{escape(payload["public_excerpt"])}</blockquote>' if payload.get('public_excerpt') else '')
                +
                f'<p class="muted">Scope: {escape(payload.get("scope","Not quantified"))}</p>'
                f'<p class="muted">Attack observation: {escape(str(activity or "not dated"))}; '
                + (f'automatic extraction: {escape(payload["extraction_method"])}; not independently reviewed.' if payload.get('extraction_method') else f'source reviewed {escape(payload.get("reviewed_on","unknown"))}.')
                + '</p>'
                + (f'<p class="muted">Date basis: {escape(payload.get("activity_date_basis") or "")}</p>' if activity else '')
                + '</li>')
        notes='<h3 class="h3">Primary reports used by this score</h3><ul>'+''.join(items)+'</ul>'
    if reference:
        links=' · '.join(f'<a class="link" href="/cve?cve={escape(cve)}">{escape(cve)}</a>' for cve in reference['cves'])
        items=''.join(
            f'<li style="margin:12px 0"><b>{escape(n["available_on"])} · {escape(n["title"])}</b>'
            f'<p style="margin:4px 0">{escape(n["statement"])}</p>'
            f'<a class="link" href="{escape(n["url"])}" target="_blank" rel="noopener">{escape(n["source"])}</a></li>'
            for n in reference['notes'])
        notes+=(f'<details class="expand"><summary>Dated reference: {escape(reference["name"])}</summary>'
               f'<p class="muted">Source notes through {escape(reference["asof"])}; editorial review {escape(reference["reviewed_on"])}.</p>'
               f'<p>{links}</p><ol>{items}</ol></details>')
        if reference['stale_review']:
            notes+='<p class="muted">Dated reference not reviewed through the current date.</p>'
        if view['reference_coverage_gap']:
            notes+='<p class="muted">Dated reference reports exploitation that current inputs do not flag.</p>'
    return ('<section class="card" style="margin-bottom:16px" aria-labelledby="evidence-context">'
            '<h2 class="h3" id="evidence-context">Evidence in context</h2>'
            f'<dl class="evidence-dimensions">{body}</dl><p class="muted">Score evaluated: {escape(view["score_evaluated"])} · EPSS snapshot: {escape(view["epss_date"])}</p>'
            f'{notes}</section>')
