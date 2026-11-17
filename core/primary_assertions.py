"""Conservative, deterministic primary-source assertions. No model or scores.

Ambiguous statements remain untrusted candidates. This is bounded extraction,
not human review or complete semantic understanding of an article.
"""
from datetime import date, datetime
from html.parser import HTMLParser
import json
from pathlib import Path
import re
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

VERSION='primary-assertions-v1'
SOURCE='primary-report-backfill'
REGISTRY=Path(__file__).resolve().parents[1]/'config'/'primary_backfill_sources.json'
CVE_RE=re.compile(r'\bCVE-\d{4}-\d{4,}\b',re.I)
SKIP={'script','style','nav','footer','header','aside','pre','code','form','blockquote','q','noscript'}
VOID={'br','hr','meta','img','input','link','source','wbr','area','base','embed'}


def primary_url(url, sources=None):
    """Allowlist original publisher paths; every redirect must pass this too."""
    try:
        p=urlsplit(url)
        if p.scheme!='https' or not p.hostname or p.username or p.password or p.port not in (None,443):
            return None
        pairs=[(k,v) for k,v in parse_qsl(p.query,keep_blank_values=True) if not k.lower().startswith('utm_') and k.lower() not in ('fbclid','gclid')]
        if any(re.search(r'token|api.?key|auth|password',k,re.I) for k,v in pairs):
            return None
        path=p.path or '/'
        # The same article with and without a trailing slash must dedupe.
        # Root "/" stays so a publisher prefix that ends in "/" still matches.
        if len(path)>1:
            path=path.rstrip('/')
        normalized=urlunsplit(('https',p.hostname,path,urlencode(pairs),''))
    except (ValueError,TypeError):
        return None
    sources=sources if sources is not None else json.loads(REGISTRY.read_text(encoding='utf-8'))['sources']
    for source in sources:
        if normalized.startswith(source['prefix']):
            return normalized,source['publisher']
    return None


class ArticleText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts=[]
        self.skipped=[]
        self.published=None
        self.events=0

    def handle_starttag(self,tag,attrs):
        self.events+=1
        if self.events>50000 or len(self.skipped)>200:raise ValueError('HTML structural limit')
        attrs=dict(attrs)
        if tag=='meta' and not self.published and (attrs.get('property') or attrs.get('name')) in ('article:published_time','datePublished'):
            self.published=attrs.get('content')
        is_ignored=tag in SKIP or bool(re.search(r'comment|related-post|recommended|breadcrumb',attrs.get('class','')+' '+attrs.get('id',''),re.I))
        if self.skipped or is_ignored:
            if tag not in VOID:self.skipped.append(tag)
            return
        if tag in ('p','div','li','h1','h2','h3','h4','br','section'):
            self.parts.append('\n')

    def handle_endtag(self,tag):
        if self.skipped:
            if tag in self.skipped:
                index=len(self.skipped)-1-self.skipped[::-1].index(tag)
                self.skipped=self.skipped[:index]
            return
        if tag in ('p','div','li','h1','h2','h3','h4','section'):self.parts.append('\n')

    def handle_data(self,data):
        if not self.skipped:self.parts.append(data)

    def result(self):
        return '\n'.join(' '.join(part.split()) for part in ''.join(self.parts).splitlines() if part.strip())


NEGATIVE=re.compile(r'\b(?:not|no|never|unclear|unconfirmed|hypothetical|potentially|might|could|attempts?|scanning|unverified|suspected|rumors?|alleged|allegedly|claims?)\b|\bmay\s+(?:be|have|allow|result|lead|permit|enable|indicate|affect)\b',re.I)
ATTRIBUTED=re.compile(r'according to|as reported by|citing |quoted |reportedly|claims? (?:that|to)',re.I)
WITNESS=re.compile(r'\b(?:we|our (?:team|researchers)|mandiant|microsoft|mstic|unit 42|aws|amazon|qualys|vmware|rapid7|huntress|sentinellabs|talos|watchtowr|wiz)\b.{0,100}?\b(?:observed|confirmed|detected|demonstrated|successfully exploited)\b',re.I)
EXPLOIT=re.compile(r'exploit(?:ed|ing|ation)',re.I)
WILD=re.compile(r'in.the.wild|\battacks?\b|\bcampaign\b|\bvictims?\b|compromised|post-exploitation|threat actors?',re.I)
TECHNICAL=re.compile(r'\b(?:lab|laboratory|test(?:s|ing)?|simulat\w*|red.team|honeypots?|sensors?|proof.of.concept|demonstrat\w*)\b',re.I)
SUCCESS=re.compile(r'successfully exploit|achieved.{0,50}(?:code execution|RCE)|demonstrated.{0,100}(?:code execution|RCE)|working (?:exploit|PoC)',re.I)
DATE_TOKEN=r'(\d{4}-\d{2}-\d{2}|(?:January|February|March|April|May|June|July|August|September|October|November|December) \d{1,2},? \d{4})'
EVENT_DATE=re.compile(r'(?:observed|detected|identified|exploitation (?:occurred|began|started)|attacks? (?:occurred|began|started))[^.\n]{0,80}?\b(?:on|since|as early as|as of|from)\s+'+DATE_TOKEN,re.I)


def extract_assertions(cve,text,*,asof=None):
    today=asof or date.today()
    if cve.upper() in text.upper() and re.search(r'\bretract\w*\b|\bwithdrawn\b|incorrect(?:ly)? attribut',text,re.I):
        excerpt=next((p for p in text.splitlines() if re.search(r'retract|withdrawn|incorrect.*attribut',p,re.I)),text)
        return [],[{'quote':excerpt[:1800],'reason':'document_retraction'}]
    simulation=bool(re.search(r'simulated attacks|training exercise|red.team exercise|tabletop|synthetic scenario',text,re.I))
    facts=[]
    candidates=[]
    for paragraph in text.splitlines():
        if cve.upper() not in {m.upper() for m in CVE_RE.findall(paragraph)}:
            continue
        if not re.search(r'exploit|campaign|compromis|RCE|code execution|scanning|attempt|attacks?',paragraph,re.I):
            continue
        reason=None
        if len(paragraph)>1800:reason='paragraph_too_long'
        elif {m.upper() for m in CVE_RE.findall(paragraph)}!={cve.upper()}:reason='ambiguous_cve_attribution'
        elif NEGATIVE.search(paragraph):reason='qualified_or_negative_statement'
        elif ATTRIBUTED.search(paragraph):reason='secondary_attribution'
        elif not WITNESS.search(paragraph):reason='original_observation_not_established'
        if reason:
            candidates.append({'quote':paragraph[:1800],'reason':reason})
            continue
        if TECHNICAL.search(paragraph):
            kind='exploit-verified' if SUCCESS.search(paragraph) else None
        elif EXPLOIT.search(paragraph) and WILD.search(paragraph):
            kind='campaign' if re.search(r'\bcampaign\b',paragraph,re.I) else 'exploited'
        else:
            kind=None
        if not kind:
            candidates.append({'quote':paragraph,'reason':'assertion_not_established'})
            continue
        if simulation and kind!='exploit-verified':
            candidates.append({'quote':paragraph,'reason':'document_simulation_scope'})
            continue
        activity=None
        if kind!='exploit-verified' and (match:=EVENT_DATE.search(paragraph)) and not re.search(r'publish|releas|patch|disclos|updat|advisory',match.group(0),re.I):
            token=match.group(1)
            for fmt in ('%Y-%m-%d','%B %d, %Y','%B %d %Y'):
                try:
                    day=datetime.strptime(token,fmt).date()
                    if day<=today:activity=day.isoformat()
                    else:reason='future_attack_date'
                    break
                except ValueError:pass
        if reason:
            candidates.append({'quote':paragraph,'reason':reason})
            continue
        facts.append({'kind':kind,'quote':paragraph,'activity_date':activity,
                      'activity_date_basis':match.group(0) if kind!='exploit-verified' and activity else None})
    if len(facts)>10:candidates.append({'quote':'','reason':'assertion_limit'})
    return facts[:10],candidates[:10]
