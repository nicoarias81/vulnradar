"""
Intel Agent — observed exploitation and public PoCs, no LLM.

Three structured sources, each one writes only its own columns and is idempotent:

- Exploit-DB (public CSV, ~10 MB): CVE -> exploits. Feeds ``poc_count``.
  It effectively replaces the GitHub search, which without a token returns 403
  and left the signal on 20 CVEs out of 398 thousand.
- CIRCL Vulnerability-Lookup: honeypot sightings (Shadowserver), MISP and
  aggregated KEV. Feeds ``wild_confirmation``, which without this source stays
  at 0 across the whole database no matter how much the score rewards it.
- GitHub Security Advisories (public API, 60 req/h): the advisory CVSS
  when the CNA did not declare one. It is missing on 46% of the CVEs today.

Usage:
    python -m agents.intel_agent --all
    python -m agents.intel_agent --sightings --days 7
    python -m agents.intel_agent --exploitdb --csv /path/files_exploits.csv
"""
import argparse
import csv
import io
import json
import os
from urllib.parse import urlsplit
import re
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
import sqlite3

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.db import ensure_cve_stub, ensure_cve_stubs, get_db, init_db  # noqa: E402
from core.evidence import observe, run_source, source_poc_count

EXPLOITDB_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
CIRCL_SIGHTINGS_URL = "https://vulnerability.circl.lu/api/sighting/"
GHSA_URL = "https://api.github.com/advisories"
USER_AGENT = "vulnradar/0.3 (+https://github.com/nicoarias81/vulnradar)"

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
INTEL_STATE_KEY = "intel_last_run"
# A sighting only proves exploitation when it says so explicitly.
EXPLOITED_TYPES = {"exploited"}

POC_COUNT_SQL = """
    INSERT INTO enrichments (cve_id, poc_count) VALUES (?, ?)
    ON CONFLICT(cve_id) DO UPDATE SET
        poc_count = CASE
            WHEN excluded.poc_count > COALESCE(enrichments.poc_count, 0)
            THEN excluded.poc_count
            ELSE COALESCE(enrichments.poc_count, 0)
        END,
        updated_at = CURRENT_TIMESTAMP
"""

WILD_SQL = """
    INSERT INTO enrichments (cve_id, wild_confirmation) VALUES (?, 1)
    ON CONFLICT(cve_id) DO UPDATE SET
        wild_confirmation = 1,
        updated_at = CURRENT_TIMESTAMP
"""


def parse_exploitdb(csv_text: str) -> dict:
    """``{cve: [edb_id, ...]}`` built from the official Exploit-DB CSV.

    The ``codes`` column carries ``CVE-2021-44228;CVE-2021-45046`` alongside
    OSVDB ids; anything that is not a well-formed CVE is discarded.
    """
    por_cve: dict[str, list[int]] = {}
    for row in csv.DictReader(io.StringIO(csv_text)):
        edb_id = (row.get("id") or "").strip()
        if not edb_id.isdigit():
            continue
        for codigo in (row.get("codes") or "").split(";"):
            codigo = codigo.strip().upper()
            if CVE_RE.match(codigo):

                ids = por_cve.setdefault(codigo, [])
                if int(edb_id) not in ids:
                    ids.append(int(edb_id))
    return por_cve


def sync_exploitdb(conn, *, csv_text=None, session=None, url=EXPLOITDB_URL,
                   timeout=240) -> dict:
    """Loads the Exploit-DB catalog and writes it into ``poc_count``.

    It never lowers the counter: the GitHub search may have seen more PoCs.
    """
    if csv_text is None:
        http = session or requests
        respuesta = http.get(url, timeout=timeout, headers={"User-Agent": USER_AGENT})
        respuesta.raise_for_status()
        csv_text = respuesta.text

    por_cve = parse_exploitdb(csv_text)
    with_ids = {cve: len(ids) for cve, ids in por_cve.items() if ids}
    if not with_ids:
        return {"cves": 0, "con_exploit": 0}

    # Deterministic order: two processes inserting the same set in a different
    # order block each other and Postgres aborts with a deadlock.
    pares = sorted(with_ids.items())
    ensure_cve_stubs(conn, [cve for cve, _ in pares])
    records = {str(r['id']):r for r in csv.DictReader(io.StringIO(csv_text)) if r.get('id')}
    for cve, count in pares:
        source_poc_count(conn, cve, count, 'exploitdb')
        for edb_id in por_cve[cve]:
            record = records.get(str(edb_id), {})
            observe(conn, cve, 'exploitdb', 'public-poc', edb_id,
                    url=f'https://www.exploit-db.com/exploits/{edb_id}',
                    event_date=record.get('date_published'), trusted=True, payload=record)
    return {"cves": len(por_cve), "con_exploit": len(with_ids)}


def fetch_sightings_page(date_from, *, page=1, per_page=1000, session=None,
                         timeout=60) -> dict:
    http = session or requests
    params = {"date_from": date_from, "page": page, "per_page": per_page, "type":"exploited"}
    respuesta = http.get(CIRCL_SIGHTINGS_URL, params=params, timeout=timeout,
                         headers={"User-Agent": USER_AGENT})
    respuesta.raise_for_status()
    return respuesta.json()


def sync_sightings(conn, *, days=7, date_from=None, max_pages=400, session=None,
                   timeout=60, per_page=100) -> dict:
    """Sets ``wild_confirmation`` for CVEs showing symptoms of real exploitation.

    Pages the public CIRCL API from ``date_from`` (or today - ``days``) and
    keeps only ``exploited`` sightings: a ``seen`` is a mention, not proof that
    someone exploited it.

    ``per_page`` is low on purpose: at 1000 the API returns ~23 MB per page and
    the response gets cut off (JSONDecodeError) on the prod server. A page that
    fails is skipped instead of taking the whole run down.
    """
    if date_from is None:
        date_from = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d")

    vistos = 0
    explotados = set()
    trusted_authors = {x.strip() for x in os.getenv("CIRCL_TRUSTED_AUTHORS", "").split(",") if x.strip()}
    paginas = 0
    fallidas = 0
    for page in range(1, max_pages + 1):
        payload = None
        for intento in (1, 2):
            try:
                payload = fetch_sightings_page(date_from, page=page, per_page=per_page,
                                               session=session, timeout=timeout)
                break
            except (ValueError, requests.RequestException):
                payload = None
        if payload is None:
            fallidas += 1
            # A network blip must not cost the whole day's signal.
            if fallidas >= 3:
                break
            continue
        datos = payload.get("data") or []
        if not datos:
            break
        paginas += 1
        vistos += len(datos)
        for sighting in datos:
            if (sighting.get("type") or "").lower() in EXPLOITED_TYPES:
                cve = (sighting.get("vulnerability") or "").strip().upper()
                if CVE_RE.match(cve):
                    author = sighting.get('author') or {}
                    author_id = author.get('uuid') if isinstance(author, dict) else str(author)
                    trusted = bool(author_id and author_id in trusted_authors)
                    ensure_cve_stub(conn, cve)
                    observe(conn, cve, 'circl', 'exploited', sighting.get('uuid') or str(sighting),
                            url=sighting.get('source'), event_date=sighting.get('creation_timestamp'),
                            trusted=trusted, payload=sighting)
                    if trusted:
                        explotados.add(cve)
        total = (payload.get("metadata") or {}).get("count") or 0
        if vistos >= total:
            break

    if explotados:
        ordenados = sorted(explotados)
        ensure_cve_stubs(conn, ordenados)
        conn.executemany(WILD_SQL, [(cve,) for cve in ordenados])

    return {"date_from": date_from, "sightings": vistos, "paginas": paginas,
            "paginas_fallidas": fallidas, "truncated": bool(paginas == max_pages), "cves_explotados": len(explotados)}


def fetch_ghsa_page(*, page=1, per_page=100, session=None, timeout=60) -> list:
    http = session or requests
    cabeceras = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    respuesta = http.get(GHSA_URL, params={"type": "reviewed", "page": page,
                                           "per_page": per_page},
                         headers=cabeceras, timeout=timeout)
    respuesta.raise_for_status()
    return respuesta.json()


def sync_ghsa(conn, *, pages=5, session=None, timeout=60, advance_cursor=False) -> dict:
    """Fills ``cvss_score`` only where the CNA did not declare one."""
    revisados = 0
    rellenados = 0
    for page in range(1, pages + 1):
        batch = fetch_ghsa_page(page=page, session=session, timeout=timeout)
        if not batch:
            break
        for advisory in batch:
            revisados += 1
            cve = (advisory.get("cve_id") or "").strip().upper()
            if advisory.get('withdrawn_at'):
                continue
            severities = advisory.get('cvss_severities') or {}
            metric = severities.get('cvss_v3') or severities.get('cvss_v4') or advisory.get('cvss') or {}
            cvss = metric.get('score')
            severidad = advisory.get("severity") or ""
            if not CVE_RE.match(cve) or cvss is None or not 0 <= float(cvss) <= 10:
                continue
            # RETURNING instead of rowcount: psycopg does not always report it
            # and the count ended at 0 with the rows updated anyway.
            cur = conn.execute(
                """UPDATE cves SET cvss_score = ?, cvss_severity = ?, cvss_vector = ?, cvss_source = 'ghsa'
                   WHERE cve_id = ? AND cvss_score IS NULL
                   RETURNING cve_id""",
                (float(cvss), severidad.lower() or None, metric.get("vector_string"), cve),
            )
            rellenados += len(cur.fetchall() or [])
    result = {"advisories": revisados, "cvss_rellenados": rellenados}
    if advance_cursor:
        from agents.sync_agent import get_state, set_state
        start = int(get_state(conn,'ghsa_backfill_page',str(pages+1)))
        for backfill_page in range(start,start+pages):
            batch=fetch_ghsa_page(page=backfill_page,session=session,timeout=timeout)
            if not batch:
                start=pages+1
                break
            for advisory in batch:
                if advisory.get('withdrawn_at'):
                    continue
                severities=advisory.get('cvss_severities') or {}
                metric=severities.get('cvss_v3') or severities.get('cvss_v4') or advisory.get('cvss') or {}
                value=metric.get('score')
                cve=(advisory.get('cve_id') or '').upper()
                if not CVE_RE.fullmatch(cve) or value is None or not 0 <= float(value) <= 10:
                    continue
                cur=conn.execute("UPDATE cves SET cvss_score=?,cvss_vector=?,cvss_severity=?,cvss_source='ghsa' WHERE cve_id=? AND cvss_score IS NULL RETURNING cve_id",
                    (float(value),metric.get('vector_string'),advisory.get('severity'),cve))
                result['cvss_rellenados']+=len(cur.fetchall())
            result['advisories']+=len(batch)
            start=backfill_page+1
        set_state(conn,'ghsa_backfill_page',str(start))
        result['next_backfill_page']=start
    return result


REDHAT_URL = "https://access.redhat.com/hydra/rest/securitydata/cve/{}.json"
# Red Hat does not publish a quota; 60 per 15-minute worker cycle is ~4 req/min.
REDHAT_SOURCE = 'redhat-security-data'
REDHAT_KIND = 'vendor-advisory'


def redhat_assessment(payload) -> dict:
    """The part of a Red Hat CVE record that a reader can act on.

    ``cvss.status`` keeps Red Hat's own ``draft``/released flag: a draft is a
    vendor's provisional score, not the NVD's.
    """
    if not isinstance(payload, dict):
        return {}
    cvss = payload.get('cvss3') or payload.get('cvss') or {}
    score = cvss.get('cvss_base_score') if isinstance(cvss, dict) else None
    try:
        score = float(score) if score is not None else None
    except (TypeError, ValueError):
        score = None
    if score is not None and not 0 <= score <= 10:
        score = None
    return {
        'severity': payload.get('threat_severity'),
        'cvss': {'score': score, 'vector': cvss.get('cvss3_scoring_vector') or cvss.get('vector'),
                 'status': cvss.get('cvss3_status') or cvss.get('status')},
        'cwe': payload.get('cwe'),
        'statement': payload.get('statement'),
        'details': payload.get('details'),
        'bugzilla': payload.get('bugzilla'),
        'package_state': payload.get('package_state') or [],
        'affected_release': payload.get('affected_release') or [],
        'mitigation': payload.get('mitigation'),
        'upstream_fix': payload.get('upstream_fix'),
        'public_date': payload.get('public_date'),
    }


REDHAT_FINAL_CVSS_STATUSES = {'verified', 'final', 'released'}
REDHAT_SEVERITIES = {'critical': 'CRITICAL', 'important': 'HIGH',
                     'moderate': 'MEDIUM', 'low': 'LOW'}


def redhat_cvss_is_final(assessment) -> bool:
    status = str((assessment.get('cvss') or {}).get('status') or '').lower()
    return status in REDHAT_FINAL_CVSS_STATUSES


def cvss_severity_from_score(score) -> str:
    """Qualitative rating from a numeric score (CVSS v3 qualitative bands)."""
    if score >= 9.0:
        return 'CRITICAL'
    if score >= 7.0:
        return 'HIGH'
    if score >= 4.0:
        return 'MEDIUM'
    return 'LOW'


def recheck_expr(conn, days: int) -> str:
    """``now - days`` in the dialect of ``conn`` (tests run on sqlite)."""
    if isinstance(conn, sqlite3.Connection):
        return f"datetime(CURRENT_TIMESTAMP, '-{int(days)} days')"
    return f"CURRENT_TIMESTAMP - INTERVAL '{int(days)} days'"


def sync_redhat(conn, *, limit=60, days=45, recheck_days=7, session=None,
                timeout=20) -> dict:
    """Red Hat Security Data: vendor severity, CVSS and package status.

    Only CVEs that still have no CVSS, newest first. The Linux CNA alone
    publishes ~55 CVEs a day without a score, and the NVD/ADP assessment
    follows days or weeks later; until then the detail page showed no
    severity and the priority had no technical input.

    Every lookup is recorded as one ``vendor-advisory`` observation, found or
    not, so a CVE is not asked again until ``recheck_days`` have passed.
    """
    since = (datetime.now(timezone.utc) - timedelta(days=days)).strftime('%Y-%m-%d')
    rows = conn.execute(
        """
        SELECT c.cve_id AS cve_id FROM cves c
        LEFT JOIN evidence ev
          ON ev.cve_id = c.cve_id AND ev.source = ? AND ev.kind = ?
         AND ev.active = TRUE
        WHERE c.cvss_score IS NULL AND c.record_state = 'PUBLISHED'
          AND c.published IS NOT NULL AND c.published >= ?
          AND (ev.observed_at IS NULL OR ev.observed_at < {recheck})
        ORDER BY c.published DESC, c.cve_id
        LIMIT ?
        """.format(recheck=recheck_expr(conn, recheck_days)),
        (REDHAT_SOURCE, REDHAT_KIND, since, int(limit)),
    ).fetchall()
    result = {'consultados': 0, 'encontrados': 0, 'cvss_rellenados': 0,
              'throttled': False}
    if not rows:
        return result
    http = session or requests
    for row in rows:
        cve = row['cve_id']
        try:
            respuesta = http.get(REDHAT_URL.format(cve), timeout=timeout,
                                 headers={'User-Agent': USER_AGENT})
        except requests.HTTPError as exc:
            codigo = getattr(getattr(exc, 'response', None), 'status_code', None)
            if codigo in (403, 429):
                result['throttled'] = True
                break
            payload = None  # 404: Red Hat has nothing on this CVE (yet)
        except requests.RequestException:
            result['throttled'] = True  # network problem: retry next cycle
            break
        else:
            if respuesta.status_code == 404:
                payload = None
            elif respuesta.status_code in (403, 429):
                result['throttled'] = True
                break
            else:
                respuesta.raise_for_status()
                payload = respuesta.json()
        found = isinstance(payload, dict) and str(payload.get('name') or '').upper() == cve
        assessment = redhat_assessment(payload) if found else {}
        if found and assessment['cvss']['score'] is not None and redhat_cvss_is_final(assessment):
            score = assessment['cvss']['score']
            severity = REDHAT_SEVERITIES.get(str(assessment.get('severity') or '').lower(),
                                             cvss_severity_from_score(score))
            cur = conn.execute(
                """
                UPDATE cves
                SET cvss_score = ?, cvss_severity = ?, cvss_vector = ?, cvss_source = ?
                WHERE cve_id = ? AND cvss_score IS NULL
                """,
                (score, severity, assessment['cvss']['vector'], REDHAT_SOURCE, cve))
            result['cvss_rellenados'] += cur.rowcount if cur.rowcount is not None else 0
        observe(conn, cve, REDHAT_SOURCE, REDHAT_KIND, 'cve',
                url=f'https://access.redhat.com/security/cve/{cve}',
                event_date=assessment.get('public_date'), trusted=False,
                payload=assessment if found else {'found': False})
        result['consultados'] += 1
        result['encontrados'] += int(found)
    return result


def run_redhat(conn, *, session=None, limit=60) -> dict:
    """``sync_redhat`` under a run record, so a failure leaves a trace."""
    return run_source(conn, 'intel:redhat', lambda: sync_redhat(conn, limit=limit, session=session))


def run_daily(conn, *, hours=24, force=False, days=None, ghsa_pages=5) -> dict:
    """Runs the three sources when the window has elapsed; otherwise does nothing.

    The worker cycles every 15 minutes and the Exploit-DB catalog is 10 MB:
    downloading it and re-paging CIRCL every turn would throw network away.
    """
    from agents.sync_agent import get_state, set_state

    ahora = datetime.now(timezone.utc)
    ultimo = get_state(conn, INTEL_STATE_KEY)
    if ultimo and not force:
        try:
            previo = datetime.fromisoformat(ultimo.replace("Z", "+00:00"))
            if (ahora - previo) < timedelta(hours=hours):
                return {"skipped": True, "last_run": ultimo}
        except ValueError:
            pass  # a corrupt value must not block the run

    summary = {}
    for name, fn in (
        ('exploitdb', lambda: sync_exploitdb(conn)),
        ('sightings', lambda: sync_sightings(conn, days=days or max(1, int(hours)//24+1))),
        ('ghsa', lambda: sync_ghsa(conn, pages=ghsa_pages,advance_cursor=True)),
    ):
        key = 'intel_' + name + '_last_success'
        last = get_state(conn, key)
        if last and not force and ahora - datetime.fromisoformat(last) < timedelta(hours=hours):
            summary[name] = {'skipped':True}
            continue
        result = run_source(conn, 'intel:' + name, fn)
        summary[name] = result
        if not (isinstance(result,dict) and (result.get('error') or result.get('paginas_fallidas') or result.get('truncated'))):
            set_state(conn, key, ahora.isoformat())
            conn.commit()
    if all(not (isinstance(r,dict) and (r.get('error') or r.get('paginas_fallidas') or r.get('truncated'))) for r in summary.values()):
        set_state(conn, INTEL_STATE_KEY, ahora.isoformat(timespec='seconds'))
    return summary


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Structured intel sources")
    parser.add_argument("--exploitdb", action="store_true", help="cargar Exploit-DB")
    parser.add_argument("--sightings", action="store_true", help="sightings de CIRCL")
    parser.add_argument("--ghsa", action="store_true", help="GitHub Advisories (CVSS)")
    parser.add_argument("--all", action="store_true", help="all three")
    parser.add_argument("--days", type=int, default=7, help="ventana de sightings")
    parser.add_argument("--csv", help="CSV local de Exploit-DB (evita la descarga)")
    parser.add_argument("--pages", type=int, default=5, help="GHSA pages")
    args = parser.parse_args(argv)

    if not (args.all or args.exploitdb or args.sightings or args.ghsa):
        parser.error("choose at least one source (--all, --exploitdb, --sightings, --ghsa)")

    init_db()
    conn = get_db()
    try:
        if args.all or args.exploitdb:
            csv_text = Path(args.csv).read_text(encoding="utf-8") if args.csv else None
            print("exploitdb:", sync_exploitdb(conn, csv_text=csv_text))
        if args.all or args.sightings:
            print("sightings:", sync_sightings(conn, days=args.days))
        if args.all or args.ghsa:
            print("ghsa:", sync_ghsa(conn, pages=args.pages))
        conn.commit()
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
