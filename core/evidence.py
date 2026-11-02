"""Source-local observations and refresh status. No source overwrites another."""
from __future__ import annotations
import json

# Explicitly reviewed provenance/attack dates only. Import/KEV admission dates
# are never treated as dates of attacks; different URLs are not independence.
EVIDENCE_JOIN_SQL = """
LEFT JOIN (
    SELECT cve_id,
      md5(string_agg(jsonb_build_array(source,kind,external_id,url,event_date,
          independence_key,activity_date,payload)::text,'|' ORDER BY source,kind,external_id)) AS evidence_fingerprint,
      jsonb_agg(jsonb_build_object('kind',kind,'url',url,'event_date',event_date,
          'activity_date',activity_date,'payload',payload))
          FILTER (WHERE source IN ('reviewed-public-report','primary-report-backfill')) AS reviewed_reports,
      count(*) FILTER (WHERE kind='exploit-verified') AS corroborated_exploit_count,
      bool_or(kind IN ('exploited','campaign')) AS trusted_exploitation,
      count(DISTINCT NULLIF(independence_key,''))
          FILTER (WHERE kind IN ('exploited','campaign')) AS independent_confirmations,
      bool_or(kind='campaign') AS documented_campaign,
      bool_or(kind IN ('exploited','campaign') AND activity_date
          BETWEEN CURRENT_DATE-30 AND CURRENT_DATE) AS recent_exploitation,
      max(activity_date) FILTER (WHERE kind IN ('exploited','campaign')
          AND activity_date<=CURRENT_DATE) AS latest_activity_date
    FROM evidence WHERE active AND trusted GROUP BY cve_id
) evidence_features ON evidence_features.cve_id=c.cve_id
"""


def observe(conn, cve_id, source, kind, external_id, *, url=None,
            event_date=None, trusted=False, payload=None, independence_key=None,
            activity_date=None):
    conn.execute("""
        INSERT INTO evidence (cve_id, source, kind, external_id, url, event_date, trusted, payload, independence_key, activity_date)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(cve_id, source, kind, external_id) DO UPDATE SET
            url=excluded.url, event_date=excluded.event_date, trusted=excluded.trusted,
            payload=excluded.payload, independence_key=excluded.independence_key,
            activity_date=excluded.activity_date, active=true, observed_at=CURRENT_TIMESTAMP
    """, (cve_id, source, kind, str(external_id), url, event_date, trusted,
          json.dumps(payload, ensure_ascii=False, default=str) if payload is not None else None,
          independence_key, activity_date))


def record_run(conn, source, status, details, version=None):
    conn.execute("INSERT INTO source_runs(source,status,version,details) VALUES (?,?,?,?)",
                 (source, status, version, json.dumps(details, default=str, ensure_ascii=False)))


def run_source(conn, source, fn, *, version=None):
    """A failing source rolls back its own work, then persists its error status."""
    conn.commit()
    try:
        result = fn()
        partial = isinstance(result, dict) and (result.get('paginas_fallidas') or result.get('truncated'))
        record_run(conn, source, 'PARTIAL' if partial else 'SUCCESS', result, version)
        conn.commit()
        return result
    except Exception as exc:
        conn.rollback()
        detail = {'error': type(exc).__name__, 'message': str(exc)[:500]}
        record_run(conn, source, 'ERROR', detail, version)
        conn.commit()
        return detail


def source_poc_count(conn, cve_id, count, source='github'):
    """Count source artifacts separately; the legacy count is a max, not a union."""
    if source not in ('github', 'exploitdb'):
        raise ValueError('Unsupported PoC source')
    field = source + '_poc_count'
    other = 'exploitdb_poc_count' if source == 'github' else 'github_poc_count'
    conn.execute(f"""
        INSERT INTO enrichments (cve_id, {field}, poc_count) VALUES (?, ?, ?)
        ON CONFLICT(cve_id) DO UPDATE SET
            {field}=excluded.{field},
            poc_count=CASE WHEN excluded.{field} > COALESCE(enrichments.{other},0)
                THEN excluded.{field} ELSE COALESCE(enrichments.{other},0) END,
            updated_at=CURRENT_TIMESTAMP
    """, (cve_id, max(0,int(count)), max(0,int(count))))
