"""
Normalization — CVE List V5 to the cves table schema and internal signals.

`build_signals` is the source of truth for the DB -> scoring signal mapping:
both the scoring agent (joined row) and the tests use it.
"""
import json
import re
import math
from typing import Any, Mapping, Optional

from core.models import CveRecord, Enrichment, NormalizedCve
from core.scoring import exploit_ease

# CVSS preference order: v3.1, then v3.0, then v4.0.
CVSS_KEYS = ("cvssV3_1", "cvssV3_0", "cvssV4_0")

# Scales for the soft signals (previously inline in scoring_agent).
MEDIA_COUNT_PER_POINT = 2.0   # media_score = min(media_count / 2, 10)
POC_COUNT_PER_POINT = 2.0     # poc_score   = min(poc_count * 2, 10)
SCALE_CAP = 10.0


# CNAs write the product with the version inside: "Google Chrome prior to
# 55.0.2883.75 for Mac, Windows and Linux". As a product filter that is noise:
# each version would be a different option in the dropdown.
VERSION_SPLIT = re.compile(
    r"\s+(?:prior\s+to|before|through|up\s+to|all\s+versions)\s+",
    re.IGNORECASE,
)
# "versions" on its own shows up in phrases ("customize the mobile version
# without redirections"): it only cuts if a number or comparator follows.
VERSION_WORD = re.compile(r"\s+versions?\s+(?=[<>=~]?\s*[vV]?\d)", re.IGNORECASE)
VERSION_TAIL = re.compile(r"\s*[<>=~]+\s*[\w.]+.*$")
VERSION_NUMBER = re.compile(r"\s+v?\d+(?:\.\d+)+.*$")
PRODUCT_EMPTY = {"", "*", "-", "n/a", "unknown"}


def clean_product(product: str) -> str:
    """Product without the trailing version: 'Chrome prior to 120' -> 'Chrome'."""
    text = (product or "").strip()
    text = VERSION_SPLIT.split(text, maxsplit=1)[0]
    text = VERSION_WORD.split(text, maxsplit=1)[0]
    text = VERSION_TAIL.sub("", text)
    text = VERSION_NUMBER.sub("", text)
    return text.strip(" ,;:-") or (product or "").strip()


def extract_vendor_product(data: Mapping[str, Any]) -> tuple:
    """(vendor, product) from the first `affected` that declares a product.

    The CVE 5.0 record puts it in `containers.cna.affected[]` and, if the CNA
    did not declare it, in the ADP blocks.
    """
    if not isinstance(data, Mapping):
        return None, None
    containers = data.get("containers") or {}
    blocks = [containers.get("cna") or {}]
    blocks.extend(containers.get("adp") or [])
    for block in blocks:
        for item in (block or {}).get("affected") or []:
            product = clean_product(str(item.get("product") or ""))
            if product.lower() in PRODUCT_EMPTY:
                continue
            vendor = str(item.get("vendor") or "").strip() or None
            if vendor and vendor.lower() in PRODUCT_EMPTY:
                vendor = None
            return vendor, product
    return None, None


def normalize_cve_list_v5(raw: Mapping[str, Any]) -> Optional[dict]:
    """
    Turns a CVE List V5 JSON (dataType CVE_RECORD) into the cves fields.
    Returns None if the record carries no cveId.
    """
    meta = raw.get("cveMetadata") or {}
    cve_id = (meta.get("cveId") or "").strip()
    if not cve_id or meta.get("state") == "REJECTED":
        return None

    containers = raw.get("containers") or {}
    cna = containers.get("cna") or {}
    metric = _extract_cvss(cna, containers.get("adp") or [])
    vendor, product = extract_vendor_product(raw)

    return {
        "cve_id": cve_id,
        "published": meta.get("datePublished"),
        "last_modified": meta.get("dateUpdated") or meta.get("dateModified"),
        "description": _extract_description(cna),
        "cvss_score": _bounded_float(metric.get("baseScore"), 10),
        "cvss_vector": metric.get("vectorString"),
        "cvss_severity": metric.get("baseSeverity"),
        "cvss_source": metric.get("_source"),
        "vendor": vendor,
        "product": product,
        "raw_json": json.dumps(raw, ensure_ascii=False),
    }


def build_normalized_cve(cve_row, enrichment_row=None) -> NormalizedCve:
    """Builds the normalized internal schema from a DB row."""
    cve = CveRecord(
        cve_id=_get(cve_row, "cve_id") or "",
        published=_get(cve_row, "published"),
        cvss_score=_as_float(_get(cve_row, "cvss_score")),
    )
    enr = Enrichment(
        cve_id=cve.cve_id,
        in_kev=bool(_get(enrichment_row, "in_kev")),
        ransomware_use=bool(_get(enrichment_row, "ransomware_use")),
        wild_confirmation=bool(_get(enrichment_row, "wild_confirmation")),
        epss=_as_float(_get(enrichment_row, "epss")),
        poc_count=_as_int(_get(enrichment_row, "poc_count")),
        media_count=_as_int(_get(enrichment_row, "media_count")),
        tone_score=_as_float(_get(enrichment_row, "tone_score")),
        branding=bool(_get(enrichment_row, "branding")),
    )

    return NormalizedCve(
        cve_id=cve.cve_id,
        published=cve.published,
        cvss=cve.cvss_score or 0.0,
        cvss_vector=_get(cve_row, "cvss_vector"),
        signals={
            "in_kev": enr.in_kev,
            "epss": _bounded_float(_get(enrichment_row, "epss"), 1),
            "public_poc": bool(_get(enrichment_row, "exploitdb_poc_count")),
            "missing_fields": [key for key in ("epss", "tone_score", "in_kev") if _get(enrichment_row, key) is None],
            "media_count": enr.media_count,
            "poc_count": enr.poc_count,
            "tone_score": enr.tone_score or 0.0,
            "branding": enr.branding,
            "wild_confirmation": enr.wild_confirmation or bool(_get(enrichment_row, 'trusted_exploitation')),
            "ransomware_use": enr.ransomware_use,
        },
    )


def build_signals(cve_row, enrichment_row=None) -> dict:
    """Flat signals compatible with core.scoring.score_cve."""
    normalized = build_normalized_cve(cve_row, enrichment_row)
    signals = normalized.signals

    return {
        "cvss": normalized.cvss,
        "cvss_available": _bounded_float(_get(cve_row, 'cvss_score'),10) is not None,
        "in_kev": signals["in_kev"],
        "epss": signals["epss"],
        "public_poc": signals["public_poc"],
        "missing_fields": signals["missing_fields"],
        "wild_confirmation": signals["wild_confirmation"],
        "ransomware_use": signals["ransomware_use"],
        "media_score": media_score(signals["media_count"]),
        "poc_score": poc_score(signals["poc_count"]),
        "exploit_ease": exploit_ease(normalized.cvss_vector),
        "tone_score": signals["tone_score"],
        "branding": signals["branding"],
        "corroborated_exploit": bool(_get(enrichment_row, 'corroborated_exploit_count')),
        "independent_confirmations": max(0, _as_int(_get(enrichment_row, 'independent_confirmations'))),
        "recent_exploitation": bool(_get(enrichment_row, 'recent_exploitation')),
        "documented_campaign": bool(_get(enrichment_row, 'documented_campaign')),
        "latest_activity_date": str(_get(enrichment_row, 'latest_activity_date') or '') or None,
        "evidence_fingerprint": _get(enrichment_row, 'evidence_fingerprint'),
    }


def media_score(media_count: int) -> float:
    return min(media_count / MEDIA_COUNT_PER_POINT, SCALE_CAP)


def poc_score(poc_count: int) -> float:
    return min(poc_count * POC_COUNT_PER_POINT, SCALE_CAP)


def _extract_cvss(cna: Mapping[str, Any], adp: list) -> dict:
    """First CVSS block per CVSS_KEYS, looking in cna and then in adp."""
    blocks = [(m, 'cna') for m in (cna.get("metrics") or []) if isinstance(m, Mapping)]
    for container in adp:
        if isinstance(container, Mapping):
            provider = (container.get('providerMetadata') or {}).get('shortName') or 'adp'
            blocks.extend((m, provider) for m in (container.get("metrics") or []) if isinstance(m, Mapping))

    for key in CVSS_KEYS:
        for block, provider in blocks:
            candidate = block.get(key)
            if isinstance(candidate, Mapping):
                return dict(candidate, _source=provider)
    return {}


def _extract_description(cna: Mapping[str, Any]) -> str:
    descriptions = [d for d in (cna.get("descriptions") or []) if isinstance(d, Mapping)]
    for desc in descriptions:
        if desc.get("lang") == "en":
            return desc.get("value") or ""
    return descriptions[0].get("value", "") if descriptions else ""


def _get(row, key: str):
    """Reads a key from a dict or from a row (Row / mapping)."""
    if row is None:
        return None
    if isinstance(row, Mapping):
        return row.get(key)
    try:
        return row[key]
    except (IndexError, KeyError):
        return None


def _as_float(value) -> Optional[float]:
    if value is None or value == "":
        return None
    try:
        number = float(value)
        return number if math.isfinite(number) else None
    except (TypeError, ValueError):
        return None


def _bounded_float(value, high):
    number = _as_float(value)
    return number if number is not None and 0 <= number <= high else None


def _as_int(value) -> int:
    number = _as_float(value)
    return int(number) if number is not None else 0
