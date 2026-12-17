"""CVE record (JSON 5.x) readers: affected versions, references, weaknesses.

Pure functions over the ``raw_json`` already stored in ``cves``. They never
touch the network, so the detail page can show what the CNA declared without
waiting for the NVD or an ADP to publish an assessment.

Affected versions follow CVE 5.1 ``affected[].versions[]``. Two shapes exist:

- CPE ranges: ``cpeApplicability`` with ``versionStartIncluding`` /
  ``versionEndExcluding`` (what most vendors publish).
- Kernel-style lists: plain ``version`` + ``status`` plus
  ``lessThanOrEqual`` pointing at the release where it was fixed.
"""
from urllib.parse import urlsplit

# CVE 5.x reference tags grouped for the reader.
REFERENCE_GROUPS = [
    ("Patches and fix commits", {"Patch"}),
    ("Vendor advisories", {"Vendor Advisory", "Mitigation"}),
    ("Exploits", {"Exploit"}),
    ("Press and media coverage", {"Press Media Coverage"}),
    ("Analysis, discussion and trackers", {"Third Party Advisory", "Issue Tracking"}),
    ("Other links", None),
]

# ``versionType`` that means "the fix went into this exact upstream commit";
# in a version list it is a release like the others.
_UPSTREAM_VERSION_TYPES = {"semver", "original_commit_for_fix"}


def containers(record) -> list:
    """All provider containers in the record, CNA first."""
    if not isinstance(record, dict):
        return []
    items = []
    for name in ("cna", "adp"):
        block = record.get("containers", {}).get(name)
        if isinstance(block, list):
            items.extend(x for x in block if isinstance(x, dict))
        elif isinstance(block, dict):
            items.append(block)
    return items


def _cpe_ranges(version_entry) -> list:
    ranges = []
    for node in version_entry.get("cpeApplicability") or []:
        for child in node.get("nodes") or []:
            for match in child.get("cpeMatch") or []:
                start = match.get("versionStartIncluding")
                start_excl = match.get("versionStartExcluding")
                end = match.get("versionEndExcluding")
                end_incl = match.get("versionEndIncluding")
                if start_excl and not start:
                    start = start_excl
                elif start_excl and start:
                    start = start_excl  # both are rare; the stricter one wins
                if end_incl and not end:
                    end = end_incl
                    closing = "including"
                else:
                    closing = "excluding"
                if not start and not end:
                    continue
                if start and end:
                    text = f"{start} up to, {closing}, {end}"
                elif start:
                    text = f"{start} and later"
                else:
                    text = f"before {end}"
                ranges.append(text)
    return ranges


def affected_versions(record) -> list:
    """``[{product, vendor, vulnerable, fixed, not_affected_before, files}]``.

    ``vulnerable`` is a human range; ``fixed`` lists the releases where the
    vendor says the flaw is gone, in the record's order.
    """
    rows = []
    for cont in containers(record):
        for entry in cont.get("affected") or []:
            if not isinstance(entry, dict):
                continue
            vendor = (entry.get("vendor") or "").strip()
            product = (entry.get("product") or "").strip()
            if not product or product.lower() in {"n/a", "na", "unknown"}:
                continue
            ranges, fixed, first_affected, unaffected_before = [], [], None, None
            for v in entry.get("versions") or []:
                if not isinstance(v, dict) or v.get("versionType") == "git":
                    continue
                cpe_text = _cpe_ranges(v)
                if cpe_text:
                    ranges.extend(cpe_text)
                    continue
                status = v.get("status")
                version = str(v.get("version") or "").strip()
                less_than = str(v.get("lessThan") or "").strip()
                at_most = str(v.get("lessThanOrEqual") or "").strip()
                if status == "unaffected":
                    if less_than:
                        unaffected_before = less_than
                    elif version and version != "0":
                        if version not in fixed:
                            fixed.append(version)
                elif status == "affected" and version and not less_than and not at_most:
                    first_affected = first_affected or version
            if first_affected and not ranges:
                ranges = [f"{first_affected} and later"]
            if unaffected_before == first_affected:
                unaffected_before = None  # "4.20 and later" already says it
            if not ranges and not fixed:
                # A version entry that only carries a lessThanOrEqual bound
                # still tells the reader which releases are clean.
                for v in entry.get("versions") or []:
                    if (
                        isinstance(v, dict)
                        and v.get("status") == "unaffected"
                        and v.get("lessThanOrEqual")
                        and not v.get("lessThan")
                        and not v.get("version")
                    ):
                        bound = str(v["lessThanOrEqual"])
                        if bound not in fixed:
                            fixed.append(bound)
                if not fixed:
                    continue
            if ranges:
                vulnerable = ", ".join(dict.fromkeys(ranges))
            else:
                vulnerable = "Not stated"
            rows.append({
                "product": product,
                "vendor": vendor or "Not stated",
                "vulnerable": vulnerable,
                "fixed": list(dict.fromkeys(fixed)),
                "not_affected_before": unaffected_before,
                "files": list(entry.get("programFiles") or []),
            })
    return rows


def record_references(record) -> list:
    """``[{url, tags, group}]`` from every container, deduplicated by URL."""
    out, seen = [], set()
    for cont in containers(record):
        for ref in cont.get("references") or []:
            url = (ref.get("url") or "").strip() if isinstance(ref, dict) else ""
            if not url or url in seen:
                continue
            seen.add(url)
            tags = [str(t) for t in ref.get("tags") or []]
            out.append({"url": url, "tags": tags, "group": _reference_group(tags, url)})
    return out


# URLs that say what they are even when the CNA did not tag them.
_UNTAGGED = (
    ("Patches and fix commits", ("/stable/c/", "/commit/", "/commit?id=", "/pull/", "/-/commit/", "/patches/")),
    ("Analysis, discussion and trackers", ("openwall.com", "lore.kernel.org", "marc.info", "oss-security",
                                            "mail-archive.com", "/issues/", "/bugzilla", "bugs.debian.org")),
    ("Vendor advisories", ("/security/", "/advisories/", "/advisory/", "/errata/", "/security-bulletin", "/srt/")),
)


def _reference_group(tags, url="") -> str:
    tagset = {t for t in tags}
    for label, wanted in REFERENCE_GROUPS[:-1]:
        if tagset & wanted:
            return label
    lowered = url.lower()
    for label, needles in _UNTAGGED:
        if any(n in lowered for n in needles):
            return label
    return REFERENCE_GROUPS[-1][0]


def _host(url: str) -> str:
    return (urlsplit(url).netloc or urlsplit(url).path).lower()


def reference_groups(record) -> list:
    """References grouped and ordered for the detail page."""
    groups: dict = {}
    for ref in record_references(record):
        groups.setdefault(ref["group"], []).append(ref)
    ordered = [(label, groups[label]) for label, _ in REFERENCE_GROUPS if groups.get(label)]
    return ordered


def record_cwes(record) -> list:
    """Weakness IDs declared in the record (many CNAs do not declare any)."""
    out = []
    for cont in containers(record):
        for weak in cont.get("weaknesses") or []:
            for desc in weak.get("description") or []:
                value = (desc.get("value") or "").strip()
                if value and value not in out:
                    out.append(value)
    return out


def reference_hostnames(record) -> list:
    """Distinct hostnames behind the references, most frequent first."""
    counts: dict = {}
    for ref in record_references(record):
        host = _host(ref["url"])
        if host:
            counts[host] = counts.get(host, 0) + 1
    return [h for h, _ in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]


def vendor_package_status(assessment) -> list:
    """``[{product, package, state}]`` from a stored vendor assessment.

    Only states that tell a reader something are kept; ``Not affected`` is
    one of them because it is the answer an operator needs most.
    """
    out = []
    if not isinstance(assessment, dict):
        return out
    for item in assessment.get("package_state") or []:
        if not isinstance(item, dict):
            continue
        state = (item.get("fix_state") or "").strip()
        product = (item.get("product_name") or "").strip()
        package = (item.get("package_name") or "").strip()
        if state and product:
            out.append({"product": product, "package": package, "state": state})
    return out
