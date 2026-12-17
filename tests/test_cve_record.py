"""The CVE record reader: affected versions, references and weaknesses read
from the JSON the CNA published, with no network and no database."""
from core import cve_record as rec


def _kernel_like() -> dict:
    """The shape the Linux CNA publishes (status + lessThanOrEqual)."""
    return {
        "dataType": "CVE_record",
        "containers": {
            "cna": {
                "providerMetadata": {"shortName": "Linux"},
                "references": [
                    {"url": "https://git.kernel.org/stable/c/aaa111"},
                    {"url": "https://lore.kernel.org/all/1@e/"},
                ],
                "affected": [
                    {
                        "vendor": "Linux",
                        "product": "Kernel",
                        "programFiles": ["net/tls/tls_sw.c"],
                        "defaultStatus": "affected",
                        "versions": [
                            {"version": "4.20", "status": "affected", "versionType": "original_commit_for_fix"},
                            {"version": "0", "lessThan": "4.20", "status": "unaffected", "versionType": "custom"},
                        ],
                    },
                    {
                        "vendor": "Linux",
                        "product": "Kernel",
                        "versions": [  # fixed in each stable release
                            {"version": "6.1.195", "lessThanOrEqual": "6.1.*", "status": "unaffected", "versionType": "semver"},
                            {"version": "6.6.165", "lessThanOrEqual": "6.6.*", "status": "unaffected", "versionType": "semver"},
                        ],
                    },
                ],
            }
        },
    }


def test_kernel_style_versions_list_fixed_releases():
    rows = rec.affected_versions(_kernel_like())
    assert len(rows) == 2
    first, fixed = rows
    assert first["vendor"] == "Linux" and first["product"] == "Kernel"
    assert first["vulnerable"] == "4.20 and later"
    # "lessThan 4.20" adds nothing once the range says "4.20 and later".
    assert first["not_affected_before"] is None
    assert first["files"] == ["net/tls/tls_sw.c"]
    assert first["fixed"] == []
    assert fixed["vulnerable"] == "Not stated"
    assert fixed["fixed"] == ["6.1.195", "6.6.165"]


def test_unaffected_before_is_kept_when_it_differs_from_the_range():
    record = {"containers": {"cna": {"affected": [{
        "vendor": "acme", "product": "app",
        "versions": [
            {"version": "0", "lessThan": "3.1", "status": "unaffected"},
            {"version": "3.5", "status": "affected"},
        ],
    }]}}}
    assert rec.affected_versions(record)[0]["not_affected_before"] == "3.1"


def test_cpe_range_versions():
    record = {
        "containers": {
            "cna": {
                "affected": [{
                    "vendor": "acme",
                    "product": "gateway",
                    "versions": [{
                        "status": "affected",
                        "cpeApplicability": [{"nodes": [{"cpeMatch": [{
                            "criteria": "cpe:2.3:o:acme:gateway:*:*:*:*:*:*:*:*",
                            "versionStartIncluding": "2.0",
                            "versionEndExcluding": "2.4.1",
                        }]}]}],
                    }],
                }],
            }
        }
    }
    rows = rec.affected_versions(record)
    assert len(rows) == 1
    assert rows[0]["vulnerable"] == "2.0 up to, excluding, 2.4.1"
    assert rows[0]["fixed"] == []


def test_skips_products_with_no_usable_version_information():
    record = {"containers": {"cna": {"affected": [{"vendor": "n/a", "product": "n/a"}]}}}
    assert rec.affected_versions(record) == []


def test_untagged_references_are_grouped_by_url():
    groups = dict(rec.reference_groups(_kernel_like()))
    patch = [r["url"] for r in groups["Patches and fix commits"]]
    disc = [r["url"] for r in groups["Analysis, discussion and trackers"]]
    assert patch == ["https://git.kernel.org/stable/c/aaa111"]
    assert disc == ["https://lore.kernel.org/all/1@e/"]


def test_weaknesses_come_from_every_container():
    record = {
        "containers": {
            "cna": {"weaknesses": [{"lang": "en", "description": [{"lang": "en", "value": "CWE-125"}]}]},
            "adp": [{"weaknesses": [{"lang": "un", "description": [{"lang": "en", "value": "CWE-787"}]}]}],
        }
    }
    assert rec.record_cwes(record) == ["CWE-125", "CWE-787"]


def test_hostnames_are_counted():
    record = {"containers": {"cna": {"references": [
        {"url": "https://a.example/1"}, {"url": "https://a.example/2"}, {"url": "https://c.example/"},
    ]}}}
    assert rec.reference_hostnames(record) == ["a.example", "c.example"]


def test_record_with_no_containers_is_safe():
    assert rec.affected_versions(None) == []
    assert rec.affected_versions({"containers": {}}) == []
    assert rec.reference_groups({"containers": {"adp": "not-a-list"}}) == []
    assert rec.record_cwes({}) == []
