"""Synthetic fixtures for the public advisory transport contracts."""

from datetime import UTC, datetime
import json
from urllib.parse import parse_qs, urlsplit

import pytest

from ciw import intel_sources as sources


CURRENT = "2025-03-02T04:05:06Z"
OLDER = "2025-03-01T04:05:06Z"
CVE = "CVE-2099-10001"
CVE_SECOND = "CVE-2099-10002"
GHSA = "GHSA-abcd-ef12-3456"
HEAD, ANCHOR = "a" * 40, "b" * 40
CVSS_31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"


def _kev(*cves, count=None, current=CURRENT):
    return {
        "catalogVersion": "2099.1",
        "dateReleased": current,
        "count": len(cves) if count is None else count,
        "vulnerabilities": [
            {"cveID": cve, "vulnerabilityName": "Synthetic record",
             "requiredAction": "Apply vendor mitigation", "notes": "https://example.invalid/untrusted"}
            for cve in cves
        ],
    }


def test_kev_is_complete_and_has_authoritative_membership():
    seen = []

    def transport(url):
        assert url == sources.KEV_URL
        return sources.SourceResponse(_kev(CVE, CVE_SECOND))

    batch = sources.fetch_source("cisa_kev", transport=transport, heartbeat=lambda: seen.append(True))
    assert len(seen) == 2
    assert batch.complete
    assert batch.coverage["count"] == 2
    assert batch.cursor["catalog_version"] == "2099.1"
    assert tuple(record.cve_ids[0] for record in batch.records) == (CVE, CVE_SECOND)
    assert all(record.kev_status == "listed" for record in batch.records)
    assert b"untrusted" not in batch.records[0].raw_body


@pytest.mark.parametrize("feed", [_kev(CVE, count=2), _kev(CVE, CVE), _kev()])
def test_kev_rejects_incomplete_or_duplicate_catalogs(feed):
    with pytest.raises(sources.SourceError, match="source_incomplete_catalog") as failure:
        sources.fetch_source("cisa_kev", transport=lambda _url: sources.SourceResponse(feed))
    assert failure.value.retryable


def test_kev_rejects_a_regressing_catalog_before_membership_changes():
    with pytest.raises(sources.SourceError, match="source_catalog_regressed"):
        sources.fetch_source(
            "cisa_kev",
            {"date_released": CURRENT},
            transport=lambda _url: sources.SourceResponse(_kev(CVE, current=OLDER)),
        )


def _ghsa(**changes):
    return {
        "ghsa_id": GHSA,
        "cve_id": CVE,
        "identifiers": [{"type": "CVE", "value": CVE_SECOND}],
        "summary": "Synthetic advisory",
        "description": "Example text. See https://example.invalid/untrusted.",
        "updated_at": CURRENT,
        "published_at": OLDER,
        "withdrawn_at": None,
        "references": [{"url": "https://example.invalid/untrusted"}],
        "cvss_severities": {"cvss_v3": {"score": 5.3, "vector_string": CVSS_31}},
        "vulnerabilities": [
            {"package": {"name": "synthetic:component", "ecosystem": "maven"},
             "vulnerable_version_range": ">= 1.0, < 2.0"},
            {"package": {"name": "synthetic/example", "ecosystem": "composer"},
             "vulnerable_version_range": "< 2.0"},
            {"package": {"name": "unrelated", "ecosystem": "npm"},
             "vulnerable_version_range": "< 2.0"},
        ],
        **changes,
    }


def test_github_advisory_keeps_fixed_window_across_pages_and_ecosystems():
    requests = []

    def transport(url):
        query = parse_qs(urlsplit(url).query)
        requests.append(query)
        if len(requests) == 1:
            return sources.SourceResponse([_ghsa()], "synthetic==")
        if len(requests) == 2:
            return sources.SourceResponse([_ghsa(withdrawn_at=CURRENT)])
        return sources.SourceResponse([])

    batches = []
    cursor = None
    for _ in range(3):
        result = sources.fetch_source("github_advisory", cursor, transport=transport)
        batches.append(result)
        cursor = result.cursor

    assert [batch.complete for batch in batches] == [False, False, True]
    assert [query["ecosystem"] for query in requests] == [["maven"], ["maven"], ["composer"]]
    assert requests[0]["updated"] == requests[1]["updated"] == requests[2]["updated"]
    assert requests[1]["after"] == ["synthetic=="]
    assert "after" not in requests[2]
    assert "watermark" in cursor
    record = batches[0].records[0]
    assert record.cve_ids == (CVE, CVE_SECOND)
    assert record.cvss == (sources.CvssObservation(5.3, "3.1", CVSS_31, "/cvss_severities/cvss_v3"),)
    assert [item.ecosystem for item in record.ranges] == ["maven", "composer"]
    assert b"example.invalid" not in record.raw_body
    assert len(record.upstream_sha256) == 64
    assert not record.withdrawn
    assert batches[1].records[0].withdrawn


def _cve(cve, state="PUBLISHED"):
    return {
        "cveMetadata": {"cveId": cve, "state": state, "dateUpdated": CURRENT},
        "containers": {"cna": {
            "title": "Synthetic project advisory",
            "descriptions": [{"lang": "en", "value": "Synthetic fixture"}],
            "references": [{"url": "https://example.invalid/untrusted", "tags": ["exploit"]}],
            "affected": [{
                "packageName": "synthetic:component",
                "collectionURL": "https://repo.maven.apache.org",
                "versions": [
                    {"version": "1.0", "lessThan": "2.0", "status": "affected", "versionType": "maven"},
                    {"version": "4.0", "status": "unaffected"},
                ],
            }],
        }},
    }


def test_cve_resumes_at_record_offset_and_pins_delta_and_records(monkeypatch):
    monkeypatch.setattr(sources, "_CVE_PER_BATCH", 1)
    requested = []

    def transport(url):
        requested.append(url)
        if url.startswith(sources.CVE_COMMITS):
            return sources.SourceResponse([{"sha": HEAD}])
        if url.endswith("/delta.json"):
            return sources.SourceResponse({
                "fetchTime": CURRENT,
                "numberOfChanges": 2,
                "new": [{"cveId": CVE, "githubLink": "https://example.invalid/untrusted"}],
                "updated": [{"cveId": CVE_SECOND}],
                "error": [],
            })
        if url.endswith(f"/2099/10xxx/{CVE}.json"):
            return sources.SourceResponse(_cve(CVE))
        if url.endswith(f"/2099/10xxx/{CVE_SECOND}.json"):
            return sources.SourceResponse(_cve(CVE_SECOND, "REJECTED"))
        pytest.fail(f"Unexpected request: {url}")

    cache = {}
    first = sources.fetch_source("cve_program", transport=transport, cve_page_cache=cache)
    assert not first.complete
    assert first.cursor["offset"] == 1
    assert first.records[0].cve_ids == (CVE,)
    assert first.records[0].disclosure_status == "reported"
    assert first.records[0].disclosure_locator == "/containers/cna/references"
    assert json.loads(first.records[0].raw_body)["disclosure_locator"] == first.records[0].disclosure_locator
    assert first.records[0].ranges[0].raw_range == ">= 1.0, < 2.0"
    assert b"untrusted" not in first.records[0].raw_body
    second = sources.fetch_source("cve_program", first.cursor, transport=transport, cve_page_cache=cache)
    assert second.complete
    assert second.records[0].lifecycle_status == "rejected"
    assert second.records[0].upstream_updated_at == datetime(2025, 3, 2, 4, 5, 6, tzinfo=UTC)
    assert second.cursor == {"head": HEAD}
    assert sum(url.startswith(sources.CVE_COMMITS) for url in requested) == 1
    sources.fetch_source("cve_program", second.cursor, transport=transport, cve_page_cache=cache)
    assert sum(url.startswith(sources.CVE_COMMITS) for url in requested) == 2
    assert all(HEAD in url for url in requested if not url.startswith(sources.CVE_COMMITS))


def test_cve_revision_without_a_disclosure_tag_has_no_evidence_location():
    body = _cve(CVE)
    body["containers"]["cna"]["references"] = [{"tags": ["vendor-advisory"], "url": "https://example.invalid"}]
    record = sources._cve_record(body, CVE, CURRENT)
    assert record.disclosure_status is None and record.disclosure_locator is None
    assert "disclosure_locator" not in json.loads(record.raw_body)


def test_cve_recovers_intervening_published_delta_before_advancing_head():
    middle = "c" * 40

    def transport(url):
        if url.startswith(sources.CVE_COMMITS):
            return sources.SourceResponse([{"sha": sha} for sha in (HEAD, middle, ANCHOR)])
        assert ANCHOR not in url
        if url.endswith("/delta.json"):
            identifier = CVE if HEAD in url else CVE_SECOND
            return sources.SourceResponse({
                "fetchTime": CURRENT, "numberOfChanges": 1,
                "new": [{"cveId": identifier}], "updated": [], "error": [],
            })
        identifier = url.rsplit("/", 1)[-1].removesuffix(".json")
        return sources.SourceResponse(_cve(identifier))

    batch = sources.fetch_source("cve_program", {"head": ANCHOR}, transport=transport)
    assert batch.complete
    assert [record.external_key for record in batch.records] == [CVE, CVE_SECOND]
    assert batch.cursor == {"head": HEAD}


def test_github_pagination_rebuilds_only_approved_url():
    assert sources._parse_next_link('<https://api.github.com/advisories?after=x%3D>; rel="next"') == "x="
    with pytest.raises(sources.SourceError, match="source_invalid_pagination"):
        sources._parse_next_link('<https://example.invalid/advisories?after=x>; rel="next"')
    with pytest.raises(sources.SourceError, match="source_url_blocked"):
        sources.fetch_json("https://example.invalid/advisories")


def test_cve_retries_on_official_api_with_same_commit():
    calls = []

    def transport(url):
        calls.append(url)
        if url.startswith(sources.CVE_COMMITS):
            return sources.SourceResponse([{"sha": HEAD}])
        if url.startswith(sources.CVE_PROJECT):
            raise sources.SourceError("source_network_error", True)
        assert url == f"{sources.CVE_CONTENTS}/delta.json?ref={HEAD}"
        return sources.SourceResponse({
            "fetchTime": CURRENT, "numberOfChanges": 0, "new": [], "updated": [], "error": [],
        })

    batch = sources.fetch_source("cve_program", transport=transport)
    assert batch.complete
    assert len(calls) == 3


def nvd_entry(cve):
    return {"cve": {"id": cve, "published": OLDER, "lastModified": CURRENT,
                    "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "Synthetic NVD metadata"}],
                    "metrics": {"cvssMetricV31": [{"type": "Primary", "source": "fixture",
                                "cvssData": {"baseScore": 5.3, "vectorString": CVSS_31}}]},
                    "references": [{"url": "https://example.invalid/untrusted"}]}}


def test_nvd_fixed_window_pagination_and_minimized_snapshot(monkeypatch):
    monkeypatch.setattr(sources, "_NVD_PAGE_SIZE", 1)
    calls = []
    def transport(url):
        assert url.startswith(sources.NVD_URL + "?")
        query = parse_qs(urlsplit(url).query)
        calls.append(query)
        index = int(query["startIndex"][0])
        return sources.SourceResponse({"totalResults": 2, "startIndex": index,
                                      "vulnerabilities": [nvd_entry((CVE, CVE_SECOND)[index])]})
    first = sources.fetch_source("nvd", transport=transport)
    second = sources.fetch_source("nvd", first.cursor, transport=transport)
    assert first.cursor["offset"] == 1 and not first.complete
    assert second.complete and second.cursor == {"watermark": first.cursor["window"]["end"]}
    assert calls[0]["lastModStartDate"] == calls[1]["lastModStartDate"]
    assert calls[0]["lastModEndDate"] == calls[1]["lastModEndDate"]
    assert first.records[0].cvss[0].source == "fixture"
    assert b"untrusted" not in first.records[0].raw_body
    assert b"Primary" in first.records[0].raw_body
    assert first.records[0].canonical_url.endswith(CVE)
    assert sources._approved_url(sources.NVD_URL + "?startIndex=0").hostname == "services.nvd.nist.gov"
    assert sources._nvd_record({"cve": {**nvd_entry(CVE)["cve"], "vulnStatus": "Rejected"}}).withdrawn
    caught_up = sources.fetch_source("nvd", second.cursor, transport=transport)
    assert caught_up.cursor["window"]["start"] < second.cursor["watermark"]


def test_nvd_empty_partial_response_cannot_advance_watermark():
    with pytest.raises(sources.SourceError, match="source_invalid_pagination"):
        sources.fetch_source("nvd", transport=lambda _: sources.SourceResponse({
            "totalResults": 1, "startIndex": 0, "vulnerabilities": [],
        }))


def test_epss_paginates_local_inventory_and_keeps_dated_missing_coverage(monkeypatch):
    monkeypatch.setattr(sources, "EPSS_PAGE_SIZE", 1)
    def transport(url):
        assert sources._approved_url(url).netloc == "api.first.org"
        query = parse_qs(urlsplit(url).query)
        assert query["date"] == ["2025-03-01"]
        rows = [{"cve": CVE, "date": "2025-03-01", "epss": "0", "percentile": "0.25"}] if (
            query["cve"] == [CVE]) else []
        return sources.SourceResponse({"data": rows, "status": "OK", "offset": 0, "total": len(rows)})
    first = sources.fetch_source("epss", {"score_date": "2025-03-01"}, inventory=(CVE, CVE_SECOND), transport=transport)
    assert not first.complete and first.cursor["after"] == CVE
    assert first.records[0].epss == sources.EpssObservation(0, 0.25, "2025-03-01")
    assert first.records[0].canonical_url == sources.EPSS_URL + "?cve=" + CVE + "&date=2025-03-01"
    second = sources.fetch_source("epss", first.cursor, inventory=(CVE_SECOND,), transport=transport)
    assert second.complete and second.coverage["matched"] == 1 and second.coverage["checked"] == 2
    assert second.cursor == {"completed_date": "2025-03-01"} and not second.records
    empty = sources.fetch_source("epss", inventory=(), transport=lambda _: pytest.fail("empty inventory fetched"))
    assert empty.complete and not empty.records and empty.coverage["checked"] == 0


@pytest.mark.parametrize("change", [{"cve": CVE_SECOND}, {"date": "2025-02-28"}, {"epss": "nan"}, {"percentile": 2}])
def test_epss_rejects_unrelated_or_invalid_observations(change):
    row = {"cve": CVE, "date": "2025-03-01", "epss": "0.4", "percentile": "0.6", **change}
    with pytest.raises(sources.SourceError):
        sources.fetch_source("epss", {"score_date": "2025-03-01"}, inventory=(CVE,), transport=lambda _:
            sources.SourceResponse({"data": [row], "status": "OK", "offset": 0, "total": 1}))


def test_nvd_reference_tag_is_attributed_only_to_advisory():
    source = nvd_entry(CVE)
    source["cve"]["references"][0]["tags"] = ["Exploit"]
    item = sources._nvd_record(source)
    assert item.disclosure_status == "reported" and item.disclosure_locator == "/references"
    assert b"example.invalid" not in item.raw_body


def test_referenced_platforms_require_specific_advisory_evidence():
    refs = [
        {"tags": ["Exploit"], "url": "https://github.com/example/fixture-only"},
        {"tags": ["exploit"], "url": "https://github.com/example/fixture-only"},
        "https://www.exploit-db.com/exploits/00000",
    ]
    statements = sources.disclosure_references(refs)
    assert statements == (("exp", ("exploit_db",)), ("unknown", ("github",)))
    assert sources.disclosure_references([
        "https://github.com/example/fixture-only", {"url": "https://exploit-db.com.invalid/exploits/00000"},
        {"url": "https://github.com@invalid.example/fixture"}, "https://[invalid",
        "https://www.exploit-db.com/", {"type": "EVIDENCE", "url": "https://example.invalid"},
    ]) == ()
    row = sources._ghsa_record(_ghsa(references=refs))
    assert row.reference_reviewed and row.reference_statements == statements
    assert row.canonical_url.startswith("https://github.com/advisories/")
    assert b"fixture-only" not in row.raw_body and b"/exploits/" not in row.raw_body
    assert sources.disclosure_references(refs[-1:]) == (("exp", ("exploit_db",)),)
    poc = {"url": "https://github.com/example/fixture-only", "tags": ["proof-of-concept"]}
    assert sources.disclosure_references([poc]) == (("poc", ("github",)),)


def test_citation_types_survive_normalization_for_every_associated_cve():
    from ciw.intel_store import convert_advisory_batch
    advisory = sources._ghsa_record(_ghsa(references=[
        {"tags": ["proof-of-concept"], "url": "https://github.com/example/fixture-only"},
        "https://www.exploit-db.com/exploits/00000",
    ]))
    batch = convert_advisory_batch("github_advisory", sources.SourceBatch((advisory,), {}, True, {}))
    record, = batch.records
    claims = [claim for claim in record.claims if claim.field == "public_disclosure"]
    assert record.reference_reviewed and len(claims) == len(advisory.cve_ids) * 2
    assert {(c.value["kind"], tuple(c.value["reference_platforms"])) for c in claims} == {
        ("poc", ("github",)), ("exp", ("exploit_db",))}
    assert {c.value["status"] for c in claims} == {"reported"}
