"""Read disclosure status and its reporting advisory for a page of CVEs."""

import re

from sqlalchemy import select

from ciw.china_evidence import bulletin_observations, china_disclosure_by_cve
from ciw.china_schema import china_advisory_snapshots
from ciw.reviewed_disclosures import reviewed_observations
from ciw.intel_schema import (
    data_sources, disclosure_snapshot_reviews, intelligence_claims, source_records, source_snapshots,
    vulnerabilities, vulnerability_artifacts,
)


def advisory_url(key, record_key):
    if key == "cve_program" and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,23}", record_key):
        return f"https://www.cve.org/CVERecord?id={record_key}"
    if key == "nvd" and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,23}", record_key):
        return f"https://nvd.nist.gov/vuln/detail/{record_key}"
    if key == "github_advisory" and re.fullmatch(r"GHSA-[a-z0-9]{4}(?:-[a-z0-9]{4}){2}", record_key):
        return f"https://github.com/advisories/{record_key}"
    return None


def claim_observation(value, locator):
    location = {"/containers/cna/references": "cna_references",
                "/references": "nvd_references", "/disclosure_status": "snapshot_field"}.get(locator)
    return {"kind": value.get("kind", "unknown"), "status": value["status"],
            "evidence_location": location}


def disclosure_by_cve(connection, cve_ids):
    ids = set(cve_ids)
    evidence = {cve: [] for cve in ids}
    if not ids:
        return evidence
    links, claims = vulnerability_artifacts.c, intelligence_claims.c
    query = select(
        vulnerabilities.c.cve_id, data_sources.c.key, source_records.c.external_key,
        claims.value, claims.evidence_locator, claims.snapshot_id,
    ).select_from(
        vulnerabilities.join(vulnerability_artifacts, links.vulnerability_id == vulnerabilities.c.id)
        .join(intelligence_claims, links.current_claim_id == claims.id)
        .join(source_snapshots, source_snapshots.c.id == claims.snapshot_id)
        .join(source_records, source_records.c.current_snapshot_id == source_snapshots.c.id)
        .join(data_sources, data_sources.c.id == source_records.c.source_id)
    ).where(
        vulnerabilities.c.cve_id.in_(ids), links.status == "asserted", source_records.c.active,
        claims.field == "public_disclosure_link", claims.action != "retract",
    ).order_by(vulnerabilities.c.cve_id, data_sources.c.key, source_records.c.external_key)
    for cve, key, record_key, claim, locator, snapshot in connection.execute(query):
        url = advisory_url(key, record_key)
        if url and claim.get("status") in {"reported", "public", "withdrawn"}:
            evidence[cve].append({**claim_observation(claim, locator),
                                  "source_key": key, "source_url": url, "snapshot_id": snapshot})
    return evidence


def attach_review_times(connection, entries):
    evidence = [item for entry in entries for item in entry["disclosure_evidence"]]
    if not evidence:
        return
    snap, reviews = source_snapshots.c, disclosure_snapshot_reviews.c
    snapshots = source_snapshots.outerjoin(disclosure_snapshot_reviews)
    query = select(snap.id, snap.fetched_at, snap.upstream_updated_at, reviews.review_version,
                   reviews.reviewed_at).select_from(snapshots).where(
        snap.id.in_({item["snapshot_id"] for item in evidence}),
    )
    times = {row.id: {"fetched_at": row.fetched_at, "upstream_updated_at": row.upstream_updated_at,
                      "checked_at": row.reviewed_at,
                      "parser_version": str(row.review_version) if row.review_version is not None else None}
             for row in connection.execute(query)}
    for item in evidence:
        item.update(times[item["snapshot_id"]])


def snapshot_review(connection, snapshot_id, source_key):
    reviews = disclosure_snapshot_reviews.c
    review = connection.execute(select(reviews.review_version, reviews.reviewed_at)
                                .where(reviews.snapshot_id == snapshot_id)).one_or_none()
    if review is None:
        return None
    if source_key == "cve_program":
        claims = intelligence_claims.c
        query = select(claims.value, claims.evidence_locator).where(
            claims.snapshot_id == snapshot_id, claims.field == "public_disclosure_link",
            claims.action != "retract",
        ).order_by(claims.claim_key)
        observations = [claim_observation(value, locator) for value, locator in connection.execute(query)]
    else:
        fields = china_advisory_snapshots.c
        observations = bulletin_observations(connection.execute(
            select(fields.disclosures).where(fields.snapshot_id == snapshot_id),
        ).scalar_one())
    return {"parser_version": str(review.review_version), "checked_at": review.reviewed_at,
            "observations": observations}


def attach_disclosure(connection, entries):
    ids = {entry["cve_id"] for entry in entries}
    evidence = disclosure_by_cve(connection, ids)
    bulletins = china_disclosure_by_cve(connection, ids)
    for entry in entries:
        cve = entry["cve_id"]
        entry["disclosure_evidence"] = evidence[cve] + bulletins[cve]
    attach_review_times(connection, entries)
    reviewed = reviewed_observations(connection, cve_ids=ids)
    for entry in entries:
        entry["disclosure_evidence"].extend(reviewed[entry["cve_id"]])
