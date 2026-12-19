"""Read disclosure status and its reporting advisory for a page of CVEs."""

import re

from sqlalchemy import func, select, union
from sqlalchemy.dialects.postgresql import aggregate_order_by

from ciw.china_evidence import bulletin_observations, china_disclosure_by_cve
from ciw.china_schema import china_advisory_snapshots
from ciw.reviewed_disclosures import reviewed_observations
from ciw.disclosure_review import REVIEW_SOURCES, review_is_current
from ciw.intel_store import PARSER_VERSION
from ciw.intel_schema import (
    affected_ranges,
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
    if key == "osv" and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,149}", record_key):
        return f"https://osv.dev/vulnerability/{record_key}"
    return None


def claim_observation(value, locator, source_key=None):
    location = {"/containers/cna/references": "cna_references",
                "/references": "nvd_references" if source_key == "nvd" else "advisory_references", "/disclosure_status": "snapshot_field"}.get(locator)
    if source_key == "cve_program" and locator and re.fullmatch(r"/containers/adp/\d+/metrics/\d+/other/content", locator):
        location = "cisa_ssvc"
    return {"kind": value.get("kind", "unknown"), "status": value["status"],
            "evidence_location": location,
            **({"reference_platforms": value["reference_platforms"]} if value.get("reference_platforms") else {})}


def linked_disclosures():
    """Current, asserted source claims explicitly linked to a catalog CVE."""
    links, claims = vulnerability_artifacts.c, intelligence_claims.c
    return select(
        vulnerabilities.c.cve_id, data_sources.c.key, source_records.c.external_key,
        claims.value, claims.evidence_locator, claims.snapshot_id,
    ).select_from(
        vulnerabilities.join(vulnerability_artifacts, links.vulnerability_id == vulnerabilities.c.id)
        .join(intelligence_claims, claims.vulnerability_artifact_id == links.id)
        .join(source_snapshots, source_snapshots.c.id == claims.snapshot_id)
        .join(source_records, (source_records.c.id == source_snapshots.c.record_id)
              & (source_records.c.current_snapshot_id == source_snapshots.c.id))
        .join(data_sources, data_sources.c.id == source_records.c.source_id)
    ).where(
        links.status != "retracted", source_records.c.active, claims.parser_version == PARSER_VERSION,
        data_sources.c.key.in_(("cve_program", "github_advisory", "nvd", "osv")),
        claims.field == "public_disclosure_link", claims.action != "retract",
    )


def disclosure_by_cve(connection, cve_ids):
    ids = set(cve_ids)
    evidence = {cve: [] for cve in ids}
    if not ids:
        return evidence
    query = linked_disclosures().where(vulnerabilities.c.cve_id.in_(ids)).order_by(
        vulnerabilities.c.cve_id, data_sources.c.key, source_records.c.external_key)
    for cve, key, record_key, claim, locator, snapshot in connection.execute(query):
        url = advisory_url(key, record_key)
        if claim.get("status") in {"reported", "public", "withdrawn"}:
            evidence[cve].append({**claim_observation(claim, locator, key),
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
    if source_key not in ("cnvd", "cnnvd"):
        claims = intelligence_claims.c
        query = select(claims.value, claims.evidence_locator).where(
            claims.snapshot_id == snapshot_id, claims.field == "public_disclosure_link",
            claims.action != "retract",
        ).order_by(claims.claim_key)
        observations = [claim_observation(value, locator, source_key) for value, locator in connection.execute(query)]
    else:
        fields = china_advisory_snapshots.c
        observations = bulletin_observations(connection.execute(
            select(fields.disclosures).where(fields.snapshot_id == snapshot_id),
        ).scalar_one())
    return {"parser_version": str(review.review_version), "requires_recheck": not review_is_current(review.review_version),
            "checked_at": review.reviewed_at,
            "observations": observations}


def advisory_snapshot_pairs(identifiers):
    """Resolve explicit CVE/record associations, including bulletins without material statements."""
    v, c = vulnerabilities.c, intelligence_claims.c
    # A source may make only a range or a disclosure claim, with no direct CVE field.
    def association(tables):
        return select(v.cve_id, c.snapshot_id).select_from(tables).where(v.cve_id.in_(identifiers))

    china = china_advisory_snapshots.c
    return union(
        association(vulnerabilities.join(intelligence_claims, v.id == c.vulnerability_id)),
        association(vulnerabilities.join(affected_ranges).join(intelligence_claims, affected_ranges.c.id == c.affected_range_id)),
        association(vulnerabilities.join(vulnerability_artifacts).join(intelligence_claims,
                    vulnerability_artifacts.c.id == c.vulnerability_artifact_id)),
        select(china.cve_id, china.snapshot_id).select_from(china_advisory_snapshots.join(source_snapshots)
               .join(source_records, source_records.c.id == source_snapshots.c.record_id)).where(
                   func.coalesce(china.cve_id, source_records.c.external_key).in_(identifiers)),
        select(source_records.c.external_key, source_records.c.current_snapshot_id).select_from(
            source_records.join(data_sources)).where(data_sources.c.key == "cve_program", source_records.c.active,
                                                      source_records.c.external_key.in_(identifiers)),
    ).subquery()


def attach_catalog_checks(connection, entries, *, with_source=False):
    """Count applicable current bulletins, even when they had no material statement."""
    by_cve = {entry["cve_id"]: entry for entry in entries}
    for entry in entries:
        entry["disclosure_check"] = {"total": 0, "reviewed": 0, "references_checked": 0}
    if not by_cve:
        return
    related = advisory_snapshot_pairs(by_cve)
    snapshots = source_snapshots.c
    current = related.join(source_snapshots, snapshots.id == related.c.snapshot_id).join(
        source_records, source_records.c.current_snapshot_id == snapshots.id).join(data_sources).outerjoin(
        disclosure_snapshot_reviews, disclosure_snapshot_reviews.c.snapshot_id == snapshots.id)
    columns = [related.c.cve_id, func.count(), func.count().filter(review_is_current(disclosure_snapshot_reviews.c.review_version)),
        func.count().filter(snapshots.response_meta["reference_reviewed"].as_boolean().is_(True))
    ]
    if with_source:
        # Link the most recently collected applicable snapshot, including when its review is pending.
        columns.append((func.array_agg(aggregate_order_by(snapshots.id, snapshots.fetched_at.desc(), snapshots.id)))[1])
    query = select(*columns).select_from(current).where(
        source_records.c.active, data_sources.c.key.in_(REVIEW_SOURCES)).group_by(related.c.cve_id)
    for cve, total, reviewed, parsed, *example in connection.execute(query):
        by_cve[cve]["disclosure_check"] = {"total": total, "reviewed": reviewed, "references_checked": parsed}
        if example:
            by_cve[cve]["disclosure_check"]["snapshot_id"] = example[0]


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
