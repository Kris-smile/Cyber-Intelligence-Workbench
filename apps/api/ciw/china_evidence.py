"""Read bulletin-level disclosure evidence without fetching referenced material."""

from sqlalchemy import select

from ciw.china_schema import china_advisory_snapshots
from ciw.intel_schema import data_sources, source_records, source_snapshots


def bulletin_observations(items):
    locations = {None: "imported_observation", "bulletin_summary": "bulletin_summary",
                 "bulletin_body": "bulletin_body"}
    return [{"kind": item["kind"], "status": item["status"],
             "evidence_location": locations.get(item.get("evidence_location")),
             **({"reference_platforms": item["reference_platforms"]} if item.get("reference_platforms") else {})}
            for item in items]


def bulletin_evidence(observations, source, url, snapshot_id):
    return [{**item, "source_key": source, "source_url": url, "snapshot_id": snapshot_id}
            for item in bulletin_observations(observations)]


def china_disclosure_by_cve(connection, cve_ids):
    ids = {cve_id for cve_id in cve_ids if cve_id}
    evidence = {cve_id: [] for cve_id in ids}
    if not ids:
        return evidence
    fields = china_advisory_snapshots.c
    query = select(
        fields.cve_id, fields.disclosures, data_sources.c.key, source_records.c.canonical_url, fields.snapshot_id,
    ).select_from(
        china_advisory_snapshots.join(source_snapshots, fields.snapshot_id == source_snapshots.c.id)
        .join(source_records, source_records.c.current_snapshot_id == fields.snapshot_id)
        .join(data_sources, data_sources.c.id == source_records.c.source_id)
    ).where(fields.cve_id.in_(ids), source_records.c.active).order_by(source_records.c.external_key)
    for cve_id, observations, source, url, snapshot_id in connection.execute(query):
        evidence[cve_id].extend(bulletin_evidence(observations, source, url, snapshot_id))
    return evidence
