"""Read-only CycloneDX rules bound to an immutable CIW vulnerability revision."""
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Path, Query
from fastapi.responses import JSONResponse
from sqlalchemy import select

from ciw.config import engine
from ciw.intel_api import CVE_PATTERN, Session, expensive, one
from ciw.intel_schema import (
    affected_ranges, components, intelligence_claims, source_records, source_snapshots,
    data_sources, vulnerabilities, vulnerability_revisions,
)

router = APIRouter(prefix="/api/v1", tags=["research"])
MAX_RANGES = 512


def rule_for(connection, cve_id, revision_no=None):
    target = vulnerabilities.c
    rev = vulnerability_revisions.c
    versions = vulnerabilities.join(vulnerability_revisions, rev.vulnerability_id == target.id)
    query = select(rev.id, rev.revision_no, rev.projection, rev.lifecycle_status, rev.effective_at
                   ).select_from(versions).where(target.cve_id == cve_id)
    revision = one(connection, query.where(rev.revision_no == revision_no if revision_no else
                                           rev.id == target.current_revision_id), "revision_not_found")
    applicable = [r for r in revision["projection"].get("affected_ranges", []) if r["status"] != "retracted"]
    if revision["lifecycle_status"] == "rejected":
        applicable = []
    # Historical decisions come from the revision, never today's mutable range status or selected claim.
    selected = {UUID(r["claim_id"]): r for r in applicable if r["status"] == "asserted"
                and r.get("claim_id") and r["parse_status"] == "parsed"}
    fields = intelligence_claims.c
    source = intelligence_claims.join(affected_ranges, fields.affected_range_id == affected_ranges.c.id
        ).join(components, affected_ranges.c.component_id == components.c.id
        ).join(source_snapshots, fields.snapshot_id == source_snapshots.c.id
        ).join(source_records, source_snapshots.c.record_id == source_records.c.id
        ).join(data_sources, source_records.c.source_id == data_sources.c.id)
    query = select(components.c.purl, affected_ranges.c.normalized_range, fields.snapshot_id,
                   fields.evidence_locator, data_sources.c.key).select_from(source).where(
        fields.id.in_(list(selected)[:MAX_RANGES])).order_by(components.c.purl, fields.id)
    rules = [{"purl": row.purl, "all": row.normalized_range["constraints"], "snapshot_id": str(row.snapshot_id),
              "source": row.key, "locator": row.evidence_locator} for row in connection.execute(query)]
    skipped = len(applicable) - len(rules)
    return {"schema_version": "ciw-sbom-rule-1", "cve_id": cve_id,
            "revision": revision["revision_no"], "revision_id": str(revision["id"]),
            "revision_at": revision["effective_at"].isoformat(), "lifecycle": revision["lifecycle_status"],
            "unassessed_ranges": skipped, "ranges": rules}


@router.get("/vulnerabilities/{cve_id}/inventory-rule", dependencies=[Depends(expensive)])
def download_rule(cve_id: Annotated[str, Path(pattern=CVE_PATTERN)], _current: Session,
                  revision: Annotated[int | None, Query(ge=1)] = None):
    with engine().connect().execution_options(isolation_level="REPEATABLE READ") as connection:
        data = rule_for(connection, cve_id, revision)
    filename = f"{cve_id}-r{data['revision']}-inventory.json"
    return JSONResponse(data, headers={"Content-Disposition": f'attachment; filename="{filename}"',
                                       "Cache-Control": "private, no-store"})
