"""Authenticated, defensive views over persisted advisory intelligence."""

import base64
import binascii
import hashlib
import json
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from pydantic import BaseModel
from sqlalchemy import case, exists, false, func, literal, or_, select
from sqlalchemy.dialects.postgresql import insert

from ciw import auth
from ciw.config import engine
from ciw.disclosure import advisory_url, attach_catalog_checks, attach_disclosure, claim_observation, linked_disclosures, snapshot_review
from ciw.disclosure_excerpts import get_excerpts
from ciw.public_poc import (attach_catalog_observations, attach_report_status, catalog_query, grouped_sources,
                            report_identifiers, vulnerability_catalog_query)
from ciw.reviewed_disclosures import reviewed_observations
from ciw.disclosure_review import REVIEW_SOURCES, get_review_coverage, review_snapshot_query
from ciw.intel_jobs import SyncInProgress, SyncUnavailable, source_rows, submit_sync
from ciw.nvd_history import history_enabled, history_rows
from ciw.intel_schema import (
    affected_ranges, artifact_revisions, component_aliases, component_watches, components,
    data_sources, disclosure_snapshot_reviews, intelligence_claims, public_artifacts, source_records, source_snapshots,
    vulnerabilities, vulnerability_artifacts, vulnerability_revisions,
)
from ciw.schema import audit_events

router = APIRouter(prefix="/api/v1", tags=["intelligence"])
Session = Annotated[tuple, Depends(auth.session)]
Limit = Annotated[int, Query(ge=1, le=100)]
PageNumber = Annotated[int | None, Query(alias="page", ge=1)]
Cursor = Annotated[str | None, Query(max_length=512)]
Search = Annotated[str | None, Query(max_length=120)]
IdempotencyKey = Annotated[str, Header(
    alias="Idempotency-Key", min_length=1, max_length=120, pattern=r"^[A-Za-z0-9_.-]+$",
)]
CVE_PATTERN = r"^CVE-[0-9]{4}-[0-9]{4,23}$"
SEVERITIES = Literal["critical", "high", "medium", "low", "none", "unknown"]
LIFECYCLE = Literal["published", "reserved", "rejected", "unknown"]

watched_match = exists(
    select(1).select_from(affected_ranges.join(
        component_watches, component_watches.c.component_id == affected_ranges.c.component_id,
    )).where(
        affected_ranges.c.vulnerability_id == vulnerabilities.c.id,
        affected_ranges.c.status == "asserted",
        affected_ranges.c.parse_status == "parsed",
        component_watches.c.enabled.is_(True),
    ),
).correlate(vulnerabilities)

watched_unresolved = exists(
    select(1).select_from(affected_ranges.join(
        component_watches, component_watches.c.component_id == affected_ranges.c.component_id,
    )).where(
        affected_ranges.c.vulnerability_id == vulnerabilities.c.id,
        affected_ranges.c.status != "retracted",
        or_(affected_ranges.c.status == "disputed", affected_ranges.c.parse_status != "parsed"),
        component_watches.c.enabled.is_(True),
    ),
).correlate(vulnerabilities)

vrev = vulnerability_revisions.c
known_kev = vrev.kev_status == "listed"
unknown_kev = vrev.kev_status == "unknown"
uncertain_score = vrev.cvss_score.is_(None) | vrev.projection["conflicts"]["cvss"].astext.is_not(None)
known_score = ~uncertain_score
priority = case(
    (vrev.lifecycle_status == "rejected", "pending"),
    (watched_match & (known_kev | (known_score & (vrev.cvss_score >= 9))), "P1"),
    (watched_match & (unknown_kev | uncertain_score), "pending"),
    (watched_unresolved & (known_kev | unknown_kev | uncertain_score | (vrev.cvss_score >= 7)), "pending"),
    (known_kev | (watched_match & (vrev.cvss_score >= 7)), "P2"),
    (unknown_kev, "pending"),
    else_="P3",
).label("priority")

vulnerability_query = select(
    vulnerabilities.c.id, vulnerabilities.c.cve_id, vulnerabilities.c.first_seen_at, vulnerabilities.c.last_seen_at,
    vrev.title, vrev.description, vrev.severity, vrev.cvss_score, vrev.cvss_version, vrev.cvss_vector,
    vrev.lifecycle_status, vrev.kev_status, vrev.effective_at, vrev.published_at, priority,
).select_from(vulnerabilities.join(vulnerability_revisions, vulnerabilities.c.current_revision_id == vrev.id))

arev = artifact_revisions.c
artifact_query = select(
    public_artifacts.c.id, public_artifacts.c.kind, public_artifacts.c.last_seen_at,
    arev.disclosure_status, arev.visibility, arev.effective_at,
).select_from(public_artifacts.join(artifact_revisions, public_artifacts.c.current_revision_id == arev.id))

component_query = select(
    components.c.id, components.c.ecosystem, components.c.namespace, components.c.name,
    components.c.purl, components.c.status, func.coalesce(component_watches.c.enabled, false()).label("watched"),
).select_from(components.outerjoin(component_watches))

prov = source_snapshots.c
origins = source_snapshots.join(source_records, prov.record_id == source_records.c.id).join(data_sources)
snapshot_url = func.coalesce(prov.response_meta["canonical_url"].astext, source_records.c.canonical_url)
claims_query = select(
    intelligence_claims.c.id, data_sources.c.key.label("source_key"), snapshot_url.label("canonical_url"),
    intelligence_claims.c.snapshot_id, intelligence_claims.c.field, intelligence_claims.c.value,
    intelligence_claims.c.action, prov.fetched_at, intelligence_claims.c.evidence_locator,
    intelligence_claims.c.upstream_effective_at,
).select_from(intelligence_claims.join(origins, intelligence_claims.c.snapshot_id == prov.id)).order_by(prov.fetched_at.desc(), intelligence_claims.c.id)


def expensive(current: Session):
    auth.limit("expensive", str(current[0]["id"]), 20)


def rows(connection, statement):
    return [dict(row) for row in connection.execute(statement).mappings()]


def one(connection, statement, code):
    row = connection.execute(statement).mappings().one_or_none()
    if row is None:
        raise HTTPException(404, code)
    return dict(row)


def page(connection, query, column, cursor, limit, scope, convert=str, descending=False):
    fingerprint = hashlib.sha256(json.dumps(scope, default=str, sort_keys=True).encode()).hexdigest()
    if cursor:
        try:
            raw = base64.b64decode(cursor.encode("ascii"), altchars=b"-_", validate=True)
            previous_scope, last = json.loads(raw)
            if previous_scope != fingerprint or not isinstance(last, str):
                raise ValueError
            value = convert(last)
        except (ValueError, UnicodeError, TypeError, binascii.Error):
            raise HTTPException(400, "invalid_cursor") from None
        query = query.where(column < value if descending else column > value)
    query = query.order_by(column.desc() if descending else column).limit(limit + 1)
    data = rows(connection, query)
    next_cursor = None
    if len(data) > limit:
        data.pop()
        encoded = json.dumps([fingerprint, str(data[-1][column.name])]).encode()
        next_cursor = base64.urlsafe_b64encode(encoded).decode()
    return {"data": data, "next_cursor": next_cursor}


def catalog_page(connection, query, column, cursor, limit, scope, number):
    if number is None:
        return page(connection, query, column, cursor, limit, scope, descending=True)
    if cursor is not None:
        raise HTTPException(400, "pagination_mode_conflict")
    return numbered_page(connection, query, limit, number, column.desc())


def numbered_page(connection, query, limit, number, *ordering):
    count_query = query.with_only_columns(func.count(), maintain_column_froms=True).order_by(None)
    total = connection.scalar(count_query)
    total_pages = (total + limit - 1) // limit
    current = min(number, max(1, total_pages))
    data = rows(connection, query.order_by(*ordering).offset((current - 1) * limit).limit(limit))
    return {"data": data, "pagination": {"page": current, "page_size": limit, "total": total, "total_pages": total_pages}}


@router.get("/vulnerabilities", dependencies=[Depends(expensive)])
def list_vulnerabilities(q: Search = None, severity: SEVERITIES | None = None,
                         lifecycle_status: LIFECYCLE | None = None, component_id: UUID | None = None,
                         updated_since: datetime | None = None, cursor: Cursor = None, limit: Limit = 25,
                         number: PageNumber = None):
    query = vulnerability_query
    if q:
        query = query.where(or_(*(column.icontains(q.strip(), autoescape=True) for column in (
            vulnerabilities.c.cve_id, vrev.title, vrev.description,
        ))))
    if severity:
        query = query.where(vrev.severity == severity if severity != "unknown" else vrev.severity.is_(None))
    if lifecycle_status:
        query = query.where(vrev.lifecycle_status == lifecycle_status)
    if component_id:
        query = query.where(exists(select(1).where(
            affected_ranges.c.vulnerability_id == vulnerabilities.c.id,
            affected_ranges.c.component_id == component_id,
            affected_ranges.c.status != "retracted",
        )))
    if updated_since:
        if updated_since.tzinfo is None:
            raise HTTPException(400, "timezone_required")
        query = query.where(vrev.effective_at >= updated_since)
    scope = ["cves", q, severity, lifecycle_status, component_id, updated_since]
    with engine().connect().execution_options(isolation_level="REPEATABLE READ") as connection:
        result = catalog_page(connection, query, vulnerabilities.c.cve_id, cursor, limit, scope, number)
        attach_disclosure(connection, result["data"])
        attach_catalog_checks(connection, result["data"])
        return result


@router.get("/vulnerabilities/{cve_id}", dependencies=[Depends(expensive)])
def vulnerability(cve_id: str):
    with engine().connect().execution_options(isolation_level="REPEATABLE READ") as connection:
        data = one(connection, vulnerability_query.where(vulnerabilities.c.cve_id == cve_id.upper()), "cve_not_found")
        attach_disclosure(connection, [data])
        attach_report_status(connection, data)
        attach_catalog_checks(connection, [data], with_source=True)
        vuln = data["id"]
        data["ranges"] = rows(connection, select(
            affected_ranges.c.id, affected_ranges.c.component_id, components.c.ecosystem, components.c.namespace, components.c.name,
            affected_ranges.c.raw_range, affected_ranges.c.parse_status, affected_ranges.c.status,
        ).select_from(affected_ranges.join(components)).where(affected_ranges.c.vulnerability_id == vuln)
            .order_by(components.c.ecosystem, components.c.name, affected_ranges.c.id).limit(100))
        data["artifacts"] = rows(connection, artifact_query.join_from(public_artifacts, vulnerability_artifacts)
            .where(vulnerability_artifacts.c.vulnerability_id == vuln,
                   vulnerability_artifacts.c.status != "retracted").order_by(public_artifacts.c.id).limit(100))
        projection = connection.scalar(select(vrev.projection).join_from(
            vulnerability_revisions, vulnerabilities, vulnerabilities.c.current_revision_id == vrev.id,
        ).where(vulnerabilities.c.id == vuln))
        data["field_provenance"] = projection
        data["claims"] = rows(connection, claims_query.where(or_(
            intelligence_claims.c.vulnerability_id == vuln,
            intelligence_claims.c.affected_range_id.in_(select(affected_ranges.c.id)
                .where(affected_ranges.c.vulnerability_id == vuln)),
            intelligence_claims.c.vulnerability_artifact_id.in_(select(vulnerability_artifacts.c.id)
                .where(vulnerability_artifacts.c.vulnerability_id == vuln)),
        )).limit(100))
    return {"data": data}


@router.get("/vulnerabilities/{cve_id}/revisions", dependencies=[Depends(expensive)])
def revisions(cve_id: str, cursor: Cursor = None, limit: Limit = 25):
    with engine().connect() as connection:
        vuln = one(connection, select(vulnerabilities.c.id)
                   .where(vulnerabilities.c.cve_id == cve_id.upper()), "cve_not_found")
        query = select(vrev.id, literal(cve_id.upper()).label("cve_id"),
                       vrev.revision_no, vrev.effective_at, vrev.title, vrev.severity,
                       vrev.lifecycle_status, vrev.kev_status, vrev.projection).where(vrev.vulnerability_id == vuln["id"])
        return page(connection, query, vrev.revision_no, cursor, limit, ["revisions", vuln["id"]], int, True)


@router.get("/components", dependencies=[Depends(expensive)])
def list_components(q: Search = None, ecosystem: Literal["maven", "composer"] | None = None,
                    cursor: Cursor = None, limit: Limit = 25):
    query = component_query
    if q:
        query = query.where(or_(
            components.c.name.icontains(q.strip(), autoescape=True),
            components.c.namespace.icontains(q.strip(), autoescape=True),
            components.c.purl.icontains(q.strip(), autoescape=True),
            exists(select(1).where(component_aliases.c.component_id == components.c.id,
                                  component_aliases.c.normalized_value.icontains(q.strip(), autoescape=True))),
        ))
    if ecosystem:
        query = query.where(components.c.ecosystem == ecosystem)
    with engine().connect() as connection:
        return page(connection, query, components.c.id, cursor, limit, ["components", q, ecosystem], UUID)


@router.get("/components/{component_id}")
def component(component_id: UUID, _current: Session):
    with engine().connect() as connection:
        data = one(connection, component_query.where(components.c.id == component_id), "component_not_found")
        data["aliases"] = rows(connection, select(
            component_aliases.c.alias_kind, component_aliases.c.normalized_value, component_aliases.c.status,
            component_aliases.c.evidence_snapshot_id,
        ).where(component_aliases.c.component_id == component_id)
            .order_by(component_aliases.c.alias_kind, component_aliases.c.normalized_value).limit(100))
    return {"data": data}


class Watch(BaseModel):
    enabled: bool


@router.put("/components/{component_id}/watch")
def watch(component_id: UUID, body: Watch, current: Session, request: Request):
    actor = current[0]["id"]
    with engine().begin() as connection:
        one(connection, select(components.c.id).where(components.c.id == component_id)
            .with_for_update(), "component_not_found")
        changed = connection.execute(insert(component_watches).values(
            id=uuid4(), component_id=component_id, enabled=body.enabled, changed_by=actor,
        ).on_conflict_do_update(
            index_elements=[component_watches.c.component_id],
            set_={"enabled": body.enabled, "changed_by": actor, "updated_at": func.now()},
            where=component_watches.c.enabled != body.enabled,
        ).returning(component_watches.c.id)).scalar_one_or_none()
        if changed is not None:
            connection.execute(audit_events.insert().values(
                id=uuid4(), actor_user_id=actor, request_id=request.state.request_id, action="component.watch",
                object_type="component", object_id=component_id, safe_details={"enabled": body.enabled},
            ))
    return {"data": {"watched": body.enabled}}


@router.get("/public-artifacts", dependencies=[Depends(expensive)])
def artifacts(cve_id: Annotated[str | None, Query(pattern=CVE_PATTERN)] = None,
              disclosure_status: Literal["reported", "public", "withdrawn", "unknown"] | None = None,
              cursor: Cursor = None, limit: Limit = 25):
    query = artifact_query
    if cve_id:
        query = query.where(exists(select(1).select_from(
            vulnerability_artifacts.join(vulnerabilities),
        ).where(vulnerability_artifacts.c.artifact_id == public_artifacts.c.id,
                vulnerability_artifacts.c.status != "retracted", vulnerabilities.c.cve_id == cve_id)))
    if disclosure_status:
        query = query.where(arev.disclosure_status == disclosure_status)
    with engine().connect() as connection:
        return page(connection, query, public_artifacts.c.id, cursor, limit,
                    ["artifacts", cve_id, disclosure_status], UUID)


@router.get("/public-artifacts/catalog", dependencies=[Depends(expensive)])
def public_poc_catalog(q: Search = None, number: PageNumber = None, limit: Limit = 25):
    query = catalog_query((q or "").strip())
    fields = query.selected_columns
    with engine().connect().execution_options(isolation_level="REPEATABLE READ") as connection:
        result = numbered_page(connection, query, limit, number or 1,
                               fields.fetched_at.desc(), fields.snapshot_id, fields.cve_id)
        attach_catalog_observations(connection, result["data"])
        return result


@router.get("/public-artifacts/catalog/vulnerabilities", dependencies=[Depends(expensive)])
def catalog_vulnerabilities(q: Search = None, number: PageNumber = None, limit: Limit = 25):
    query = vulnerability_catalog_query((q or "").strip())
    fields = query.selected_columns
    with engine().connect().execution_options(isolation_level="REPEATABLE READ") as connection:
        return numbered_page(connection, query, limit, number or 1,
                             fields.checked_at.desc().nulls_last(), fields.identifier)


@router.get("/public-artifacts/mentions", dependencies=[Depends(expensive)])
def international_mentions(q: Search = None, kind: Literal["poc", "exp", "unknown"] | None = None,
                          number: PageNumber = None, limit: Limit = 25):
    evidence = linked_disclosures().subquery()
    s = evidence.c
    review = disclosure_snapshot_reviews.c
    query = select(s.cve_id, s.key.label("source_key"), s.external_key, s.snapshot_id, s.evidence_locator, s.value,
                   review.reviewed_at.label("checked_at")).select_from(
        evidence.outerjoin(disclosure_snapshot_reviews, review.snapshot_id == s.snapshot_id)
    ).where(s.value["status"].astext == "reported")
    if kind:
        query = query.where(s.value["kind"].astext == kind)
    if q and q.strip():
        query = query.where(or_(*(col.icontains(q.strip(), autoescape=True) for col in (s.cve_id, s.external_key))))
    with engine().connect().execution_options(isolation_level="REPEATABLE READ") as connection:
        result = numbered_page(connection, query, limit, number or 1, review.reviewed_at.desc().nulls_last(),
                               s.cve_id, s.key, s.snapshot_id, s.value["kind"].astext, s.evidence_locator)
        for row in result["data"]:
            row["source_url"] = advisory_url(row["source_key"], row["external_key"])
            row["observation"] = claim_observation(row.pop("value"), row.pop("evidence_locator"), row["source_key"])
        return result


@router.get("/public-artifacts/catalog/vulnerabilities/{identifier}/sources", dependencies=[Depends(expensive)])
def catalog_vulnerability_sources(identifier: str):
    identifier = identifier.upper()
    with engine().connect().execution_options(isolation_level="REPEATABLE READ") as connection:
        if not report_identifiers(connection, [identifier]):
            raise HTTPException(404, "public_poc_not_found")
        query = grouped_sources([identifier])
        fields = query.selected_columns
        items = rows(connection, query.order_by(fields.source_key, fields.external_key, fields.snapshot_id))
        attach_catalog_observations(connection, items)
        return {"data": items}


@router.get("/public-artifacts/{artifact_id}")
def artifact(artifact_id: UUID, _current: Session):
    with engine().connect() as connection:
        data = one(connection, artifact_query.where(public_artifacts.c.id == artifact_id), "artifact_not_found")
        data["claims"] = rows(connection, claims_query.where(
            intelligence_claims.c.artifact_id == artifact_id,
        ).limit(100))
    return {"data": data}


@router.get("/public-artifacts/{artifact_id}/revisions")
def artifact_history(artifact_id: UUID, _current: Session, cursor: Cursor = None, limit: Limit = 25):
    with engine().connect() as connection:
        one(connection, artifact_query.where(public_artifacts.c.id == artifact_id), "artifact_not_found")
        query = select(arev.id, arev.revision_no, arev.effective_at, arev.disclosure_status, arev.visibility)
        return page(connection, query.where(arev.artifact_id == artifact_id), arev.revision_no,
                    cursor, limit, ["artifact_revisions", artifact_id], int, True)


@router.get("/sources/nvd/history", dependencies=[Depends(expensive)])
def nvd_history():
    with engine().connect() as conn:
        enabled = history_enabled(conn)
        return {"data": [dict(row, auto_sync_enabled=enabled) for row in history_rows(conn)]}


@router.get("/sources")
def sources(_current: Session):
    with engine().connect() as connection:
        return {"data": source_rows(connection)}


@router.get("/source-snapshots/{snapshot_id}")
def snapshot(snapshot_id: UUID, _current: Session):
    with engine().connect().execution_options(isolation_level="REPEATABLE READ") as connection:
        data = one(connection, select(
            prov.id, data_sources.c.key.label("source_key"), source_records.c.external_key, snapshot_url.label("canonical_url"),
            prov.fetched_at, prov.sha256, prov.upstream_updated_at, prov.byte_size,
            prov.response_meta["reference_reviewed"].as_boolean().label("reference_reviewed"),
            prov.response_meta["upstream_sha256"].astext.label("upstream_sha256"),
        ).select_from(origins).where(prov.id == snapshot_id), "snapshot_not_found")
        data["disclosure_review"] = snapshot_review(connection, snapshot_id, data["source_key"])
        data["disclosure_excerpts"] = get_excerpts(connection, snapshot_id)
        data["analyst_observations"] = reviewed_observations(connection, snapshot_ids=[snapshot_id])[snapshot_id]
    return {"data": data}


@router.get("/disclosure-reviews/coverage", dependencies=[Depends(expensive)])
def disclosure_review_coverage():
    with engine().connect() as connection:
        coverage = get_review_coverage(connection)
        return {"data": [{"source_key": key, "total_snapshots": row["total_snapshots"],
                          "reviewed_snapshots": row["reviewed_snapshots"], "with_evidence": row["with_evidence"],
                          "pending_snapshots": row["total_snapshots"] - row["reviewed_snapshots"],
                          "without_evidence": row["reviewed_snapshots"] - row["with_evidence"],
                          "last_reviewed_at": row["last_reviewed_at"], "parser_version": str(row["review_version"])}
                         for key, row in coverage.items()]}


@router.get("/disclosure-reviews/snapshots", dependencies=[Depends(expensive)])
def review_snapshots(source: str | None = None,
                     status: Literal["all", "pending", "with_evidence", "without_evidence"] = "pending",
                     number: PageNumber = None, limit: Limit = 25):
    if source is not None and source not in REVIEW_SOURCES:
        raise HTTPException(422, "unsupported_review_source")
    query = review_snapshot_query(status, source)
    fields = query.selected_columns
    with engine().connect().execution_options(isolation_level="REPEATABLE READ") as connection:
        return numbered_page(connection, query, limit, number or 1, fields.fetched_at.desc(), fields.snapshot_id)


@router.post("/sources/{source_key}/sync", status_code=202)
def sync(source_key: str, current: Session, key: IdempotencyKey, request: Request, response: Response):
    user, _ = current
    if user["role"] != "admin":
        raise HTTPException(403, "admin_required")
    auth.limit("submit", str(user["id"]), 10)
    try:
        job_id = submit_sync(source_key, user["id"], key, request.state.request_id)
    except SyncUnavailable:
        raise HTTPException(404, "source_unavailable") from None
    except SyncInProgress:
        raise HTTPException(409, "sync_in_progress") from None
    response.headers["Location"] = f"/api/v1/jobs/{job_id}"
    return {"data": {"job_id": job_id}}
