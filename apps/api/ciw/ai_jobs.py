"""Capture immutable defensive evidence and fence each external model call."""
from datetime import UTC, datetime, timedelta
import json
import re
from uuid import UUID, uuid4

from fastapi import HTTPException
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert

from ciw import ai_model
from ciw.ai_schema import ai_runs, model_profiles
from ciw.config import engine
from ciw.disclosure_excerpts import get_excerpts
from ciw.intel_jobs import LostLease, lease_filter, renew_lease
from ciw.intel_schema import (
    artifact_revisions, data_sources, intelligence_claims, source_records, source_snapshots,
    vulnerability_revisions,
)
from ciw.report_schema import workspace_settings
from ciw.schema import audit_events, jobs, users

AI_ANALYSIS = "ai_analysis"
FIELD_ORDER = ("cvss", "kev_status", "lifecycle_status", "title", "description", "published_at")
PRIVATE_TEXT = re.compile(
    r"://|www\.|\bBearer\s+\S+|-----BEGIN [^-]*PRIVATE KEY|\b(?:sk-|gh[pousr]_|AKIA)[A-Za-z0-9_-]{12,}"
    r"|(?:api[_-]?key|password|secret|access[_-]?token)\s*[:=]\s*[^\s*<\[]+|[\x00-\x08\x0b-\x1f\x7f]", re.I,
)


def check_excerpt(value):
    if (not value or not value.strip() or len(value) > 800 or len(value.splitlines()) > 20
            or PRIVATE_TEXT.search(value)):
        raise ValueError("invalid excerpt")
    return value


def evidence_for_revision(connection, body):
    """Only IDs named by this immutable revision can become model evidence."""
    is_triage = body.agent_key == "vulnerability_triage"
    table = vulnerability_revisions if is_triage else artifact_revisions
    target_id = body.vulnerability_revision_id if is_triage else body.artifact_revision_id
    projection = connection.scalar(select(table.c.projection).where(table.c.id == target_id))
    if projection is None:
        raise HTTPException(404, "revision_not_found")
    references = {}
    if is_triage:
        fields = projection["fields"]
        for field in FIELD_ORDER:
            if fields.get(field):
                references[fields[field]] = "selected"
        for field in FIELD_ORDER:
            for ref in projection.get("conflicts", {}).get(field, [])[:2]:
                references[ref] = "conflicting"
        for section in ("affected_ranges", "public_artifacts"):
            for item in projection.get(section, [])[:4]:
                if item.get("claim_id") and item["status"] != "retracted":
                    references[item["claim_id"]] = item["status"]
    elif projection.get("claim_id"):
        references[projection["claim_id"]] = "selected"
    refs = list(references)[:ai_model.BUDGET["max_evidence"]]
    claims = intelligence_claims.c
    query = select(
        claims.id, claims.field, claims.value, claims.snapshot_id, claims.evidence_locator, data_sources.c.key,
    ).select_from(intelligence_claims.join(source_snapshots, claims.snapshot_id == source_snapshots.c.id)
        .join(source_records, source_snapshots.c.record_id == source_records.c.id).join(data_sources)
    ).where(claims.id.in_([UUID(ref) for ref in refs]))
    rows = {str(row.id): row for row in connection.execute(query)}
    evidence = []
    for ref in refs:
        row = rows.get(ref)
        if row is None:
            continue
        field, value = row.field, row.value
        if field in {"public_disclosure", "public_disclosure_link"}:
            field, value = "disclosure_status", {"kind": value.get("kind"), "status": value.get("status")}
        value = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
        if PRIVATE_TEXT.search(value):
            continue
        item = {"id": ref, "field": field, "value": value[:480], "source_key": row.key,
                "snapshot_id": str(row.snapshot_id), "locator": row.evidence_locator[:120],
                "relation": references[ref]}
        if len(json.dumps([*evidence, item], ensure_ascii=False).encode()) > ai_model.BUDGET["input_bytes"]:
            break
        evidence.append(item)
    if not is_triage:
        # Each citation identifies an exact range of lines in the analyst's redacted input.
        lines = body.redacted_excerpt.splitlines()
        for i in range(0, len(lines), 4):
            end = min(i + 4, len(lines))
            evidence.append({"id": f"excerpt-L{i + 1}-{end}", "field": "excerpt",
                             "value": "\n".join(lines[i:end]), "locator": f"L{i + 1}–L{end}"})
    if not evidence:
        raise HTTPException(409, "no_eligible_evidence")
    return evidence


def existing_submission(connection, key, fingerprint):
    prior = connection.execute(select(jobs.c.id, jobs.c.request_hash, ai_runs.c.id.label("run_id"))
        .join(ai_runs, ai_runs.c.job_id == jobs.c.id)
        .where(jobs.c.kind == AI_ANALYSIS, jobs.c.dedupe_key == key)).one_or_none()
    if prior is None:
        return None
    if prior.request_hash != fingerprint:
        raise HTTPException(409, "idempotency_conflict")
    return {"id": prior.run_id, "job_id": prior.id}


def submit_analysis(body, actor, key, request_id, *, scheduled=False):
    request_body = body.model_dump(mode="json")
    if body.agent_key != "disclosure_suggestion":
        # Old submissions must remain replayable after the target schema expands.
        del request_body["snapshot_id"], request_body["excerpt_id"]
    fingerprint = ai_model.digest(request_body)
    dedupe = ai_model.digest([str(actor), key])
    with engine().begin() as connection:
        # Serialize budget reservation and idempotency even across profile changes or concurrent API replicas.
        connection.execute(select(func.pg_advisory_xact_lock(481932011)))
        if scheduled:
            # Recheck the policy and revision under the budget lock shared by all submitters.
            cfg = connection.execute(select(workspace_settings.c.auto_triage_owner_id)
                .join(users, users.c.id == workspace_settings.c.auto_triage_owner_id)
                .where(users.c.active, users.c.role == "admin").with_for_update(read=True)).scalar_one_or_none()
            if cfg != actor or connection.scalar(select(ai_runs.c.id).where(
                ai_runs.c.vulnerability_revision_id == body.vulnerability_revision_id).limit(1)):
                return None
        prior = existing_submission(connection, dedupe, fingerprint)
        if prior:
            return prior
        profile = ai_model.current_profile()
        if not profile or body.model_profile_key != profile.public()["key"]:
            raise HTTPException(409, "model_unavailable")
        if body.agent_key == "disclosure_suggestion":
            evidence = [item for item in get_excerpts(connection, body.snapshot_id) if item["id"] == body.excerpt_id]
            if len(evidence) != 1:
                raise HTTPException(409, "no_eligible_evidence")
            try:
                check_excerpt(evidence[0]["value"])
            except ValueError:
                raise HTTPException(409, "no_eligible_evidence") from None
        else:
            evidence = evidence_for_revision(connection, body)
        day_start = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
        used = connection.scalar(select(func.count()).select_from(ai_runs).where(ai_runs.c.created_at >= day_start))
        if used >= ai_model.BUDGET["daily_runs"]:
            next_day = day_start + timedelta(days=1)
            raise HTTPException(429, "analysis_budget_exceeded", headers={
                "Retry-After": str(max(1, int((next_day - datetime.now(UTC)).total_seconds()) + 1)),
            })
        public = profile.public()
        profile_id = connection.scalar(insert(model_profiles).values(
            id=uuid4(), **public, secret_ref="CIW_AI_API_KEY", endpoint_key=ai_model.digest(profile.endpoint),
            budget_policy=ai_model.BUDGET,
        ).on_conflict_do_nothing(index_elements=["key", "config_version"]).returning(model_profiles.c.id))
        if profile_id is None:
            profile_id = connection.scalar(select(model_profiles.c.id).where(
                model_profiles.c.key == public["key"], model_profiles.c.config_version == public["config_version"],
            ))
        job_id, run_id = uuid4(), uuid4()
        connection.execute(jobs.insert().values(
            id=job_id, kind=AI_ANALYSIS, dedupe_key=dedupe, requested_by=actor, request_hash=fingerprint,
            state="queued", payload={"run_id": str(run_id)},
        ))
        connection.execute(ai_runs.insert().values(
            id=run_id, job_id=job_id, requested_by=actor, model_profile_id=profile_id,
            agent_key=body.agent_key, prompt_version=ai_model.prompt_version(body.agent_key), schema_version=ai_model.SCHEMA_VERSION,
            vulnerability_revision_id=body.vulnerability_revision_id, artifact_revision_id=body.artifact_revision_id,
            snapshot_id=body.snapshot_id, input_hash=ai_model.digest(evidence), inputs=evidence,
        ))
        connection.execute(audit_events.insert().values(
            id=uuid4(), actor_user_id=actor, request_id=request_id, action="ai.submit",
            object_type="ai_run", object_id=run_id, safe_details={"agent_key": body.agent_key, "scheduled": scheduled},
        ))
        return {"id": run_id, "job_id": job_id}


def call_in_flight(connection, job_id):
    return connection.scalar(select(ai_runs.c.call_started_at).where(ai_runs.c.job_id == job_id)) is not None


def execute_analysis(job, finish):
    with engine().begin() as connection:
        try:
            renew_lease(connection, job)
        except LostLease:
            return
        row = connection.execute(select(ai_runs, model_profiles.c.config_version)
            .join(model_profiles).where(ai_runs.c.job_id == job["id"])).mappings().one()
        profile = ai_model.current_profile()
        if row["call_started_at"] is not None:
            finish(job, "model_result_unknown", retryable=False, connection=connection)
            return
        if not profile or profile.public()["config_version"] != row["config_version"]:
            finish(job, "model_configuration_changed", retryable=False, connection=connection)
            return
        if (row["prompt_version"], row["schema_version"]) != (ai_model.prompt_version(row["agent_key"]), ai_model.SCHEMA_VERSION):
            finish(job, "model_contract_changed", retryable=False, connection=connection)
            return
        connection.execute(update(ai_runs).where(ai_runs.c.id == row["id"]).values(call_started_at=func.now()))
    try:
        output, usage, provider_id = ai_model.invoke(profile, row["agent_key"], row["inputs"])
        error = None
    except ai_model.ModelError as exc:
        error = exc
    with engine().begin() as connection:
        # Fence the run update and terminal job update in the same transaction.
        if connection.scalar(select(jobs.c.id).where(*lease_filter(job)).with_for_update()) is None:
            return
        if error:
            if error.retryable:
                connection.execute(update(ai_runs).where(ai_runs.c.id == row["id"]).values(call_started_at=None))
            finish(job, error.code, retryable=error.retryable, retry_after=30 if error.retryable else None,
                   connection=connection)
            return
        connection.execute(update(ai_runs).where(ai_runs.c.id == row["id"]).values(
            output=output, usage=usage, provider_request_id=provider_id, completed_at=func.now(),
        ))
        finish(job, result_ref={"ai_run_id": str(row["id"])}, connection=connection)
