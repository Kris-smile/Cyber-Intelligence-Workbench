"""Queue evidence-backed patch triage for newly observed priority revisions."""

from datetime import UTC, datetime, timedelta

from fastapi import HTTPException
from sqlalchemy import exists, select

from ciw.ai_api import Submission
from ciw.ai_jobs import submit_analysis
from ciw.ai_model import current_profile
from ciw.ai_schema import ai_runs
from ciw.config import engine
from ciw.intel_api import priority, vulnerability_query, vrev
from ciw.report_schema import workspace_settings
from ciw.schema import users


def queue_due_triage():
    if current_profile() is None:
        return
    with engine().connect() as conn:
        owner = conn.scalar(select(workspace_settings.c.auto_triage_owner_id)
            .join(users, users.c.id == workspace_settings.c.auto_triage_owner_id)
            .where(users.c.active, users.c.role == "admin"))
        if owner is None:
            return
        recent = datetime.now(UTC) - timedelta(days=1)
        query = vulnerability_query.with_only_columns(vrev.id).where(
            vrev.effective_at >= recent, priority.in_(("P1", "P2")),
            ~exists(select(1).where(ai_runs.c.vulnerability_revision_id == vrev.id)),
        ).order_by(priority, vrev.effective_at.desc(), vrev.id).limit(4)
        revisions = list(conn.scalars(query))
    for revision_id in revisions:
        body = Submission(agent_key="vulnerability_triage", model_profile_key="workspace",
                          vulnerability_revision_id=revision_id)
        try:
            submit_analysis(body, owner, f"scheduled:{revision_id}", None, scheduled=True)
        except HTTPException as exc:
            if exc.detail in {"analysis_budget_exceeded", "model_unavailable"}:
                return
            if exc.detail != "no_eligible_evidence":
                raise
