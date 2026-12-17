"""Immutable model configurations, analysis inputs, and analyst reviews."""
from sqlalchemy import CheckConstraint, Column, ForeignKey, Index, String, Table, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op
from sqlalchemy import DateTime, MetaData, Uuid, func

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None
metadata = MetaData()

def identifier():
    return Column("id", Uuid, primary_key=True)

def timestamp(name, default=False):
    return Column(name, DateTime(timezone=True), server_default=func.now() if default else None, nullable=not default)

for existing in ("jobs", "users", "vulnerability_revisions", "artifact_revisions"):
    Table(existing, metadata, identifier())



model_profiles = Table(
    "model_profiles", metadata, identifier(),
    Column("key", String(40), nullable=False), Column("provider", String(40), nullable=False),
    Column("model_id", String(120), nullable=False), Column("config_version", String(64), nullable=False),
    Column("endpoint_key", String(64), nullable=False), Column("secret_ref", String(64), nullable=False),
    Column("budget_policy", JSONB, nullable=False), timestamp("created_at", True),
    UniqueConstraint("key", "config_version", name="model_profiles_version"),
)

ai_runs = Table(
    "ai_runs", metadata, identifier(),
    Column("job_id", ForeignKey("jobs.id"), nullable=False, unique=True),
    Column("model_profile_id", ForeignKey("model_profiles.id"), nullable=False),
    Column("agent_key", String(40), nullable=False),
    Column("prompt_version", String(24), nullable=False), Column("schema_version", String(16), nullable=False),
    Column("vulnerability_revision_id", ForeignKey("vulnerability_revisions.id"), index=True),
    Column("artifact_revision_id", ForeignKey("artifact_revisions.id"), index=True),
    Column("inputs", JSONB, nullable=False), Column("input_hash", String(64), nullable=False),
    Column("requested_by", ForeignKey("users.id"), nullable=False, index=True),
    timestamp("call_started_at"), Column("output", JSONB), Column("usage", JSONB),
    Column("provider_request_id", String(128)), timestamp("completed_at"), timestamp("created_at", True),
    CheckConstraint(
        "(agent_key = 'vulnerability_triage' AND vulnerability_revision_id IS NOT NULL AND artifact_revision_id IS NULL)"
        " OR (agent_key = 'defensive_static_review' AND artifact_revision_id IS NOT NULL AND vulnerability_revision_id IS NULL)",
        name="ai_runs_agent_target",
    ),
    Index("ai_runs_agent_created", "agent_key", "created_at"),
)

ai_reviews = Table(
    "ai_reviews", metadata, identifier(),
    Column("ai_run_id", ForeignKey("ai_runs.id"), nullable=False),
    Column("reviewer_id", ForeignKey("users.id"), nullable=False),
    Column("decision", String(16), nullable=False), Column("note", String(400)),
    timestamp("created_at", True),
    CheckConstraint("decision IN ('accepted','rejected','needs_changes')", name="ai_reviews_decision"),
    Index("ai_reviews_history", "ai_run_id", text("created_at DESC"), text("id DESC")),
)

TABLES = (model_profiles, ai_runs, ai_reviews)


def upgrade():
    metadata.create_all(op.get_bind(), tables=TABLES, checkfirst=False)


def downgrade():
    metadata.drop_all(op.get_bind(), tables=TABLES, checkfirst=False)
