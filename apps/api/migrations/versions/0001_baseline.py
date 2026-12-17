"""Initial users, jobs, job attempts and audit tables."""
from alembic import op
from sqlalchemy import (
    Boolean, CheckConstraint, Column, DateTime, ForeignKey, Index, Integer,
    MetaData, String, Table, UniqueConstraint, Uuid, false, func, text,
)
from sqlalchemy.dialects.postgresql import JSONB

metadata = MetaData()


def identifier():
    return Column("id", Uuid, primary_key=True)


def timestamp(name, default=False):
    return Column(name, DateTime(timezone=True), server_default=func.now() if default else None, nullable=not default)


users = Table(
    "users", metadata, identifier(),
    Column("login_key", String(120), nullable=False, unique=True),
    Column("password_hash", String(256), nullable=False),
    Column("role", String(16), nullable=False),
    Column("active", Boolean, nullable=False, server_default=false()),
    timestamp("last_login_at"), timestamp("created_at", True), timestamp("updated_at", True),
    CheckConstraint("role IN ('admin', 'analyst')", name="users_role"),
)

jobs = Table(
    "jobs", metadata, identifier(),
    Column("kind", String(64), nullable=False),
    Column("dedupe_key", String(160), nullable=False),
    Column("request_hash", String(64)),
    Column("payload", JSONB, nullable=False),
    Column("requested_by", ForeignKey("users.id"), index=True),
    Column("state", String(16), nullable=False),
    timestamp("run_after", True),
    Column("attempt_count", Integer, nullable=False, server_default=text("0")),
    Column("max_attempts", Integer, nullable=False, server_default=text("3")),
    Column("dispatch_token", Uuid), timestamp("dispatch_until"),
    Column("lease_token", Uuid), timestamp("lease_until"),
    Column("last_error_code", String(64)), timestamp("finished_at"),
    Column("result_ref", JSONB), timestamp("created_at", True), timestamp("updated_at", True),
    UniqueConstraint("kind", "dedupe_key", name="jobs_kind_dedupe"),
    CheckConstraint("state IN ('queued','dispatching','dispatched','running','retry_wait','succeeded','failed')",
                    name="jobs_state"),
    CheckConstraint("attempt_count >= 0 AND max_attempts > 0", name="jobs_attempt_bounds"),
    Index("jobs_state_run_after", "state", "run_after"),
    Index("jobs_state_dispatch_until", "state", "dispatch_until"),
    Index("jobs_state_lease_until", "state", "lease_until"),
)

job_attempts = Table(
    "job_attempts", metadata, identifier(),
    Column("job_id", ForeignKey("jobs.id"), nullable=False),
    Column("attempt_no", Integer, nullable=False),
    timestamp("started_at", True), timestamp("ended_at"),
    Column("outcome", String(24)), Column("error_code", String(64)),
    Column("worker_id", String(128), nullable=False),
    UniqueConstraint("job_id", "attempt_no", name="job_attempts_number"),
    Index("job_attempts_started", "started_at"),
)

audit_events = Table(
    "audit_events", metadata, identifier(),
    Column("actor_user_id", ForeignKey("users.id")), Column("actor_service", String(64)),
    Column("request_id", String(64), index=True),
    Column("action", String(64), nullable=False),
    Column("object_type", String(64), nullable=False), Column("object_id", Uuid, nullable=False),
    Column("idem_scope", String(160)), Column("idem_key", String(120)),
    Column("request_hash", String(64)), Column("response_ref", JSONB),
    Column("safe_details", JSONB, nullable=False), timestamp("occurred_at", True),
    Index("audit_events_object", "object_type", "object_id", text("occurred_at DESC")),
    Index("audit_events_actor", "actor_user_id", text("occurred_at DESC")),
    Index("audit_events_idempotency", "idem_scope", "idem_key", unique=True,
          postgresql_where=text("idem_key IS NOT NULL")),
)

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

def upgrade():
    metadata.create_all(op.get_bind(), checkfirst=False)
    op.execute("""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ciw_app') THEN
                REVOKE UPDATE ON audit_events, alembic_version FROM ciw_app;
                REVOKE INSERT ON alembic_version FROM ciw_app;
            END IF;
        END
        $$;
    """)

def downgrade():
    metadata.drop_all(op.get_bind(), checkfirst=False)
