"""Published-revision notification outbox and its immutable generation/job map."""
from sqlalchemy import CheckConstraint, Column, ForeignKey, Index, Integer, String, Table, UniqueConstraint

from alembic import op
from sqlalchemy import DateTime, MetaData, Uuid, func

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None

metadata = MetaData()
for table in ("jobs", "report_revisions"):
    Table(table, metadata, Column("id", Uuid, primary_key=True))


def identifier():
    return Column("id", Uuid, primary_key=True)


def timestamp(name, default=False):
    return Column(name, DateTime(timezone=True), nullable=not default, server_default=func.now() if default else None)


notification_deliveries = Table(
    "notification_deliveries", metadata, identifier(),
    Column("report_revision_id", ForeignKey("report_revisions.id"), nullable=False),
    Column("channel_key", String(16), nullable=False),
    Column("event_key", String(80), nullable=False, unique=True),
    Column("state", String(16), nullable=False),
    Column("delivery_generation", Integer, nullable=False),
    timestamp("accepted_at"), timestamp("confirmation_due_at"), timestamp("confirmed_at"),
    Column("provider_ref", String(64)), Column("last_error_code", String(64)),
    timestamp("created_at", True), timestamp("updated_at", True),
    UniqueConstraint("report_revision_id", "channel_key", name="notification_revision_channel"),
    CheckConstraint("channel_key = 'telegram'", name="notification_channel"),
    CheckConstraint("state IN ('pending','accepted','confirmed','failed','unknown')", name="notification_state"),
    CheckConstraint("delivery_generation >= 1", name="notification_generation_positive"),
    Index("notification_state_deadline", "state", "confirmation_due_at"),
)

notification_dispatches = Table(
    "notification_dispatches", metadata,
    Column("job_id", ForeignKey("jobs.id"), primary_key=True),
    Column("delivery_id", ForeignKey("notification_deliveries.id"), nullable=False),
    Column("generation", Integer, nullable=False),
    UniqueConstraint("delivery_id", "generation", name="notification_generation_job"),
)


def upgrade():
    for table in (notification_deliveries, notification_dispatches):
        table.create(op.get_bind())


def downgrade():
    for table in (notification_dispatches, notification_deliveries):
        table.drop(op.get_bind())
