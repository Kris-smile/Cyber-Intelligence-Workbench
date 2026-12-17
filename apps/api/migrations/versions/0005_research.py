from sqlalchemy import (CheckConstraint, Column, DateTime, ForeignKey, ForeignKeyConstraint,
                        Index, Integer, String, Table, Text, UniqueConstraint, Uuid, text)

from alembic import op
from sqlalchemy import MetaData, func

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

metadata = MetaData()
for name in ("users", "vulnerabilities"):
    Table(name, metadata, Column("id", Uuid, primary_key=True))


def identifier():
    return Column("id", Uuid, primary_key=True)


def timestamp(name, default):
    return Column(name, DateTime(timezone=True), nullable=False, server_default=func.now())


research_tasks = Table(
    "research_tasks", metadata, identifier(),
    Column("vulnerability_id", ForeignKey("vulnerabilities.id"), nullable=False),
    Column("owner_id", ForeignKey("users.id"), nullable=False),
    Column("title", String(180), nullable=False), Column("objective", Text, nullable=False),
    Column("status", String(16), nullable=False, server_default="open"),
    Column("lock_version", Integer, nullable=False, server_default=text("1")),
    timestamp("created_at", True), timestamp("updated_at", True),
    CheckConstraint("status IN ('open','in_review','closed')", name="research_tasks_status"),
    Index("research_tasks_target_status", "vulnerability_id", "status"),
    Index("research_tasks_owner_status", "owner_id", "status"),
)

research_results = Table(
    "research_results", metadata, identifier(),
    Column("research_task_id", ForeignKey("research_tasks.id"), nullable=False),
    Column("recorded_by", ForeignKey("users.id"), nullable=False),
    Column("supersedes_id", Uuid, unique=True),
    Column("method_kind", String(16), nullable=False),
    Column("environment_summary", Text, nullable=False),
    Column("observed_at", DateTime(timezone=True), nullable=False),
    Column("outcome", String(16), nullable=False), Column("evidence_summary", Text, nullable=False),
    timestamp("created_at", True),
    UniqueConstraint("research_task_id", "id", name="research_results_owner"),
    ForeignKeyConstraint(["research_task_id", "supersedes_id"],
                         ["research_results.research_task_id", "research_results.id"],
                         name="research_results_supersedes_same_task"),
    CheckConstraint("supersedes_id <> id", name="research_results_not_self"),
    CheckConstraint("method_kind IN ('patch','configuration','inventory')", name="research_results_method"),
    CheckConstraint("outcome IN ('confirmed','inconclusive','failed')", name="research_results_outcome"),
    Index("research_results_task_observation", "research_task_id", "observed_at"),
)


def upgrade():
    for table in (research_tasks, research_results):
        table.create(op.get_bind())


def downgrade():
    for table in (research_results, research_tasks):
        table.drop(op.get_bind())
