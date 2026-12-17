"""Calendar reports, immutable revisions, and their evidence references."""
from sqlalchemy import (Boolean, CheckConstraint, Column, Date, DateTime, ForeignKey, ForeignKeyConstraint,
                        Index, Integer, String, Table, Text, Time, UniqueConstraint, Uuid, false, text)
from sqlalchemy.dialects.postgresql import JSONB

from ciw.schema import identifier, metadata, timestamp

workspace_settings = Table(
    "workspace_settings", metadata,
    Column("singleton", Boolean, primary_key=True, server_default=text("true")),
    Column("timezone", String(64), nullable=False, server_default="Asia/Shanghai"),
    Column("intel_auto_sync", Boolean),
    Column("auto_triage_owner_id", ForeignKey("users.id")),
    Column("schedule_enabled", Boolean, nullable=False, server_default=false()),
    Column("daily_time", Time, nullable=False, server_default="08:00"),
    timestamp("next_daily_due_at"),
    Column("notifications_enabled", Boolean, nullable=False, server_default=false()),
    Column("settings_version", Integer, nullable=False, server_default=text("1")),
    Column("changed_by", ForeignKey("users.id")),
    CheckConstraint("singleton", name="workspace_settings_singleton"),
)

reports = Table(
    "reports", metadata, identifier(),
    Column("report_date", Date, nullable=False, unique=True),
    Column("timezone", String(64), nullable=False),
    Column("window_start", DateTime(timezone=True), nullable=False),
    Column("window_end", DateTime(timezone=True), nullable=False),
    Column("current_draft_id", Uuid), Column("published_revision_id", Uuid),
    timestamp("published_at"), Column("published_by", ForeignKey("users.id")),
    Column("lock_version", Integer, nullable=False, server_default=text("0")),
    timestamp("created_at", True), timestamp("updated_at", True),
    ForeignKeyConstraint(["id", "current_draft_id"], ["report_revisions.report_id", "report_revisions.id"],
                         name="reports_own_draft", use_alter=True),
    ForeignKeyConstraint(["id", "published_revision_id"], ["report_revisions.report_id", "report_revisions.id"],
                         name="reports_own_publication", use_alter=True),
    Index("reports_published_at", "published_at"),
)

report_revisions = Table(
    "report_revisions", metadata, identifier(), Column("report_id", ForeignKey("reports.id"), nullable=False),
    Column("revision_no", Integer, nullable=False), Column("generated_by", ForeignKey("users.id")),
    Column("ai_run_id", ForeignKey("ai_runs.id"), index=True),
    Column("body_markdown", Text, nullable=False), Column("input_manifest", JSONB, nullable=False),
    timestamp("created_at", True),
    UniqueConstraint("report_id", "revision_no", name="report_revisions_number"),
    UniqueConstraint("report_id", "id", name="report_revisions_owner"),
)

report_items = Table(
    "report_items", metadata, identifier(),
    Column("report_revision_id", ForeignKey("report_revisions.id"), nullable=False),
    Column("vulnerability_id", ForeignKey("vulnerabilities.id")),
    Column("vulnerability_revision_id", Uuid),
    Column("china_snapshot_id", ForeignKey("china_advisory_snapshots.snapshot_id")),
    Column("priority", String(16)), Column("rank", Integer, nullable=False),
    Column("reason", JSONB, nullable=False),
    ForeignKeyConstraint(["vulnerability_id", "vulnerability_revision_id"],
                         ["vulnerability_revisions.vulnerability_id", "vulnerability_revisions.id"],
                         name="report_items_own_revision"),
    CheckConstraint("(vulnerability_id IS NOT NULL AND vulnerability_revision_id IS NOT NULL AND china_snapshot_id IS NULL)"
                    " OR (vulnerability_id IS NULL AND vulnerability_revision_id IS NULL AND china_snapshot_id IS NOT NULL)",
                    name="report_items_target"),
    UniqueConstraint("report_revision_id", "vulnerability_id", name="report_items_cve"),
    UniqueConstraint("report_revision_id", "china_snapshot_id", name="report_items_china"),
    UniqueConstraint("report_revision_id", "rank", name="report_items_rank"),
)

TABLES = (workspace_settings, reports, report_revisions, report_items)
