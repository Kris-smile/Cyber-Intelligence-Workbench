"""Chinese advisory fields scoped to the immutable source snapshot that states them."""

from sqlalchemy import CheckConstraint, Column, Date, DateTime, ForeignKey, Index, String, Table, Text, text
from sqlalchemy.dialects.postgresql import JSONB

from ciw.intel_schema import source_snapshots
from ciw.schema import identifier, metadata, timestamp

china_advisory_snapshots = Table(
    "china_advisory_snapshots", metadata,
    Column("snapshot_id", ForeignKey(source_snapshots.c.id), primary_key=True),
    Column("title", Text, nullable=False),
    Column("published_at", Date),
    Column("cve_id", String(32), index=True),
    Column("disclosures", JSONB, nullable=False),
    CheckConstraint("cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,23}$'", name="china_advisories_cve_id"),
    CheckConstraint("jsonb_typeof(disclosures) = 'array'", name="china_advisories_disclosures"),
)

# Observations remain attached to the exact advisory revision the analyst reviewed.
china_observations = Table(
    "china_observations", metadata, identifier(),
    Column("snapshot_id", ForeignKey("china_advisory_snapshots.snapshot_id"), nullable=False),
    Column("recorded_by", ForeignKey("users.id"), nullable=False),
    Column("method_kind", String(16), nullable=False),
    Column("outcome", String(16), nullable=False),
    Column("environment_summary", String(1800), nullable=False),
    Column("evidence_summary", String(2400), nullable=False),
    Column("observed_at", DateTime(timezone=True), nullable=False),
    timestamp("created_at", True),
    CheckConstraint("method_kind IN ('patch','configuration','inventory')", name="china_observations_method"),
    CheckConstraint("outcome IN ('confirmed','inconclusive','failed')", name="china_observations_outcome"),
    Index("china_observations_snapshot_created", "snapshot_id", text("created_at DESC"), "id"),
)
