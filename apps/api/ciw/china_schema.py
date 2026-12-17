"""Chinese advisory fields scoped to the immutable source snapshot that states them."""

from sqlalchemy import CheckConstraint, Column, Date, ForeignKey, String, Table, Text
from sqlalchemy.dialects.postgresql import JSONB

from ciw.intel_schema import source_snapshots
from ciw.schema import metadata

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
