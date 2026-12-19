"""PostgreSQL tables for public advisory intelligence."""

from sqlalchemy import (
    Boolean, CheckConstraint, Column, Date, DateTime, ForeignKey, ForeignKeyConstraint,
    Index, Integer, LargeBinary, Numeric, String, Table, Text, UniqueConstraint,
    Uuid, func, text,
)
from sqlalchemy.dialects.postgresql import JSONB

from ciw.schema import identifier, metadata, timestamp


def seen(name):
    return Column(name, DateTime(timezone=True), nullable=False, server_default=func.now())


data_sources = Table(
    "data_sources", metadata, identifier(),
    Column("key", String(64), nullable=False, unique=True),
    Column("kind", String(32), nullable=False),
    Column("base_url", Text, nullable=False),
    Column("enabled", Boolean, nullable=False, server_default=text("true")),
    Column("cadence_seconds", Integer, nullable=False),
    timestamp("next_due_at"),
    Column("cursor", JSONB),
    Column("coverage", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    Column("cursor_version", Integer, nullable=False, server_default=text("0")),
    timestamp("last_success_at"),
    Column("policy_version", String(32), nullable=False, server_default=text("'1'")),
    timestamp("created_at", True), timestamp("updated_at", True),
    CheckConstraint("cadence_seconds > 0 AND cursor_version >= 0", name="data_sources_cadence"),
    Index("data_sources_due", "enabled", "next_due_at"),
)

source_records = Table(
    "source_records", metadata, identifier(),
    Column("source_id", ForeignKey("data_sources.id"), nullable=False),
    Column("external_key", String(256), nullable=False),
    Column("canonical_url", Text, nullable=False),
    Column("active", Boolean, nullable=False, server_default=text("true")),
    Column("current_snapshot_id", Uuid),
    seen("first_seen_at"), seen("last_seen_at"),
    timestamp("created_at", True), timestamp("updated_at", True),
    UniqueConstraint("source_id", "external_key", name="source_records_external_key"),
    ForeignKeyConstraint(
        ["id", "current_snapshot_id"], ["source_snapshots.record_id", "source_snapshots.id"],
        name="source_records_current_snapshot", use_alter=True,
    ),
    Index("source_records_last_seen", "last_seen_at"),
)

source_snapshots = Table(
    "source_snapshots", metadata, identifier(),
    Column("record_id", ForeignKey("source_records.id"), nullable=False),
    Column("upstream_version_key", String(256), nullable=False),
    Column("sha256", String(64), nullable=False),
    Column("media_type", String(64), nullable=False),
    Column("byte_size", Integer, nullable=False),
    Column("compressed_body", LargeBinary),
    timestamp("purged_at"), timestamp("upstream_updated_at"), seen("fetched_at"),
    Column("response_meta", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    timestamp("created_at", True),
    UniqueConstraint("record_id", "id", name="source_snapshots_owner_id"),
    UniqueConstraint("record_id", "upstream_version_key", "sha256", name="source_snapshots_content"),
    CheckConstraint("byte_size >= 0", name="source_snapshots_bytes"),
    Index("source_snapshots_record_fetched", "record_id", text("fetched_at DESC")),
)

vulnerabilities = Table(
    "vulnerabilities", metadata, identifier(),
    Column("cve_id", String(32), nullable=False, unique=True),
    Column("current_revision_id", Uuid),
    seen("first_seen_at"), seen("last_seen_at"),
    timestamp("created_at", True), timestamp("updated_at", True),
    ForeignKeyConstraint(
        ["id", "current_revision_id"], ["vulnerability_revisions.vulnerability_id", "vulnerability_revisions.id"],
        name="vulnerabilities_current_revision", use_alter=True,
    ),
    CheckConstraint("cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,23}$'", name="vulnerabilities_cve_id"),
    Index("vulnerabilities_first_seen", "first_seen_at", "id"),
)

public_artifacts = Table(
    "public_artifacts", metadata, identifier(),
    Column("identity_key", String(256), nullable=False, unique=True),
    Column("kind", String(16), nullable=False),
    Column("current_revision_id", Uuid),
    seen("first_seen_at"), seen("last_seen_at"),
    timestamp("created_at", True), timestamp("updated_at", True),
    ForeignKeyConstraint(
        ["id", "current_revision_id"], ["artifact_revisions.artifact_id", "artifact_revisions.id"],
        name="public_artifacts_current_revision", use_alter=True,
    ),
    CheckConstraint("kind IN ('poc', 'exp', 'unknown')", name="public_artifacts_kind"),
    Index("public_artifacts_last_seen", "last_seen_at", "id"),
)

vulnerability_artifacts = Table(
    "vulnerability_artifacts", metadata, identifier(),
    Column("vulnerability_id", ForeignKey("vulnerabilities.id"), nullable=False),
    Column("artifact_id", ForeignKey("public_artifacts.id"), nullable=False),
    Column("status", String(16), nullable=False),
    Column("current_claim_id", Uuid),
    timestamp("created_at", True), timestamp("updated_at", True),
    UniqueConstraint("vulnerability_id", "artifact_id", name="vulnerability_artifacts_pair"),
    ForeignKeyConstraint(
        ["id", "current_claim_id"], ["intelligence_claims.vulnerability_artifact_id", "intelligence_claims.id"],
        name="vulnerability_artifacts_current_claim", use_alter=True,
    ),
    CheckConstraint("status IN ('asserted', 'disputed', 'retracted')", name="vulnerability_artifacts_status"),
    Index("vulnerability_artifacts_artifact_status", "artifact_id", "status"),
)

components = Table(
    "components", metadata, identifier(),
    Column("ecosystem", String(32), nullable=False),
    Column("namespace", String(256), nullable=False),
    Column("name", String(256), nullable=False),
    Column("purl", String(768)),
    Column("status", String(16), nullable=False, server_default=text("'active'")),
    timestamp("created_at", True), timestamp("updated_at", True),
    UniqueConstraint("ecosystem", "namespace", "name", name="components_coordinate"),
    Index("components_purl", "purl", unique=True, postgresql_where=text("purl IS NOT NULL")),
)

component_aliases = Table(
    "component_aliases", metadata, identifier(),
    Column("component_id", ForeignKey("components.id"), nullable=False),
    Column("ecosystem", String(32), nullable=False),
    Column("alias_kind", String(32), nullable=False),
    Column("normalized_value", String(768), nullable=False),
    Column("status", String(16), nullable=False),
    Column("evidence_snapshot_id", ForeignKey("source_snapshots.id"), index=True),
    Column("approved_by", ForeignKey("users.id"), index=True),
    timestamp("created_at", True), timestamp("updated_at", True),
    UniqueConstraint("component_id", "alias_kind", "normalized_value", name="component_aliases_identity"),
    Index("component_aliases_lookup", "ecosystem", "alias_kind", "normalized_value", "status"),
)

affected_ranges = Table(
    "affected_ranges", metadata, identifier(),
    Column("vulnerability_id", ForeignKey("vulnerabilities.id"), nullable=False),
    Column("component_id", ForeignKey("components.id"), nullable=False),
    Column("range_key", String(64), nullable=False),
    Column("raw_range", Text, nullable=False),
    Column("normalized_range", JSONB),
    Column("scheme", String(32), nullable=False),
    Column("parse_status", String(16), nullable=False),
    Column("status", String(16), nullable=False),
    Column("current_claim_id", Uuid),
    timestamp("created_at", True), timestamp("updated_at", True),
    UniqueConstraint("vulnerability_id", "component_id", "range_key", name="affected_ranges_identity"),
    ForeignKeyConstraint(
        ["id", "current_claim_id"], ["intelligence_claims.affected_range_id", "intelligence_claims.id"],
        name="affected_ranges_current_claim", use_alter=True,
    ),
    CheckConstraint("parse_status IN ('parsed', 'unresolved')", name="affected_ranges_parse_status"),
    CheckConstraint("status IN ('asserted', 'disputed', 'retracted')", name="affected_ranges_status"),
    Index("affected_ranges_component_status", "component_id", "status", "vulnerability_id"),
)

intelligence_claims = Table(
    "intelligence_claims", metadata, identifier(),
    Column("snapshot_id", ForeignKey("source_snapshots.id"), nullable=False),
    Column("parser_version", String(32), nullable=False),
    Column("claim_key", String(64), nullable=False),
    Column("field", String(64), nullable=False),
    Column("value", JSONB, nullable=False),
    Column("evidence_locator", Text, nullable=False),
    Column("action", String(16), nullable=False),
    timestamp("upstream_effective_at"),
    Column("vulnerability_id", ForeignKey("vulnerabilities.id")),
    Column("artifact_id", ForeignKey("public_artifacts.id")),
    Column("vulnerability_artifact_id", ForeignKey("vulnerability_artifacts.id")),
    Column("affected_range_id", ForeignKey("affected_ranges.id")),
    timestamp("created_at", True),
    UniqueConstraint("snapshot_id", "parser_version", "claim_key", name="intelligence_claims_snapshot_key"),
    UniqueConstraint("affected_range_id", "id", name="intelligence_claims_range_owner"),
    UniqueConstraint("vulnerability_artifact_id", "id", name="intelligence_claims_link_owner"),
    CheckConstraint(
        "num_nonnulls(vulnerability_id, artifact_id, vulnerability_artifact_id, affected_range_id) = 1",
        name="intelligence_claims_single_target",
    ),
    CheckConstraint("action IN ('assert', 'correct', 'retract')", name="intelligence_claims_action"),
    *[
        Index(f"intelligence_claims_{target}", target, "field", text("upstream_effective_at DESC"),
              postgresql_where=text(f"{target} IS NOT NULL"))
        for target in ("vulnerability_id", "artifact_id", "vulnerability_artifact_id", "affected_range_id")
    ],
)

vulnerability_revisions = Table(
    "vulnerability_revisions", metadata, identifier(),
    Column("vulnerability_id", ForeignKey("vulnerabilities.id"), nullable=False),
    Column("revision_no", Integer, nullable=False),
    Column("content_hash", String(64), nullable=False),
    seen("effective_at"),
    Column("title", Text), Column("description", Text), Column("severity", String(16)),
    Column("cvss_score", Numeric(3, 1)), Column("cvss_version", String(8)), Column("cvss_vector", Text),
    Column("lifecycle_status", String(16), nullable=False),
    Column("kev_status", String(16), nullable=False),
    timestamp("published_at"),
    Column("projection", JSONB, nullable=False),
    timestamp("created_at", True),
    UniqueConstraint("vulnerability_id", "id", name="vulnerability_revisions_owner_id"),
    UniqueConstraint("vulnerability_id", "revision_no", name="vulnerability_revisions_number"),
    CheckConstraint("lifecycle_status IN ('published', 'reserved', 'rejected', 'unknown')",
                    name="vulnerability_revisions_lifecycle"),
    CheckConstraint("kev_status IN ('listed', 'absent', 'unknown')", name="vulnerability_revisions_kev"),
    CheckConstraint("cvss_score BETWEEN 0 AND 10", name="vulnerability_revisions_score"),
    Index("vulnerability_revisions_effective", "effective_at", "vulnerability_id"),
    Index("vulnerability_revisions_severity", "severity", "effective_at"),
)

artifact_revisions = Table(
    "artifact_revisions", metadata, identifier(),
    Column("artifact_id", ForeignKey("public_artifacts.id"), nullable=False),
    Column("revision_no", Integer, nullable=False),
    Column("content_hash", String(64), nullable=False),
    seen("effective_at"),
    Column("disclosure_status", String(16), nullable=False),
    Column("visibility", String(16), nullable=False),
    Column("projection", JSONB, nullable=False),
    timestamp("created_at", True),
    UniqueConstraint("artifact_id", "id", name="artifact_revisions_owner_id"),
    UniqueConstraint("artifact_id", "revision_no", name="artifact_revisions_number"),
    CheckConstraint("disclosure_status IN ('reported', 'public', 'withdrawn', 'unknown')",
                    name="artifact_revisions_disclosure"),
    CheckConstraint("visibility IN ('available', 'unavailable', 'unknown')", name="artifact_revisions_visibility"),
    Index("artifact_revisions_effective", "effective_at", "artifact_id"),
)

component_watches = Table(
    "component_watches", metadata, identifier(),
    Column("component_id", ForeignKey("components.id"), nullable=False, unique=True),
    Column("enabled", Boolean, nullable=False),
    Column("changed_by", ForeignKey("users.id"), nullable=False, index=True),
    timestamp("created_at", True), timestamp("updated_at", True),
    Index("component_watches_enabled", "enabled", "component_id"),
)

disclosure_snapshot_reviews = Table(
    "disclosure_snapshot_reviews", metadata,
    Column("snapshot_id", ForeignKey(source_snapshots.c.id), primary_key=True),
    Column("review_version", Integer, nullable=False),
    Column("evidence_count", Integer, nullable=False),
    timestamp("reviewed_at", True),
    CheckConstraint("review_version > 0", name="disclosure_reviews_version"),
    CheckConstraint("evidence_count >= 0", name="disclosure_reviews_count"),
)

nvd_history_months = Table(
    "nvd_history_months", metadata,
    Column("month", Date, primary_key=True),
    Column("window_end", DateTime(timezone=True), nullable=False),
    Column("next_index", Integer, nullable=False, server_default=text("0")),
    Column("generation", Integer, nullable=False, server_default=text("1")),
    Column("total", Integer), timestamp("completed_at"),
    Column("last_error", String(64)), timestamp("next_attempt_at", True),
)

nvd_history_entries = Table(
    "nvd_history_entries", metadata,
    Column("month", Date, ForeignKey(nvd_history_months.c.month), primary_key=True),
    Column("cve_id", String(32), primary_key=True),
    Column("generation", Integer, nullable=False),
    Column("poc", Boolean, nullable=False), Column("exp", Boolean, nullable=False),
    Column("untyped", Boolean, nullable=False),
)

TABLES = (
    data_sources, source_records, source_snapshots, vulnerabilities, public_artifacts,
    vulnerability_artifacts, components, component_aliases, affected_ranges,
    intelligence_claims, vulnerability_revisions, artifact_revisions, component_watches,
    disclosure_snapshot_reviews, nvd_history_months, nvd_history_entries,
)
