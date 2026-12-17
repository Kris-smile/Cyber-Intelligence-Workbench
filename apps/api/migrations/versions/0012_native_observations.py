"""Attach immutable human observations directly to Chinese advisory snapshots."""
from alembic import op
import sqlalchemy as sa

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "china_observations",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("snapshot_id", sa.Uuid(), sa.ForeignKey("china_advisory_snapshots.snapshot_id"), nullable=False),
        sa.Column("recorded_by", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("method_kind", sa.String(16), nullable=False),
        sa.Column("outcome", sa.String(16), nullable=False),
        sa.Column("environment_summary", sa.String(1800), nullable=False),
        sa.Column("evidence_summary", sa.String(2400), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("method_kind IN ('patch','configuration','inventory')", name="china_observations_method"),
        sa.CheckConstraint("outcome IN ('confirmed','inconclusive','failed')", name="china_observations_outcome"),
    )
    op.create_index("china_observations_snapshot_created", "china_observations",
                    ["snapshot_id", sa.text("created_at DESC"), "id"])


def downgrade():
    op.drop_table("china_observations")
