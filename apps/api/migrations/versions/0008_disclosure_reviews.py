"""Track versioned local review coverage for official disclosure metadata."""

from alembic import op
import sqlalchemy as sa

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "disclosure_snapshot_reviews",
        sa.Column("snapshot_id", sa.Uuid(), sa.ForeignKey("source_snapshots.id"), primary_key=True),
        sa.Column("review_version", sa.Integer(), nullable=False),
        sa.Column("evidence_count", sa.Integer(), nullable=False),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("review_version > 0", name="disclosure_reviews_version"),
        sa.CheckConstraint("evidence_count >= 0", name="disclosure_reviews_count"),
    )


def downgrade():
    op.drop_table("disclosure_snapshot_reviews")
