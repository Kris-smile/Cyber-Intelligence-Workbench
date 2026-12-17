"""Project Chinese advisories from native identifiers and retained source snapshots."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "china_advisory_snapshots",
        sa.Column("snapshot_id", sa.Uuid(), sa.ForeignKey("source_snapshots.id"), primary_key=True),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("published_at", sa.Date()),
        sa.Column("cve_id", sa.String(32)),
        sa.Column("disclosures", JSONB(), nullable=False),
        sa.CheckConstraint("cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,23}$'", name="china_advisories_cve_id"),
        sa.CheckConstraint("jsonb_typeof(disclosures) = 'array'", name="china_advisories_disclosures"),
    )
    op.create_index("ix_china_advisory_snapshots_cve_id", "china_advisory_snapshots", ["cve_id"])


def downgrade():
    op.drop_table("china_advisory_snapshots")
