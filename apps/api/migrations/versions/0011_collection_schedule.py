"""Workspace override for the deployment's source collection schedule."""

from alembic import op
import sqlalchemy as sa

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("workspace_settings", sa.Column("intel_auto_sync", sa.Boolean(), nullable=True))
    op.add_column("workspace_settings", sa.Column("auto_triage_owner_id", sa.Uuid(), sa.ForeignKey("users.id")))


def downgrade():
    op.drop_column("workspace_settings", "auto_triage_owner_id")
    op.drop_column("workspace_settings", "intel_auto_sync")
