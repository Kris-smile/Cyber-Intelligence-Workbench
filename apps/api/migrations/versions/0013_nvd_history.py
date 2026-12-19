"""Track NVD publication month checkpoints independently of live collection."""
from alembic import op
import sqlalchemy as sa

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("nvd_history_months", sa.Column("month", sa.Date(), primary_key=True),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("next_index", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("generation", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("total", sa.Integer()), sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.Column("last_error", sa.String(64)),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()))
    op.create_table("nvd_history_entries",
        sa.Column("month", sa.Date(), sa.ForeignKey("nvd_history_months.month"), primary_key=True),
        sa.Column("cve_id", sa.String(32), primary_key=True), sa.Column("generation", sa.Integer(), nullable=False),
        sa.Column("poc", sa.Boolean(), nullable=False), sa.Column("exp", sa.Boolean(), nullable=False),
        sa.Column("untyped", sa.Boolean(), nullable=False))


def downgrade():
    op.drop_table("nvd_history_entries")
    op.drop_table("nvd_history_months")
