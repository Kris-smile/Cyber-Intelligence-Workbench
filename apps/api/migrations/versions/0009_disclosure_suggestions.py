"""Bind disclosure suggestions to a single immutable advisory snapshot."""

from alembic import op
import sqlalchemy as sa

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("ai_runs", sa.Column("snapshot_id", sa.Uuid(), sa.ForeignKey("source_snapshots.id")))
    op.create_index("ix_ai_runs_snapshot_id", "ai_runs", ["snapshot_id"])
    op.drop_constraint("ai_runs_agent_target", "ai_runs", type_="check")
    op.create_check_constraint("ai_runs_agent_target", "ai_runs",
        "num_nonnulls(vulnerability_revision_id, artifact_revision_id, snapshot_id) = 1 AND ("
        "(agent_key = 'vulnerability_triage' AND vulnerability_revision_id IS NOT NULL) OR "
        "(agent_key = 'defensive_static_review' AND artifact_revision_id IS NOT NULL) OR "
        "(agent_key = 'disclosure_suggestion' AND snapshot_id IS NOT NULL))")


def downgrade():
    # Reapply the old contract before dropping snapshot references. PostgreSQL
    # rolls this migration back if an existing suggestion needs the new schema.
    op.drop_constraint("ai_runs_agent_target", "ai_runs", type_="check")
    op.create_check_constraint("ai_runs_agent_target", "ai_runs",
        "(agent_key = 'vulnerability_triage' AND vulnerability_revision_id IS NOT NULL AND artifact_revision_id IS NULL)"
        " OR (agent_key = 'defensive_static_review' AND artifact_revision_id IS NOT NULL AND vulnerability_revision_id IS NULL)")
    op.drop_index("ix_ai_runs_snapshot_id", table_name="ai_runs")
    op.drop_column("ai_runs", "snapshot_id")
