"""Register bounded public NVD, OSV and FIRST EPSS connectors."""

from alembic import op
import sqlalchemy as sa

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade():
    op.execute(sa.text("""
        INSERT INTO data_sources (id, key, kind, base_url, cadence_seconds)
        VALUES
          ('d70ebdca-7bfe-41ab-a784-9917c4a3a210', 'nvd', 'advisory',
           'https://services.nvd.nist.gov/rest/json/cves/2.0', 7200),
          ('d70ebdca-7bfe-41ab-a784-9917c4a3a211', 'epss', 'enrichment',
           'https://api.first.org/data/v1/epss', 86400),
          ('d70ebdca-7bfe-41ab-a784-9917c4a3a212', 'osv', 'advisory',
           'https://osv-vulnerabilities.storage.googleapis.com', 7200)
        ON CONFLICT (key) DO NOTHING
    """))


def downgrade():
    # Keep referenced source rows and their evidence intact across downgrades.
    op.execute(sa.text("""
        DELETE FROM data_sources s WHERE s.key IN ('nvd', 'epss', 'osv')
        AND NOT EXISTS (SELECT 1 FROM source_records r WHERE r.source_id = s.id)
    """))
