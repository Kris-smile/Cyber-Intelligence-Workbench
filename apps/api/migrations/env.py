from alembic import context

from ciw.config import engine
from ciw import ai_schema, china_schema, intel_schema, notification_schema, report_schema, research_schema  # noqa: F401
from ciw.schema import metadata

db = engine()
if context.is_offline_mode():
    context.configure(dialect_name="postgresql", target_metadata=metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()
else:
    with db.connect() as connection:
        context.configure(connection=connection, target_metadata=metadata)
        with context.begin_transaction():
            context.run_migrations()
