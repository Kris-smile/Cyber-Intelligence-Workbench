"""Read observations attached to any immutable snapshot of one Chinese bulletin."""
from sqlalchemy import func, select

from ciw.china_schema import china_observations
from ciw.intel_schema import source_snapshots


def native_observations(connection, record_id, *, limit=50):
    observations = china_observations.c
    query = select(china_observations, func.count().over().label("total")).select_from(
        china_observations.join(source_snapshots, observations.snapshot_id == source_snapshots.c.id)
    ).where(source_snapshots.c.record_id == record_id).order_by(
        observations.created_at.desc(), observations.id.desc()).limit(limit)
    entries = [dict(row) for row in connection.execute(query).mappings()]
    total = entries[0]["total"] if entries else 0
    for row in entries:
        del row["total"]
    return {"data": entries, "total": total}
