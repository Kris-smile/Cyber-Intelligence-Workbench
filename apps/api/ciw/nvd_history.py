"""Backfill NVD advisory metadata in descending UTC publication months."""
import logging
from datetime import UTC, date, datetime, time, timedelta
from time import sleep

from sqlalchemy import and_, func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError

from ciw.config import engine
from ciw.intel_jobs import collection_enabled
from ciw.intel_schema import data_sources, nvd_history_entries, nvd_history_months
from ciw.intel_sources import SourceBatch, SourceError, nvd_published_page
from ciw.intel_store import IngestConflict, ingest_batch

FIRST_MONTH = date(1988, 1, 1)
HISTORY_LOCK = 381149372130
months = nvd_history_months
entries = nvd_history_entries


def history_enabled(conn):
    return collection_enabled(conn) and bool(conn.scalar(select(data_sources.c.enabled).where(data_sources.c.key == "nvd")))


def schedule_month(conn, now):
    oldest = conn.execute(select(months).order_by(months.c.month).limit(1)).mappings().one_or_none()
    if oldest and oldest["completed_at"] is None:
        return oldest
    if oldest:
        if oldest["month"] <= FIRST_MONTH:
            return None
        end = datetime.combine(oldest["month"], time.min, UTC) - timedelta(milliseconds=1)
    else:
        end = now.replace(microsecond=(now.microsecond // 1000) * 1000)
    return conn.execute(months.insert().values(month=end.date().replace(day=1), window_end=end,
                        next_attempt_at=now).returning(months)).mappings().one()


def save_page(conn, row, records, total, now):
    month, generation = row["month"], row["generation"]
    through = row["next_index"] + len(records)
    batch = SourceBatch(records, {}, through == total, {})
    ingest_batch(conn, "nvd", batch, advance_cursor=False, now=now)
    if records:
        values = []
        for record in records:
            kinds = {kind for kind, _ in record.reference_statements} if not record.withdrawn else set()
            values.append({"month": month, "generation": generation, "cve_id": record.external_key,
                           "poc": "poc" in kinds, "exp": "exp" in kinds, "untyped": "unknown" in kinds})
        ins = insert(entries).values(values)
        conn.execute(ins.on_conflict_do_update(index_elements=[entries.c.month, entries.c.cve_id],
            set_={key: ins.excluded[key] for key in ("generation", "poc", "exp", "untyped")}))
    values = {"next_index": through, "total": total, "last_error": None, "next_attempt_at": now}
    if through == total:
        distinct = conn.scalar(select(func.count()).select_from(entries).where(
            entries.c.month == month, entries.c.generation == generation))
        if distinct == total:
            values["completed_at"] = now
        else:
            # The live catalogue moved during pagination. Replay the window and count only the new pass.
            values.update(next_index=0, generation=generation + 1, last_error="history_page_shift",
                          next_attempt_at=now + timedelta(minutes=1))
    conn.execute(update(months).where(months.c.month == month).values(**values))


def collect_page(db, *, now=None, fetch=nvd_published_page):
    now = now or datetime.now(UTC)
    with db.connect() as conn:
        # A session lock spans the network read, without holding an ingestion transaction or a row lock.
        if not conn.scalar(select(func.pg_try_advisory_lock(HISTORY_LOCK))):
            return 15
        try:
            if not history_enabled(conn):
                return 60
            row = schedule_month(conn, now)
            conn.commit()
            if row is None:
                return 3600
            wait = (row["next_attempt_at"] - now).total_seconds()
            if wait > 0:
                return min(wait, 60)
            start = datetime.combine(row["month"], time.min, UTC)
            try:
                records, total = fetch(start, row["window_end"], row["next_index"])
                with conn.begin():
                    save_page(conn, row, records, total, datetime.now(UTC))
            except (SourceError, IngestConflict) as exc:
                delay = max(getattr(exc, "retry_after", None) or 60, 15)
                code = exc.code if isinstance(exc, SourceError) else "source_cursor_changed"
                values = {"last_error": code, "next_attempt_at": datetime.now(UTC) + timedelta(seconds=delay)}
                if code == "source_invalid_pagination" and row["next_index"]:
                    values.update(next_index=0, generation=row["generation"] + 1)
                with conn.begin():
                    conn.execute(update(months).where(months.c.month == row["month"]).values(**values))
                return min(delay, 60)
            return 1
        finally:
            conn.rollback()
            conn.execute(select(func.pg_advisory_unlock(HISTORY_LOCK)))
            conn.commit()


def history_rows(conn):
    fields = entries.c
    counts = select(fields.month, fields.generation, func.count().label("checked"),
        *(func.count().filter(fields[k]).label(k) for k in ("poc", "exp", "untyped"))
    ).group_by(fields.month, fields.generation).subquery()
    return conn.execute(select(months.c.month, months.c.window_end, months.c.next_index, months.c.total,
        months.c.completed_at, months.c.last_error, months.c.next_attempt_at,
        *(func.coalesce(counts.c[k], 0).label(k) for k in ("checked", "poc", "exp", "untyped"))
    ).select_from(months.outerjoin(counts, and_(counts.c.month == months.c.month,
                                                counts.c.generation == months.c.generation)))
        .order_by(months.c.month.desc())).mappings().all()


def main():
    while True:
        try:
            delay = collect_page(engine())
        except SQLAlchemyError as exc:
            logging.error("NVD publication history database operation failed (%s), retrying", type(exc).__name__)
            delay = 30
        sleep(delay)


if __name__ == "__main__":
    main()
