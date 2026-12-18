"""Incremental OSV advisory metadata from the Maven and Packagist exports."""

import csv
from datetime import UTC, datetime, timedelta
import io
import json
import re
from urllib.parse import urlsplit

from ciw.intel_sources import (
    AdvisoryRecord, RangeObservation, SourceBatch, SourceError, _array, _coordinate,
    _CVE_ID, _fetch_bytes, _iso, _mapping, _optional_time, _plain, _snapshot, _time, disclosure_references, reference_metadata,
)

BUCKET = "https://osv-vulnerabilities.storage.googleapis.com"
ECOSYSTEMS = {"Maven": "maven", "Packagist": "composer"}
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,149}")
BATCH_SIZE = 8
INITIAL_DAYS = 7


def export_bytes(ecosystem, filename):
    if ecosystem not in ECOSYSTEMS or (filename != "modified_id.csv" and not (
        filename.endswith(".json") and IDENTIFIER.fullmatch(filename[:-5])
    )):
        raise SourceError("source_url_blocked")
    target = urlsplit(f"{BUCKET}/{ecosystem}/{filename}")
    return _fetch_bytes(target, "text/csv" if filename.endswith(".csv") else "application/json")[0]


def index_page(raw, start, end, before):
    entries = set()
    try:
        for row in csv.reader(io.StringIO(raw.decode("utf-8-sig")), strict=True):
            if len(row) != 2 or not IDENTIFIER.fullmatch(row[1]):
                raise SourceError("source_invalid_schema")
            modified = _time(row[0])
            pair = (modified, row[1])
            if start <= modified <= end and (before is None or pair < before):
                entries.add(pair)
    except (UnicodeError, csv.Error):
        raise SourceError("source_invalid_schema") from None
    if not raw.strip():
        raise SourceError("source_incomplete_catalog", True)
    return sorted(entries, reverse=True)[:BATCH_SIZE + 1]


def range_descriptions(item):
    # Keep unions as separate intervals, and retain unfamiliar event shapes as raw evidence.
    events = _array(item.get("events"))
    if not events:
        return []
    if item.get("type") in {"ECOSYSTEM", "SEMVER"}:
        intervals = []
        start = None
        for event in events:
            event = _mapping(event)
            if len(event) != 1:
                break
            key, version = next(iter(event.items()))
            if not isinstance(version, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,63}", version):
                break
            if key == "introduced" and start is None:
                start = version
            elif key in {"fixed", "last_affected", "limit"} and start is not None:
                end = ("<= " if key == "last_affected" else "< ") + version
                intervals.append(end if start == "0" else f">= {start}, {end}")
                start = None
            else:
                break
        else:
            if start:
                intervals.append("OSV 全版本" if start == "0" else f">= {start}")
            return intervals
    # No repository URLs or free-form content from upstream.
    safe_events = [{key: value for key, value in _mapping(event).items()
                    if key in {"introduced", "fixed", "last_affected", "limit"}
                    and isinstance(value, str) and re.fullmatch(r"[\w.+:-]{1,128}", value)}
                   for event in events]
    return ["OSV " + json.dumps(safe_events, ensure_ascii=True, separators=(",", ":"))[:450]]


def advisory(raw, identifier):
    try:
        body = _mapping(json.loads(raw))
    except (ValueError, RecursionError):
        raise SourceError("source_invalid_json") from None
    if body.get("id") != identifier:
        raise SourceError("source_record_mismatch")
    updated = _time(body.get("modified"))
    published = _optional_time(body.get("published"))
    withdrawn = _optional_time(body.get("withdrawn"))
    aliases = _array(body.get("aliases", []))
    cves = sorted({value for value in [identifier, *aliases] if isinstance(value, str) and _CVE_ID.fullmatch(value)})
    title = _plain(body.get("summary"), 300)
    ranges = []
    for i, entry in enumerate(_array(body.get("affected", []))):
        entry = _mapping(entry)
        package = _mapping(entry.get("package"))
        ecosystem = ECOSYSTEMS.get(package.get("ecosystem"))
        coordinate = _coordinate(ecosystem, package.get("name")) if ecosystem else None
        if not coordinate:
            continue
        for j, interval in enumerate(_array(entry.get("ranges", []))):
            for value in range_descriptions(_mapping(interval)):
                ranges.append(RangeObservation(ecosystem, coordinate, value, f"/affected/{i}/ranges/{j}"))
        # OSV also allows explicit versions in addition to ranges.
        for j, version in enumerate(_array(entry.get("versions", []))):
            if isinstance(version, str) and re.fullmatch(r"[\w.+-]{1,64}", version):
                ranges.append(RangeObservation(ecosystem, coordinate, f"= {version}", f"/affected/{i}/versions/{j}"))
    statements = disclosure_references(_array(body.get("references", [])))
    disclosure = "reported" if statements else None
    fields = {**reference_metadata(statements, "/references"), "id": identifier, "cve_ids": cves, "title": title, "modified": _iso(updated),
              "published_at": _iso(published) if published else None,
              "withdrawn_at": _iso(withdrawn) if withdrawn else None, "ranges": [vars(r) for r in ranges]}
    return AdvisoryRecord(identifier, f"https://osv.dev/vulnerability/{identifier}", _iso(updated), updated,
                          **_snapshot(body, fields), cve_ids=tuple(cves), title=title, published_at=published,
                          withdrawn=withdrawn is not None, ranges=tuple(ranges), disclosure_status=disclosure,
                          disclosure_locator="/references" if disclosure else None, reference_reviewed=True,
                          reference_statements=statements)


def fetch_osv(cursor, *, heartbeat=None, transport=export_bytes):
    if not isinstance(cursor, dict):
        raise SourceError("source_invalid_cursor")
    ecosystems = tuple(ECOSYSTEMS)
    ecosystem = cursor.get("ecosystem", ecosystems[0])
    if ecosystem not in ecosystems:
        raise SourceError("source_invalid_cursor")
    end = _time(cursor["end"]) if "end" in cursor else datetime.now(UTC)
    if "start" in cursor:
        start = _time(cursor["start"])
    elif "watermark" in cursor:
        start = _time(cursor["watermark"]) - timedelta(days=1)
    else:
        start = end - timedelta(days=INITIAL_DAYS)
    if start > end:
        raise SourceError("source_invalid_cursor")
    before = None
    if "before" in cursor:
        marker = cursor["before"]
        if not isinstance(marker, list) or len(marker) != 2 or not isinstance(marker[1], str) or not IDENTIFIER.fullmatch(marker[1]):
            raise SourceError("source_invalid_cursor")
        before = (_time(marker[0]), marker[1])

    def read(filename):
        if heartbeat:
            heartbeat()
        return transport(ecosystem, filename)

    page = index_page(read("modified_id.csv"), start, end, before)
    records = tuple(advisory(read(identifier + ".json"), identifier) for _, identifier in page[:BATCH_SIZE])
    checkpoint = {"start": _iso(start), "end": _iso(end), "ecosystem": ecosystem}
    complete = False
    if len(page) > BATCH_SIZE:
        last_time, last_id = page[BATCH_SIZE - 1]
        checkpoint["before"] = [_iso(last_time), last_id]
    elif ecosystem == ecosystems[-1]:
        complete = True
        checkpoint = {"watermark": _iso(end)}
    else:
        checkpoint["ecosystem"] = ecosystems[ecosystems.index(ecosystem) + 1]
    return SourceBatch(records, checkpoint, complete, {
        "mode": "modified_index", "ecosystems": list(ecosystems), "initial_scope_days": INITIAL_DAYS,
        "lookback_hours": 24, "updated_from": _iso(start), "updated_through": _iso(end), "coverage_complete": complete,
    })
