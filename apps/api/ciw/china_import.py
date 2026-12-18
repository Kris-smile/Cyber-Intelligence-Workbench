"""Import a bounded, locally reviewed collection of Chinese bulletin metadata."""

import argparse
from datetime import UTC, date, datetime, time
import json
from pathlib import Path
import re
from typing import Literal
from urllib.parse import urlsplit
from uuid import uuid4

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import update
from sqlalchemy.dialects.postgresql import insert

from ciw.china_schema import china_advisory_snapshots
from ciw.config import engine
from ciw.disclosure_excerpts import MAX_EXCERPT, eligible_statement
from ciw.disclosure_review import review_snapshot
from ciw.intel_schema import data_sources
from ciw.intel_store import SourceRecord, save_record, upsert_row
from ciw.schema import audit_events

ChinaSource = Literal["cnvd", "cnnvd"]
NATIVE_IDS = {
    "cnvd": re.compile(r"CNVD-[0-9]{4}-[0-9]{4,8}"),
    "cnnvd": re.compile(r"CNNVD-[0-9]{4}(?:0[1-9]|1[0-2])-[0-9]{1,8}"),
}
ORIGINS = {"cnvd": "https://www.cnvd.org.cn", "cnnvd": "https://www.cnnvd.org.cn"}
CURATED = Path(__file__).with_name("china_curated.json")
MAX_BYTES = 1_048_576


def official_article(source, url, native_id):
    """Allow official article routes only. The importer never fetches submitted links."""
    if not url.isascii() or any(ord(char) <= 32 or ord(char) == 127 or char == chr(92) for char in url):
        return False
    parsed = urlsplit(url)
    if parsed.scheme != "https" or "%" in parsed.path or ".." in parsed.path:
        return False
    if source == "cnvd" and parsed.netloc == "www.cert.org.cn":
        return bool(re.fullmatch(r"/portal/yjtb/ldtb/[0-9]{4}/[0-9]{1,2}/[a-zA-Z0-9]+\.htm", parsed.path)
                    and not parsed.fragment and not parsed.query)
    if source == "cnvd" and parsed.netloc == "www.cnvd.org.cn":
        return parsed.path == f"/flaw/show/{native_id}" and not parsed.fragment and not parsed.query
    if source == "cnnvd" and parsed.netloc == "www.cnnvd.org.cn":
        return bool(parsed.path == "/frontend/detail" and not parsed.fragment and re.fullmatch(
            r"[A-Za-z0-9_-]+=[A-Za-z0-9_-]+(?:&[A-Za-z0-9_-]+=[A-Za-z0-9_-]+)*",
            parsed.query,
        ))
    return False


class Disclosure(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["poc", "exp", "unknown"]
    status: Literal["reported", "public", "withdrawn"]
    reference_platforms: list[Literal["github", "exploit_db"]] = Field(
        default_factory=list, max_length=2, exclude_if=lambda value: not value,
    )

    @field_validator("reference_platforms")
    @classmethod
    def normalize_platforms(cls, value):
        return sorted(set(value))

    evidence_location: Literal["bulletin_summary", "bulletin_body"] | None = Field(
        default=None, exclude_if=lambda value: value is None,
    )


class DisclosureExcerpt(BaseModel):
    model_config = ConfigDict(extra="forbid")

    value: str = Field(min_length=1, max_length=MAX_EXCERPT)
    locator: Literal["bulletin_summary", "bulletin_body"]

    @field_validator("value")
    @classmethod
    def check_status_language(cls, value):
        if not eligible_statement(value):
            raise ValueError("expected a short natural-language disclosure or remediation statement")
        return value


class ChinaAdvisory(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    source_key: ChinaSource
    native_id: str = Field(max_length=32)
    title: str = Field(min_length=1, max_length=300)
    canonical_url: str = Field(max_length=512)
    published_at: date | None = None
    source_updated_at: AwareDatetime | None = None
    cve_id: str | None = Field(default=None, pattern=r"^CVE-[0-9]{4}-[0-9]{4,23}$")
    disclosures: list[Disclosure] = Field(default_factory=list, max_length=3)
    disclosure_excerpt: DisclosureExcerpt | None = Field(default=None, exclude_if=lambda value: value is None)

    @model_validator(mode="after")
    def validate_source(self):
        if not NATIVE_IDS[self.source_key].fullmatch(self.native_id):
            raise ValueError("identifier does not match its source catalogue")
        if not official_article(self.source_key, self.canonical_url, self.native_id):
            raise ValueError("expected an official bulletin URL for this source")
        if len({item.kind for item in self.disclosures}) != len(self.disclosures):
            raise ValueError("conflicting disclosure states for the same kind")
        return self


def load_advisories(path):
    with path.open("rb") as handle:
        body = handle.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError("input exceeds 1 MiB")
    items = json.loads(body)
    if not isinstance(items, list) or not 1 <= len(items) <= 500:
        raise ValueError("expected an array of 1 to 500 advisory observations")
    return [ChinaAdvisory.model_validate(item) for item in items]


def import_advisories(connection, items):
    added = 0
    sources = {}
    now = datetime.now(UTC)
    # Writers acquire shared source rows in a stable order across batches.
    for key in sorted({item.source_key for item in items}):
        source = upsert_row(connection, data_sources, {"key": key}, {
            "kind": "manual_advisory", "base_url": ORIGINS[key], "cadence_seconds": 86400,
            "enabled": False, "coverage": {"mode": "manual", "coverage_complete": False},
        })
        sources[key] = source["id"]
        connection.execute(update(data_sources).where(data_sources.c.id == source["id"]).values(
            updated_at=now, last_success_at=now,
        ))
    for item in items:
        upstream = item.source_updated_at
        if upstream is None and item.published_at:
            upstream = datetime.combine(item.published_at, time.min, tzinfo=UTC)
        fields = item.model_dump(mode="json")
        fields["disclosures"].sort(key=lambda observation: observation["kind"])
        body = json.dumps(fields, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
        record = SourceRecord(item.native_id, item.canonical_url, body, (), upstream)
        snapshot_id, _, stale, _ = save_record(connection, sources[item.source_key], record, now)
        created = connection.scalar(insert(china_advisory_snapshots).values(
            snapshot_id=snapshot_id, title=item.title, published_at=item.published_at,
            cve_id=item.cve_id, disclosures=fields["disclosures"],
        ).on_conflict_do_nothing().returning(china_advisory_snapshots.c.snapshot_id))
        review_snapshot(connection, snapshot_id, item.source_key)
        if created:
            added += 1
            connection.execute(audit_events.insert().values(
                id=uuid4(), actor_service="china_import", action="advisory.imported",
                object_type="source_snapshot", object_id=snapshot_id,
                safe_details={"source_key": item.source_key, "native_id": item.native_id, "stale": stale},
            ))
    return {"records": len(items), "new_snapshots": added}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--curated", action="store_true", help="import the bundled verified bulletin observations")
    group.add_argument("path", nargs="?", type=Path, help="local JSON array of authorized metadata")
    args = parser.parse_args()
    try:
        items = load_advisories(CURATED if args.curated else args.path)
    except (OSError, ValueError):
        parser.exit(2, "Invalid source file. Check the schema, source URLs and size limits in docs/CHINA_SOURCES.md.\n")
    with engine().begin() as connection:
        result = import_advisories(connection, items)
    print(json.dumps(result))


if __name__ == "__main__":
    main()
