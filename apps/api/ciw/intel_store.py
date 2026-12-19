"""Transactional persistence and provenance for defensive advisory intelligence."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
import gzip
import hashlib
import json
import re
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert

from ciw.disclosure_review import review_snapshot
from ciw.intel_schema import (
    affected_ranges, artifact_revisions, component_aliases, components, data_sources,
    intelligence_claims, public_artifacts, source_records, source_snapshots,
    vulnerabilities, vulnerability_artifacts, vulnerability_revisions,
)

if TYPE_CHECKING:
    from ciw.intel_sources import SourceBatch as AdvisoryBatch

PARSER_VERSION = "1"
CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,23}")
SAFE_ID = re.compile(r"[A-Za-z0-9_-]+(?::[A-Za-z0-9_-]+)*")
COORDINATE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}")
VERSION = r"[0-9][0-9A-Za-z_.+-]{0,63}"
INGEST_LOCK = 2_045_090_022
PREFERENCE = {"cve_program": 0, "github_advisory": 1, "nvd": 2, "cisa_kev": 3}
RANGE_PREFERENCE = {"github_advisory": 0, "cve_program": 1, "cisa_kev": 2}


@dataclass(frozen=True)
class Claim:
    cve_id: str
    field: str
    value: Any
    evidence_locator: str
    action: str = "assert"


@dataclass(frozen=True)
class SourceRecord:
    external_key: str
    canonical_url: str
    body: bytes = field(repr=False)
    claims: tuple[Claim, ...]
    upstream_updated_at: datetime | None = None
    upstream_version_key: str | None = None
    upstream_sha256: str | None = None
    reference_reviewed: bool = False


@dataclass(frozen=True)
class SourceBatch:
    records: tuple[SourceRecord, ...]
    cursor: dict | None = None
    complete: bool = False
    coverage: dict | None = None


class IngestConflict(ValueError):
    """A synchronization result can no longer advance this source."""


def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True).encode()).hexdigest()


def normalize_component(ecosystem, package):
    """Return the canonical coordinate and PURL for a supported package."""
    ecosystem = ecosystem.strip().lower()
    separator = {"maven": ":", "composer": "/"}.get(ecosystem)
    if separator is None:
        return None
    coordinate = package.strip().partition(separator)
    namespace, name = coordinate[0], coordinate[2]
    if not coordinate[1] or not COORDINATE.fullmatch(namespace) or not COORDINATE.fullmatch(name):
        return None
    if ecosystem == "composer":
        namespace, name = namespace.lower(), name.lower()
    return ecosystem, namespace, name, f"pkg:{ecosystem}/{namespace}/{name}"


def normalize_range(scheme, raw_range):
    value = raw_range.strip()
    if scheme == "maven":
        exact = re.fullmatch(rf"\[({VERSION})\]", value)
        interval = re.fullmatch(rf"([\[(])\s*({VERSION})?\s*,\s*({VERSION})?\s*([\])])", value)
        if exact:
            return {"constraints": [{"operator": "=", "version": exact[1]}]}
        if interval and (interval[2] or interval[3]) and not (
            (interval[2] is None and interval[1] == "[") or (interval[3] is None and interval[4] == "]")
        ):
            limits = ((">=" if interval[1] == "[" else ">", interval[2]),
                      ("<=" if interval[4] == "]" else "<", interval[3]))
            return {"constraints": [{"operator": op, "version": version} for op, version in limits if version]}
    if scheme == "composer" and re.fullmatch(VERSION, value):
        return {"constraints": [{"operator": "=", "version": value}]}
    pattern = rf"(>=|<=|>|<|==|=)\s*({VERSION})"
    constraints = []
    for term in re.split(r"\s*,\s*|\s+(?=[<>=])", value):
        match = re.fullmatch(pattern, term)
        if not match:
            return None
        constraints.append({"operator": "=" if match[1] == "==" else match[1], "version": match[2]})
    return {"constraints": sorted(constraints, key=lambda item: (item["operator"], item["version"]))}


def upsert_row(connection, table, identity, initial=None, on_update=None):
    statement = insert(table).values(id=uuid4(), **identity, **(initial or {}))
    if on_update:
        statement = statement.on_conflict_do_update(index_elements=list(identity), set_=on_update)
    else:
        statement = statement.on_conflict_do_nothing(index_elements=list(identity))
    row = connection.execute(statement.returning(table)).mappings().one_or_none()
    if row is not None:
        return row
    return connection.execute(select(table).filter_by(**identity)).mappings().one()


def save_record(connection, source_id, record, now):
    source = upsert_row(
        connection, source_records, {"source_id": source_id, "external_key": record.external_key},
        {"canonical_url": record.canonical_url, "first_seen_at": now, "last_seen_at": now},
        {"last_seen_at": func.greatest(source_records.c.last_seen_at, now), "updated_at": now},
    )
    previous = connection.execute(select(source_snapshots).where(
        source_snapshots.c.id == source["current_snapshot_id"]
    )).mappings().one_or_none()
    sha = hashlib.sha256(record.body).hexdigest()
    upstream = record.upstream_updated_at
    version = record.upstream_version_key or (upstream.isoformat() if upstream else None)
    if version and record.upstream_sha256 and version != record.upstream_sha256:
        version = f"{version}:{record.upstream_sha256}"
    if not version:
        previous_key = previous["upstream_version_key"] if previous else ""
        if previous and previous["sha256"] == sha:
            version = previous_key
        else:
            observed = int(previous_key.split(":", 1)[1]) if previous_key.startswith("observed:") else 0
            version = f"observed:{observed + 1}"
    new_snapshot = False
    if previous and previous["upstream_version_key"] == version and previous["sha256"] == sha:
        snapshot = previous
    else:
        # upsert_row above already holds this record's row lock for the transaction.
        identity = {"record_id": source["id"], "upstream_version_key": version, "sha256": sha}
        snapshot = connection.execute(select(source_snapshots).filter_by(**identity)).mappings().one_or_none()
        if snapshot is None:
            snapshot = connection.execute(source_snapshots.insert().values(
                id=uuid4(), **identity, media_type="application/json", byte_size=len(record.body),
                compressed_body=gzip.compress(record.body, mtime=0), upstream_updated_at=upstream,
                fetched_at=now, response_meta={
                    "canonical_url": record.canonical_url, "upstream_sha256": record.upstream_sha256,
                    **({"reference_reviewed": True} if record.reference_reviewed else {}),
                },
            ).returning(source_snapshots)).mappings().one()
            new_snapshot = True
    previous_time = previous["upstream_updated_at"] if previous else None
    if snapshot["id"] == source["current_snapshot_id"] and source["active"]:
        return snapshot["id"], source["current_snapshot_id"], False, False
    stale = (previous_time is not None and (upstream is None or upstream < previous_time))
    if (previous and upstream is not None and upstream == previous_time
            and snapshot["id"] != previous["id"]
            and (not new_snapshot or snapshot["fetched_at"] < previous["fetched_at"])):
        # Two revisions in one batch can share both source and observation timestamps.
        # Replaying a known superseded snapshot must not replace the current one.
        stale = True
    if not stale:
        connection.execute(update(source_records).where(source_records.c.id == source["id"]).values(
            canonical_url=record.canonical_url, active=True, current_snapshot_id=snapshot["id"], updated_at=now,
        ))
    return snapshot["id"], source["current_snapshot_id"], stale, True


def save_claim(connection, record, snapshot_id, claim, target, *, field_name=None, value=None):
    field_name = field_name or claim.field
    claim_value = claim.value if value is None else value
    claim_key = digest([claim.cve_id.upper(), field_name, claim_value, claim.evidence_locator, claim.action])
    return upsert_row(
        connection, intelligence_claims,
        {"snapshot_id": snapshot_id, "parser_version": PARSER_VERSION, "claim_key": claim_key},
        {"field": field_name, "value": claim_value, "evidence_locator": claim.evidence_locator,
         "action": claim.action, "upstream_effective_at": record.upstream_updated_at, **target},
    )


def range_target(connection, vulnerability_id, snapshot_id, value):
    normalized = normalize_component(value["ecosystem"], value["package"])
    if normalized is None:
        return None
    ecosystem, namespace, name, purl = normalized
    component = upsert_row(
        connection, components, {"ecosystem": ecosystem, "namespace": namespace, "name": name}, {"purl": purl},
    )
    canonical_package = (":" if ecosystem == "maven" else "/").join((namespace, name))
    upsert_row(
        connection, component_aliases,
        {"component_id": component["id"], "alias_kind": "package", "normalized_value": canonical_package},
        {"ecosystem": ecosystem, "status": "approved", "evidence_snapshot_id": snapshot_id},
    )
    raw_range = value["raw_range"].strip()
    normalized_range = normalize_range(ecosystem, raw_range)
    range_key = digest(["1", ecosystem, normalized_range if normalized_range else raw_range])
    row = upsert_row(
        connection, affected_ranges,
        {"vulnerability_id": vulnerability_id, "component_id": component["id"], "range_key": range_key},
        {"raw_range": raw_range, "normalized_range": normalized_range, "scheme": ecosystem,
         "parse_status": "parsed" if normalized_range else "unresolved", "status": "retracted"},
    )
    return row["id"]


def save_disclosure(connection, record, snapshot_id, claim, vulnerability_id, now):
    source_value = claim.value
    identity_key = source_value["identity_key"]
    if not SAFE_ID.fullmatch(identity_key) or len(identity_key) > 256:
        raise ValueError("invalid disclosure identity")
    kind = source_value["kind"]
    status = source_value["status"]
    if kind not in {"poc", "exp", "unknown"} or status not in {"reported", "public", "withdrawn", "unknown"}:
        raise ValueError("invalid disclosure status")
    value = {"identity_key": identity_key, "kind": kind, "status": status}
    if source_value.get("reference_platforms"):
        value["reference_platforms"] = sorted(set(source_value["reference_platforms"]) & {"github", "exploit_db"})
    artifact = upsert_row(
        connection, public_artifacts, {"identity_key": identity_key},
        {"kind": kind, "first_seen_at": now, "last_seen_at": now},
        {"last_seen_at": func.greatest(public_artifacts.c.last_seen_at, now)},
    )
    link = upsert_row(
        connection, vulnerability_artifacts, {"vulnerability_id": vulnerability_id, "artifact_id": artifact["id"]},
        {"status": "retracted"},
    )
    save_claim(connection, record, snapshot_id, claim, {"artifact_id": artifact["id"]}, value=value)
    save_claim(connection, record, snapshot_id, claim, {"vulnerability_artifact_id": link["id"]},
               field_name="public_disclosure_link", value=value)
    return artifact["id"]


def impacted_vulnerabilities(connection, snapshot_ids):
    if not snapshot_ids:
        return set()
    claim = intelligence_claims.c
    return set(connection.execute(select(func.coalesce(
        claim.vulnerability_id, affected_ranges.c.vulnerability_id, vulnerability_artifacts.c.vulnerability_id,
    )).outerjoin(affected_ranges, affected_ranges.c.id == claim.affected_range_id)
        .outerjoin(vulnerability_artifacts, vulnerability_artifacts.c.id == claim.vulnerability_artifact_id)
        .where(claim.snapshot_id.in_(snapshot_ids), claim.artifact_id.is_(None))
    ).scalars())


def impacted_artifacts(connection, snapshot_ids):
    if not snapshot_ids:
        return set()
    return set(connection.execute(select(intelligence_claims.c.artifact_id).where(
        intelligence_claims.c.snapshot_id.in_(snapshot_ids), intelligence_claims.c.artifact_id.is_not(None)
    )).scalars())


def current_claims(connection, *predicates):
    claim = intelligence_claims.c
    return connection.execute(
        select(intelligence_claims, data_sources.c.key.label("source_key"), source_snapshots.c.fetched_at,
               source_records.c.external_key)
        .join(source_snapshots, source_snapshots.c.id == claim.snapshot_id)
        .join(source_records, source_records.c.current_snapshot_id == source_snapshots.c.id)
        .join(data_sources, data_sources.c.id == source_records.c.source_id)
        .where(source_records.c.active, claim.parser_version == PARSER_VERSION, *predicates)
    ).mappings().all()


def rank(claim, preferences=PREFERENCE):
    timestamp = claim["upstream_effective_at"] or claim["fetched_at"]
    return preferences.get(claim["source_key"], 99), -timestamp.timestamp(), claim["external_key"], claim["claim_key"]


def save_revision(connection, table, owner_column, owner_id, prior_id, data, content_hash, now):
    prior = connection.execute(select(table.c.revision_no, table.c.content_hash).where(
        table.c.id == prior_id
    )).one_or_none()
    if prior is not None and prior.content_hash == content_hash:
        return None
    revision_id = uuid4()
    connection.execute(table.insert().values(
        id=revision_id, **{owner_column: owner_id}, revision_no=prior.revision_no + 1 if prior else 1,
        content_hash=content_hash, effective_at=now, **data,
    ))
    return revision_id


def update_artifact(connection, artifact_id, now):
    artifact = connection.execute(select(public_artifacts).where(
        public_artifacts.c.id == artifact_id
    ).with_for_update()).mappings().one()
    active = current_claims(connection, intelligence_claims.c.artifact_id == artifact_id)
    positive = sorted((claim for claim in active if claim["action"] != "retract"), key=rank)
    claim = positive[0] if positive else None
    projection = {"claim_id": str(claim["id"]) if claim else None}
    status = claim["value"]["status"] if claim else "unknown"
    data = {"disclosure_status": status, "visibility": "unknown", "projection": projection}
    revision_id = save_revision(
        connection, artifact_revisions, "artifact_id", artifact_id, artifact["current_revision_id"],
        data, digest(data), now,
    )
    if revision_id:
        connection.execute(update(public_artifacts).where(public_artifacts.c.id == artifact_id).values(
            current_revision_id=revision_id, updated_at=now,
        ))


def project_links(connection, vulnerability_id, now):
    links = connection.execute(select(vulnerability_artifacts, public_artifacts.c.current_revision_id).join(
        public_artifacts, public_artifacts.c.id == vulnerability_artifacts.c.artifact_id
    ).where(vulnerability_artifacts.c.vulnerability_id == vulnerability_id)).mappings().all()
    if not links:
        return []
    claim_ids = [link["id"] for link in links]
    claims = current_claims(connection, intelligence_claims.c.vulnerability_artifact_id.in_(claim_ids))
    by_link = defaultdict(list)
    for claim in claims:
        by_link[claim["vulnerability_artifact_id"]].append(claim)

    result = []
    for link in sorted(links, key=lambda item: str(item["id"])):
        active = sorted(by_link[link["id"]], key=rank)
        positive = [claim for claim in active if claim["action"] != "retract"]
        negative = [claim for claim in active if claim["action"] == "retract"]
        selected = (positive or negative or [None])[0]
        status = "disputed" if positive and negative else ("asserted" if positive else "retracted")
        selected_id = selected["id"] if selected else None
        if link["status"] != status or link["current_claim_id"] != selected_id:
            connection.execute(update(vulnerability_artifacts).where(
                vulnerability_artifacts.c.id == link["id"]
            ).values(status=status, current_claim_id=selected_id, updated_at=now))
        result.append({
            "id": str(link["id"]), "artifact_id": str(link["artifact_id"]), "status": status,
            "claim_id": str(selected_id) if selected_id else None,
            "artifact_revision_id": str(link["current_revision_id"]) if link["current_revision_id"] else None,
        })
    return result


def project_ranges(connection, vulnerability_id, now):
    rows = connection.execute(select(affected_ranges).where(
        affected_ranges.c.vulnerability_id == vulnerability_id
    )).mappings().all()
    if not rows:
        return []
    range_ids = [row["id"] for row in rows]
    claims = current_claims(connection, intelligence_claims.c.affected_range_id.in_(range_ids))
    by_range = defaultdict(list)
    for claim in claims:
        by_range[claim["affected_range_id"]].append(claim)
    component_sources = defaultdict(lambda: defaultdict(set))
    for row in rows:
        for claim in by_range[row["id"]]:
            if claim["action"] != "retract":
                key = (claim["source_key"], claim["external_key"])
                component_sources[row["component_id"]][key].add((row["range_key"], claim["value"].get("fixed_version")))

    result = []
    for row in sorted(rows, key=lambda item: (str(item["component_id"]), item["range_key"])):
        claims = sorted(by_range[row["id"]], key=lambda claim: rank(claim, RANGE_PREFERENCE))
        positive = [claim for claim in claims if claim["action"] != "retract"]
        negative = [claim for claim in claims if claim["action"] == "retract"]
        selected = (positive or negative or [None])[0]
        candidate_sets = component_sources[row["component_id"]].values()
        dispute = negative or len({frozenset(candidate) for candidate in candidate_sets}) > 1
        status = "retracted"
        if positive:
            status = "disputed" if dispute else "asserted"
        selected_id = selected["id"] if selected else None
        if row["status"] != status or row["current_claim_id"] != selected_id:
            connection.execute(update(affected_ranges).where(affected_ranges.c.id == row["id"]).values(
                status=status, current_claim_id=selected_id, updated_at=now,
            ))
        if selected:
            result.append({
                "id": str(row["id"]), "component_id": str(row["component_id"]), "status": status,
                "claim_id": str(selected_id) if selected_id else None,
                "parse_status": row["parse_status"],
            })
    return result


def parse_utc(value):
    if isinstance(value, datetime):
        return value.astimezone(UTC) if value.tzinfo else None
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
            return parsed.astimezone(UTC) if parsed.tzinfo else None
        except ValueError:
            return None
    return None


def project_vulnerability(connection, vulnerability_id, kev_snapshot_id, now):
    vuln = connection.execute(select(vulnerabilities).where(
        vulnerabilities.c.id == vulnerability_id
    ).with_for_update()).mappings().one()
    current = current_claims(connection, intelligence_claims.c.vulnerability_id == vulnerability_id)
    grouped = defaultdict(list)
    for claim in current:
        if claim["action"] == "retract":
            continue
        if claim["field"] == "kev_status" and claim["source_key"] != "cisa_kev":
            continue
        if claim["field"] == "lifecycle_status" and claim["source_key"] not in {"cve_program", "nvd"}:
            continue
        if claim["field"] == "cvss":
            value = claim["value"]
            if not isinstance(value, dict) or value.get("version") not in {"2.0", "3.0", "3.1", "4.0"} or (
                type(value.get("score")) not in (int, float) or not 0 <= value["score"] <= 10
            ):
                continue
        grouped[claim["field"]].append(claim)

    provenance = {}
    conflicts = {}
    chosen = {}
    cvss_order = {"4.0": 0, "3.1": 1, "3.0": 2, "2.0": 3}
    for field_name, claims in grouped.items():
        if field_name == "cvss":
            claims.sort(key=lambda item: (
                cvss_order[item["value"]["version"]], PREFERENCE.get(item["source_key"], 99),
                item["value"].get("type") != "Primary", rank(item),
            ))
        else:
            claims.sort(key=rank)
        leader = claims[0]
        chosen[field_name] = leader["value"]
        provenance[field_name] = str(leader["id"])
        alternatives = [
            str(claim["id"]) for claim in claims[1:] if claim["value"] != leader["value"]
            and (field_name != "cvss" or (
                claim["value"]["version"] == leader["value"]["version"] and
                any(claim["value"].get(key) != leader["value"].get(key) for key in ("score", "vector"))
            ))
        ]
        if alternatives:
            conflicts[field_name] = alternatives

    cvss = chosen.get("cvss", {})
    score = cvss.get("score")
    severity = None
    if score is not None:
        if score >= 9 and cvss["version"] != "2.0":
            severity = "critical"
        elif score >= 7:
            severity = "high"
        elif score >= 4:
            severity = "medium"
        elif score > 0:
            severity = "low"
        else:
            severity = "none"
    projection = {
        "fields": provenance, "conflicts": conflicts,
        "affected_ranges": project_ranges(connection, vulnerability_id, now),
        "public_artifacts": project_links(connection, vulnerability_id, now),
    }
    if "epss" in chosen:
        projection["epss"] = chosen["epss"]
    kev_status = chosen.get("kev_status", "absent" if kev_snapshot_id else "unknown")
    data = {
        "title": chosen.get("title"), "description": chosen.get("description"), "severity": severity,
        "cvss_score": score, "cvss_version": cvss.get("version"), "cvss_vector": cvss.get("vector"),
        "lifecycle_status": chosen.get("lifecycle_status", "unknown"), "kev_status": kev_status,
        "published_at": parse_utc(chosen.get("published_at")), "projection": projection,
    }
    content_hash = digest({**data, "published_at": data["published_at"].isoformat() if data["published_at"] else None})
    if kev_status == "absent":
        projection["coverage"] = {"kev_snapshot_id": str(kev_snapshot_id)}
    revision_id = save_revision(
        connection, vulnerability_revisions, "vulnerability_id", vulnerability_id,
        vuln["current_revision_id"], data, content_hash, now,
    )
    if revision_id:
        connection.execute(update(vulnerabilities).where(vulnerabilities.c.id == vulnerability_id).values(
            current_revision_id=revision_id, updated_at=now,
        ))
        return True
    return False


def catalog_snapshot(connection):
    return connection.execute(
        select(source_records.c.current_snapshot_id).join(data_sources).where(
            data_sources.c.key == "cisa_kev", source_records.c.external_key == "__catalog__", source_records.c.active,
        )
    ).scalar_one_or_none()


def convert_advisory_batch(source_key, batch):
    records = []
    is_cve = source_key == "cve_program"
    is_kev = source_key == "cisa_kev"
    for item in batch.records:
        claims = []
        for cve_id in item.cve_ids:
            if item.withdrawn:
                if source_key == "nvd":
                    claims.append(Claim(cve_id, "lifecycle_status", "rejected", "/vulnStatus"))
                else:
                    claims.append(Claim(cve_id, "record_status", "withdrawn", "/withdrawn_at"))
                continue
            values = (
                ("title", item.title, "/vulnerabilityName" if is_kev else "/title"),
                ("description", item.description, "/shortDescription" if is_kev else "/description"),
                ("lifecycle_status", item.lifecycle_status, "/meta/state"),
                ("published_at", item.published_at.isoformat() if item.published_at else None,
                 "/meta/datePublished" if is_cve else "/published_at"),
                ("kev_status", item.kev_status, "/cveID"),
                ("epss", vars(item.epss) if item.epss else None, "/epss"),
            )
            claims.extend(Claim(cve_id, name, value, locator) for name, value, locator in values if value is not None)
            claims.extend(Claim(
                cve_id, "cvss", {key: value for key, value in vars(cvss).items() if key != "locator"},
                f"/cvss/{index}",
            ) for index, cvss in enumerate(item.cvss))
            claims.extend(Claim(
                cve_id, "affected_range", {
                    "ecosystem": item_range.ecosystem, "package": item_range.package,
                    "raw_range": item_range.raw_range,
                }, f"/ranges/{index}",
            ) for index, item_range in enumerate(item.ranges))
            if is_cve and item.cisa_poc_locator:
                claims.append(Claim(cve_id, "public_disclosure", {
                    "identity_key": f"cve_program:{cve_id}:cisa_ssvc:poc", "kind": "poc", "status": "public",
                }, item.cisa_poc_locator))
            if item.disclosure_status:
                identity = item.external_key if SAFE_ID.fullmatch(item.external_key) else digest(item.external_key)
                for kind, platforms in item.reference_statements or (("unknown", ()),):
                    key = f"{source_key}:{identity}:disclosure"
                    claims.append(Claim(cve_id, "public_disclosure", {
                        "identity_key": key if kind == "unknown" else f"{key}:{kind}",
                        "kind": kind, "status": item.disclosure_status,
                        **({"reference_platforms": list(platforms)} if platforms else {}),
                    }, item.disclosure_locator or "/disclosure_status"))
        records.append(SourceRecord(
            item.external_key, item.canonical_url, item.raw_body, tuple(claims),
            None if is_kev else item.upstream_updated_at, item.upstream_version_key, item.upstream_sha256, item.reference_reviewed,
        ))
    if source_key == "cisa_kev" and batch.complete:
        coverage = {**batch.coverage, "members": sorted(item.external_key for item in batch.records)}
        catalog = SourceRecord(
            "__catalog__", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            json.dumps(coverage, sort_keys=True).encode(), (), parse_utc(coverage["date_released"]),
            coverage["catalog_version"], coverage.get("upstream_sha256"),
        )
        records.append(catalog)
    return SourceBatch(tuple(records), batch.cursor, batch.complete, batch.coverage)


def ingest_batch(connection, source_key, batch: SourceBatch | AdvisoryBatch, *, expected_cursor_version=None, now=None,
                 advance_cursor=True):
    """Write an adapter batch and recompute affected projections within the caller's transaction."""
    from_adapter = not isinstance(batch, SourceBatch)
    if from_adapter:
        batch = convert_advisory_batch(source_key, batch)
    record_count = len(batch.records) - int(from_adapter and source_key == "cisa_kev" and batch.complete)
    now = now or datetime.now(UTC)
    # Multiple sources can change the same CVEs, components and KEV coverage.
    # Serialize ingestion commits while keeping upstream HTTP outside this transaction.
    connection.execute(select(func.pg_advisory_xact_lock(INGEST_LOCK)))
    source = connection.execute(select(data_sources).where(data_sources.c.key == source_key).with_for_update()).mappings().one_or_none()
    if source is None or not source["enabled"]:
        raise IngestConflict("source unavailable")
    if expected_cursor_version is not None and expected_cursor_version != source["cursor_version"]:
        raise IngestConflict("source cursor advanced")
    previous_catalog = catalog_snapshot(connection)
    old_snapshots = set()
    changed = set()
    artifacts = set()
    records = batch.records
    if source_key == "cisa_kev":
        records_by_key = {record.external_key: record for record in records}
        if not batch.complete or "__catalog__" not in records_by_key or len(records_by_key) != len(records):
            raise ValueError("KEV requires a full catalogue with unique entries")
        snapshot_id, previous_id, stale, _ = save_record(connection, source["id"], records_by_key.pop("__catalog__"), now)
        if stale:
            # Retain the late catalogue response without advancing coverage or the source cursor.
            return {"records": 0, "vulnerabilities": 0, "revisions": 0, "stale": 1}
        if snapshot_id != previous_id:
            removed = connection.execute(update(source_records).where(
                source_records.c.source_id == source["id"], source_records.c.active,
                source_records.c.external_key != "__catalog__",
                source_records.c.external_key.not_in(records_by_key),
            ).values(active=False, updated_at=now).returning(source_records.c.current_snapshot_id)).scalars()
            old_snapshots.update(snapshot_id for snapshot_id in removed if snapshot_id)
        records = records_by_key.values()
    vulnerability_ids = {}
    observed = set()
    for record in records:
        snapshot_id, previous_id, stale, changed_snapshot = save_record(connection, source["id"], record, now)
        if not changed_snapshot:
            review_snapshot(connection, snapshot_id, source_key)
            observed.update(claim.cve_id.upper() for claim in record.claims)
            continue
        if not stale and previous_id and previous_id != snapshot_id:
            old_snapshots.add(previous_id)
        withdrawn = any(claim.field == "record_status" and claim.value == "withdrawn" for claim in record.claims)
        for claim in record.claims:
            cve_id = claim.cve_id.upper()
            if not CVE_ID.fullmatch(cve_id):
                raise ValueError("invalid CVE identifier")
            if cve_id not in vulnerability_ids:
                vuln = upsert_row(
                    connection, vulnerabilities, {"cve_id": cve_id},
                    {"first_seen_at": now, "last_seen_at": now},
                    {"last_seen_at": func.greatest(vulnerabilities.c.last_seen_at, now)},
                )
                vulnerability_ids[cve_id] = vuln["id"]
            vulnerability_id = vulnerability_ids[cve_id]
            changed.add(vulnerability_id)
            if withdrawn and claim.field != "record_status":
                continue
            if claim.field == "affected_range":
                range_id = range_target(connection, vulnerability_id, snapshot_id, claim.value)
                if range_id:
                    save_claim(connection, record, snapshot_id, claim, {"affected_range_id": range_id})
                else:
                    save_claim(connection, record, snapshot_id, claim, {"vulnerability_id": vulnerability_id},
                               field_name="unresolved_component")
            elif claim.field == "public_disclosure":
                artifacts.add(save_disclosure(connection, record, snapshot_id, claim, vulnerability_id, now))
            else:
                save_claim(connection, record, snapshot_id, claim, {"vulnerability_id": vulnerability_id})
        review_snapshot(connection, snapshot_id, source_key)
    if observed:
        connection.execute(update(vulnerabilities).where(vulnerabilities.c.cve_id.in_(observed)).values(
            last_seen_at=func.greatest(vulnerabilities.c.last_seen_at, now),
        ))
    changed.update(impacted_vulnerabilities(connection, old_snapshots))
    artifacts.update(impacted_artifacts(connection, old_snapshots))
    for artifact_id in sorted(artifacts):
        update_artifact(connection, artifact_id, now)
    if artifacts:
        changed.update(connection.execute(select(vulnerability_artifacts.c.vulnerability_id).where(
            vulnerability_artifacts.c.artifact_id.in_(artifacts)
        )).scalars())
    coverage = catalog_snapshot(connection)
    if coverage and not previous_catalog:
        changed.update(connection.execute(select(vulnerabilities.c.id)).scalars())
    revisions = sum(project_vulnerability(connection, vulnerability_id, coverage, now) for vulnerability_id in sorted(changed))
    if advance_cursor:
        connection.execute(update(data_sources).where(data_sources.c.id == source["id"]).values(
            cursor=batch.cursor if batch.cursor is not None else source["cursor"],
            coverage=batch.coverage if batch.coverage is not None else source["coverage"],
            cursor_version=source["cursor_version"] + 1,
            last_success_at=now if batch.complete else source["last_success_at"], updated_at=now,
        ))
    return {"records": record_count, "vulnerabilities": len(changed), "revisions": revisions}
