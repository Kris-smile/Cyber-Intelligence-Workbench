"""Bounded adapters for official advisory metadata."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from email.utils import parsedate_to_datetime
import hashlib
import http.client
import ipaddress
import json
import re
import socket
import time
from urllib.parse import parse_qs, urlencode, urlsplit


@dataclass(frozen=True)
class SourceSpec:
    key: str
    kind: str
    base_url: str
    cadence_seconds: int


@dataclass(frozen=True)
class CvssObservation:
    score: float
    version: str
    vector: str
    locator: str


@dataclass(frozen=True)
class NvdCvssObservation(CvssObservation):
    source: str | None
    type: str | None


@dataclass(frozen=True)
class RangeObservation:
    ecosystem: str
    package: str
    raw_range: str
    locator: str


@dataclass(frozen=True)
class EpssObservation:
    probability: float
    percentile: float
    date: str


@dataclass(frozen=True)
class AdvisoryRecord:
    external_key: str
    canonical_url: str
    upstream_version_key: str
    upstream_updated_at: datetime
    raw_body: bytes
    cve_ids: tuple[str, ...]
    title: str | None = None
    description: str | None = None
    lifecycle_status: str | None = None
    published_at: datetime | None = None
    cvss: tuple[CvssObservation, ...] = ()
    ranges: tuple[RangeObservation, ...] = ()
    withdrawn: bool = False
    kev_status: str | None = None
    disclosure_status: str | None = None
    upstream_sha256: str | None = None
    disclosure_locator: str | None = None
    epss: EpssObservation | None = None
    reference_statements: tuple[tuple[str, tuple[str, ...]], ...] = ()
    reference_reviewed: bool = False
    cisa_poc_locator: str | None = None


@dataclass(frozen=True)
class SourceBatch:
    records: tuple[AdvisoryRecord, ...]
    cursor: dict
    complete: bool
    coverage: dict


class SourceError(Exception):
    def __init__(self, code: str, retryable: bool = False, retry_after: int | None = None):
        super().__init__(code)
        self.code = code
        self.retryable = retryable
        self.retry_after = retry_after


@dataclass(frozen=True)
class SourceResponse:
    data: object
    next_cursor: str | None = None


GITHUB = "https://api.github.com"
CVE_PROJECT = "https://raw.githubusercontent.com/CVEProject/cvelistV5"
CVE_COMMITS = f"{GITHUB}/repos/CVEProject/cvelistV5/commits"
CVE_CONTENTS = f"{GITHUB}/repos/CVEProject/cvelistV5/contents/cves"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
GHSA_URL = f"{GITHUB}/advisories"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
SOURCES = {
    "cve_program": SourceSpec("cve_program", "cve_program", CVE_PROJECT, 3600),
    "cisa_kev": SourceSpec("cisa_kev", "cisa_kev", KEV_URL, 14400),
    "github_advisory": SourceSpec("github_advisory", "github_advisory", GHSA_URL, 7200),
    "nvd": SourceSpec("nvd", "advisory", NVD_URL, 7200),
    "epss": SourceSpec("epss", "enrichment", EPSS_URL, 86400),
    "osv": SourceSpec("osv", "advisory", "https://osv-vulnerabilities.storage.googleapis.com", 7200),
}
_CVE_ID = re.compile(r"CVE-(\d{4})-(\d{4,19})")
_GHSA_ID = re.compile(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}")
_SHA = re.compile(r"[0-9a-f]{40}")
_CVE_PATH_SUFFIX = r"(?:delta\.json|\d{4}/\d{1,16}xxx/CVE-\d{4}-\d{4,19}\.json)"
_PINNED_CVE_PATH = re.compile(rf"/CVEProject/cvelistV5/[0-9a-f]{{40}}/cves/{_CVE_PATH_SUFFIX}")
_CVE_CONTENTS_PATH = re.compile(rf"/repos/CVEProject/cvelistV5/contents/cves/{_CVE_PATH_SUFFIX}")
_MAVEN = re.compile(r"[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+")
_COMPOSER = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
_URL = re.compile(r"(?i)\b(?:[a-z][a-z0-9+.-]{1,12}://|www\.)[^\s<>\]\"']+")
_CVE_PER_BATCH = 10
_COMMIT_PAGE_SIZE = 30
_MAX_CVE_COMMITS = 900
_GHSA_PAGE_SIZE = 25
_NVD_PAGE_SIZE = 25
EPSS_PAGE_SIZE = 50
_MAX_BYTES = 8 * 1024 * 1024
_TIMEOUT = 12
_ECOSYSTEMS = ("maven", "composer")
Transport = Callable[[str], SourceResponse]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, address: str):
        super().__init__(host, timeout=_TIMEOUT)
        self._address = address

    def connect(self):
        peer = socket.create_connection((self._address, 443), timeout=self.timeout)
        try:
            self.sock = self._context.wrap_socket(peer, server_hostname=self.host)
        except OSError:
            peer.close()
            raise


def _public_ip(host):
    entries = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    for _, _, _, _, address in entries:
        parsed = ipaddress.ip_address(address[0])
        if parsed.is_global and not parsed.is_multicast:
            return address[0]
    raise SourceError("source_address_blocked")


def _retry_after(headers, status):
    value = headers.get("Retry-After")
    if value and value.isdigit():
        return max(1, int(value))
    if value:
        try:
            return max(1, int(parsedate_to_datetime(value).timestamp() - time.time()))
        except (TypeError, ValueError, OverflowError):
            pass
    reset = headers.get("X-RateLimit-Reset", "")
    if headers.get("X-RateLimit-Remaining") == "0" and reset.isdigit():
        return max(1, int(reset) - int(time.time()))
    return 60 if status == 429 else None


def _parse_next_link(value):
    for link in value.split(","):
        response = re.search(r'<([^<>]+)>;\s*rel="next"', link)
        if response is None:
            continue
        url = urlsplit(response.group(1))
        if (url.scheme, url.netloc, url.path) != ("https", "api.github.com", "/advisories"):
            raise SourceError("source_invalid_pagination")
        tokens = parse_qs(url.query).get("after", [])
        if len(tokens) != 1 or not re.fullmatch(r"[A-Za-z0-9+/_=-]{1,512}", tokens[0]):
            raise SourceError("source_invalid_pagination")
        return tokens[0]
    return None


def _approved_url(url):
    try:
        target = urlsplit(url)
    except ValueError:
        raise SourceError("source_url_blocked") from None
    if target.scheme == "https" and not target.fragment:
        if target.netloc == "api.github.com" and target.path in (
            "/advisories", "/repos/CVEProject/cvelistV5/commits",
        ):
            return target
        if target.netloc == "api.github.com" and _CVE_CONTENTS_PATH.fullmatch(target.path):
            if re.fullmatch(r"ref=[0-9a-f]{40}", target.query):
                return target
        if url == KEV_URL or (target.netloc, target.path) in {
            ("services.nvd.nist.gov", "/rest/json/cves/2.0"),
            ("api.first.org", "/data/v1/epss"),
        }:
            return target
        if (target.netloc == "raw.githubusercontent.com"
                and not target.query and _PINNED_CVE_PATH.fullmatch(target.path)):
            return target
    raise SourceError("source_url_blocked")


def _fetch_bytes(target, accept):
    """Read a prevalidated official endpoint with the same TLS, size and timeout limits."""
    conn = None
    try:
        address = _public_ip(target.netloc)
        conn = _PinnedHTTPSConnection(target.netloc, address)
        path = target.path + ("?" + target.query if target.query else "")
        conn.request("GET", path, headers={
            "User-Agent": "Cyber-Intelligence-Workbench/0.2",
            "Accept": accept,
            "Accept-Encoding": "identity",
        })
        response = conn.getresponse()
        status = response.status
        if status in {403, 429}:
            retry_after = _retry_after(response.headers, status)
            if retry_after is not None:
                raise SourceError("source_rate_limited", True, retry_after)
        if status == 404:
            raise SourceError("source_record_missing")
        if status != 200:
            raise SourceError("source_http_error", status >= 500 or status in {408, 425})
        if response.getheader("Content-Encoding", "identity").lower() != "identity":
            raise SourceError("source_unsupported_encoding")
        length = response.getheader("Content-Length")
        if length and (not length.isdecimal() or int(length) > _MAX_BYTES):
            raise SourceError("source_response_too_large")
        deadline = time.monotonic() + _TIMEOUT
        raw = bytearray()
        while True:
            chunk = response.read1(min(64 * 1024, _MAX_BYTES + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
            if len(raw) > _MAX_BYTES:
                raise SourceError("source_response_too_large")
            if time.monotonic() >= deadline:
                raise SourceError("source_network_error", True)
        if length and len(raw) != int(length):
            raise SourceError("source_network_error", True)
        next_cursor = _parse_next_link(response.getheader("Link", "")) if target.path == "/advisories" else None
        return bytes(raw), next_cursor
    except (OSError, http.client.HTTPException):
        raise SourceError("source_network_error", True) from None
    finally:
        if conn:
            conn.close()


def fetch_json(url: str) -> SourceResponse:
    """Fetch JSON from registered public HTTPS endpoints without following links."""
    target = _approved_url(url)
    accept = "application/vnd.github.raw+json" if _CVE_CONTENTS_PATH.fullmatch(target.path) else "application/json"
    if target.hostname == "services.nvd.nist.gov":
        from ciw.nvd_quota import acquire, postpone
        acquire()
        try:
            raw, next_cursor = _fetch_bytes(target, accept)
        except SourceError as exc:
            if exc.code == "source_rate_limited":
                postpone(exc.retry_after or 60)
            raise
    else:
        raw, next_cursor = _fetch_bytes(target, accept)
    try:
        return SourceResponse(json.loads(raw), next_cursor)
    except (ValueError, RecursionError):
        raise SourceError("source_invalid_json") from None


def _mapping(value):
    if not isinstance(value, dict):
        raise SourceError("source_invalid_schema")
    return value


def _array(value):
    if not isinstance(value, list):
        raise SourceError("source_invalid_schema")
    return value


def _string(value):
    if not isinstance(value, str) or not value:
        raise SourceError("source_invalid_schema")
    return value


def _time(value) -> datetime:
    try:
        value = _string(value)
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            # CVE Program allows a missing offset. Its update feed uses UTC.
            timestamp = timestamp.replace(tzinfo=UTC)
        return timestamp.astimezone(UTC)
    except (ValueError, OverflowError):
        raise SourceError("source_invalid_schema") from None


def _optional_time(value):
    return _time(value) if value is not None else None


def _iso(timestamp):
    return timestamp.isoformat().replace("+00:00", "Z")


def _cve(value):
    if not isinstance(value, str) or not _CVE_ID.fullmatch(value):
        raise SourceError("source_invalid_schema")
    return value


def _plain(value, length):
    if not isinstance(value, str):
        return None
    # Retain narrative metadata while omitting external links and copied code examples.
    value = re.sub(r"(?s)```.*?(?:```|\Z)", " ", value)
    value = _URL.sub(" ", value).replace("\x00", " ").strip()
    return value[:length] or None


def _canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()


def _snapshot(original, fields):
    return {"raw_body": _canonical(fields), "upstream_sha256": hashlib.sha256(_canonical(original)).hexdigest()}


def _score(score, version, vector, locator):
    if type(score) not in (int, float) or not 0 <= score <= 10 or not isinstance(vector, str):
        return None
    if not re.fullmatch(r"CVSS:[34]\.\d(?:/[A-Z]{1,5}:[A-Z0-9.]{1,4})+", vector, re.IGNORECASE):
        return None
    if not vector.upper().startswith(f"CVSS:{version}/"):
        return None
    return CvssObservation(float(score), version, vector, locator)


def disclosure_references(references):
    """Read citation metadata only. Return the reported signal and cited platforms."""
    by_kind: dict[str, set[str]] = {}
    for reference in references:
        if isinstance(reference, dict):
            url = reference.get("url")
            tags = reference.get("tags")
            labels = {tag.lower() for tag in tags if isinstance(tag, str)} if isinstance(tags, list) else set()
            kind = "poc" if "proof-of-concept" in labels else "unknown"
            tagged = kind == "poc" or "exploit" in labels
        else:
            url, tagged, kind = reference, False, "unknown"
        platform = None
        if isinstance(url, str) and len(url) <= 4096:
            try:
                parsed = urlsplit(url)
                if parsed.scheme in {"http", "https"} and parsed.netloc.lower() in {"exploit-db.com", "www.exploit-db.com"}:
                    if re.fullmatch(r"/exploits/[0-9]+/?", parsed.path):
                        platform = "exploit_db"
                        kind = "exp"
                elif tagged and parsed.scheme == "https" and parsed.netloc.lower() == "github.com":
                    platform = "github"
            except ValueError:
                pass
        if tagged or platform:
            platforms = by_kind.setdefault(kind, set())
            if platform:
                platforms.add(platform)
    return tuple((kind, tuple(sorted(platforms))) for kind, platforms in sorted(by_kind.items()))


def reference_metadata(statements, locator):
    fields = {"reference_reviewed": True}
    if statements:
        fields.update(disclosure_status="reported", disclosure_locator=locator,
                      reference_statements=[{"kind": kind, "platforms": platforms} for kind, platforms in statements])
    return fields


def _coordinate(ecosystem, package):
    if not isinstance(package, str) or len(package) > 250:
        return None
    pattern = _MAVEN if ecosystem == "maven" else _COMPOSER
    return package if pattern.fullmatch(package) else None


def _cna_range(version):
    if not isinstance(version, dict) or version.get("status") != "affected":
        return None
    start = _plain(version.get("version"), 200)
    before = _plain(version.get("lessThan"), 200)
    through = _plain(version.get("lessThanOrEqual"), 200)
    if not start:
        return None
    if version.get("changes") or version.get("versionType") not in (None, "maven", "semver") or start == "*":
        return "CVE range " + _canonical({
            "version": start, "lessThan": before, "lessThanOrEqual": through,
            "versionType": _plain(version.get("versionType"), 64),
            "hasChanges": bool(version.get("changes")),
        }).decode()
    if before == "*":
        return f">= {start}"
    if before:
        return f">= {start}, < {before}"
    if through:
        return f">= {start}, <= {through}"
    return start if start != "*" else "CVE range *"


def _cna_ranges(cna):
    result = []
    for index, item in enumerate(_array(cna.get("affected", []))):
        if not isinstance(item, dict):
            continue
        package = item.get("packageName")
        coordinate = item.get("collectionURL", "")
        try:
            collection = urlsplit(coordinate).hostname if isinstance(coordinate, str) else None
        except ValueError:
            collection = None
        if collection in {"repo.maven.apache.org", "repo1.maven.org", "search.maven.org", "central.sonatype.com"}:
            ecosystem = "maven"
        elif collection in {"packagist.org", "repo.packagist.org"}:
            ecosystem = "composer"
        else:
            continue
        package = _coordinate(ecosystem, package)
        if not package:
            continue
        for part, version in enumerate(_array(item.get("versions", []))):
            normalized = _cna_range(version)
            if normalized:
                result.append(RangeObservation(
                    ecosystem, package, normalized, f"/containers/cna/affected/{index}/versions/{part}",
                ))
    return tuple(result)


def cisa_ssvc_poc(body, cve_id):
    """Read the CISA Coordinator's most recent supported SSVC decision for this CVE."""
    decisions = []
    for adp_index, adp in enumerate(_array(body.get("containers", {}).get("adp", []))):
        provider = adp.get("providerMetadata") if isinstance(adp, dict) else None
        if not isinstance(provider, dict) or provider.get("orgId") != "134c704f-9b21-4f2e-91b3-4a467353bcc0":
            continue
        for metric_index, metric in enumerate(_array(adp.get("metrics", []))):
            other = metric.get("other") if isinstance(metric, dict) else None
            if not isinstance(other, dict) or other.get("type") != "ssvc":
                continue
            score = other.get("content")
            if not isinstance(score, dict) or score.get("id") != cve_id or score.get("role") != "CISA Coordinator":
                continue
            try:
                assessed = _time(score.get("timestamp"))
            except SourceError:
                return None
            options = score.get("options", [])
            decision = None
            if score.get("version") == "2.0.3" and isinstance(options, list):
                exploitation = [opt["Exploitation"] for opt in options if isinstance(opt, dict) and "Exploitation" in opt]
                if exploitation == ["poc"]:
                    decision = {"locator": f"/containers/adp/{adp_index}/metrics/{metric_index}/other/content",
                                "assessed_at": score["timestamp"], "version": "2.0.3", "exploitation": "poc"}
            decisions.append((assessed, decision))
    if not decisions:
        return None
    latest = max(assessed for assessed, _ in decisions)
    current = [decision for assessed, decision in decisions if assessed == latest]
    return current[0] if all(current) else None


def _cve_record(body, cve_id, listed_at):
    body = _mapping(body)
    meta = _mapping(body.get("cveMetadata"))
    if _cve(meta.get("cveId")) != cve_id:
        raise SourceError("source_record_mismatch")
    status = _string(meta.get("state")).lower()
    if status not in {"published", "reserved", "rejected"}:
        raise SourceError("source_invalid_schema")
    updated = _time(meta.get("dateUpdated") or listed_at)
    safe_meta = {"cveId": cve_id, "state": status, "dateUpdated": _iso(updated)}
    published_at = _optional_time(meta.get("datePublished"))
    if published_at:
        safe_meta["datePublished"] = _iso(published_at)
    cna = _mapping(_mapping(body.get("containers", {})).get("cna", {}))
    description = None
    descriptions = cna.get("rejectedReasons", []) if status == "rejected" else cna.get("descriptions", [])
    for entry in _array(descriptions):
        if isinstance(entry, dict) and str(entry.get("lang", "")).lower().startswith("en"):
            description = _plain(entry.get("value"), 6000)
            if description:
                break
    scores = []
    for index, metric in enumerate(_array(cna.get("metrics", []))):
        if not isinstance(metric, dict):
            continue
        for key, version in (("cvssV4_0", "4.0"), ("cvssV3_1", "3.1"), ("cvssV3_0", "3.0")):
            group = metric.get(key)
            if isinstance(group, dict):
                score = _score(group.get("baseScore"), version, group.get("vectorString"),
                               f"/containers/cna/metrics/{index}/{key}")
                if score:
                    scores.append(score)
    ranges = _cna_ranges(cna)
    statements = disclosure_references(_array(cna.get("references", [])))
    disclosure = "reported" if statements else None
    title = _plain(cna.get("title"), 300)
    fields = {"meta": safe_meta, "title": title, "description": description,
              "cvss": [vars(score) for score in scores], "ranges": [vars(item) for item in ranges],
              "disclosure_status": disclosure}
    disclosure_locator = "/containers/cna/references" if disclosure else None
    fields.update(reference_metadata(statements, "/containers/cna/references"))
    assessment = cisa_ssvc_poc(body, cve_id) if status == "published" else None
    if assessment:
        fields["cisa_ssvc"] = assessment
    return AdvisoryRecord(
        cve_id, f"https://www.cve.org/CVERecord?id={cve_id}", _iso(updated), updated,
        **_snapshot(body, fields),
        cve_ids=(cve_id,), title=title, description=description, lifecycle_status=status,
        published_at=published_at, cvss=tuple(scores), ranges=ranges, disclosure_status=disclosure,
        disclosure_locator=disclosure_locator, reference_statements=statements, reference_reviewed=True,
        cisa_poc_locator=assessment["locator"] if assessment else None,
    )


def _kev(request, cursor):
    body = _mapping(request(KEV_URL).data)
    rows = _array(body.get("vulnerabilities"))
    count = body.get("count")
    if type(count) is not int or count != len(rows) or count == 0:
        raise SourceError("source_incomplete_catalog", True)
    version = _string(body.get("catalogVersion"))
    released = _time(body.get("dateReleased"))
    if cursor.get("date_released") and released < _time(cursor["date_released"]):
        raise SourceError("source_catalog_regressed", True)
    records = []
    seen = set()
    for entry in rows:
        item = _mapping(entry)
        cve_id = _cve(item.get("cveID"))
        if cve_id in seen:
            raise SourceError("source_incomplete_catalog", True)
        seen.add(cve_id)
        title = _plain(item.get("vulnerabilityName"), 300)
        description = _plain(item.get("shortDescription"), 6000)
        observation = {
            "cveID": cve_id, "catalogVersion": version, "dateReleased": _iso(released),
            "vendorProject": _plain(item.get("vendorProject"), 150), "product": _plain(item.get("product"), 150),
            "vulnerabilityName": title, "shortDescription": description,
            "dateAdded": _plain(item.get("dateAdded"), 20), "dueDate": _plain(item.get("dueDate"), 20),
            "requiredAction": _plain(item.get("requiredAction"), 3000),
            "knownRansomwareCampaignUse": _plain(item.get("knownRansomwareCampaignUse"), 80),
        }
        records.append(AdvisoryRecord(
            cve_id, f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={cve_id}",
            version, released, **_snapshot(item, observation), cve_ids=(cve_id,), title=title,
            description=description, kev_status="listed",
        ))
    next_cursor = {"date_released": _iso(released), "catalog_version": version}
    return SourceBatch(tuple(records), next_cursor, True, {
        "mode": "full_catalog", "count": count, "coverage_complete": True, **next_cursor,
        "upstream_sha256": hashlib.sha256(_canonical(body)).hexdigest(),
    })


def _commit_url(page, head=None):
    params = {"path": "cves/delta.json", "per_page": _COMMIT_PAGE_SIZE, "page": page}
    if head:
        params["sha"] = head
    return f"{CVE_COMMITS}?{urlencode(params)}"


def _commit_id(value):
    if not isinstance(value, str) or not _SHA.fullmatch(value):
        raise SourceError("source_invalid_schema")
    return value


def _commits(request, page, target=None):
    commits = _array(request(_commit_url(page, target)).data)
    if len(commits) > _COMMIT_PAGE_SIZE:
        raise SourceError("source_invalid_schema")
    return [_commit_id(_mapping(commit).get("sha")) for commit in commits]


def _pinned_cve_json(request, commit, path):
    try:
        return request(f"{CVE_PROJECT}/{commit}/cves/{path}").data
    except SourceError as exc:
        if exc.code != "source_network_error" and not (exc.code == "source_http_error" and exc.retryable):
            raise
        # Keep the commit pinned when the official raw host is temporarily unavailable.
        return request(f"{CVE_CONTENTS}/{path}?ref={commit}").data


def _cve_delta(request, commit, offset, budget):
    manifest = _mapping(_pinned_cve_json(request, commit, "delta.json"))
    timestamp = _string(manifest.get("fetchTime"))
    _time(timestamp)
    entries = _array(manifest.get("new")) + _array(manifest.get("updated"))
    change_count = manifest.get("numberOfChanges")
    if type(change_count) is not int or change_count != len(entries) or _array(manifest.get("error")):
        raise SourceError("source_incomplete_delta", True)
    if offset > len(entries):
        raise SourceError("source_invalid_cursor")
    batch = []
    for entry in entries[offset:offset + budget]:
        cve_id = _cve(_mapping(entry).get("cveId"))
        year, number = _CVE_ID.fullmatch(cve_id).groups()
        path = f"{year}/{number[:-3]}xxx/{cve_id}.json"
        record = _cve_record(_pinned_cve_json(request, commit, path), cve_id, entry.get("dateUpdated") or timestamp)
        batch.append(record)
    return batch, len(entries)


def _cve_program(request, cursor, page_cache=None):
    previous = cursor.get("head")
    target = cursor.get("target")
    page = cursor.get("page", 1)
    index = cursor.get("index", 0)
    offset = cursor.get("offset", 0)
    if previous is not None:
        _commit_id(previous)
    if target is not None:
        _commit_id(target)
    if (
        type(page) is not int or not 1 <= page <= _MAX_CVE_COMMITS // _COMMIT_PAGE_SIZE
        or type(index) is not int or not 0 <= index < _COMMIT_PAGE_SIZE
        or type(offset) is not int or offset < 0
    ):
        raise SourceError("source_invalid_cursor")
    commits = page_cache.get((target, page)) if target and page_cache is not None else None
    if commits is None:
        commits = _commits(request, page, target)
        if commits and page_cache is not None:
            # A page pinned to a commit is immutable. Never reuse a lookup for the live head.
            page_cache.clear()
            page_cache[(target or commits[0], page)] = commits
    if not commits:
        raise SourceError("source_commit_history_gap")
    target = target or commits[0]
    recent = []
    complete = False
    manifests = 0
    while index < len(commits) and len(recent) < _CVE_PER_BATCH and manifests < 3:
        commit = commits[index]
        if commit == previous:
            complete = True
            break
        records, total = _cve_delta(request, commit, offset, _CVE_PER_BATCH - len(recent))
        recent.extend(records)
        offset += len(records)
        if offset < total:
            break
        if previous is None:
            complete = True
            break
        offset = 0
        index += 1
        manifests += 1
    if not complete and index == len(commits):
        if len(commits) < _COMMIT_PAGE_SIZE or page == _MAX_CVE_COMMITS // _COMMIT_PAGE_SIZE:
            raise SourceError("source_commit_history_gap")
        page += 1
        index = 0
    next_cursor = ({"head": target} if complete else
                   {"head": previous, "target": target, "page": page, "index": index, "offset": offset})
    return SourceBatch(tuple(recent), next_cursor, complete, {
        "mode": "official_delta", "initial_scope": "latest_delta", "source_head": target,
        "coverage_complete": complete,
    })


def _ghsa_id(value):
    if not isinstance(value, str) or not _GHSA_ID.fullmatch(value):
        raise SourceError("source_invalid_schema")
    return value


def _ghsa_cves(body):
    cve_ids = set()
    cve = body.get("cve_id")
    if cve:
        cve_ids.add(_cve(cve))
    for identifier in _array(body.get("identifiers", [])):
        identifier = _mapping(identifier)
        if identifier.get("type") == "CVE":
            cve_ids.add(_cve(identifier.get("value")))
    return tuple(sorted(cve_ids))


def _ghsa_scores(body):
    result = []
    severities = _mapping(body.get("cvss_severities") or {})
    for key, version in (("cvss_v4", "4.0"), ("cvss_v3", "3.1")):
        severity = severities.get(key)
        if isinstance(severity, dict):
            score = _score(severity.get("score"), version, severity.get("vector_string"),
                           f"/cvss_severities/{key}")
            if score:
                result.append(score)
    generic = body.get("cvss")
    if isinstance(generic, dict):
        vector = generic.get("vector_string")
        version = vector[5:8] if isinstance(vector, str) else None
        if version in {"3.0", "3.1", "4.0"} and not any(item.version == version for item in result):
            score = _score(generic.get("score"), version, vector, "/cvss")
            if score:
                result.append(score)
    return tuple(result)


def _ghsa_ranges(body):
    ranges = []
    for index, value in enumerate(_array(body.get("vulnerabilities", []))):
        item = _mapping(value)
        package = _mapping(item.get("package"))
        ecosystem = package.get("ecosystem")
        if ecosystem not in _ECOSYSTEMS:
            continue
        coordinate = _coordinate(ecosystem, package.get("name"))
        raw_range = _plain(item.get("vulnerable_version_range"), 512)
        if coordinate and raw_range:
            ranges.append(RangeObservation(
                ecosystem, coordinate, raw_range, f"/vulnerabilities/{index}/vulnerable_version_range",
            ))
    return tuple(ranges)


def _ghsa_record(body):
    body = _mapping(body)
    ghsa_id = _ghsa_id(body.get("ghsa_id"))
    cve_ids = _ghsa_cves(body)
    updated = _time(body.get("updated_at"))
    published = _optional_time(body.get("published_at"))
    withdrawn = _optional_time(body.get("withdrawn_at"))
    title = _plain(body.get("summary"), 300)
    scores = _ghsa_scores(body)
    ranges = _ghsa_ranges(body)
    statements = disclosure_references(_array(body.get("references", [])))
    disclosure = "reported" if statements else None
    return AdvisoryRecord(
        ghsa_id, f"https://github.com/advisories/{ghsa_id}", _iso(updated), updated,
        **_snapshot(body, {
            "ghsa_id": ghsa_id, "cve_ids": cve_ids, "title": title,
            **reference_metadata(statements, "/references"),
            "updated_at": _iso(updated), "published_at": _iso(published) if published else None,
            "withdrawn_at": _iso(withdrawn) if withdrawn else None,
            "cvss": [vars(score) for score in scores], "ranges": [vars(item) for item in ranges],
        }),
        cve_ids=cve_ids, title=title, published_at=published,
        cvss=scores, ranges=ranges, withdrawn=withdrawn is not None, disclosure_status=disclosure,
        disclosure_locator="/references" if disclosure else None, reference_statements=statements, reference_reviewed=True,
    )


def _github_advisory(request, cursor):
    window = cursor.get("window")
    if window is None:
        upper = datetime.now(UTC).replace(microsecond=0)
        lower = (_time(cursor["watermark"]) - timedelta(hours=24)
                 if cursor.get("watermark") else upper - timedelta(days=30))
        window = {"start": _iso(lower), "end": _iso(upper)}
    window = _mapping(window)
    lower, upper = _time(window.get("start")), _time(window.get("end"))
    ecosystem_index = cursor.get("ecosystem_index", 0)
    token = cursor.get("after")
    if type(ecosystem_index) is not int or not 0 <= ecosystem_index < len(_ECOSYSTEMS):
        raise SourceError("source_invalid_cursor")
    if token is not None and (not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9+/_=-]{1,512}", token)):
        raise SourceError("source_invalid_cursor")
    if lower > upper:
        raise SourceError("source_invalid_cursor")
    ecosystem = _ECOSYSTEMS[ecosystem_index]
    params = {
        "ecosystem": ecosystem, "type": "reviewed", "sort": "updated", "direction": "asc",
        "per_page": _GHSA_PAGE_SIZE, "updated": f"{_iso(lower)}..{_iso(upper)}",
    }
    if token is not None:
        params["after"] = token
    response = request(f"{GHSA_URL}?{urlencode(params)}")
    entries = _array(response.data)
    if len(entries) > _GHSA_PAGE_SIZE or (response.next_cursor is not None and
                                         (not entries or response.next_cursor == token)):
        raise SourceError("source_invalid_pagination")
    records = tuple(_ghsa_record(entry) for entry in entries)
    if response.next_cursor is None:
        ecosystem_index += 1
    complete = ecosystem_index >= len(_ECOSYSTEMS)
    next_cursor = ({"watermark": _iso(upper)} if complete else {
        "window": window, "ecosystem_index": ecosystem_index, "after": response.next_cursor,
    })
    return SourceBatch(records, next_cursor, complete, {
        "mode": "reviewed_window", "initial_scope_days": 30, "lookback_hours": 24,
        "updated_from": _iso(lower), "updated_through": _iso(upper),
        "ecosystems": list(_ECOSYSTEMS), "coverage_complete": complete,
    })


def _nvd_record(entry):
    body = _mapping(_mapping(entry).get("cve"))
    cve_id = _cve(body.get("id"))
    updated = _time(body.get("lastModified"))
    published = _time(body.get("published"))
    description = next((_plain(row.get("value"), 6000) for row in _array(body.get("descriptions"))
                        if isinstance(row, dict) and row.get("lang") == "en"), None)
    metrics = _mapping(body.get("metrics", {}))
    scores = []
    for key, version in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
        for index, metric in enumerate(_array(metrics.get(key, []))):
            metric = _mapping(metric)
            data = _mapping(metric.get("cvssData"))
            score = _score(data.get("baseScore"), version, data.get("vectorString"), f"/metrics/{key}/{index}")
            if score:
                scores.append(NvdCvssObservation(**vars(score), source=_plain(metric.get("source"), 256),
                                                type=_plain(metric.get("type"), 32)))
    statements = disclosure_references(_array(body.get("references", [])))
    disclosure = "reported" if statements else None
    fields = {
        "id": cve_id, "description": description, "published_at": _iso(published),
        "lastModified": _iso(updated), "vulnStatus": _plain(body.get("vulnStatus"), 64),
        "cvss": [vars(score) for score in scores],
    }
    fields.update(reference_metadata(statements, "/references"))
    return AdvisoryRecord(
        cve_id, f"https://nvd.nist.gov/vuln/detail/{cve_id}", _iso(updated), updated,
        **_snapshot(body, fields), cve_ids=(cve_id,), description=description, published_at=published,
        cvss=tuple(scores), withdrawn=body.get("vulnStatus") == "Rejected",
        disclosure_status=disclosure, disclosure_locator="/references" if disclosure else None,
        reference_statements=statements, reference_reviewed=True,
    )


def _nvd(request, cursor):
    window = cursor.get("window")
    if window is None:
        now = datetime.now(UTC).replace(microsecond=0)
        watermark = _time(cursor["watermark"]) if "watermark" in cursor else now
        lower = watermark - (timedelta(hours=2) if "watermark" in cursor else timedelta(days=7))
        upper = min(now, lower + timedelta(days=30))
        window = {"start": _iso(lower), "end": _iso(upper)}
    window = _mapping(window)
    lower, upper = _time(window.get("start")), _time(window.get("end"))
    offset = cursor.get("offset", 0)
    if lower > upper or upper - lower > timedelta(days=30) or type(offset) is not int or offset < 0:
        raise SourceError("source_invalid_cursor")
    params = {"lastModStartDate": _iso(lower), "lastModEndDate": _iso(upper)}
    records, total = _nvd_page(request, params, offset, _NVD_PAGE_SIZE)
    through = offset + len(records)
    complete = through >= total
    current = {"watermark": _iso(upper)} if complete else {"window": window, "offset": through}
    return SourceBatch(records, current, complete, {
        "mode": "nvd_modified", "updated_from": _iso(lower), "updated_through": _iso(upper),
        "coverage_complete": complete, "total": total, "read": through,
    })


def _nvd_page(request, window, offset, page_size):
    params = {**window, "startIndex": offset, "resultsPerPage": page_size}
    body = _mapping(request(f"{NVD_URL}?{urlencode(params)}").data)
    entries = _array(body.get("vulnerabilities"))
    total = body.get("totalResults")
    if (type(body.get("startIndex")) is not int or body["startIndex"] != offset or type(total) is not int
            or len(entries) > page_size or offset + len(entries) > total
            or (not entries and total > offset)):
        raise SourceError("source_invalid_pagination", True)
    records = tuple(_nvd_record(entry) for entry in entries)
    if len({record.external_key for record in records}) != len(records):
        raise SourceError("source_invalid_pagination", True)
    return records, total


def nvd_published_page(start, end, offset, *, request=fetch_json):
    """Read one page of official announcements in a closed UTC publication window."""
    window = {"pubStartDate": _iso(start), "pubEndDate": _iso(end)}
    page_size = 100
    while True:
        try:
            records, total = _nvd_page(request, window, offset, page_size)
            break
        except SourceError as exc:
            if exc.code != "source_response_too_large" or page_size == 1:
                raise
            page_size = max(1, page_size // 2)
    if any(not start <= record.published_at <= end for record in records):
        raise SourceError("source_record_mismatch")
    return records, total


def _probability(value):
    if isinstance(value, bool) or not isinstance(value, (str, float, int)):
        raise SourceError("source_invalid_schema")
    try:
        number = float(value)
    except (ValueError, OverflowError):
        raise SourceError("source_invalid_schema") from None
    if not 0 <= number <= 1:
        raise SourceError("source_invalid_schema")
    return number


def _epss(request, cursor, *, inventory):
    if inventory is None or len(inventory) > EPSS_PAGE_SIZE + 1:
        raise SourceError("source_invalid_inventory")
    ids = tuple(_cve(value) for value in inventory)
    if tuple(sorted(set(ids))) != ids or (ids and cursor.get("after", "") >= ids[0]):
        raise SourceError("source_invalid_inventory")
    requested = ids[:EPSS_PAGE_SIZE]
    as_of = cursor.get("score_date") or (datetime.now(UTC).date() - timedelta(days=1)).isoformat()
    try:
        if date.fromisoformat(as_of).isoformat() != as_of:
            raise ValueError
    except (TypeError, ValueError):
        raise SourceError("source_invalid_cursor") from None
    records = []
    if requested:
        params = {"cve": ",".join(requested), "date": as_of, "limit": len(requested)}
        body = _mapping(request(f"{EPSS_URL}?{urlencode(params)}").data)
        entries = _array(body.get("data"))
        if (body.get("status") != "OK" or body.get("offset") != 0 or type(body.get("total")) is not int
                or len(entries) != body["total"] or len(entries) > len(requested)):
            raise SourceError("source_invalid_pagination", True)
        seen = set()
        for entry in entries:
            row = _mapping(entry)
            cve_id = _cve(row.get("cve"))
            if cve_id not in requested or cve_id in seen or row.get("date") != as_of:
                raise SourceError("source_record_mismatch")
            seen.add(cve_id)
            score = EpssObservation(_probability(row.get("epss")), _probability(row.get("percentile")), as_of)
            origin = f"{EPSS_URL}?{urlencode({'cve': cve_id, 'date': as_of})}"
            records.append(AdvisoryRecord(
                cve_id, origin, as_of, _time(as_of), **_snapshot(row, {"cve": cve_id, "epss": vars(score)}),
                cve_ids=(cve_id,), epss=score,
            ))
    complete = len(ids) <= EPSS_PAGE_SIZE
    checked = cursor.get("checked", 0) + len(requested)
    matched = cursor.get("matched", 0) + len(records)
    next_cursor = {"completed_date": as_of} if complete else {
        "score_date": as_of, "after": requested[-1], "checked": checked, "matched": matched,
    }
    return SourceBatch(tuple(records), next_cursor, complete, {
        "mode": "epss_inventory", "updated_through": as_of, "checked": checked, "matched": matched,
        "coverage_complete": complete,
    })


def fetch_source(
    key: str,
    cursor: dict | None = None,
    *,
    transport: Transport = fetch_json,
    heartbeat: Callable[[], None] | None = None,
    inventory: tuple[str, ...] | None = None,
    cve_page_cache: dict | None = None,
) -> SourceBatch:
    """Return one bounded batch with a cursor to persist only after successful storage."""
    adapters = {"cisa_kev": _kev, "github_advisory": _github_advisory, "nvd": _nvd}
    if key not in SOURCES:
        raise SourceError("source_not_registered")
    if cursor is not None and not isinstance(cursor, dict):
        raise SourceError("source_invalid_cursor")

    def request(url):
        if heartbeat:
            heartbeat()
        result = transport(url)
        if heartbeat:
            heartbeat()
        return result

    if key == "cve_program":
        return _cve_program(request, cursor or {}, cve_page_cache)
    if key == "epss":
        return _epss(request, cursor or {}, inventory=inventory)
    if key == "osv":
        from ciw.osv_source import fetch_osv
        return fetch_osv(cursor or {}, heartbeat=heartbeat)
    return adapters[key](request, cursor or {})
