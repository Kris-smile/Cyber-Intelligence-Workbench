"""Select attributable, short statements about disclosure or remediation from stored metadata."""

import gzip
import hashlib
import io
import json
import re
import zlib

from sqlalchemy import select

from ciw.intel_schema import data_sources, intelligence_claims, source_records, source_snapshots


MAX_EXCERPT = 240
# Model input is limited to simple status language. A technical narrative can
# contain a separate eligible sentence, but an eligible prefix is never clipped
# from a sentence that also contains instructions, identifiers or links.
STATUS_WORDS = frozenset("""
    a an the this that its of for by in on to at and or but yet as with
    proof proofs concept concepts poc exp exploit exploits exploitation code
    public publicly disclosure disclosed released available availability published
    reporting report reported reports confirmed unconfirmed unknown unclear indicates
    indicated states stated says said according vendor publisher advisory bulletin
    researcher researchers release withdraw withdrew withdrawn withdrawal
    have has had was were is are be been being may might can could will
    no not now currently still only any independently verified evidence known
    knowledge patch patches patched update updates updated fix fixes fixed
    remediation issued provided version versions affected vulnerability issue it
""".split())
CHINESE_STATUS = re.compile(
    r"(?:(?>目前|当前|截至目前|暂时|公开的|漏洞|技术细节|与|和|或|验证|概念验证|代码|"
    r"利用|程序|样例|示例|信息|材料|情况|状态|厂商|官方|公告|表示|指出|称|"
    r"已|尚未|暂无|暂未|可能|仍|有|无|没有|未知|明确|确认|证实|"
    r"公开|发布|披露|撤回|提供|报告|流传|可用|修复|补丁|更新|版本|新|进行|"
    r"的|该|此|受影响|相关|PoC|EXP|[ ，,。.!！？?]))+",
    re.IGNORECASE | re.ASCII,
)
TOPIC = re.compile(r"\b(?:proof|poc|exp|exploit(?:ation|s)?|disclos(?:ure|ed)|patch(?:es|ed)?|"
                   r"fix(?:es|ed)?)\b|PoC|EXP\b|概念验证|披露|公开|修复|补丁", re.IGNORECASE | re.ASCII)
ENGLISH_SENTENCE = re.compile(r"[A-Za-z]+(?:[ ,-]+[A-Za-z]+)*[.!?]?")


def eligible_statement(text):
    if not isinstance(text, str) or not 1 <= len(text) <= MAX_EXCERPT or not TOPIC.search(text):
        return False
    if ENGLISH_SENTENCE.fullmatch(text):
        return all(word.lower() in STATUS_WORDS for word in re.findall(r"[A-Za-z]+", text))
    return CHINESE_STATUS.fullmatch(text) is not None


def get_excerpts(connection, snapshot_id):
    """List only model-eligible source text belonging to this exact snapshot."""
    snap = source_snapshots.c
    origins = source_snapshots.join(source_records, snap.record_id == source_records.c.id).join(data_sources)
    source = connection.scalar(select(data_sources.c.key).select_from(origins)
                               .where(snap.id == snapshot_id, snap.purged_at.is_(None)))
    if source is None:
        return []
    if source == "cve_program":
        locator = "snapshot_field"
        claims = intelligence_claims.c
        descriptions = connection.scalars(select(claims.value).where(
            claims.snapshot_id == snapshot_id, claims.field == "description", claims.action != "retract",
        ).order_by(claims.claim_key))
        candidates = (sentence.strip() for description in descriptions if isinstance(description, str)
                      for sentence in re.split(r"(?<=[.!?])\s+|(?<=[。！？])", description))
    elif source in {"cnvd", "cnnvd"}:
        # The importer saves one bounded metadata record per snapshot. Read its
        # hashed body only on explicit inspection; retained hashes after purge
        # are insufficient to recover an excerpt.
        max_bytes = 16384
        body = connection.scalar(select(snap.compressed_body).where(
            snap.id == snapshot_id, snap.purged_at.is_(None), snap.byte_size <= max_bytes,
        ))
        if not body:
            return []
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as stream:
                raw = stream.read(max_bytes + 1)
            if len(raw) > max_bytes:
                return []
            fields = json.loads(raw)
        except (ValueError, OSError, EOFError, RecursionError, zlib.error):
            return []
        excerpt = fields.get("disclosure_excerpt") if isinstance(fields, dict) else None
        if not isinstance(excerpt, dict):
            return []
        locator = excerpt.get("locator")
        if locator not in ("bulletin_body", "bulletin_summary"):
            return []
        candidates = (excerpt.get("value"),)
    else:
        return []
    results = {}
    for value in candidates:
        if eligible_statement(value):
            identity = hashlib.sha256(f"{snapshot_id}|{locator}|{value}".encode()).hexdigest()
            results[identity] = {"id": identity, "field": "disclosure_excerpt", "value": value,
                                 "locator": locator, "snapshot_id": str(snapshot_id), "source_key": source}
            if len(results) == 4:
                break
    return list(results.values())
