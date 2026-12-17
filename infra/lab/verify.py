"""Check one declared component version in a local CycloneDX inventory."""
import argparse
from datetime import UTC, datetime
import hashlib
import json
import re
import sys
import tarfile
from pathlib import Path

MAX_BYTES = 8 * 1024 * 1024
PACKAGE = re.compile(r"pkg:(maven|composer)/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)")
VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,127}")


def coordinate(value):
    match = PACKAGE.fullmatch(value)
    if match is None:
        raise ValueError("需提供 Maven 或 Composer 的包坐标")
    return value.lower() if match[1] == "composer" else value


def inventory(raw):
    if len(raw) > MAX_BYTES:
        raise ValueError("清单超过 8 MiB")
    try:
        bom = json.loads(raw)
    except (ValueError, RecursionError):
        raise ValueError("清单不是有效 JSON") from None
    if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX" or not isinstance(bom.get("components", []), list):
        raise ValueError("需要 CycloneDX JSON 清单")
    pending = list(bom.get("components", []))
    metadata = bom.get("metadata", {})
    if not isinstance(metadata, dict):
        raise ValueError("metadata 格式无效")
    if "component" in metadata:
        pending.append(metadata["component"])
    packages = {}
    while pending:
        item = pending.pop()
        if not isinstance(item, dict) or not isinstance(item.get("components", []), list):
            raise ValueError("组件清单格式无效")
        pending.extend(item.get("components", []))
        purl = item.get("purl", "")
        if not isinstance(purl, str):
            raise ValueError("组件 purl 格式无效")
        base, _, seen_version = re.split(r"[?#]", purl, maxsplit=1)[0].partition("@")
        if not PACKAGE.fullmatch(base):
            continue
        versions = packages.setdefault(coordinate(base), set())
        stated = item.get("version")
        if seen_version and stated is not None and seen_version != stated:
            versions.add(None)
        observed = seen_version or stated
        if isinstance(observed, str) and VERSION.fullmatch(observed):
            versions.add(observed)
        else:
            versions.add(None)
    return packages


def verify(raw, expected):
    package, sep, version = expected.partition("@")
    package = coordinate(package)
    if not sep or not VERSION.fullmatch(version):
        raise ValueError("需提供单一、明确的版本")
    versions = inventory(raw).get(package, set())
    uncertain = None in versions
    if uncertain or len(versions) != 1:
        outcome = "inconclusive"
        observation = "存在缺失、冲突或多个版本" if versions or uncertain else "清单未声明该组件"
    else:
        actual, = versions
        outcome = "confirmed" if actual == version else "failed"
        observation = "清单声明版本 " + actual
    return {
        "schema_version": "ciw-inventory-1", "method_kind": "inventory", "outcome": outcome,
        "observed_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "environment_summary": "离线 CycloneDX 组件版本核对",
        "evidence_summary": f"预期 {package}@{version}。{observation}。清单 SHA-256 {hashlib.sha256(raw).hexdigest()}。",
    }


NUMERIC = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){0,3}")


def matches_version(version, constraints):
    comparisons = []
    for term in constraints:
        op, target = term["operator"], term["version"]
        if op not in {"=", "<", "<=", ">", ">="} or not isinstance(target, str) or not VERSION.fullmatch(target):
            raise ValueError("规则中的版本条件无效")
        if version is None:
            comparisons.append(None)
        elif version == target:
            comparisons.append(op in {"=", ">=", "<="})
        elif NUMERIC.fullmatch(version) and NUMERIC.fullmatch(target):
            def parts(value):
                numbers = list(map(int, value.split(".")))
                return numbers + [0] * (4 - len(numbers))
            left, right = parts(version), parts(target)
            comparisons.append({"=": left == right, "<": left < right, "<=": left <= right,
                                ">": left > right, ">=": left >= right}[op])
        else:
            comparisons.append(None)
    return False if False in comparisons else (None if None in comparisons else True)


def verify_rule(raw, rule_raw):
    try:
        if len(rule_raw) > 1024 * 1024:
            raise ValueError("规则超过 1 MiB")
        rule = json.loads(rule_raw)
        cve, revision, ranges = rule["cve_id"], rule["revision"], rule["ranges"]
        if (rule["schema_version"] != "ciw-sbom-rule-1" or not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,23}", cve)
                or type(revision) is not int or revision < 1 or not isinstance(ranges, list) or len(ranges) > 512
                or type(rule["unassessed_ranges"]) is not int or rule["unassessed_ranges"] < 0):
            raise ValueError("清单规则格式无效")
        packages = inventory(raw)
        matched = []
        assessed = set()
        incomplete = bool(rule["unassessed_ranges"])
        for item in ranges:
            package = coordinate(item["purl"])
            constraints = item["all"]
            if not isinstance(constraints, list) or not 1 <= len(constraints) <= 128:
                raise ValueError("版本条件数无效")
            versions = packages.get(package)
            if not versions:
                incomplete = True
                continue
            assessed.add(package)
            for version in sorted(versions, key=lambda v: v or ""):
                result = matches_version(version, constraints)
                if result is None:
                    incomplete = True
                elif result is True and len(matched) < 3:
                    matched.append(f"{package}@{version}")
    except (TypeError, KeyError, AttributeError, RecursionError):
        raise ValueError("清单规则格式无效") from None
    if matched:
        conclusion = "清单版本命中已列受影响范围：" + "、".join(matched)
        outcome = "confirmed"
    elif assessed and not incomplete:
        conclusion = "清单中已核对的组件均落在所列范围以外"
        outcome = "failed"
    else:
        conclusion = "证据不足：组件缺失、版本需人工比较，或规则覆盖不完整"
        outcome = "inconclusive"
    return {"schema_version": "ciw-inventory-1", "method_kind": "inventory", "outcome": outcome,
            "cve_id": cve, "observed_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "environment_summary": "离线 CycloneDX 组件适用范围核查",
            "evidence_summary": f"{cve} 修订 {revision}。{conclusion}。已核对 {len(assessed)} 个包坐标。"
                                f"规则 SHA-256 {hashlib.sha256(rule_raw).hexdigest()}，"
                                f"清单 SHA-256 {hashlib.sha256(raw).hexdigest()}。"}


def read_bundle(stream):
    """Accept the two regular files as an uncompressed tar without extracting paths."""
    limits = {"rule.json": 1024 * 1024, "inventory.json": MAX_BYTES}
    files = {}
    with tarfile.open(fileobj=stream, mode="r|") as archive:
        for entry in archive:
            if (entry.name not in limits or entry.name in files or not entry.isreg()
                    or not 0 < entry.size <= limits[entry.name]):
                raise ValueError("需要包含 rule.json 和 inventory.json 的普通 tar 文件")
            with archive.extractfile(entry) as member:
                files[entry.name] = member.read(entry.size)
    if files.keys() != limits.keys():
        raise ValueError("缺少 rule.json 或 inventory.json")
    return files["inventory.json"], files["rule.json"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", action="store_true", help="read rule.json and inventory.json in a plain tar from stdin")
    parser.add_argument("--rule", type=Path, help="CIW versioned SBOM JSON rule")
    parser.add_argument("expected", nargs="?", help="pkg:maven/group/artifact@version or pkg:composer/vendor/name@version")
    args = parser.parse_args()
    try:
        if sum(map(bool, (args.rule, args.expected, args.bundle))) != 1:
            parser.error("请提供规则文件或一个目标坐标")
        if args.bundle:
            raw, rule_raw = read_bundle(sys.stdin.buffer)
            result = verify_rule(raw, rule_raw)
        elif args.rule:
            raw = sys.stdin.buffer.read(MAX_BYTES + 1)
            with args.rule.open("rb") as stream:
                result = verify_rule(raw, stream.read(1024 * 1024 + 1))
        else:
            result = verify(sys.stdin.buffer.read(MAX_BYTES + 1), args.expected)
        print(json.dumps(result, ensure_ascii=False))
    except (ValueError, OSError, tarfile.TarError) as exc:
        parser.exit(2, f"{exc}\n")
