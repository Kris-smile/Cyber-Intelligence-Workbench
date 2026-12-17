"""Check one declared component version in a local CycloneDX inventory."""
import argparse
from datetime import UTC, datetime
import hashlib
import json
import re
import sys

MAX_BYTES = 8 * 1024 * 1024
PACKAGE = re.compile(r"pkg:(maven|composer)/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)")
VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,127}")


def coordinate(value):
    match = PACKAGE.fullmatch(value)
    if match is None:
        raise ValueError("需提供 Maven 或 Composer 的包坐标")
    return value.lower() if match[1] == "composer" else value


def verify(raw, expected):
    package, sep, version = expected.partition("@")
    package = coordinate(package)
    if not sep or not VERSION.fullmatch(version):
        raise ValueError("需提供单一、明确的版本")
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
    versions = set()
    uncertain = False
    while pending:
        item = pending.pop()
        if not isinstance(item, dict) or not isinstance(item.get("components", []), list):
            raise ValueError("组件清单格式无效")
        pending.extend(item.get("components", []))
        purl = item.get("purl", "")
        if not isinstance(purl, str):
            raise ValueError("组件 purl 格式无效")
        base, _, seen_version = re.split(r"[?#]", purl, maxsplit=1)[0].partition("@")
        if not PACKAGE.fullmatch(base) or coordinate(base) != package:
            continue
        stated = item.get("version")
        if seen_version and stated is not None and seen_version != stated:
            uncertain = True
        observed = seen_version or stated
        if isinstance(observed, str) and VERSION.fullmatch(observed):
            versions.add(observed)
        else:
            uncertain = True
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("expected", help="pkg:maven/group/artifact@version or pkg:composer/vendor/name@version")
    args = parser.parse_args()
    try:
        print(json.dumps(verify(sys.stdin.buffer.read(MAX_BYTES + 1), args.expected), ensure_ascii=False))
    except ValueError as exc:
        parser.exit(2, f"{exc}\n")
