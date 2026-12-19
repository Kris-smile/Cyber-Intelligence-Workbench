"""Replay a digest-verified official CVE Program delta through the live parser."""
import argparse
import hashlib
import json
from itertools import batched
from pathlib import Path
import re
from zipfile import ZipFile

from ciw.config import engine
from ciw.intel_sources import SourceBatch, _cve_record
from ciw.intel_store import ingest_batch


def release_records(archive, sha256):
    with archive.open("rb") as stream:
        if archive.stat().st_size > 64 * 1024 * 1024 or hashlib.file_digest(stream, "sha256").hexdigest() != sha256:
            raise ValueError("invalid archive size or SHA-256")
        with ZipFile(stream) as bundle:
            files = bundle.infolist()
            if len(files) > 30000 or sum(f.file_size for f in files) > 256 * 1024 * 1024:
                raise ValueError("invalid CVE delta size")
            seen = set()
            for entry in files:
                if entry.filename == "deltaCves/" and entry.is_dir():
                    continue
                match = re.fullmatch(r"deltaCves/(CVE-[0-9]{4}-[0-9]{4,23})\.json", entry.filename)
                if not match or entry.file_size > 8 * 1024 * 1024 or entry.filename in seen:
                    raise ValueError("invalid CVE delta entry")
                seen.add(entry.filename)
                yield _cve_record(json.loads(bundle.read(entry)), match[1], None)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive", type=Path)
    cli.add_argument("--sha256", required=True, help="SHA-256 from the official release asset metadata")
    args = cli.parse_args()
    processed = public = 0
    for records in batched(release_records(args.archive, args.sha256), 25):
        with engine().begin() as conn:
            ingest_batch(conn, "cve_program", SourceBatch(records, {}, False, {}), advance_cursor=False)
        processed += len(records)
        public += sum(bool(row.cisa_poc_locator) for row in records)
    print(json.dumps({"processed": processed, "cisa_ssvc_poc_in_release": public}))


if __name__ == "__main__":
    main()
