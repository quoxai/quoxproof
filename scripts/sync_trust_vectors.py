#!/usr/bin/env python3
"""Copy the shared TRUST-LAYER vectors into tests/fixtures/trust/.

The WARD spec repo (vectors/trust/) is the single source of the vectors; this
script copies them here so the conformance test never reads an absolute or
sibling path at test time. It mirrors ward-sdk's conformance/sync-trust-vectors.mjs
(npm run vectors:sync / vectors:check), including the MANIFEST.json format.

    python scripts/sync_trust_vectors.py [--ward <dir>]           # copy + write MANIFEST.json
    python scripts/sync_trust_vectors.py [--ward <dir>] --check   # exit 1 if the copy differs

--ward defaults to ../ward beside this repo. Only vector data is copied
(*.json under canon/ (jcs, legacy, ward-canon-1), keyset/,
envelope/, chain/ and README.md); the generators in
tools/ stay in the spec repo. MANIFEST.json records the source commit and a
sha256 per file; tests/test_trust_vectors.py re-hashes the copy against it on
every run, and --check compares the copy with the spec repo.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEST = os.path.join(ROOT, "tests", "fixtures", "trust")
_WANTED = re.compile(r"^(canon|keyset|envelope|chain)/")


def _walk(base: str, rel: str = ""):
    here = os.path.join(base, rel) if rel else base
    for name in sorted(os.listdir(here)):
        r = f"{rel}/{name}" if rel else name
        if os.path.isdir(os.path.join(base, r)):
            yield from _walk(base, r)
        else:
            yield r


def _wanted(rel: str) -> bool:
    return rel == "README.md" or (bool(_WANTED.match(rel)) and rel.endswith(".json"))


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _read(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--ward", default=os.path.join(ROOT, "..", "ward"))
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    ward = os.path.abspath(args.ward)
    src = os.path.join(ward, "vectors", "trust")
    if not os.path.isdir(src):
        print(f"no vectors at {src} (pass --ward <ward checkout>)", file=sys.stderr)
        return 2
    files = [r for r in _walk(src) if _wanted(r)]

    if args.check:
        with open(os.path.join(DEST, "MANIFEST.json"), encoding="utf-8") as fh:
            manifest = json.load(fh)
        drift = 0
        listed = set(manifest["files"])
        for rel in files:
            s = _read(os.path.join(src, rel))
            dpath = os.path.join(DEST, rel)
            d = _read(dpath) if os.path.exists(dpath) else None
            if d != s:
                drift += 1
                print(f"DRIFT {rel}", file=sys.stderr)
            if manifest["files"].get(rel) != _sha(s):
                drift += 1
                print(f"MANIFEST {rel}", file=sys.stderr)
            listed.discard(rel)
        for rel in sorted(listed):
            drift += 1
            print(f"EXTRA {rel} (not in the spec repo)", file=sys.stderr)
        if drift:
            print(
                f"check FAILED: {drift} difference(s); run python scripts/sync_trust_vectors.py",
                file=sys.stderr,
            )
            return 1
        print(f"check OK: {len(files)} files match {src}")
        return 0

    try:
        commit = subprocess.run(
            ["git", "-C", ward, "rev-parse", "HEAD"], capture_output=True, text=True, check=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        commit = None
    shutil.rmtree(DEST, ignore_errors=True)
    manifest = {"source": "github.com/quoxai/ward vectors/trust", "commit": commit, "files": {}}
    for rel in files:
        buf = _read(os.path.join(src, rel))
        out = os.path.join(DEST, rel)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "wb") as fh:
            fh.write(buf)
        manifest["files"][rel] = _sha(buf)
    with open(os.path.join(DEST, "MANIFEST.json"), "w", encoding="utf-8") as fh:
        fh.write(json.dumps(manifest, indent=2) + "\n")
    print(f"synced {len(files)} files from {src} @ {commit or 'unknown'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
