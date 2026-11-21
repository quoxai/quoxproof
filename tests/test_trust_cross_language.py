"""Cross-language parity for TRUST-LAYER P1: quoxproof (Python) vs ward-sdk (TypeScript reference).

Two checks, both against a ward-sdk checkout that carries the P1 code:

1. Vector-by-vector diff: tests/trust_cross_language.mjs runs every canon/jcs,
   keyset and envelope vector in OUR fixture copy through the real ward-sdk
   dist, and the Python results must be identical (bytes or reject code;
   result code, notes and warnings).
2. The ward-sdk conformance runner itself (vitest
   conformance/trust-vectors.test.ts) passes, on a vector set whose
   MANIFEST.json is identical to ours.

The ward-sdk checkout is ``$QUOXPROOF_WARD_SDK_DIR``, else ``../ward-sdk`` beside
this repo. If node, the checkout, its P1 dist or vitest is missing, the check
SKIPS: cross-language parity is then unproven in this environment, never
silently assumed.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess

import pytest

from test_trust_vectors import DIR, KEYSET_CASES, ENVELOPE_CASES, JCS_VECTORS, _summary, run_envelope_case, run_jcs, run_keyset_case

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SDK = os.path.abspath(os.environ.get("QUOXPROOF_WARD_SDK_DIR") or os.path.join(ROOT, "..", "ward-sdk"))
_DIST = [os.path.join(SDK, "dist", "src", m) for m in ("jcs.js", "keyset.js", "verify-artifact.js", "cose.js")]
_VITEST = os.path.join(SDK, "node_modules", ".bin", "vitest")
_NODE = shutil.which("node")

needs_dist = pytest.mark.skipif(
    _NODE is None or not all(os.path.exists(p) for p in _DIST),
    reason=f"node or a ward-sdk build with the P1 trust modules not found at {SDK} "
    "(set QUOXPROOF_WARD_SDK_DIR); cross-language parity unproven here",
)
needs_vitest = pytest.mark.skipif(
    _NODE is None or not os.path.exists(_VITEST) or not os.path.exists(os.path.join(SDK, "conformance", "trust-vectors.test.ts")),
    reason=f"node, vitest or conformance/trust-vectors.test.ts not found in {SDK}; TS runner not run here",
)


@pytest.fixture(scope="module")
def ts_results():
    proc = subprocess.run(
        [_NODE, os.path.join(HERE, "trust_cross_language.mjs"), SDK, DIR],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, f"node helper failed: {proc.stderr}"
    return json.loads(proc.stdout)


@needs_dist
def test_ts_and_python_agree_on_every_vector(ts_results):
    mismatches = []
    for p in JCS_VECTORS:
        v = p.values[0]
        name = p.id
        py = {"plain": run_jcs(v, False), "producer": run_jcs(v, True)}
        if py != ts_results["jcs"].get(name):
            mismatches.append(("jcs", name, py, ts_results["jcs"].get(name)))
    for group, cases, run in (("keyset", KEYSET_CASES, run_keyset_case), ("envelope", ENVELOPE_CASES, run_envelope_case)):
        for p in cases:
            v = p.values[0]
            py = _summary(run(v))
            if py != ts_results[group].get(v["name"]):
                mismatches.append((group, v["name"], py, ts_results[group].get(v["name"])))
    counted = len(ts_results["jcs"]) + len(ts_results["keyset"]) + len(ts_results["envelope"])
    assert counted == len(JCS_VECTORS) + len(KEYSET_CASES) + len(ENVELOPE_CASES) == 165
    assert not mismatches, "\n".join(str(m) for m in mismatches)


@needs_vitest
def test_ward_sdk_conformance_runner_passes_on_the_same_vectors():
    with open(os.path.join(DIR, "MANIFEST.json"), encoding="utf-8") as a, open(
        os.path.join(SDK, "conformance", "fixtures", "trust", "MANIFEST.json"), encoding="utf-8"
    ) as b:
        assert json.load(a) == json.load(b), "ward-sdk and quoxproof hold different vector sets; re-sync both"
    proc = subprocess.run(
        [_VITEST, "run", "conformance/trust-vectors.test.ts"],
        cwd=SDK,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, f"ward-sdk trust conformance failed:\n{proc.stdout[-4000:]}\n{proc.stderr[-2000:]}"
