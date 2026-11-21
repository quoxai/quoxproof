// Cross-language helper for tests/test_trust_cross_language.py: run every
// TRUST-LAYER vector in quoxproof's fixture copy through the REAL ward-sdk
// (TypeScript reference, compiled dist) and print what it returns, so the
// Python port can be diffed against it vector by vector.
//
//   node trust_cross_language.mjs <ward-sdk dir> <fixtures/trust dir>
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const [sdk, dir] = process.argv.slice(2);
const imp = (m) => import(pathToFileURL(join(sdk, 'dist', 'src', m)).href);
const { jcsCanonicalize, parseJcsJson, JcsError } = await imp('jcs.js');
const { verifyArtifact, verifyJsonEnvelope } = await imp('verify-artifact.js');
const { verifyCoseSign1 } = await imp('cose.js');
const load = (rel) => JSON.parse(readFileSync(join(dir, rel), 'utf8'));

function untag(v) {
  if (Array.isArray(v)) return v.map(untag);
  if (v && typeof v === 'object') {
    const ks = Object.keys(v);
    if (ks.length === 1 && ks[0] === '$f64') return Buffer.from(v.$f64, 'hex').readDoubleBE(0);
    if (ks.length === 1 && ks[0] === '$utf16') return String.fromCharCode(...v.$utf16);
    if (ks.length === 1 && ks[0] === '$nest') {
      let x = untag(v.$nest.leaf);
      for (let d = 0; d < v.$nest.depth; d++) {
        if (v.$nest.container === 'array') x = [x];
        else { const o = Object.create(null); o.a = x; x = o; }
      }
      return x;
    }
    const o = Object.create(null);
    for (const k of ks) o[k] = untag(v[k]);
    return o;
  }
  return v;
}
function runJcs(vec, producerRules) {
  try {
    const value = vec.input_json_text !== undefined ? parseJcsJson(vec.input_json_text) : untag(vec.input);
    const output = jcsCanonicalize(value, { producerRules });
    return { output, utf8_hex: Buffer.from(output, 'utf8').toString('hex') };
  } catch (e) {
    if (e instanceof JcsError) return { reject: e.code };
    throw e;
  }
}
const ctxOf = (i) => ({ keyset: i.keyset, pinnedRoots: i.pinned_roots, lastSeenSeq: i.last_seen_seq, trustedTimeAuthorities: i.trusted_time_authorities });
const summary = (r) => ({ result: r.result, notes: r.notes, warnings: r.warnings });

const manifest = load('MANIFEST.json');
const out = { commit: manifest.commit, jcs: {}, keyset: {}, envelope: {} };
for (const rel of Object.keys(manifest.files).filter((r) => /^canon\/jcs\/.+\.json$/.test(r))) {
  const f = load(rel);
  for (const v of f.vectors) out.jcs[`${f.group}/${v.name}`] = { plain: runJcs(v, false), producer: runJcs(v, true) };
}
for (const v of load('keyset/cases.json').vectors) {
  const a = v.inputs.artifact;
  out.keyset[v.name] = summary(
    verifyArtifact(
      {
        alg: a.alg, keyId: a.key_id, purpose: a.purpose, sig: a.sig,
        signedBytes: Buffer.from(a.signed_bytes_hex, 'hex'), claimedTime: a.claimed_time,
        embeddedPublicKey: a.embedded_public_key, timeProof: a.time_proof,
      },
      ctxOf(v.inputs),
    ),
  );
}
for (const v of load('envelope/cases.json').vectors) {
  const env = v.inputs.envelope;
  const opts = { ...ctxOf(v.inputs), purpose: v.inputs.purpose, claimedTime: v.inputs.claimed_time };
  out.envelope[v.name] = summary(
    env.form === 'json' ? verifyJsonEnvelope(env.json, opts) : verifyCoseSign1(Buffer.from(env.cose_hex, 'hex'), opts),
  );
}
process.stdout.write(JSON.stringify(out));
