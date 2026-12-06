// run-tests.mjs — vector runner: 18 vectors, every expect must hit.
import {
  issueReceipt, verifyReceipt, verifyChain, matchFingerprint,
  newKeypair, sha256b64, canonicalize, digestPayload,
} from '../src/index.mjs';
import { buildVectors } from '../vectors/vectors.mjs';

const { vectors } = buildVectors({
  issueReceipt, verifyReceipt, verifyChain, matchFingerprint,
  newKeypair, sha256b64, canonicalize, digestPayload,
});

let pass = 0, fail = 0;
const failures = [];
for (const v of vectors) {
  let result = false, err = null;
  try { result = v.run(); } catch (e) { err = e.message; }
  // Vector contract: run() returns true iff observed behavior matches the
  // declared expectation (benign vector verifies OK, attack vector is BLOCKED).
  // A vector only passes when run() === true. No inverted semantics.
  const ok = result === true;
  if (ok) pass++;
  else { fail++; failures.push(`${v.name} (expect ${v.expect}${err ? `, error: ${err}` : ''})`); }
  console.log(`${ok ? '✓' : '✗'} ${v.name} [expect=${v.expect} got=${result === true ? 'PASS' : result === false ? 'FAIL' : String(result)}]`);
}
console.log(`\n${pass}/${vectors.length} vectors pass`);
if (fail > 0) { console.log('FAILURES:\n' + failures.join('\n')); process.exit(1); }
