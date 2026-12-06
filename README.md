# @correctover/model-receipt

**Agent-side signed model response receipts — the routing/service-layer audit instrument.**

For every model call your agent makes, issue a receipt that binds:
1. **model_claim** — what the provider *claims* it served ("gpt-4o-2024-11-20")
2. **request_digest / response_digest** — SHA-256 of exactly what went in and came back (plaintext never stored)
3. **fingerprint** — measurable side-evidence (length, token estimate, latency, finish reason)
4. **prev_receipt_hash** — chained, so deletion or reordering is detectable
5. **Ed25519 signature** over the canonical body

A third party holding the receipts + the public key can verify, without access to your
system, that nothing was silently altered after the fact — and, by comparing
fingerprints against an independent reference library, whether the served model
behaves like the claimed one (routing-layer downgrade audit).

## Honest boundary (part of the product, not a disclaimer)

A receipt proves **what was claimed and that bytes weren't altered**. It does not
prove the claim is true — `model_claim` is provider-selfreported. Truth approximation
comes from `matchFingerprint()` against independent references. This mirrors CCS v0.1:
signatures protect falsifiability, not bytes.

## Usage

```js
import { issueReceipt, verifyReceipt, verifyChain, matchFingerprint, newKeypair } from '@correctover/model-receipt';

const kp = newKeypair(); // or load persistent issuer key
const receipt = issueReceipt({
  provider: 'openai',
  endpoint: 'https://api.openai.com/v1/chat/completions',
  request,            // object or string — only its digest is stored
  response,           // object or string — only its digest is stored
  modelClaim: 'gpt-4o-2024-11-20',
  fingerprint: { response_len, token_estimate, latency_ms, finish_reason },
  prevReceiptHash,    // chain to previous receipt
  privateKey: kp.privateKey,
});

verifyReceipt(receipt, kp.publicKey);        // { ok, checked }
verifyChain(receipts, kp.publicKey);         // { ok, broken_at, reason }
matchFingerprint(fp, referenceLibrary['gpt-4o-2024-11-20']); // { match, mismatches }
```

Zero runtime dependencies. Node >= 18.

## Test evidence

- **46/46 vectors pass** (`npm test`): benign + tamper/crypto (incl. wrong key type, null/malformed keys, nonce tamper) + serialization boundaries (deep nesting, unicode, circular refs) + input boundaries + chain-structure (self-link, genesis, 20-length) + fingerprint boundaries + time boundaries + **6 key-management** (persistence, mode-600, overwrite refusal, rotation, old-key history).
- **Mutation matrix** (`npm run mutation`): 4 independent mutations (signature check, chain-link check, replay check, deterministic serialization) — each turns ONLY its contract-family vectors red. The suite pins production behavior, not its own construction.
- Deterministic canonicalization (sorted-key JSON) so digests are stable across runs.
- Privacy: request/response stored as digests only — receipts are safe to hand to auditors.
- CI: GitHub Actions on node 18/20/22 (vectors + mutation matrix + artifact assertion) + clean-copy replay job.

## Status

v0.2.0, local implementation, not yet published. Issuer key management, persistent
fingerprint reference library, and provider conformance profiles are next milestones.
