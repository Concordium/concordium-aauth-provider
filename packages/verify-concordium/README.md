# @concordium-aauth/verify-concordium

This is **optional** extra assurance for an AAuth verifier. You don't need it to accept agent tokens from a Concordium-backed agent provider: standard AAuth verification is complete on its own (see `docs/INTEROP.md`, where the unmodified reference resource `whoami` accepts our tokens).

## What it checks

The provider puts a `concordium` claim in the token. A verifier that wants to know *"is this agent's on-chain badge still live right now?"* runs this helper **after** standard verification. It checks three things:

1. **The claim names the network and the CIS-8004 badge contract *you* configured.** Your configuration is trusted, never the token's.
2. **The badge is live** (CIS-8004 `agentOf`) and owned by the account the claim names.
3. **The agent's key (`cnf.jwk`) is still bound in CIS-8** to that same owner (`ownerOfKey`), and the binding points at this badge (`agentByExternalReference`).
   - **Which namespace:** the one the token's `concordium.cis8` names. The chain must confirm a binding there; a wrong namespace in the claim is `key_not_bound`.
   - **Older tokens** without `cis8` are checked under `aauth:agent`.
   - **Optional allow-list:** `allowedNamespaces` restricts which namespaces you accept.
   - **Both are checked** because the binding and the badge can be revoked independently.

## Guarantees

- **Read-only.** It never sends a transaction.
- **Never throws.** It returns one of four results:

| Result | Meaning |
|---|---|
| `{ status: 'confirmed', network, badge, tokenId, owner }` | All checks passed on chain. |
| `{ status: 'no_claim' }` | The token has no `concordium` claim. Not an error: the agent is still a valid AAuth agent. |
| `{ status: 'refused', reason }` | A check failed. `reason` is one of `malformed_token`, `malformed_claim`, `network_mismatch`, `contract_mismatch`, `missing_cnf`, `badge_not_found`, `badge_not_active`, `owner_mismatch`, `key_not_bound`, `key_binding_revoked`, `key_owner_mismatch`, `badge_key_mismatch`. |
| `{ status: 'not_confirmed', reason: 'chain_unavailable' \| 'chain_error', detail }` | The chain couldn't be read. This is **never** treated as confirmed. |
| `{ status: 'not_confirmed', reason: 'node_network_mismatch', detail }` | The node you pointed it at is on a different chain than `network` (for example a testnet node with a mainnet configuration). It reads nothing from it. |

## Worked example

**1. Standard AAuth only.** This is all a verifier needs. Here it uses the reference SDK:

```ts
import { verifyToken } from '@aauth/resource'

const agent = await verifyToken({
  jwt,                                   // from Signature-Key: sig=jwt;jwt="…"
  httpSignatureThumbprint,               // from your RFC 9421 signature check
  resource: 'https://resource.example',
  accept: ['agent'],
})
// agent.sub === 'aauth:badge-1533@aauth.example'  → accept the request
```

**2. Optional extra check: is the badge still live on chain?**

```ts
import { verifyConcordium } from '@concordium-aauth/verify-concordium'

const onChain = await verifyConcordium(jwt, {
  network: 'ccd:4221332d34e1694168c2a0c0b3fd0f27',   // Concordium testnet
  cis8004: { index: 12802n, subindex: 0n },          // Agent Registry you trust
  cis8:    { index: 12801n, subindex: 0n },          // External Key Registry you trust
  grpcEndpoint: 'grpc.testnet.concordium.com:20000',
})
if (onChain.status === 'confirmed') {
  // badge 1533 is live, owned by onChain.owner, and still bound to this agent key
} else if (onChain.status === 'no_claim') {
  // not a Concordium-backed agent — decide by your own policy
} else {
  // refused or not_confirmed: treat as "no extra assurance"
}
```

**What it costs:** one round of three read-only node calls, run in parallel. There's no caching inside the helper. Cache results yourself if you call it per request.

## Notes

- **It doesn't verify the JWT signature.** Do step 1 first. The helper accepts the compact JWT or its decoded claims.
- **Defaults:** keys are looked up under CIS-8 namespace `aauth:agent` with key type `ed25519`. Override with `namespace` and `keyType`.
- **Dependencies:** the helper depends only on the sibling `@concordium-aauth/chain-read` package, the shared read-only registry client. It doesn't use the provider service's code.
- **Licence:** Apache-2.0.
