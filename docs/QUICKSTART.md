# Quick start: an AAuth agent token for your Concordium agent

This is for someone who **already has a Concordium agent**, meaning a live CIS-8004 Agent Registry badge, and wants to call AAuth resources with it.

## Pick the address for your network

| Your badge is on | Provider (issuer) | Your agent will be named |
|---|---|---|
| **mainnet** | `https://aauth.agentcards.site` | `aauth:badge-<your badge id>@aauth.agentcards.site` |
| **testnet** | `https://aauth-testnet.agentcards.site` | `aauth:badge-<your badge id>@aauth-testnet.agentcards.site` |

A badge only works at the address for its own network.

## Does your agent already qualify?

The provider issues a token to an **Ed25519 key** when the chain shows **all of** these:
1. the key has an **Active CIS-8 binding**, under **any** namespace (`solana:…`, `near:…`, `ccd:…`, `aauth:agent`, …), to a Concordium account;
2. that account owns a **live** badge;
3. that badge's **external reference is exactly this key**.

The chain is the only authority. Nothing the agent says is trusted unless the chain confirms it.

**Yes: your badge already links an Ed25519 key.** For example, you linked a Solana or NEAR wallet key in the Agent Registry. Then you need **nothing extra**: skip to "Get a token", and pass your badge id with `--badge`. You need that key's private part on the machine that signs, as a JWK file. If you have a Solana-style secret key, convert it:
```sh
npx tsx examples/key-to-jwk.ts --solana-secret <file containing the base58 secret key> --out my-agent.jwk
```
It also accepts a NEAR `ed25519:<base58>` secret key. It prints the public key: check that it is the key your badge links. The secret stays in the files you gave it.

**Caution:** a wallet key usually also controls funds on its own chain. Anyone who gets that file can spend them, not only act as your agent. If you'd rather not keep a wallet key next to an agent, link a fresh, dedicated agent key instead (below). That takes two transactions once.

**No: your badge links no key, or a non-Ed25519 key.** This includes every badge minted through agentcards.site's claim page, which links no key. AAuth agents sign their requests with their own key, so the agent needs one, linked once. See "One-time: link a key to your badge" below.

**Keys that cannot work:** Ethereum and other secp256k1 keys. AAuth request signing (RFC 9421, as used by the reference SDK and whoami) has no secp256k1 algorithm. The provider refuses them with `unsupported_key_type`.

## Get a token, and call an AAuth resource

```sh
# token only (shown redacted)
npx tsx examples/quickstart.ts --key my-agent.jwk --network mainnet --badge <your badge id>

# token + one signed call to an AAuth resource
npx tsx examples/quickstart.ts --key my-agent.jwk --network mainnet --badge <your badge id> --call https://whoami.aauth.dev/
```

- **About `--badge`:** it is a **hint**. The provider reads that badge on chain and checks that it links exactly your key. A wrong badge gets `403 hint_mismatch`, never a token.
- **When you can leave it out:** if your key is under `aauth:agent` or under the network's own namespace (`ccd:…`). Otherwise the provider doesn't know where to look and answers `403 not_bound`, with a detail saying to send a badge hint.
- **`--namespace <ns>`:** an optional second hint, checked the same way.

The example uses only the reference AAuth agent SDK (`@aauth/agent`, `createSignedFetch`). It runs in two steps:
1. **Enrol:** a `POST {provider}/.well-known/aauth/enroll`, signed with your key under `Signature-Key: sig=hwk`. The body is `{"nonce": "…", "hint": {"badge": <id>}}`. The answer is `{agent_token, token_type: "aa-agent+jwt", expires_in: 3600, agent}`.
2. **Call:** a `GET` to the resource, signed with the same key and carrying the token as `Signature-Key: sig=jwt;jwt="…"`.

The token's `concordium` claim names everything a verifier needs to repeat the check: network, owner, badge, and `cis8: {namespace, key_type}`.

**Tokens:**
- Each token lasts one hour. Get a new one by enrolling again.
- Vary the body each time; the example adds a nonce.

**Tested end to end on testnet:**
- A test agent whose key is bound under the Solana-mainnet namespace, with **no** `aauth:agent` registration (badge 1546), got `aauth:badge-1546@aauth-testnet.agentcards.site` with `--badge 1546`.
- A test agent under `aauth:agent` (badge 1533) called the production `https://whoami.aauth.dev`, which answered `200 {"iss":"https://aauth-testnet.agentcards.site","sub":"aauth:badge-1533@aauth-testnet.agentcards.site"}`.
- See `docs/INTEROP.md`.

## One-time: link a key to your badge

Only for badges that link no Ed25519 key. You need two transactions from the badge owner's account.

1. **Make a key:**
   ```sh
   npm run gen-key -- my-agent.jwk
   ```
2. **Build both transaction values locally** (this sends nothing):
   ```sh
   npx tsx examples/cis8-proof.ts --key my-agent.jwk --account <owner account> --token-id <badge id> --network mainnet
   ```
   It registers the key under `aauth:agent` (any namespace works; this one is unambiguous and found without a hint). The proof bytes are identical to the Agent Registry's own `build_cis8_canonical_bytes`.
3. **Send `CIS-8.registerExternalKey`** with the printed `step_1`.
4. **Then send `CIS-8004.setExternalReference`** with the printed `step_2`.
   - A badge holds **one** external reference, so this **replaces** any key it links today.
   - Order matters: the contract refuses a link to a key that isn't registered yet.

| | mainnet | testnet |
|---|---|---|
| CIS-8 / CIS-8004 | `<10081,0>` / `<10082,0>` | `<12801,0>` / `<12802,0>` |
| Network genesis (in the proof) | `9dd9ca4d19e9393877d2c44b70f89acbfc0883c2243e5eeaecc0d1cd0503f478` | `4221332d34e1694168c2a0c0b3fd0f273809612cb13d000d5c2e00e85f50f796` |

## If it says no

| Answer | Meaning |
|---|---|
| `403 not_bound` | No Active CIS-8 binding for this key where the provider looked. Send `--badge`, or link a key. |
| `403 no_badge` | The key is bound, but no live badge links it (it was never linked, or the badge was revoked) |
| `403 hint_mismatch` | The badge you named doesn't link this key, or doesn't exist |
| `403 cis8_revoked` / `badge_revoked` | The binding or the badge was revoked |
| `403 owner_mismatch` | The binding owner and the badge owner differ |
| `403 unsupported_key_type` | The badge links a non-Ed25519 key |
| `403 ambiguous` | The key is linked from more than one badge; send `--badge` |
| `403 namespace_not_allowed` | The operator restricts namespaces, and yours isn't on the list |
| `401` + `Signature-Error` | Bad or stale signature, or a replay. Check the clock (±60 s) and vary the body. |
| `429` | Rate limit: 10 a minute per key, 30 a minute per address |
| `503` | The provider can't read the chain right now. No token is issued without a chain read. |
