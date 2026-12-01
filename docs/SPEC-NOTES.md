# concordium-aauth-provider — SPEC NOTES (Phase 0)

Written 2026-11-26. Sources read that day. Where the drafts and the original design brief disagree, the drafts win; every difference is listed in §9.

## 0. Sources and versions

| Source | Version used | Notes |
|---|---|---|
| AAuth Protocol `draft-hardt-oauth-aauth-protocol` | **-11** (25 Sep 2026) | The newest datatracker revision. The editor's copy on GitHub `dickhardt/AAuth@e287b1e` (6 Nov 2026) was cross-checked on every point below and matches. |
| AAuth Bootstrap `draft-hardt-aauth-bootstrap` | **-02** (28 Sep 2026) | Informational. -01 removed the normative bootstrap protocol. |
| HTTP Signature Keys `draft-hardt-httpbis-signature-key` | **-09** (13 Sep 2026) | Standards track. |
| Interop demo profile | `dickhardt/AAuth/interop-demo-profile.md` @ e287b1e | Informational. |
| Reference SDK | `aauth-dev/packages-js` (HEAD, 26 Nov) | MIT. npm: `@aauth/protocol` 2.0.0, `@aauth/agent` 4.1.1, `@aauth/resource` 3.1.0, `@aauth/fetch` 4.0.0, `@aauth/bootstrap` 2.0.0. |
| Reference resource | `aauth-dev/whoami` (HEAD, 26 Nov) | Cloudflare Worker (Hono, `wrangler dev`). |
| Concordium | docs.concordium.com Agent Registry pages (badge, MCP, CIS-8, CIS-8004, indexer); deployed contract source `agent-registry-main/contracts/{cisx,agent-registry}`; public MCP at agent-registry-mcp.concordium.com | — |

## 1. Agent identifier (Protocol §5.2)

- Form: `aauth:local@domain`, where `domain` is the agent provider's domain. The domain must meet the server-identifier rules (§11.1.1) without the scheme.
- Local part: ASCII `A-Za-z0-9 - _ + .`. It must not be empty and must be at most 255 chars.
- `+` is reserved as the sub-agent delimiter, so a top-level local part MUST NOT contain `+`.
- Parties MUST NOT parse the local part for protocol decisions. Comparison is exact and case-sensitive.
- The identifier is stable across key rotations.
- **whoami is stricter:** it only accepts lowercase local parts (`/^[a-z0-9\-_+.]{1,255}$/`). Use lowercase.
- Our planned form `aauth:badge-<tokenId>@agentcards.site` is valid on both counts.

## 2. Agent token (Protocol §5.3.1, §11.5)

The JOSE header is:

| Field | Value |
|---|---|
| `typ` | `aa-agent+jwt` |
| `alg` | **`Ed25519`** (fully specified, RFC 9864). The polymorphic `EdDSA` is forbidden, as are `none` and symmetric algorithms. |
| `kid` | the provider key's id in its JWKS |

These are the claims:

| Claim | Status | Value for us |
|---|---|---|
| `iss` | required | `https://agentcards.site`, exactly: lowercase, https, host only, no port, path or trailing slash (§11.1.1) |
| `dwk` | required | `aauth-agent.json` |
| `sub` | REQUIRED | `aauth:badge-<tokenId>@agentcards.site` |
| `jti` | required | uuid |
| `iat` | REQUIRED | This is not a validity check. A verifier MAY refuse an `iat` more than 60 s in the future. |
| `exp` | checked (§11.5.2 step 3) | `iat + 3600`. The verifier judges it by its own clock with **no skew allowance**. |
| `cnf.jwk` | required | The agent's public JWK. **It MUST carry a fully specified `alg` member** (`"alg":"Ed25519"`) and must not contain `d`. |
| `ps` | OPTIONAL | omitted in v1 (no person server) |
| `parent_agent` | OPTIONAL | omitted in v1 (no sub-agents) |
| `concordium` | our extension | see §7 |

- **Lifetime.** Agent tokens SHOULD NOT exceed 24 h (§5.1, §5.3.1). Bootstrap §8 says 1 h is typical, 15–30 min for high assurance, and the agent should refresh when fewer than 5 min remain. We use 1 h.
- **Extra claims.** Agent providers MAY include additional claims, and "PSes and ASes MUST ignore unrecognized claims" (§5.3.1). Resources are not named in that MUST. §9.2 has a general SHOULD-ignore. whoami ignores them.
- **No `iss`↔`sub` check.** Neither §5.3.3 nor §11.5.2 asks the verifier to check that `iss` matches the domain of `sub`. §5.1 says the provider is named in both, so we keep them consistent anyway.

## 3. Agent provider metadata (Protocol §11.2, §11.2.1)

The document is served at `GET /.well-known/aauth-agent.json`. Its `issuer` **MUST byte-equal the URL it was retrieved from**; otherwise the verifier reports `issuer_mismatch` or `issuer_missing`.

| Field | Status |
|---|---|
| `issuer` | REQUIRED, the provider's HTTPS URL |
| `jwks_uri` | REQUIRED, https |
| `name`, `description` (Markdown, sanitised), `logo_uri`, `logo_dark_uri`, `documentation_uri`, `tos_uri`, `policy_uri` | OPTIONAL, common to all four metadata documents |
| `accept_signature_algs` | OPTIONAL |
| `callback_endpoint`, `event_endpoint`, `localhost_callback_allowed` | OPTIONAL, AP-specific; not used in v1 |

The planned v1 document:

```json
{
  "issuer": "https://agentcards.site",
  "jwks_uri": "https://agentcards.site/.well-known/jwks.json",
  "name": "AgentCards — Concordium-verified agents",
  "documentation_uri": "https://agentcards.site/aauth"
}
```

- **No enrolment field.** The Protocol defines no enrolment or token endpoint field for providers. How tokens are obtained is left to Bootstrap.
- **Verifier caching** (§11.4): verifiers fetch `{iss}/.well-known/{dwk}`, then `jwks_uri`, then the key by `kid`. They MUST NOT refetch more than once a minute, discard the cache after 24 h, and refresh on an unknown `kid`. Our planned `Cache-Control: max-age=300` fits. Publishing current and next keys together makes rotation safe.

## 4. Signatures (Protocol §11.3; Signature-Key -09)

- **Algorithms.** Every party MUST support `Ed25519` and SHOULD support `ES256`. Every JWK sent in `Signature-Key` MUST carry a fully specified `alg`.
- **Covered components.** These are MUST: `@method`, `@authority`, `@path`, `signature-key`. A request with a body to a PS, AS or revocation endpoint also covers `content-digest` and `content-type`.
- **Signature parameters.** `created` is REQUIRED, with a 60 s default window. Agents MUST NOT send the `alg` parameter and SHOULD NOT send `keyid`.
- **How agents present the key.** Agents MUST use the `jwt` scheme to present their token: `Signature-Key: sig=jwt;jwt="<agent token>"`. They MUST NOT use `hwk` or `jwks_uri` toward a resource, PS or AS.
- **Labels.** The label must match across `Signature-Input`, `Signature` and `Signature-Key`.
- **Failures** return 401 with a `Signature-Error` header.
- **Verifier order** (§11.3.4, then §11.5.2, then §5.3.3):
  1. Check the headers are present.
  2. Check the required covered components.
  3. Check `created` is inside the window.
  4. Check the scheme is `jwt`.
  5. Check the token `typ`.
  6. Check `dwk`, then fetch the JWKS and verify the JWT.
  7. Check `exp`.
  8. Check `iss` is a server identifier.
  9. Verify the HTTP signature with `cnf.jwk`.
  10. Check `cnf.jwk` equals the signing key.
  11. If `ps` or `parent_agent` is present, check it is well formed.
- **Signature-Key schemes** (-09): `hwk`, `jkt-jwt`, `jwks_uri`, `jwks`, `jwt`, `self-jwt`, `x509`, `cached`.
  - `jwt` MUST contain `cnf.jwk` and `exp`, and SHOULD contain `iss` and `dwk`.
  - `jkt-jwt` (header `typ` `jkt-s256+jwt`) is used only in the provider's key-refresh ceremony.

## 5. Bootstrap: enrolment and refresh (Bootstrap -02)

- **No normative endpoint.** Bootstrap defines no normative enrolment or refresh endpoint name or shape: "The sketches are illustrative; APs are free to vary them" (§10). It mentions `POST /refresh` and `POST /subagent` only as examples. **`POST /enroll` is our own name, which is allowed.**
- **Evidence is non-normative.** The agent "presents whatever evidence the AP requires" (§1.1). The wording in the design brief differs slightly; see §9. Attestation is optional.
- **Which key goes in `cnf.jwk`**, by enrolment pattern:

| Pattern | Key in `cnf.jwk` |
|---|---|
| Web (§4.1, §10.1) | An **ephemeral** key. A non-extractable durable WebCrypto key names it via `jkt-jwt`. Enrolment is signed with the **`hwk`** scheme. |
| Mobile (§4.2) | An ephemeral software key. The durable key lives in the Secure Enclave or StrongBox. |
| Self-hosted (§4.3, §10.3) | The **durable** key directly. Publishing the JWKS is the enrolment. |
| Desktop, workload | TBD in the draft |

- **Refresh.**
  - §8.1, two-key: an ephemeral key plus a `jkt-jwt` signed by the durable key. The provider re-checks policy on every refresh.
  - §8.2, single-key: a fresh token with a new `exp`.
- **v1 choice:** `cnf.jwk` = the agent's **durable** Ed25519 key, the one bound on-chain in CIS-8. Refresh means calling `/enroll` again, signed with the same key. This is closest to the self-hosted pattern plus §8.2 single-key refresh, and the chain is re-read every time.
  - Ephemeral keys chained by `jkt-jwt` can come later without changing the on-chain binding.
- **Enrolment request signing:** the agent has no token at enrolment time, so `/enroll` accepts the **`hwk`** scheme (inline JWK), as in the Bootstrap web pattern. The `jwt`-scheme MUST in Protocol §11.3.2 covers resource, PS and AS requests, not an AP's own enrolment endpoint.
  - The enrolment signature covers `@method @authority @path signature-key content-digest content-type`, plus `created`.
- **No new metadata.** Bootstrap registers no new metadata fields or claims.

## 6. Concordium side: how the key, owner and badge chain is read

Facts below come from the deployed contract source and a live testnet read on 2026-11-26.

**Testnet**

| Item | Value | How confirmed |
|---|---|---|
| CAIP-2 chain id | `ccd:4221332d34e1694168c2a0c0b3fd0f27` | First 32 hex of genesis `4221332d…5f50f796` |
| CIS-8004 (Agent Registry) | `<12802,0>`, module `0e574737…` | live via MCP `contract_info` |
| CIS-8 (External Key Registry) | `<12801,0>`, module `3236c12f…` | live via MCP `contract_info`. Same CIS-8 module as mainnet `<10081,0>`. |
| gRPC | `https://grpc.testnet.concordium.com:20000` | — |

Mainnet is CIS-8004 `<10082,0>` and CIS-8 `<10081,0>`. Not used.

**CIS-8 key record** (`ExternalKeyId`): `{ namespace: String, key_type: String, public_key: Vec<u8> }`.
- View `ownerOfKey({external_key})` returns `None` or `Some{owner, external_key, proof_scheme, metadata, status: Active|Revoked, last_updated}`.
- `namespace` is free-form; the contract only checks it is non-empty. The docs say to use a CAIP-2 string.
- The proof scheme fixes the allowed key type: `solana-ed25519` and `fetch-ai-ed25519` require `ed25519` (32 bytes); `ethereum-personal-sign` and `cosmos-secp256k1` require secp256k1.
- The **`solana-ed25519` check is a plain Ed25519 verification** over `"CIS-8/v1/canonical" ‖ serial(CanonicalPayload)`, with no Solana-specific framing. So an AAuth agent's Ed25519 key can be bound today with key_type `ed25519` and that proof scheme, with **no contract change**. The awkward part is the scheme name; see waiting item W2.
- The agent's private key signs the canonical bytes, and the owner's Concordium account sends the transaction.

**CIS-8004 agent (badge)**
- `ExternalReference` is `{contract_address, kind: Cis8(ExternalKeyId) | <other>}`.
- At register and at `setExternalReference`, the contract calls CIS-8 `ownerOfKey` and requires `status == Active` and `owner == sender`.
- A reverse index (`refs_by_external`) means **one key maps to at most one agent**.
- Views:
  - `agentByExternalReference(ref)` returns `Option<AgentView>`.
  - `agentOf(token_id)` returns `AgentView{token_id, owner_account, agent_uri, metadata_hash, external_reference, agent_wallet, status Active|Revoked, registered_at, revoked_at, revocation_reason}`.
- **CIS-8 revocation does not reach CIS-8004.** Revoking the CIS-8 binding after registration does not touch the CIS-8004 record.
- **So the provider must check both contracts on every issue:**
  1. Call `agentByExternalReference({contract_address: <12801,0>, kind: Cis8({namespace, key_type:"ed25519", public_key})})`. It must return Some with `status == Active`.
  2. Call CIS-8 `ownerOfKey(same key)`. It must return Some with `status == Active` and `owner == agent.owner_account`.
  3. If either check fails, or the chain read fails, **deny**.
- **Badge address:**
  - Short form: Base58Check of `0x02 ‖ ULEB128(index) ‖ ULEB128(subindex) ‖ token_id u64 LE`.
  - CAIP-19: `ccd:<genesis32>/cis-2:<short>`.
  - Example: testnet token 1060 is `JyP9UZpX6xg9W7Gmpi1ie`.
- **Live reads proven** (public MCP, testnet):
  - `contract_info` returns the addresses above.
  - `owner_of_key` with a random Ed25519 key in namespace `aauth` returns `null`.
  - `agent_of(1060)` returns an Active agent.
- **Read backends.**
  - Direct gRPC `invokeInstance` with `@concordium/web-sdk` is the source of truth.
  - The public MCP (`agent-registry-mcp.concordium.com/mcp`, tools `owner_of_key`, `agent_by_external_reference`, `agent_of`, `is_active`) can be a second backend.
  - The indexer has no lookup by external key.

## 7. The `concordium` claim (provisional name, kept in one constant)

```json
"concordium": {
  "network": "ccd:4221332d34e1694168c2a0c0b3fd0f27",
  "owner": "<owner account, base58>",
  "badge": "ccd:4221332d34e1694168c2a0c0b3fd0f27/cis-2:<short>",
  "verify": "https://agent-registry-mcp.concordium.com/v1/check-badge/<short>"
}
```

- Under Protocol §5.3.1 this needs no processing: PSes and ASes MUST ignore it, and resources may ignore it.
- `verify` uses the permanent badge-check door that is already published in the badge docs.

## 8. Reference code: does it build and run?

| Repo | Result |
|---|---|
| `aauth-dev/packages-js` | `npm ci` OK, then `vitest run`: **42 files, 794 tests passed, 11 skipped**. Node 24.15. |
| `aauth-dev/whoami` | `npm ci` OK, `tsc --noEmit` OK, `vitest run`: **81 tests passed**. `wrangler dev` not yet launched; that is Phase 4. |

**What whoami checks on an agent token** (whoami's own `src/aauth.ts`, in the aauth-dev/whoami repo):
- It fetches `{iss}/.well-known/aauth-agent.json` and then `jwks_uri`.
- It requires `iss` to be `https://<host>` with **no port**.
- It forbids `EdDSA`.
- It requires `cnf.jwk.alg`.
- It allows 60 s of skew on `iat`.

On success it returns `iss` and `sub`. This is its "agent identity access" mode and needs **no person server**, so it is exactly the Phase 4 target. The interop demo profile has no provider surface of its own; whoami is the right test.

**SDK reuse:**
- `@aauth/protocol` (typ/dwk constants, JWT helpers) and `@aauth/agent` (`signed-fetch`, which emits `Signature-Key: sig=jwt`) cover the agent side of Phase 4.
- `@aauth/local-keys/agent-token.ts` shows the ephemeral-key pattern.
- `jose` 6.x is current. It must sign with the `Ed25519` alg identifier, not `EdDSA`; to be confirmed in Phase 1.

## 9. Differences between the design brief and the drafts (drafts win)

| # | The brief says | Drafts say | Change |
|---|---|---|---|
| D1 | Agent token header `alg EdDSA` | `EdDSA` MUST NOT be used; use `Ed25519` (Protocol §11.3.1, Sig-Key §3.3; whoami rejects `EdDSA`) | `alg: "Ed25519"` in the token header, the JWKS keys and `cnf.jwk` |
| D2 | `cnf.jwk` = the agent's Ed25519 key | It must also carry `"alg":"Ed25519"` | add `alg` |
| D3 | "PS and AS MUST ignore unrecognised claims" | Correct, but resources are not bound by that MUST; §9.2 gives them a SHOULD-ignore | The claim is safe in practice. whoami ignores it. |
| D4 | Bootstrap: provider accepts "whatever evidence it requires" | Actual text: agent "presents whatever evidence the AP requires" (§1.1) | wording only |
| D5 | Enrolment signed with the agent's key "via Signature-Key" | No normative scheme for AP-internal enrolment. The Bootstrap web pattern uses **`hwk`**. The `jwt` scheme needs a token the agent doesn't have yet. | `/enroll` accepts `sig=hwk` |
| D6 | "Use the Bootstrap name if it specifies one" | It specifies none | keep `POST /enroll` |
| D7 | Metadata "including issuer and jwks_uri" | Also: `issuer` must **byte-equal the fetch URL**, and the issuer is host-only (no path or port) | The provider must be served at the **root of the origin** named in `iss`. Only that one file is fixed; see §10 and W3. |
| D8 | "Clock skew tolerance 60 s on iat" | 60 s on `iat` (MAY refuse future `iat`) and on `created`. **No tolerance on `exp`.** | as specified |
| D9 | Agent identifier local part: letters, digits, `- _ + .` | Correct per the draft, but whoami accepts lowercase only | always lowercase (`badge-<id>` already is) |
| D10 | "Read CIS-8 for key to owner" | CIS-8 is keyed by `(namespace, key_type, public_key)`. You can't look up by public key alone. No AAuth namespace or proof scheme exists. | A namespace convention is needed (W2) |
| D11 | Issue if "registered and badgeActive" | CIS-8 and CIS-8004 status are independent | Check CIS-8 Active **and** CIS-8 owner == agent owner **and** CIS-8004 Active (§6) |
| D12 | Phase 4: "whoami run locally" | whoami requires `iss` = `https://host` with no port, and fetches it over the network | Local Phase 4 needs the provider on HTTPS port 443 under a real hostname that the whoami runtime trusts. See W4. |
| D13 | Facts "taken from the drafts on 18 Nov" | Newest revisions are still Protocol -11, Bootstrap -02 and Sig-Key -09. The editor's copy (6 Nov) agrees. | none |

All the "facts taken 18 Nov" in the brief are confirmed, except for the alg identifier (D1) and the evidence wording (D4).

## 10. Host-site footprint: what a verifier fetches, and the smallest routing rule

Design rule (project owner, 26 Nov): standalone, plug-and-play. The only change to the host site is a reverse-proxy rule.

**[draft] What a verifier fetches from the provider's domain**
- **Exactly one fixed path:** `GET https://<issuer-host>/.well-known/aauth-agent.json`. It is built as `{iss}/.well-known/{dwk}` (Protocol §11.4, §11.5.2).
- **The issuer is host-only, at the root.** It is lowercase https with no port or path (§11.1.1), so this file must be at the root of the host. It cannot live under a prefix like `/aauth/`.
- **`issuer` inside that document must byte-equal the fetch URL** (§11.2).
- **Then `GET <jwks_uri>`**, the URL named in that document. The draft requires `https` only (§11.2 field rules).
- **[my read]** I found no requirement in the drafts that `jwks_uri` be on the same origin as the issuer. whoami does not check it either; it fetches whatever `jwks_uri` says (whoami's `src/aauth.ts`, `fetchIssuerJwks`).
- **Nothing else.** A verifier never calls the enrolment endpoint.

**[draft] Who calls the enrolment path**
- Only agents call it. Bootstrap defines no name or location for it (§10: "illustrative"), and the Protocol has no metadata field for it.
- **[my read]** So it could live on any host. For one-origin simplicity we put it on the issuer host.

**[my read] Smallest routing rule on a host site**
- **Strict minimum: one exact-path rule**, `/.well-known/aauth-agent.json` → provider service. This only works if `jwks_uri` and `/enroll` point at a second public hostname for the service itself. That costs an extra DNS name and certificate per deployment.
- **Recommended: two rules, no extra hostname:**
  1. exact `/.well-known/aauth-agent.json` → service
  2. prefix `/.well-known/aauth/` → service. This prefix holds the JWKS at `/.well-known/aauth/jwks.json` and enrolment at `/.well-known/aauth/enroll`.
- Paths are configurable. Putting both under one `/.well-known/` sub-prefix keeps them out of the host's own URL space.
- Example nginx block:
  ```nginx
  location = /.well-known/aauth-agent.json { proxy_pass http://aauth-provider:8080; proxy_set_header Host $host; proxy_set_header X-Forwarded-Proto $scheme; }
  location ^~ /.well-known/aauth/          { proxy_pass http://aauth-provider:8080; proxy_set_header Host $host; proxy_set_header X-Forwarded-Proto $scheme; }
  ```

**[my read] Two things the proxy must get right. Neither is a host code change.**
1. **Pass the original `Host` through.**
   - Enrolment requests are RFC 9421-signed over `@authority` (Protocol §11.3.3.1, [draft]).
   - The service must verify against the authority the agent actually used.
   - The service checks `@authority` against the configured public issuer host and refuses anything else. It never trusts an arbitrary `Host`.
2. **The service never builds `issuer` from the request.** The metadata `issuer`, the token `iss` and the `aauth:…@domain` suffix all come from config (`AAUTH_ISSUER`), as the byte-equality rule requires.

**Do the drafts force more onto the host site?** **No.** The only fixed requirement is the one root path. The rest is configurable and can sit behind the proxy rule.
- **Rate limiting:** the WAF/TLS terminator in front of the host should not strip the `Signature`, `Signature-Input` or `Signature-Key` headers, or rewrite `Content-Digest`. **[my read]**, to be tested in Phase 3 behind nginx.

**Everything host-specific is config.** This covers issuer URL, network, chain backend, contract addresses, signing-key location, token lifetime, rate limits and the paths. `agentcards.site` appears only in `config/agentcards-testnet.env.example`, `config/agentcards-mainnet.env.example` and the reference-deployment files (`deploy/agentcards/`, docs).

## 11. Open decisions (as of 26 Nov)

- **W1 Repo home — RESOLVED (project owner, 26 Nov):** a standalone repo, not part of agentcards.site. The host site gets only the routing rule in §10.
- **W2 CIS-8 namespace for AAuth keys.** Proposal: `aauth:agent` (a CAIP-2-shaped string), key_type `ed25519`, proof `solana-ed25519` (a plain Ed25519 check).
  - Alternative: ask Concordium for a neutrally named `ed25519` proof scheme alias. That would be a contract upgrade and is out of scope.
- **W3 Issuer origin.**
  - Option 1: `https://agentcards.site`, which needs root-origin paths on the live site.
  - Option 2: a subdomain such as `https://aauth.agentcards.site`, giving `aauth:badge-N@aauth.agentcards.site`.
- **W4 Local HTTPS for Phase 4.**
  - Option 1: `mkcert` plus a hosts-file name such as `aauth-provider.test` on port 443, with workerd/wrangler trusting the local CA.
  - Option 2: a temporary public tunnel, which needs the project owner's yes.
- **W5 Testnet fixtures for Phase 2–4.** A testnet agent whose Ed25519 key is CIS-8-bound and has an Active CIS-8004 badge, plus one revoked badge. This needs a funded testnet account and wallet signatures.
