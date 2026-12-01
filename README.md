# concordium-aauth-provider

An open-source **AAuth agent provider** (AAuth Protocol draft -11). It issues standard AAuth agent tokens (`typ: aa-agent+jwt`) to agents whose key is linked, on Concordium, to a live agent registration ("badge" in the CIS-8004 Agent Registry).
Verifiers need no Concordium code: the tokens check like any other AAuth agent token. The badge travels as an optional extra claim that a verifier may confirm on chain, or ignore.

## Live reference addresses

| | **Mainnet** (real agents) | **Testnet** (test agents) |
|---|---|---|
| Issuer | **`https://aauth.agentcards.site`** | **`https://aauth-testnet.agentcards.site`** |
| Agent names | `aauth:badge-<tokenId>@aauth.agentcards.site` | `aauth:badge-<tokenId>@aauth-testnet.agentcards.site` |
| Concordium network | mainnet, `ccd:9dd9ca4d19e9393877d2c44b70f89acb` | testnet, `ccd:4221332d34e1694168c2a0c0b3fd0f27` |
| CIS-8 / CIS-8004 contracts | `<10081,0>` / `<10082,0>` | `<12801,0>` / `<12802,0>` |
| Metadata name | "Concordium AAuth Provider" | "Concordium AAuth Provider (testnet)" |

- **Same code, two copies.** Each copy has its own configuration and its own signing keys. Badge numbers repeat across networks, so a verifier tells real agents from test agents by the issuer alone.
- **Paths, the same on both:**
  - `GET /.well-known/aauth-agent.json` (metadata)
  - `GET /.well-known/aauth/jwks.json` (keys)
  - `POST /.well-known/aauth/enroll` (signed; see "Enrolment" below)
- **Network guard:** each copy checks at startup which chain its node is on, and refuses to start on the wrong one.
- **Proven:** the unmodified AAuth reference resource (`aauth-dev/whoami`) accepts these tokens with no Concordium code. That includes the production `https://whoami.aauth.dev` accepting a token from the testnet address. See `docs/INTEROP.md`.

## Try it

- **With your own agent:** `docs/QUICKSTART.md`. It covers getting a token from either address with the reference AAuth agent SDK, and calling an AAuth resource with it.
- **The demo page:** `demo/`. It is a local page that runs the whole flow step by step against the testnet address:
  - the agent and its badge, read live from the chain;
  - enrolment;
  - the decoded token;
  - a call to the unmodified whoami, run locally;
  - the optional on-chain check;
  - a revoked agent being refused.

  It also has a read-only mainnet panel. You need your own testnet agent keys; see `demo/README.md`.

## Run your own copy

```sh
npm ci && npm run build
npm run gen-key -- keys/current.jwk            # Ed25519 private JWK, owner-only, never committed

# metadata + JWKS only (enrolment answers 503 without chain settings)
AAUTH_ISSUER=https://aauth.example.com AAUTH_SIGNING_KEY_FILE=keys/current.jwk npm start
curl localhost:8080/.well-known/aauth-agent.json
curl localhost:8080/.well-known/aauth/jwks.json

# with enrolment against Concordium testnet
AAUTH_ISSUER=https://aauth.example.com AAUTH_SIGNING_KEY_FILE=keys/current.jwk \
CCD_NETWORK=ccd:4221332d34e1694168c2a0c0b3fd0f27 CCD_GRPC_ENDPOINT=grpc.testnet.concordium.com:20000 \
CCD_CIS8_CONTRACT=12801,0 CCD_CIS8004_CONTRACT=12802,0 npm start
```

- **Docker:** copy `config/generic.env.example` to `config/local.env`, then run `docker compose up --build`.
- **Serving it:** put it behind TLS at the root of its own origin. The issuer must be exactly `https://<host>`; see "Add this to your site" below.
- **Example service files:** `deploy/agentcards/{mainnet,testnet}/`, with the matching `config/agentcards-{mainnet,testnet}.env.example`.
- **Mainnet must be enabled explicitly** (`CCD_ALLOW_MAINNET=yes`). The service only reads the chain; it never sends a transaction.

## Verify a token

**Standard AAuth only, with no Concordium code.** This is complete on its own.
1. Fetch `{iss}/.well-known/aauth-agent.json`, then the `jwks_uri` it names.
2. Check the token signature, `exp` and `iat`, and the `iss` and `sub` format.
3. Check that the request's HTTP signature (RFC 9421) was made with the key in `cnf.jwk`.

Any AAuth verifier does this. For example, `@aauth/resource` `verifyToken({ accept: ['agent'], … })`; the test suite runs every minted token through it.

**Optional Concordium check, for verifiers that want more.** After standard verification, `verifyConcordium(token, config)` from `packages/verify-concordium` makes one round of read-only chain calls. It confirms three things:
- the badge is live;
- its owner is the account the token names;
- the agent key is still bound.

Your configuration (network and contracts) is trusted, never the token's. The helper returns `confirmed`, `no_claim`, `refused` (with a reason) or `not_confirmed`. It never throws. See that package's README.

## Which keys are accepted

**The rule.** An **Ed25519** key gets a token when the chain shows all of these:
1. The key has an **Active CIS-8 binding, under any namespace**, to a Concordium account. Examples of namespaces: `aauth:agent`, `solana:…`, `near:…`, `ccd:…`.
2. That account owns a **live CIS-8004 badge**.
3. The badge's external reference is **exactly this key**.

**No AAuth-specific registration is needed.** An existing agent whose badge already links a wallet key qualifies as it is.

**Proving control of the key.** The agent signs its enrolment request with the key itself, so it must hold the private key.

**Keys that are refused:**
- **secp256k1 keys** (Ethereum and others) are refused with `unsupported_key_type`. AAuth request signing has no secp256k1 algorithm.
- **Revoked or transferred** badges and bindings are refused. The chain is re-read on every enrolment, subject to a 60-second cache.

For the details, see "Chain lookup" below.

## Known limits

- **The mainnet happy path has not yet been demonstrated with a real mainnet agent.** The mainnet address is live, and its metadata, keys, network guard and refusals are tested. The whole issue-and-verify flow has so far been shown only on testnet.
- **Agents created on agentcards.site today have no key.** Its claim page mints a badge that links no key, so those agents cannot enrol until one is linked. `docs/QUICKSTART.md` has the one-time steps.
- **Only Ed25519 keys can enrol.** See above.
- **Token lifetime.** Tokens live one hour by default. Revoking on chain stops new tokens at once, but a token that was already issued stays valid until it expires, unless the verifier runs the optional check.

## Future option (not built)

The agent's owner could put the agent's signing key in the agent card and re-anchor the card's hash on chain. The provider would then read the key from the anchored card, with no CIS-8 entry needed.

This is noted as an idea only.

## Reference

### Enrolment (`POST /.well-known/aauth/enroll`, path configurable)

The agent signs a POST to the enrolment path with RFC 9421 HTTP Message Signatures. It conveys its Ed25519 public key with `Signature-Key: sig=hwk;…`, since it has no token yet.

**What the request must have**
- The signature covers `@method @authority @path signature-key`, plus `content-type content-digest` when there is a body.
- `created` is within ±60 s of the provider clock (AAuth Protocol §11.3.4 step 3).
- The request is addressed to the issuer host.

**What the provider does, in order**
1. Verifies the signature, using `@hellocoop/httpsig`, the reference SDK's signature library.
2. Rejects replays of an identical signature within the window.
3. Rate-limits to 10 requests per minute per key thumbprint.
4. Reads both registries, using the hint only to know where to look.
5. Issues a token only when the lookup says `allowed`.

**Responses**
| Status | Body / meaning |
|---|---|
| 200 | `{agent_token, token_type: "aa-agent+jwt", expires_in, agent}`. The agent name is `aauth:badge-<tokenId>@<issuer host>`. |
| 401 | Bad, missing, stale or replayed signature, with a `Signature-Error` header. |
| 400 | `{error: "invalid_request"}`: a malformed `hint`. |
| 403 | `{error: "not_eligible", reason, detail}`. The reason is one of `not_bound`, `cis8_revoked`, `no_badge`, `owner_mismatch`, `badge_revoked`, `hint_mismatch`, `unsupported_key_type`, `ambiguous`, `namespace_not_allowed`. |
| 429 | Rate limited, with `Retry-After`. |
| 503 | Chain unavailable. Never a token. |

**Refresh** means enrolling again; the chain is re-read, subject to the 60 s cache.

**Signatures repeat.** Ed25519 signatures are deterministic, so two enrolments in the same second with the same body produce the same signature. The second is refused as a replay. Clients should vary the body, for example with a nonce field, or wait a second.

### Chain lookup (`src/chain/`)

`AgentKeyLookup.lookup(key, hint?)` takes an Ed25519 public key (32 raw bytes or a JWK). It returns `{ registered, badgeActive, allowed, reason, detail, ownerAccount, badgeTokenAddress (CAIP-19), cis8Namespace, cis8KeyType, … }`, or a typed error.

**The rule.** A key is accepted when all of these hold:
- it has an **Active CIS-8 binding under any namespace** to an account;
- a **live CIS-8004 badge** owned by that same account has **exactly this key** as its external reference.

There is no special namespace.

**Reads.** Every lookup reads **both** registries, because each can be revoked separately:
- CIS-8 `ownerOfKey`: is the binding Active?
- CIS-8004 `agentByExternalReference`: is there an Active agent?

The binding owner must also equal the agent owner.

**Hints.** CIS-8 is keyed by (namespace, key type, key), so the provider needs to know the namespace. An agent may send a **hint**: `{"hint": {"badge": <id>, "namespace": "<ns>"}}` in the enrol body.
- **Only a hint:** it says where to look. With a badge hint the provider reads that badge (`agentOf`), takes the namespace from its external reference, and requires the referenced key to be **exactly** the signing key. It then does both reads above, and requires the reverse link to point back at the same badge.
- **False or malformed hints:** a wrong hint is `403 hint_mismatch`; a malformed one is `400`. Neither ever yields a token.
- **No hint:** the provider tries `aauth:agent`, then the network's own namespace. If more than one badge matches, it refuses with `ambiguous` and never picks one.

**Rules:**
- **Only `allowed: true` may be issued a token.**
- Any chain failure is a deny (`chain_unavailable`, `chain_invoke_failed`, `chain_decode_failed`), and failures are never cached.
- Results are cached for `CCD_CACHE_TTL_SECONDS` (default 60).
- Mainnet is refused unless `CCD_ALLOW_MAINNET=yes`.

**Revoked or transferred badges.** The deployed CIS-8004 releases the key index when a badge is revoked or transferred, and its view hides non-Active agents. So a revoked badge reads as `reason: "no_badge"`. It is still denied.

**Backends.** These sit behind the `RegistryBackend` interface:
- `GrpcRegistryBackend` (node gRPC). Parameters and return values are encoded with the schema embedded in each on-chain module.
- `FixtureRegistryBackend` (recorded responses, used by the tests).

**Tests.**
- `npm test` runs on fixtures.
- `LIVE_TESTNET=1 npm test` adds read-only live testnet checks.

### Configuration (env vars)

| Var | Required | Meaning |
|---|---|---|
| `AAUTH_ISSUER` | yes | Issuer / server identifier. Lowercase `https://host`, no port, path or trailing slash. Agents are named `aauth:<local>@<host>`. |
| `AAUTH_SIGNING_KEY` / `AAUTH_SIGNING_KEY_FILE` | yes | Current Ed25519 private JWK: inline JSON, or a path to it. Signs new tokens. |
| `AAUTH_NEXT_SIGNING_KEY` / `…_FILE` | no | Next key. Published in the JWKS but not used to sign. To rotate, swap current and next. |
| `AAUTH_TOKEN_TTL_SECONDS` | no | Default 3600, max 86400. |
| `AAUTH_JWKS_PATH` | no | Default `/.well-known/aauth/jwks.json`. |
| `AAUTH_ENROLL_PATH` | no | Default `/.well-known/aauth/enroll`. |
| `AAUTH_META_NAME`, `…_DESCRIPTION`, `…_DOCUMENTATION_URI`, `…_LOGO_URI`, `…_TOS_URI`, `…_POLICY_URI` | no | Optional metadata fields. |
| `CCD_NETWORK`, `CCD_GRPC_ENDPOINT`, `CCD_CIS8004_CONTRACT`, `CCD_CIS8_CONTRACT` | for enrolment | Concordium network (CAIP-2), node gRPC `host:port`, and contract addresses (`index,subindex`). Without them the service still serves metadata and keys, and enrolment answers `503`. |
| `CCD_GRPC_TLS` | no | Default `true`. |
| `CCD_CIS8_NAMESPACES` | no | Allow-list of CIS-8 namespaces whose keys are accepted, comma-separated. Default `*` (any). |
| `CCD_CIS8_NAMESPACE`, `CCD_CIS8_PROBE_NAMESPACES` | no | Where to look when an agent sends no hint: first `CCD_CIS8_NAMESPACE` (default `aauth:agent`), then the probe list (default: the network's own CAIP-2 id). |
| `CCD_CIS8_KEY_TYPE` | no | Must be `ed25519`: the only CIS-8 key type that can sign AAuth requests. |
| `CCD_CIS8_PROOF_SCHEME` | no | Default `solana-ed25519`. Used only by `examples/cis8-proof.ts` when linking a new key. |
| `CCD_CACHE_TTL_SECONDS` | no | Chain-result cache, default 60, max 3600. Failures are never cached. |
| `CCD_VERIFY_URL_BASE` | no | If set, tokens carry `concordium.verify` = this base + the badge's short address. |
| `CCD_ALLOW_MAINNET` | no | Must be `yes` before the service will start against mainnet. |
| `AAUTH_TLS_CERT_FILE`, `AAUTH_TLS_KEY_FILE` | no | Serve HTTPS directly. Normally a reverse proxy terminates TLS instead. |
| `AAUTH_ACCESS_LOG` | no | `1` logs each request (method, path, status, user agent). Never logs tokens. |
| `PORT`, `HOST` | no | Default `8080`, `0.0.0.0`. |

**About the proof scheme name.** Every Ed25519 binding on CIS-8 today uses the `solana-ed25519` proof scheme. Despite its name, that scheme is a plain Ed25519 signature check over the CIS-8 canonical message; nothing about it is Solana-specific. Wallet UIs may label these keys as Solana for now.

### Packages

| Package | What |
|---|---|
| `packages/chain-read` | Read-only CIS-8 / CIS-8004 client, shared by the service and the helper. |
| `packages/verify-concordium` | **Optional** verifier helper. After standard AAuth verification, it confirms on chain that the token's badge is live and the key is still bound. See its README for the worked example. |

### Add this to your site

**Option A — own subdomain (recommended; no change to the host site).**
1. Run the container.
2. Point a DNS name such as `aauth.your-domain` at it, behind TLS.
3. Set `AAUTH_ISSUER=https://aauth.your-domain`.

**Option B — on the main domain, behind your reverse proxy.**
1. Set `AAUTH_ISSUER=https://your-domain`.
2. Add these two rules and nothing else:

```nginx
location = /.well-known/aauth-agent.json { proxy_pass http://aauth-provider:8080; proxy_set_header Host $host; proxy_set_header X-Forwarded-Proto $scheme; }
location ^~ /.well-known/aauth/          { proxy_pass http://aauth-provider:8080; proxy_set_header Host $host; proxy_set_header X-Forwarded-Proto $scheme; }
```

**For either option:**
- Keep the original `Host` header.
- Don't strip the `Signature`, `Signature-Input`, `Signature-Key` or `Content-Digest` headers; enrolment requests are signed over them.
- The service takes its issuer only from config, never from the request.

## Licence

Apache-2.0.
