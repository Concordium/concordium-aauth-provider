# Interop: a Concordium-backed AAuth agent provider and the reference `whoami` resource

**Reference deployments, as of 27 Nov 2026 (afternoon):**

| | Issuer | Network |
|---|---|---|
| **Mainnet** | `https://aauth.agentcards.site` | Concordium mainnet (read-only) |
| **Testnet** | `https://aauth-testnet.agentcards.site` | Concordium testnet |

There are three runs, newest first:
- **Two-network run, 27 Nov 2026 (afternoon).** The testnet address gets the full test set, including **one call to the production `https://whoami.aauth.dev`**. The mainnet address gets every check that doesn't need a mainnet agent.
- **First live run, 27 Nov 2026 (morning).** Testnet, at the address that is now the mainnet one, `https://aauth.agentcards.site`, also with one production whoami call.
- **Local run, 26 Nov 2026.** Everything on one PC, with the steps to reproduce it from scratch.

## Answer: does a verifier need special processing?

**No.** The unmodified AAuth reference resource, `aauth-dev/whoami`, accepted agent tokens from this provider and returned the agent's identity:
- **The production instance** at `https://whoami.aauth.dev` accepted a token from the live provider.
- **An unmodified local copy** at commit `85ec1e71` accepted one too.

In both runs whoami had no Concordium code or configuration. It found our keys the standard AAuth way, fetching `{iss}/.well-known/aauth-agent.json` and then the JWKS, over the public internet in the live run. It ignored the extra `concordium` claim without error.

The on-chain badge is extra assurance a verifier *may* check with one read of the badge's own network. It is never required.

## Any CIS-8 key: no special namespace (27 Nov 2026, late afternoon)

**The rule now in force on both addresses.** An Ed25519 key gets a token when:
- it has an Active CIS-8 binding under **any** namespace to an account;
- a live badge owned by that account has exactly that key as its external reference.

**Hints:**
- **What a hint is:** the agent may name its badge (`{"hint": {"badge": <id>}}`) so the provider knows which namespace to read. It is only a hint, and every part is checked on chain.
- **What a hint never does:** a false hint is `403 hint_mismatch`, and never a token.
- **No hint:** the provider tries `aauth:agent`, then the network's own namespace, and refuses `ambiguous` if more than one badge matches.

**The token's claim** now names the binding a verifier should check, as in `"concordium": {…, "cis8": {"namespace": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", "key_type": "ed25519"}}`. `verify-concordium` checks under that namespace.

### Testnet, live at `https://aauth-testnet.agentcards.site`

**Test agent 4** has its key bound under the Solana-mainnet namespace `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`, with key type `ed25519` and proof scheme `solana-ed25519`. Its badge is **1546**. It has **no** `aauth:agent` registration.

| Check | Result |
|---|---|
| Agent 4 enrols with `{"hint": {"badge": 1546}}` | `200`, `aauth:badge-1546@aauth-testnet.agentcards.site`; claim `cis8 = {namespace: "solana:5eykt…", key_type: "ed25519"}` |
| …the unmodified local whoami accepts it | `200 {"iss":"https://aauth-testnet.agentcards.site","sub":"aauth:badge-1546@aauth-testnet.agentcards.site"}` |
| …`verify-concordium` confirms it | `confirmed`, token 1546 |
| Agent 4 with no hint | `403 not_bound`, detail "…send a badge hint" |
| Agent 4 claiming agent 1's badge (1533) | `403 hint_mismatch`, "badge 1533 links a different key" |
| Agent 4 naming a real badge that links a secp256k1 key (1537, `eip155:11155111`) | `403 unsupported_key_type` |
| Agents 1, 2, 3 (under `aauth:agent`, no hint) | 1 → `200` and whoami `200`; 2 → `403 no_badge`; 3 → `403 cis8_revoked` |
| Wrong signing key, tampered token (local whoami) | `401`, `401` |
| Rate limits | per key `429` at the 10th in a minute; per address nginx `429` from request 12 |

**Why secp256k1 is refused.** The reference signing library, `@hellocoop/httpsig`, refuses a secp256k1 key: `Unsupported or not fully-specified algorithm: "ES256K"`. RFC 9421 has no secp256k1 algorithm. Ed25519 is therefore the only CIS-8 key type that can sign AAuth requests.

### How many live badges the rule accepts (read-only scan of every badge id)

| | Live badges | Link an Ed25519 key | **Accepted** | Link a secp256k1 key | Link no key |
|---|---|---|---|---|---|
| Testnet | 1,260 | 190 | **189** (the one refusal: agent 3, binding revoked) | 61 | 1,009 |
| Mainnet | 5,492 | 1,576 | **1,576** (no extra registration: `near:mainnet` 630, `ccd:9dd9…` 486, Solana mainnet 459, other 1) | 1,081 | 2,835 |

Every Ed25519 binding found uses the proof scheme `solana-ed25519`.

### Mainnet, live at `https://aauth.agentcards.site` (read-only; no mainnet agent key is held)

| Check | Result |
|---|---|
| A real mainnet badge (338, key under `ccd:9dd9…`) through the **deployed** rule | `allowed: true` with the badge hint, and also without a hint, since its namespace is the network's own |
| `verify-concordium` for badge 338, with the claims a token would carry | `confirmed`; the same claims naming a wrong namespace → `refused key_not_bound`; a mainnet configuration pointed at a testnet node → `not_confirmed node_network_mismatch` |
| Unsigned / unregistered key / Agent 1's testnet key | `401` / `403 not_bound` / `403 not_bound` |
| Rate limits | per key `429` at the 11th; per address nginx `429` from request 12 |

**Not run on mainnet:** a mainnet agent signing its own enrolment. Nobody here holds a mainnet agent key. It is proven when a badge holder runs `docs/QUICKSTART.md`.

**Badges with no linked key cannot be accepted.** That includes everything minted through a card-hosting claim flow that registers no external reference. Their owners must link a key once; see `docs/QUICKSTART.md`.

## Two-network run (27 Nov 2026, afternoon)

### What changed

- **Testnet moved** to `https://aauth-testnet.agentcards.site`, with its own service, configuration, certificate and a **new** signing key (`kid 7KoKBgoW1sKt2UPGjtzavhBSps7SpDsRCcLyU1U7wbk`).
- **`https://aauth.agentcards.site` now runs a mainnet copy**, with its own service, configuration and a **new** signing key (`kid HNY9wpzFATn_HfXg4sGnlNso4RFcf6Nap1tkSANcuUM`). Its JWKS contains only that key.
- **Network guard.** At startup each copy reads the genesis block of the chain its node is on and compares it with its configured network. It refuses to start on a mismatch. Until the check has passed it reads no registry data. The optional verifier helper has the same guard.

### Testnet address — results

| # | Check | Result |
|---|---|---|
| 1 | Metadata and JWKS over HTTPS, valid certificate | `200`, `max-age=300`. `CN=aauth-testnet.agentcards.site`, Let's Encrypt, verified. |
| 2 | Nothing else reachable | `/healthz`, `/`, `/admin` → `404`; wrong methods → `403`; 9 KB body → `413`; http → `301`; the service port is closed from outside |
| 3 | Stock SDK agent enrols; **unmodified local whoami** accepts | `200 {"iss":"https://aauth-testnet.agentcards.site","sub":"aauth:badge-1533@aauth-testnet.agentcards.site"}` |
| 4 | Negatives | agent-2 → `403 no_badge`; agent-3 → `403 cis8_revoked`; wrong signing key → `401`; tampered token → `401`; expired token → `401 agent_token expired` |
| 5 | Rate limits | per key → `429 rate_limited`; per address → nginx `429` from request 12 of a burst |
| 6 | **Production whoami, one call**, made with `examples/quickstart.ts` | `200 {"iss":"https://aauth-testnet.agentcards.site","sub":"aauth:badge-1533@aauth-testnet.agentcards.site"}` |
| 7 | `verify-concordium` on the live token | `confirmed`, token 1533 |

The production call, exactly as a user would run it (`docs/QUICKSTART.md`):
```sh
npx tsx examples/quickstart.ts --key keys/test-agents/agent-1.jwk --network testnet --call https://whoami.aauth.dev/
```
```json
{"step":"enrol","provider":"https://aauth-testnet.agentcards.site","status":200,"agent":"aauth:badge-1533@aauth-testnet.agentcards.site","expires_in":3600,"agent_token":"eyJhbGciOiJF…[1016 chars]"}
{"step":"call","url":"https://whoami.aauth.dev/","status":200,"body":{"iss":"https://aauth-testnet.agentcards.site","sub":"aauth:badge-1533@aauth-testnet.agentcards.site"}}
```

### Mainnet address — results (no mainnet agent needed)

| Check | Result |
|---|---|
| Metadata and JWKS over HTTPS, valid certificate, only the three public paths | `200`; name "Concordium AAuth Provider"; JWKS has only `HNY9…`; certificate `CN=aauth.agentcards.site`; other paths `404`, wrong methods `403`, 9 KB `413` |
| Connected to mainnet | the service logs `{"msg":"chain network check","status":"ok","network":"ccd:9dd9ca4d19e9393877d2c44b70f89acb"}` at every start |
| Unsigned request | `401 invalid_signature` |
| Signed request from an unregistered key | `403 not_eligible / not_bound` |
| Agent 1's **testnet** key at the mainnet address | `403 not_eligible / not_bound` |
| A testnet token issued earlier under `https://aauth.agentcards.site` (unexpired) | rejected: jose `ERR_JWKS_NO_MATCHING_KEY`; unmodified whoami `401 "no matching key in JWKS"` |
| Real mainnet badge read through the provider's lookup module | badge **338**, whose CIS-8 Ed25519 key is under namespace `ccd:9dd9…`: `allowed: true`, badge `ccd:9dd9ca4d19e9393877d2c44b70f89acb/cis-2:Mf22q3YP1c64Q2zChhmY8` |
| Rate limits | per key → `429` at the 11th; per address → nginx `429` from request 12 |
| Restart of the service | same `kid`, same key file |

**Not yet run on mainnet:** the happy path (a mainnet agent enrols and a resource accepts its token). No mainnet badge has an `aauth:agent` key yet. It will be proven when the first mainnet agent completes `docs/QUICKSTART.md`.

### Network guard — tests

`test/phase6-networks.test.ts` runs on fixtures. `test/live-networks.test.ts` runs against real nodes, with `LIVE_TESTNET=1`. Together they show:
- **Wrong node, server:** a mainnet-configured server with a testnet node exits with `refusing to start: chain network mismatch`, and so does the reverse.
- **Wrong node, lookup:** a mismatched lookup reads nothing and enrolment answers `503`.
- **Cross-network agents:** a testnet agent gets `403` from a mainnet provider, and the reverse.
- **Same badge number:** badge 77 on both networks gives two different agent names.
- **Helper:** `verify-concordium` returns `node_network_mismatch` for a node on the wrong network.

### Commands

```sh
npx tsx scripts/interop/live-run.ts local|ratelimit|expired        # testnet address (PROVIDER=… to override)
npx tsx examples/quickstart.ts --key <agent.jwk> --network testnet --call https://whoami.aauth.dev/   # the one production call
npx tsx scripts/interop/mainnet-checks.ts                          # mainnet address, no agent needed
npx tsx scripts/mainnet-lookup-demo.ts                             # one real mainnet badge through the lookup module
LIVE_TESTNET=1 npx vitest run                                      # all tests, including live testnet and mainnet reads
```

---

## First live run — `https://aauth.agentcards.site`, then testnet (27 Nov 2026, morning)

*Since the afternoon of 27 Nov this address runs the mainnet copy; testnet moved to `https://aauth-testnet.agentcards.site`. The results below are the testnet run from the morning.*

### The deployment

- **What runs:** the provider from this repo, as a plain Node service behind nginx, with a Let's Encrypt certificate. It listens on loopback only.
- **Public paths:** nginx forwards exactly `GET /.well-known/aauth-agent.json`, `GET /.well-known/aauth/jwks.json` and `POST /.well-known/aauth/enroll`. Everything else gets a 404, wrong methods get a 403, and bodies over 8 KB get a 413.
- **Signing key:** generated on the host, readable only by the service's own user, and never exported.
- **Chain access:** Concordium testnet through the public node `grpc.testnet.concordium.com:20000`, with a 60 s cache. If the chain can't be read, enrolment is refused.
- **Limits:**
  - enrolment is limited to 30 requests per minute per address in nginx, with a burst of 10;
  - the service itself allows 10 enrolments per minute per key.

### Results

| # | Check | Result |
|---|---|---|
| 1 | Metadata and JWKS over HTTPS with a valid public certificate | `200`, `cache-control: public, max-age=300`. Certificate `CN=aauth.agentcards.site`, issued by Let's Encrypt, chain verified by curl's default CA store. |
| 2 | Nothing else reachable | `/healthz`, `/`, `/.well-known/`, `/admin`, … → `404`. `POST` to metadata or `GET` to enroll → `403`. A 9 KB body → `413`. http → `301` to https. The service port is not reachable from outside. |
| 3 | Stock SDK agent enrols at the live URL; **unmodified local whoami** accepts the token | `200 {"iss":"https://aauth.agentcards.site","sub":"aauth:badge-1533@aauth.agentcards.site"}`. whoami fetched our metadata and JWKS from the public URL (access log below). |
| 4 | Negatives: provider refuses agents 2 and 3; local whoami rejects the rest | agent-2 → `403 no_badge`. agent-3 → `403 cis8_revoked` (badge still live). A request signed by a different key → `401 signature_verification_failed`. Tampered token → `401 agent_token verification failed: signature verification failed`. Expired live token → `401 agent_token expired` (row 4b). |
| 4b | Expired token (a real token from the live provider, used after its `exp`) | `401 {"error":"agent_token expired"}` from the local whoami. The token was issued at 10:12:41 UTC and used at 11:13 UTC, after its `exp` of 11:12:41. |
| 5 | Rate limits refuse | Per key: `429 rate_limited`, "max 10 enrolments per minute per key", with `Retry-After`. Per address: requests 12–14 of a quick burst got nginx's `429`. |
| 6 | **Production whoami, one call** | `200 {"iss":"https://aauth.agentcards.site","sub":"aauth:badge-1533@aauth.agentcards.site"}` on the first and only request |
| 7 | Optional on-chain confirmation (`packages/verify-concordium`) of the live token | `confirmed`: badge `…/cis-2:JyP9YfLGckndkUdEUNxGb`, token id 1533, owner `4VpKv6…74h` |
| 9 | Restart of the service | Same `kid` (`ylCLhqVSKEv3hFfYSG0JfGfVDzNvsFMIxskRaKekAgk`) before and after; the signing key file is unchanged |

**Note on the per-key test:** it sent 11 enrolments about 2 s apart. The 10th was already refused, because one enrolment made 20 s earlier for check 6 was still inside the same one-minute window. That's the limit working as specified: 10 per rolling minute per key.

### Check 6 — the production whoami request and response (token redacted)

The agent first enrols at the live provider with the reference SDK. It then sends exactly one request to the production resource:

```http
GET https://whoami.aauth.dev/
signature-input: sig=("@method" "@authority" "@path" "signature-key");created=1795774378
signature: sig=:Bs72lIokNK8wb…:
signature-key: sig=jwt;jwt="eyJhbGciOiJF…[redacted 995 chars]…"
```
```http
HTTP/1.1 200
{"iss":"https://aauth.agentcards.site","sub":"aauth:badge-1533@aauth.agentcards.site"}
```

The token it carried, decoded (the claims are the same in every live token; only `jti`, `iat` and `exp` vary):
```json
{"alg":"Ed25519","typ":"aa-agent+jwt","kid":"ylCLhqVSKEv3hFfYSG0JfGfVDzNvsFMIxskRaKekAgk"}
{"iss":"https://aauth.agentcards.site","dwk":"aauth-agent.json","sub":"aauth:badge-1533@aauth.agentcards.site",
 "jti":"…","iat":…,"exp":…(+3600),
 "cnf":{"jwk":{"kty":"OKP","crv":"Ed25519","x":"6GougF3LDasvjZzLIfMM_3_gSsKqmAFvyX6LYqMW4tY","alg":"Ed25519"}},
 "concordium":{"network":"ccd:4221332d34e1694168c2a0c0b3fd0f27","owner":"4VpKv6Dnw1NmW5LjsaChZBpEepALGeGQdDgqgXmvVdz7tGt74h",
   "badge":"ccd:4221332d34e1694168c2a0c0b3fd0f27/cis-2:JyP9YfLGckndkUdEUNxGb",
   "verify":"https://agent-registry-mcp.concordium.com/v1/check-badge/JyP9YfLGckndkUdEUNxGb"}}
```

Provider access log for the two whoami runs. Each enrolment, `ua=node`, is followed by the resource fetching our metadata and keys itself:
```
10:12:41  POST /.well-known/aauth/enroll       200  ua=node   (agent-1 enrols; check 3)
10:12:41  GET  /.well-known/aauth-agent.json   200            (local whoami: metadata)
10:12:41  GET  /.well-known/aauth/jwks.json    200            (local whoami: keys)
10:12:41  POST /.well-known/aauth/enroll       403  ua=node   (agent-2, agent-3 refused)
10:12:58  POST /.well-known/aauth/enroll       200  ua=node   (agent-1 enrols; check 6)
10:12:59  GET  /.well-known/aauth-agent.json   200            (production whoami: metadata)
10:12:59  GET  /.well-known/aauth/jwks.json    200            (production whoami: keys)
```

### Commands

```sh
# from this repo, with the three testnet agents in keys/test-agents/ (see "Reproduce" below)
npx tsx scripts/interop/live-run.ts local      # checks 3, 4, 7; needs whoami running locally (step 4 below)
npx tsx scripts/interop/live-run.ts ratelimit  # check 5
npx tsx scripts/interop/live-run.ts prod       # check 6: exactly one request to https://whoami.aauth.dev
npx tsx scripts/interop/live-run.ts expired    # check 4b, at least one hour after `local`
```
- **Redacted transcripts** are written to `docs/interop-live-*.json`.
- **The local whoami** runs as in step 4 below, but without `NODE_EXTRA_CA_CERTS`: the live certificate is a real one.

---

## Local run — everything on one PC (26 Nov 2026)

Nothing in this run was reachable from outside the PC. The check numbers in the sections that follow refer to this run. Its local test files (the test CA, the local provider key and the whoami checkout) were deleted after the live run; the "Reproduce" steps below recreate them from scratch.

## What ran

| Part | What | Version |
|---|---|---|
| Agent provider | this repo, `node dist/src/server.js` | commit in "Reproduce" below |
| Agent | reference SDK `@aauth/agent` `createSignedFetch` (unmodified, from npm), which signs with `@hellocoop/httpsig` | `@aauth/agent` 4.1.1, `@hellocoop/httpsig` 2.7.1; packages-js repo `9002b289` |
| Resource | `aauth-dev/whoami`, unmodified, `wrangler dev` (local workerd) | whoami `85ec1e718b844ba96f7eb67f9c09573195ce440a` (= `origin/main`), wrangler 4.84.1, whoami's `@hellocoop/httpsig` 2.6.0 |
| Chain | Concordium testnet. CIS-8 `<12801,0>`, CIS-8004 `<12802,0>`, via `grpc.testnet.concordium.com:20000` | — |
| Runtime | Node.js | 24.15.0 |

**Test agents** were registered on testnet beforehand by `scripts/testnet/setup-agents.ts`:
- **agent-1:** badge 1533, live.
- **agent-2:** badge 1534, badge revoked.
- **agent-3:** badge 1535, key binding (CIS-8) revoked, badge still live.

## What happened, step by step

1. **The agent enrols with the provider.**
   - The SDK's `createSignedFetch` sends `POST https://localhost/.well-known/aauth/enroll`. The request is signed with RFC 9421 HTTP Message Signatures using agent-1's Ed25519 key, conveyed as `Signature-Key: sig=hwk;…`, because the agent has no token yet.
   - The provider checks four things: the signature, the replay window, the per-key rate limit, and **both** Concordium registries. Those are CIS-8 (is this key bound to an account, and is the binding active?) and CIS-8004 (is there an active badge for that binding, with the same owner?).
   - Everything passes, so it issues a 1-hour `aa-agent+jwt` for `aauth:badge-1533@localhost`.
2. **The agent calls whoami.** The same SDK function sends `GET /` to whoami. It is signed with agent-1's key, and the token travels as `Signature-Key: sig=jwt;jwt="<agent token>"`.
3. **whoami verifies the request using only AAuth.**
   - It checks the HTTP signature.
   - It reads `iss` and `dwk` from the token and fetches `https://localhost/.well-known/aauth-agent.json`, then the `jwks_uri` it names. Both fetches show in our access log below.
   - It verifies the token signature (`Ed25519`), checks `exp` and `iat`, checks that `iss` and `sub` are well formed, and checks that `cnf.jwk` equals the key that signed the request.
   - It answers `200` with the agent's identity. It never looks at the `concordium` claim.
4. **Negative cases:**
   - Revoked agents can't get a token.
   - whoami itself rejects a token presented with a request signed by the wrong key, a tampered token, and an expired token.
5. **Optional extra assurance:** a verifier that *wants* to can decode the badge address in the `concordium` claim and confirm it on testnet with a single `agentOf` read.

## Check 1 — request and response (tokens redacted)

Enrolment (provider):
```http
POST https://localhost/.well-known/aauth/enroll
content-type: application/json
content-digest: sha-256=:XF9gHS6mO6SKfdUKKKxxVLKhHDPL5wueEzFFIB3921w=:
signature-input: sig=("@method" "@authority" "@path" "content-type" "content-digest" "signature-key");created=1795734518
signature: sig=:294yZbj0zGhkS…:
signature-key: sig=hwk;alg="Ed25519";kty="OKP";crv="Ed25519";x="6GougF3LDasvjZzLIfMM_3_gSsKqmAFvyX6LYqMW4tY"

{"nonce":"1795734518171-1"}
```
```http
HTTP/1.1 200
{"agent_token":"eyJhbGciOiJF…[redacted]…","token_type":"aa-agent+jwt","expires_in":3600,"agent":"aauth:badge-1533@localhost"}
```

Token header and claims, decoded:
```json
{"alg":"Ed25519","typ":"aa-agent+jwt","kid":"bTSFTrxnjptQ2TorwkINIO219a7hNaAsd9i10hOsYZc"}
{"iss":"https://localhost","dwk":"aauth-agent.json","sub":"aauth:badge-1533@localhost","jti":"…","iat":…,"exp":…(+3600),
 "cnf":{"jwk":{"kty":"OKP","crv":"Ed25519","x":"6GougF3LDasvjZzLIfMM_3_gSsKqmAFvyX6LYqMW4tY","alg":"Ed25519"}},
 "concordium":{"network":"ccd:4221332d34e1694168c2a0c0b3fd0f27","owner":"4VpKv6Dnw1NmW5LjsaChZBpEepALGeGQdDgqgXmvVdz7tGt74h",
   "badge":"ccd:4221332d34e1694168c2a0c0b3fd0f27/cis-2:JyP9YfLGckndkUdEUNxGb",
   "verify":"https://agent-registry-mcp.concordium.com/v1/check-badge/JyP9YfLGckndkUdEUNxGb"}}
```

Call to whoami:
```http
GET http://whoami.aauth.dev/
signature-input: sig=("@method" "@authority" "@path" "signature-key");created=1795734518
signature: sig=:pQiLS1xpmddMX…:
signature-key: sig=jwt;jwt="eyJhbGciOiJF…[redacted 963 chars]…"
```
```http
HTTP/1.1 200
{"iss":"https://localhost","sub":"aauth:badge-1533@localhost"}
```

## Check 2 — whoami fetched our metadata and keys itself

Provider access log for that request. whoami's worker sends no user agent; the agent's own requests show `ua: node`.
```
POST /.well-known/aauth/enroll          200  ua=node    (agent enrols)
GET  /.well-known/aauth-agent.json      200  ua=""      (whoami: metadata)
GET  /.well-known/aauth/jwks.json       200  ua=""      (whoami: keys)
```
whoami's log: `GET / 200 OK`.

## Check 3 — whoami is unmodified

- **Code:** `git rev-parse HEAD` = `85ec1e718b844ba96f7eb67f9c09573195ce440a` = `origin/main`.
- **Tracked files:** `git status --short` and `git diff --stat` are empty.
- **Untracked files:** only the gitignored `.dev.vars` and the `.wrangler/` cache. `.dev.vars` holds whoami's own `SIGNING_KEY`; its README requires it to run, and it is whoami's resource-signing key. It has nothing to do with our provider or Concordium.
- **Source and config:** searching `src/` and `wrangler.toml` for "concordium", "ccd:" and "localhost" finds nothing.
- **How it was run:** `wrangler dev --ip 127.0.0.1 --port 80`, with `NODE_EXTRA_CA_CERTS` pointing at a throwaway local test CA so its runtime trusts the local HTTPS certificate. That's runtime trust, not whoami code or config.
- **How the agent addressed whoami:**
  - Locally, `wrangler dev` presents every request to the worker as addressed to `whoami.aauth.dev`, whoami's route in its own `wrangler.toml`. The `--local-upstream` flag did not change this.
  - So the agent addresses whoami by its real name, `http://whoami.aauth.dev/`, and signs `@authority = whoami.aauth.dev`, which is correct AAuth behaviour anyway.
  - The agent process alone maps that one name to `127.0.0.1`, through its HTTP dispatcher. That's a process-scoped "hosts entry", with no system change.

## Check 4 — the `concordium` claim travels and is ignored

The token carried the `concordium` claim (shown above), and whoami returned `200` with only `iss` and `sub`. Protocol -11 §5.3.1 lets providers add claims. whoami ignored it with no error and no special handling.

## Checks 5–7 — negative cases

| Case | Where it stops | Result |
|---|---|---|
| agent-2, badge revoked | provider | `403 {"error":"not_eligible","reason":"no_badge"}`, so no token |
| agent-3, binding revoked, badge live | provider | `403 {"error":"not_eligible","reason":"cis8_revoked","badgeActive":true}`, so no token |
| agent-1 token, request signed by another key | whoami | `401 {"error":"signature_verification_failed"}` |
| tampered token (`sub` changed, original signature) | whoami | `401 {"error":"agent_token verification failed: signature verification failed"}` |
| expired token (validly signed by us, `exp` 1 h ago) | whoami | `401 {"error":"agent_token expired"}` |

## Check 8 — optional on-chain confirmation, one read

The badge in the claim is `ccd:4221332d…/cis-2:JyP9YfLGckndkUdEUNxGb`. Base58Check-decoding it gives `0x02 ‖ ULEB128(12802) ‖ ULEB128(0) ‖ token_id`, so the token id is 1533.

One testnet read, CIS-8004 `agentOf(1533)`, returns `status: Active` and `owner_account: 4VpKv6…74h`. That equals the claim's `owner`, so the badge is confirmed.

A verifier that skips this step still gets a valid AAuth identity. This step only adds "and the badge is still live on chain".

## Reproduce from a clean checkout

All on one machine, with Node ≥ 20 and openssl. Testnet only.

```sh
# 0. Provider repo + deps
git clone <this repo> concordium-aauth-provider && cd concordium-aauth-provider
npm ci && npm run build

# 1. Test agents on testnet (once). Needs a funded testnet account; see scripts/testnet/.
node scripts/testnet/create-account.mjs keys/test-account
npx tsx scripts/testnet/setup-agents.ts keys/test-account/account.export.json keys/test-agents

# 2. Throwaway local test CA + localhost certificate (nothing installed system-wide)
mkdir -p keys/tls && cd keys/tls
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 7 \
  -subj "/CN=local test CA" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout localhost.key -out localhost.csr -subj "/CN=localhost"
printf "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n" > ext.cnf
openssl x509 -req -in localhost.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out localhost.pem -days 7 -extfile ext.cnf
cd ../.. && node scripts/check-key-perms.mjs     # on Windows, first run restrictToOwner on the new files (scripts/lib/secure-file.mjs)

# 3. Provider on https://localhost (loopback only), against testnet
npm run gen-key -- keys/interop/provider.jwk
AAUTH_ISSUER=https://localhost AAUTH_SIGNING_KEY_FILE=keys/interop/provider.jwk \
AAUTH_TLS_CERT_FILE=keys/tls/localhost.pem AAUTH_TLS_KEY_FILE=keys/tls/localhost.key AAUTH_ACCESS_LOG=1 \
PORT=443 HOST=127.0.0.1 CCD_NETWORK=ccd:4221332d34e1694168c2a0c0b3fd0f27 \
CCD_GRPC_ENDPOINT=grpc.testnet.concordium.com:20000 CCD_CIS8_CONTRACT=12801,0 CCD_CIS8004_CONTRACT=12802,0 \
CCD_VERIFY_URL_BASE=https://agent-registry-mcp.concordium.com/v1/check-badge/ node dist/src/server.js

# 4. whoami, unmodified (separate terminal)
git clone https://github.com/aauth-dev/whoami && cd whoami && git checkout 85ec1e718b844ba96f7eb67f9c09573195ce440a
npm ci
printf "SIGNING_KEY='%s'\n" "$(node scripts/generate-key.mjs | tail -1)" > .dev.vars   # whoami's own key, per its README
NODE_EXTRA_CA_CERTS=<path>/keys/tls/ca.pem npx wrangler dev --ip 127.0.0.1 --port 80

# 5. The run (back in the provider repo)
NODE_EXTRA_CA_CERTS=$(pwd)/keys/tls/ca.pem npx tsx scripts/interop/run.ts
#   → prints every step (tokens redacted) and writes docs/interop-run.json
```

## Disagreements found between the references and our side

- **Tokens, request shapes, algorithms: none.** whoami and the SDK accepted our token and our `/enroll` request shape as built: `alg: Ed25519`, `typ: aa-agent+jwt`, `dwk: aauth-agent.json`, `cnf.jwk` with `alg`, and the `concordium` claim. Nothing on our side had to change.
- **Signature-Key draft versions differ.** whoami ships `@hellocoop/httpsig` 2.6.0 and the agent 2.7.1, both implementing Signature-Key -08 while the newest draft is -09. They interoperated with each other and with us.
- **Local-run quirk, not a protocol issue.** `wrangler dev` makes the worker see `whoami.aauth.dev` as the authority whatever address it is called on. A signature over `@authority = 127.0.0.1` therefore fails, with `signature_verification_failed` and no detail. The agent must address the resource by its real name, as AAuth intends.
