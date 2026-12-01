# Phase 1 evidence (2026-11-26)

## Two instances, same build, configuration only

These were run locally from `dist/`. The issuers are local test names, not deployments.

- **A:** `AAUTH_ISSUER=https://provider-a.test`, current and next keys, `AAUTH_META_NAME="Provider A (test)"`, port 18081
- **B:** `AAUTH_ISSUER=https://provider-b.test`, one key, port 18082

```
{"msg":"concordium-aauth-provider listening","issuer":"https://provider-a.test","port":18081,"kids":["7_A_K3hr9IjsCurhV7D3smSikY1z7KnvEhjLnDghyEk","xdtom0ZIZIZeSXavQ-XQxKNaId8Mun6spnSN4VQfPSA"]}
{"msg":"concordium-aauth-provider listening","issuer":"https://provider-b.test","port":18082,"kids":["nuOudRWiUTOu5lzqbYgtL02ldB9fgb_5OPEs_gYCWto"]}

$ curl -i 127.0.0.1:18081/.well-known/aauth-agent.json
HTTP/1.1 200 OK
content-type: application/json
cache-control: public, max-age=300
{"issuer":"https://provider-a.test","jwks_uri":"https://provider-a.test/.well-known/aauth/jwks.json","name":"Provider A (test)"}

$ curl 127.0.0.1:18081/.well-known/aauth/jwks.json
{"keys":[{"kty":"OKP","crv":"Ed25519","x":"R5cmVpcrbXTWJmGVGXwGVIYIlQkuVohyiKOWBk6ocYI","kid":"7_A_K3hr9IjsCurhV7D3smSikY1z7KnvEhjLnDghyEk","alg":"Ed25519","use":"sig"},{"kty":"OKP","crv":"Ed25519","x":"1r8dCi9V7NPBLGYPVXpkmgy9t79txgTtsDyaxTInuQY","kid":"xdtom0ZIZIZeSXavQ-XQxKNaId8Mun6spnSN4VQfPSA","alg":"Ed25519","use":"sig"}]}

$ curl -i 127.0.0.1:18082/.well-known/aauth-agent.json
HTTP/1.1 200 OK
content-type: application/json
cache-control: public, max-age=300
{"issuer":"https://provider-b.test","jwks_uri":"https://provider-b.test/.well-known/aauth/jwks.json"}

$ curl 127.0.0.1:18082/.well-known/aauth/jwks.json
{"keys":[{"kty":"OKP","crv":"Ed25519","x":"XdMeopg0-G_djaULEUbUn7n2noXZFRynnZCd9GMvZsU","kid":"nuOudRWiUTOu5lzqbYgtL02ldB9fgb_5OPEs_gYCWto","alg":"Ed25519","use":"sig"}]}
```

These are throwaway local test keys in `keys/`, which is gitignored. Only public halves are shown.

## Tests (`npm test`): 19 passed

- **Metadata:** the shape matches SPEC-NOTES; `Cache-Control: public, max-age=300`.
- **JWKS:**
  - current and next keys are both published;
  - `alg: Ed25519` on each;
  - `kid` is the RFC 7638 thumbprint;
  - no `d` member.
- **jose 6.2.18 signs with `alg: "Ed25519"`.** The header is `{alg:"Ed25519", typ:"aa-agent+jwt", kid}`. The token verifies with `jwtVerify(…, {algorithms:['Ed25519'], typ, issuer})`, and is refused when only `EdDSA` is allowed.
- **Claims:**
  - `iss`, `dwk=aauth-agent.json`, `sub=aauth:badge-1060@<host>`, `jti`;
  - `exp−iat=3600`;
  - `cnf.jwk={kty,crv,x,alg:"Ed25519"}`;
  - the optional `concordium` claim.
- **Reference SDK `@aauth/resource@3.1.0` `verifyToken({accept:['agent']})`** accepts the token. It returns `iss`, `sub`, `dwk` and passes the `concordium` claim through.
  - With a different HTTP-signing-key thumbprint it rejects with `key_binding_failed`.
- **Two domains:**
  - each mints its own `iss` and `aauth:…@<its host>`;
  - a token from A fails against B's JWKS, and the other way round.
- **Rotation:** a token signed by either key verifies across the current↔next swap.
- **Config:** these issuers are rejected: `http`, trailing slash, port, path, uppercase.
  - A missing key is rejected, as is a TTL over 24 h.
  - Public-only and ES256 keys are refused.

## No host-specific values in code, tests or image inputs

```
$ grep -rniI -c agentcards src test scripts Dockerfile .dockerignore docker-compose.yml package.json tsconfig.json
  0 matches
$ grep -rliI agentcards . (excl. node_modules, dist, .git, keys)
  ./config/agentcards.env.example   (the example config, as allowed; since split into agentcards-testnet/-mainnet.env.example)
  ./docs/SPEC-NOTES.md              (design notes; docs are excluded from the image by .dockerignore)
```

## Docker image

- **Not built.** There is no container runtime on this machine (no Docker or Podman, including inside WSL Ubuntu).
- **What I did instead.** I replayed the Dockerfile's steps on the host:
  1. `npm ci`, then build;
  2. a fresh `npm ci --omit=dev`, which leaves only `@hono/node-server`, `hono` and `jose`;
  3. `node dist/src/server.js` (the build output path at the time was `dist/server.js`).
  
  The resulting server served both endpoints. This proves the steps, not the image.
