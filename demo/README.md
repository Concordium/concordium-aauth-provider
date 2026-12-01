# Live demo (local)

A single page that runs the real AAuth flow step by step against the live **testnet** provider (`https://aauth-testnet.agentcards.site`), plus a read-only panel for the **mainnet** provider.

## Start

From the repo root:

```
node --import tsx demo/server.ts
```

Then open http://127.0.0.1:4810. On Windows you can double-click `demo/start-demo.cmd` instead: it does the first-run setup and opens the browser.

**First-time setup** (the cmd file does this for you). The resource in step 4 is the reference `aauth-dev/whoami`, unmodified, at commit `85ec1e7`:

```
git clone https://github.com/aauth-dev/whoami.git demo/whoami
cd demo/whoami && git checkout 85ec1e7 && npm install --omit=dev --ignore-scripts
```

**Test agent keys:** they are read from `keys/test-agents/agent-{1,2,4}.jwk`, which are not in this repo. To use your own testnet agents, put Ed25519 private JWKs there and edit `AGENTS` in `server.ts`.

## What it shows

| Step | What it does |
|---|---|
| 1 | Reads the agent's badge, owner and key binding live from testnet. |
| 2 | The agent signs an enrol request with its own key; the provider issues a token. |
| 3 | Decodes the token, marking which claims are standard AAuth and which is the optional `concordium` claim. |
| 4 | Calls the local unmodified whoami, which fetches the provider's keys itself and accepts the agent. |
| 5 | Runs the optional `verify-concordium` check on chain. |
| 6 | Agent 2, whose badge is revoked, is refused. |

## Safety

- **Local only.** Both servers bind to `127.0.0.1`: the demo on 4810 and whoami on 4811.
- **Testnet tokens only.** Mainnet is read-only: its metadata and keys, plus one refused enrol from a throwaway key to show which network it checks. No mainnet token is ever requested.
- **Private keys stay in the server process.** Every JSON answer goes through a guard that refuses to send a private key value or a full token. Tokens and signatures are shown shortened.
- **Minimal logs.** The server logs only method, path, status and time.
- **No transactions.** Chain access is read-only.
