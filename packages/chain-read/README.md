# @concordium-aauth/chain-read

A read-only client for Concordium's **CIS-8 External Key Registry** and **CIS-8004 Agent Registry**. Both the provider service and `@concordium-aauth/verify-concordium` use it.

- **`GrpcRegistryBackend`**
  - Talks to a node's gRPC API, using `invokeInstance` (simulation only, never a transaction).
  - Reads `ownerOfKey`, `agentByExternalReference` and `agentOf`.
  - Encodes parameters and decodes results with the schema embedded in each contract's on-chain module, so the chain defines the wire format.
  - Failures throw `ChainError` with code `chain_unavailable`, `chain_invoke_failed` or `chain_decode_failed`.
- **`FixtureRegistryBackend`** replays recorded responses, for tests.
- **`badgeShortAddress` / `parseBadgeShortAddress` / `badgeCaip19`** convert between a badge (CIS-2 token) address and its parts: `Base58Check(0x02 ‖ ULEB128(index) ‖ ULEB128(subindex) ‖ token_id u64 LE)`, and `ccd:<genesis32>/cis-2:<short>`.

Licence: Apache-2.0.
