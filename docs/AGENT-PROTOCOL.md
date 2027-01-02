# Agents elsewhere: the relay protocol

An AI agent on another computer than the owner's 2Secret (a cloud agent, a
build server, a second machine) cannot reach the desktop app's local socket.
Since 2Secret 1.12 it talks to the owner's apps through the sync server
instead. The server relays sealed envelopes it cannot open: it learns which
agent asked when and how large the question was, never what was asked, which
item, or what the answer is. This document is the wire format; the code is
`crates/core/src/agent_remote.rs` (cryptography and formats),
`crates/server/src/agents.rs` (routes), `crates/agent/src/remote.rs` (the
agent) and `crates/app/src/remote_agents.rs` (the owner's apps).

All constants carry a `2secret/v1/…` context; the protocol version is 1.

## Roles and keys

| Who | Keys | Where |
|---|---|---|
| The account (owner) | X25519 and ML-KEM-768 public keys, as for sharing; the account key (symmetric) | every device of the account |
| The agent | X25519, ML-KEM-768, Ed25519 and ML-DSA-65, all derived (HKDF-SHA256) from one random 32-byte root: `2secret/v1/agent/x25519`, `2secret/v1/agent/ml-kem` (the seed of `PqPrivateKey::derive`), `2secret/v1/agent/ed25519`, `2secret/v1/agent/ml-dsa-65` (the 32-byte seed ξ of FIPS 204 `ML-DSA.KeyGen_internal`) | `remote-<name>.json` on the agent's computer |

The agent id is the fingerprint of its Ed25519 key, like a local agent's.
The agent's *fingerprint* shown to people covers all four public keys:
`fingerprint(SHA-256(x25519 ‖ ml_kem ‖ ed25519 ‖ ml_dsa))`, with `ml_dsa`
the 1952-byte encoded ML-DSA-65 public key. An agent paired before agents
signed with ML-DSA-65 has no such key; its fingerprint covers the other
three, `fingerprint(SHA-256(x25519 ‖ ml_kem ‖ ed25519))`.

The agent signs every request twice, with Ed25519 and with ML-DSA-65
(FIPS 204), and the owner's app takes a request only when both signatures
verify (§5): forging one means breaking both. The agent does not send its
ML-DSA-65 key to the server: it travels inside the sealed proof (§2) and
the encrypted record (§3), which the server cannot open. From 1.22 the
owner's app gives the server that key from the record (§3), so the server
can check the ML-DSA-65 signature of the agent's calls as well (§4).

Envelopes to the account are `HybridSealedBox`es (X25519 + ML-KEM-768, see
SECURITY.md, *Quantum-resistant sharing*). Answers are symmetric
(XChaCha20-Poly1305) with a key the agent put inside its request.

## 1. Pairing code

The owner's app makes a code and shows it (as text and as a QR code of the
link). The person pastes it where the agent runs.

```
2A-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXX     typable
2secret-agent:v1?server=https%3A%2F%2Fsync.2secret.app&code=2A-…      link
```

The text is 32 bytes in the Secret Key alphabet (`23456789ABCDEFGHJKLMNPQRSTUVWXYZ`,
5 bits per character, 52 characters) plus a check character
(`SK_ALPHABET[SHA-256("2secret-agent-code-check:" ‖ body)[0] mod 32]`):

| Bytes | Meaning |
|---|---|
| 0–15 | `seed`, random |
| 16–31 | `key_hash` = `SHA-256("2secret/v1/agent-pair/keys" ‖ x25519 ‖ ml_kem)[0..16]` of the account's public keys |

From the seed follow two values:

- `token` = base64url(`SHA-256("2secret/v1/agent-pair/token" ‖ seed)`): what
  the agent shows the server. The server stores only `token_hash` =
  base64url(`SHA-256(token)`).
- `secret` = `SHA-256("2secret/v1/agent-pair/secret" ‖ seed)`: what the agent
  proves to the owner's app. The server never sees it.

A code is valid for 10 minutes and works once. The app registers it:

```
POST /api/v1/agents/pairings            (signed in)
{ "token_hash": "…" }
→ 201 { "expires_at": 1730000600 }
```

At most 5 codes per account are open at a time.

## 2. Pairing

The agent (`2secret agent pair <code>`) makes fresh keys, asks the server for
the account's public keys and checks them against `key_hash` in the code, so
a server cannot hand it other keys:

```
GET /api/v1/agent/pairing/{token}       (no sign-in; 20 per 15 minutes per address)
→ 200 { "x25519": "…", "ml_kem": "…", "expires_at": … }
→ 404 pairing_invalid
```

It then seals a proof to the account and pairs:

```
POST /api/v1/agent/pair                 (X-2Secret-Agent header, see §4)
{
  "token": "…",
  "keys": { "x25519": "…", "ml_kem": "…", "ed25519": "…" },
  "proof": HybridSealedBox
}
→ 201 { "agent_id": "3F9A-77C1-0B2E-91D4", "expires_at": … }
```

`proof` = `seal_hybrid(account keys, JSON { secret (base64), keys, ml_dsa,
name, version, device }, AD = "2secret/v1/agent-pair/<token_hash>")`, with
`ml_dsa` the agent's ML-DSA-65 public key (base64). It is only in the proof,
not in `keys`: the server never sees it. The server
checks that the header's signature matches `keys.ed25519`, deletes the code,
stores the agent as *pending* with its public keys and the proof, and counts
it against the account's limit (default 20 agents). An agent id already
paired with another account is refused (409); the same agent pairing again
(after a revocation) starts over.

## 3. Confirming

Every signed-in device lists the account's agents:

```
GET /api/v1/agents
→ 200 [ { "id", "keys", "token_hash"?, "proof"?, "record"?, "created_at", "expires_at"?, "last_seen_at"?, "ml_dsa"? } ]
```

`ml_dsa` is the agent's ML-DSA-65 key the server checks its calls with, once
the owner's app gave it.

The device that made the code recognises its `token_hash`, opens `proof`
with the account's keys and checks that

- the `secret` in the proof is the code's secret (constant time),
- the `keys` in the proof are the keys the server lists for the agent, and
- the proof has an `ml_dsa` key that is an ML-DSA-65 public key. A proof
  without one comes from a 2Secret too old to sign with ML-DSA-65: the app
  does not confirm it and tells the owner to update 2Secret on the agent's
  computer and pair again.

It shows the agent's name, device and fingerprint (over all four keys), and
on *Confirm* writes the record every device can open:

```
PUT /api/v1/agents/{id}
{ "record": EncString, "ml_dsa": "<base64>" }
→ 204
```

`record` = `encrypt(account key, JSON { name, version, keys, ml_dsa,
fingerprint, paired_at, device, paired_on }, AD = "2secret/v1/agent-record/<account id>/<agent id>")`,
with `ml_dsa` the ML-DSA-65 key from the proof. The record pins it: the
server has no copy it could swap. Opening a record checks that its keys are
the keys the server lists and that `ml_dsa` is an ML-DSA-65 public key; a
mismatch means the server swapped keys and the agent is ignored. A record
without `ml_dsa` was written before agents signed with ML-DSA-65; see
*Agents paired before ML-DSA-65* below. The `ml_dsa` next to the record
(from 1.22; a server from before ignores it) is the same key in plain
base64, for the server's check of the agent's calls (§4). For an agent
confirmed before 1.22 the app gives it once, from the record:

```
PUT /api/v1/agents/{id}/ml-dsa
{ "ml_dsa": "<base64>" }
→ 204 (also when the server has this key already)
→ 409 the server has another key for the agent; 404 no confirmed agent (or a server before 1.22)
```

The server sets the key once and never replaces it. Until the
record exists the agent cannot ask (403 `agent_not_confirmed`); a pending
agent is deleted when its code's time runs out.

`DELETE /api/v1/agents/{id}` revokes an agent: its open requests are
deleted and its calls answer 403 `agent_revoked` for a week, then it is
forgotten. The agent's grants and log entries on each device are removed by
the app.

## 4. The agent's header

Every call of an agent carries

```
X-2Secret-Agent: <agent id>.<unix seconds>.<nonce>.<signature>
X-2Secret-Agent-MLDSA: <ML-DSA-65 signature>
```

with `nonce` 16 random bytes (base64url), `signature` (base64url) the
Ed25519 signature and the second header (base64url, 4412 characters) the
ML-DSA-65 signature (pure, empty context) over

```
"2secret/v1/agent-http" ‖ "\n" ‖ METHOD ‖ "\n" ‖ path-and-query ‖ "\n" ‖ hex(SHA-256(body)) ‖ "\n" ‖ seconds ‖ "\n" ‖ nonce
```

The server verifies the first with the agent's stored Ed25519 key (for
`/agent/pair` with the key in the body) and, once the owner's app gave it
the agent's ML-DSA-65 key (§3), the second with that key. It refuses a time
more than 300 s off and a nonce it saw within that window (401
`agent_signature`), counts the call against the agent's limit (60 per 15
minutes, 429) and updates `last_seen_at`.

An agent before 1.22 sends no second header. The server takes a call with
Ed25519 alone until the agent has sent one valid ML-DSA-65 header; from then
on it refuses such a call (401 `agent_signature`), so the agent's calls
cannot fall back to one signature. A server before 1.22 ignores the second
header.

The headers are for the server's routing and limits only. The owner's apps
never rely on them: the secrecy and integrity of the content rest on the
envelopes below, and the app checks both of the agent's signatures
(Ed25519 and ML-DSA-65) inside the request envelope. Whoever forges the
headers (a malicious server, or anyone who can forge the signatures of an
agent that has not sent an ML-DSA-65 header yet) can at most use up the
agent's limits or post envelopes that the app refuses.

## 5. Requests

```
POST /api/v1/agent/requests
{ "id": "<22 characters base64url, chosen by the agent>", "request": HybridSealedBox }
→ 201 { "expires_at": … }
→ 403 (more than 20 open requests), 409 (id in use)
```

The envelope is sealed to the account with AD `"2secret/v1/agent-request/<id>"`.
Its plaintext is a marker, the two signatures and the JSON payload:

```
"2secret/v1/agent-request/ed25519+ml-dsa-65\n" ‖ Ed25519 signature (64 bytes) ‖ ML-DSA-65 signature (3309 bytes) ‖ payload
```

```
{ "agent_id": "…", "ts": 1730000000, "method": "read", "params": { … }, "reply_key": "<32 bytes base64url>" }
```

Both signatures are over the same message,
`"2secret/v1/agent-request" ‖ "\n" ‖ id ‖ "\n" ‖ payload bytes`: one with the
agent's Ed25519 key, one with its ML-DSA-65 key (ML-DSA-65 of FIPS 204, pure
signing with an empty context, deterministic). The owner's app verifies both
against the keys pinned in the record and takes the request only when the
record has an ML-DSA-65 key and both signatures verify; one valid signature
is not enough. So not even the server can forge or alter a request, and a
forger would have to break Ed25519 and ML-DSA-65 both. The payload's
`agent_id` has to be the agent's and `ts` recent. `method` and `params` are
those of the local agent protocol (`search`, `item`, `read`, `read_many`,
`otp`, `generate`, `create_item`, `update_item`, `fill`; see
`twosecret_core::agent::Request`). A request expires after 10 minutes.

The marker sets this layout apart from the one before it: a 64-byte Ed25519
signature followed directly by the payload (which starts with `{`), without
a marker. The app refuses a request in that old layout. For an agent whose
record pins an ML-DSA-65 key, such a request is a downgrade (someone
stripped the ML-DSA-65 signature, or forged a request with Ed25519 alone)
and is refused like any request that is not signed by the paired agent.

The owner's apps fetch open requests while unlocked:

```
GET /api/v1/agents/requests?wait=25     (signed in; long-poll up to 25 s)
→ 200 [ { "id", "agent_id", "request", "created_at", "expires_at" } ]
```

Every unlocked device shows the question; the first answer counts:

```
POST /api/v1/agents/requests/{id}/answer   { "answer": EncString }   → 204, 409 when already answered
POST /api/v1/agents/requests/{id}/deny                                → 204, 409
```

`answer` = `encrypt(reply_key, JSON { "result": … } or { "error": { "code", "message" } },
AD = "2secret/v1/agent-answer/<id>")`. Only whoever opened the request knows
the reply key, so the server cannot forge an answer either. A denial without
an envelope is what the server reports when the owner refused, the app was
locked, or the request could not be opened.

The agent waits for the outcome:

```
GET /api/v1/agent/requests/{id}?wait=25
→ 200 { "status": "open" | "answered" | "denied" | "expired", "answer"?: EncString }
→ 404 once the request is gone
```

An answer is handed out once and then deleted, as is a denied or expired
request.

A `fill` request is answered with the login itself (the `FillCommand`:
user name, password, current one-time code, the fill rules of the item),
because the browser to fill is on the agent's computer. `2secret mcp
--remote --cdp …` fills it there through the browser's debugging port
(`crates/agent/src/cdp.rs`) and the model only hears the outcome.

## Agents paired before ML-DSA-65

An agent paired before agents signed with ML-DSA-65 has no ML-DSA-65 key in
its record, so the owner's apps cannot check the second signature. They
refuse every request of such an agent, without asking the owner:

- When the request opens and carries the agent's valid Ed25519 signature
  (in either layout), the answer is the error `-32010` *pair again*, which
  tells the agent to update 2Secret and pair again. Otherwise the request is
  denied without an answer.
- The agent's row under *Settings → Agents elsewhere* says that it has to be
  revoked and paired again, and the first refused request after unlocking
  shows the same as a notice.

An updated 2Secret on the agent's computer with a pairing file from before
(`remote-<name>.json` without `"ml_dsa": true`) does not send requests at
all: it refuses locally with the same advice, and `2secret agent status`
reports the pairing as one to make again (`"pair_again": true`). Pairing
again makes new keys and so a new agent id; the owner revokes the old one.

Only the owner's apps changed. A self-hosted server from before relays the
new requests and proofs as it did the old ones.

## What the server sees

Agent ids and public keys (X25519, ML-KEM-768 and Ed25519, and from 1.22
the ML-DSA-65 key the owner's app gave it), which account an agent belongs to, when it paired
and was last seen, the sizes and times of requests and answers, and the
pairing tokens' hashes. Never a method, an item, a field, a name or a value.
The database tables are `agent_pairings`, `agents` and `agent_requests`.

## Limits and errors

| | Default | Server flag |
|---|---|---|
| Agents per account | 20 | `--max-agents` / `TWOSECRET_MAX_AGENTS` |
| Open requests per agent | 20 | `--max-agent-requests` / `TWOSECRET_MAX_AGENT_REQUESTS` |
| Calls per agent | 60 per 15 minutes | – |
| Pairing lookups and attempts per address | 20 per 15 minutes | – |
| Pairing code, pending agent | 10 minutes | – |
| Request | 10 minutes | – |
| Envelope | 256 KiB | – |

Error codes in the JSON body (`{ "error", "message" }`): `pairing_invalid`
(404), `agent_signature` (401), `agent_not_confirmed` (403), `agent_revoked`
(403), `rate_limited` (429), `conflict` (409). Inside an answer the error
codes are those of the local agent protocol, plus `-32009` *not confirmed*
and `-32010` *pair again* (the agent was paired before agents signed with
ML-DSA-65).
