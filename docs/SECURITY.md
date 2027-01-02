# 2Secret security design

This document describes how 2Secret protects your data: what is encrypted,
with which keys, what the sync server can and cannot see, and the known
limitations. The implementation lives in
[`crates/core/src/crypto.rs`](../crates/core/src/crypto.rs) and
[`crates/core/src/session.rs`](../crates/core/src/session.rs).

## Goals and threat model

2Secret is designed so that:

1. **The server operator learns nothing useful.** Someone with full access to
   the sync server (including its database) cannot read items, vault names,
   URLs or titles, and cannot mount an offline attack on master passwords.
2. **A stolen device file is protected by the master password.** The profile
   on disk is fully encrypted; without the master password it is useless.
3. **Network attackers learn nothing.** TLS protects transport, but all
   sensitive payloads are additionally end-to-end encrypted. The apps talk
   to a server only over `https://` (plain `http://` only to a server on
   the same device).
4. **Members of a shared vault only get access to that vault.**

2Secret does **not** protect against malware running as your user on an
unlocked device (it can read the screen, memory and keystrokes), against a
compromised operating system or browser, or against someone who knows both
your master password and your Secret Key.

## Primitives

| Purpose | Algorithm |
|---|---|
| Password stretching | Argon2id v1.3 (default: 64 MiB, 3 iterations, 4 lanes) |
| Key derivation / separation | HKDF-SHA256 |
| Symmetric encryption | XChaCha20-Poly1305 (256-bit key, random 192-bit nonce, 128-bit tag) |
| Public-key encryption | X25519 + ML-KEM-768 (FIPS 203) hybrid + HKDF-SHA256 + XChaCha20-Poly1305 |
| Signatures | Ed25519 and ML-DSA-65 (FIPS 204), both checked: update manifests, Agent Access (`auth`), requests and calls of agents elsewhere. Ed25519 alone only where the other side is not 2Secret's: SSH keys (the user's choice) and passkeys (the website's choice, ML-DSA first) |
| Randomness | OS CSPRNG (`getrandom`; `crypto.getRandomValues` in browsers) |
| Unicode normalisation | NFKD for master passwords |

All implementations are from the RustCrypto and dalek-cryptography projects;
the most important ones (`chacha20poly1305`, `curve25519-dalek`) have had
independent audits, the ML-KEM and ML-DSA implementations not yet. Ciphertexts are encoded as `2s1.` + base64url(nonce ‖ ciphertext ‖ tag).

On 30 December 2026 NIST deprecated elliptic-curve cryptography on curves
below 384 bits (X25519, Ed25519, P-256), to be disallowed after 2027
except inside a hybrid or next to a post-quantum signature. 2Secret uses
X25519 only together with ML-KEM-768, and from 1.22 Ed25519 only together
with ML-DSA-65, where both have to verify. Protocol 1 of Agent Access
(Ed25519 alone) is still taken in 1.22 from a tool that never proved an
ML-DSA-65 key, for the tools that are not updated yet; a later version
refuses it.

## Two-Secret Key Derivation (2SKD)

When an account is created, the device generates:

- a random 16-byte **salt**, and
- a **Secret Key**: 26 random characters from a 32-symbol alphabet (130 bits)
  plus one check character, shown as `2S-XXXXXX-XXXXX-XXXXX-XXXXX-XXXXXX`.
  Secret Keys created before version 1.1 have 25 random characters (125 bits)
  and keep working.

The Secret Key is stored only on the user's devices and in their printed
Emergency Kit. Every unlock derives two independent keys:

```
salt'   = HKDF(ikm = salt, salt = email, info = "2secret/v1/argon2-salt")
k_pw    = Argon2id(NFKD(master password), salt')
k_sk    = HKDF(ikm = Secret Key, salt = email, info = "2secret/v1/secret-key")
k       = k_pw XOR k_sk
MUK     = HKDF(k, info = "2secret/v1/master-unlock-key")     # never leaves the device
AUTH    = HKDF(k, info = "2secret/v1/auth-key")              # proves knowledge to the server
```

Because `k_sk` contributes 130 bits of entropy, the authentication key the
server sees cannot be used to brute-force the master password, even with
unlimited computing power — the attacker would also have to guess the Secret
Key. A weak master password is still protected by the Secret Key against
server-side attacks, and a stolen device (which holds the Secret Key) is
protected by Argon2id.

## Key hierarchy

```
Master Unlock Key (MUK) ─┐
                         ▼
               Account key (AK, random 256-bit)  ──►  X25519 private key
                         │                              ML-KEM-768 private key (derived)
                         │                              (public keys on server)
                         ▼
         Vault key (VK, random 256-bit, one per vault)
                         │
                         ▼
             Items and vault metadata
```

- The **account keyset** stores AK encrypted with the MUK and the X25519
  private key encrypted with AK. The ML-KEM-768 private key is not stored: it
  is derived from AK (`HKDF(AK, info = "2secret/v1/ml-kem-768/d")` and
  `".../z"` as the 64-byte FIPS 203 seed), so every device of the account has
  it. Changing the master password only re-encrypts AK; vault keys and items
  stay untouched.
- Every **vault** has its own random key. For the vault owner it is wrapped
  with AK ("symmetric" wrapping). For people the vault is shared with, it is
  wrapped to their public keys ("hybrid sealed" wrapping, see *Sharing*).
- Every **item** is serialised to JSON and encrypted with its vault key.

### Associated data

Each ciphertext is bound to its purpose and location via AEAD associated data,
so the server cannot swap ciphertexts around undetected:

| Ciphertext | Associated data |
|---|---|
| Account key | `2secret/v1/keyset/account-key` |
| Private key | `2secret/v1/keyset/private-key` |
| Vault key | `2secret/v1/vault-key/<vault id>` |
| Vault metadata (name, description) | `2secret/v1/vault-meta/<vault id>` |
| Item | `2secret/v1/item/<vault id>/<item id>` |
| Sync token (on device) | `2secret/v1/server-token/<account id>` |
| Agents, permissions and log (on device, `agents.json`) | `2secret/v1/agents/<account id>` |
| Pairing proof of an agent elsewhere | `2secret/v1/agent-pair/<token hash>` |
| Record of an agent elsewhere (on the server) | `2secret/v1/agent-record/<account id>/<agent id>` |
| Request of an agent elsewhere | `2secret/v1/agent-request/<request id>` |
| Answer to an agent elsewhere | `2secret/v1/agent-answer/<request id>` |
| A device's version of a vault's metadata, in a storage folder | `2secret/v1/vault-meta-version/<vault id>` |
| Deletion of an item, in a storage folder | `2secret/v1/item-tombstone/<vault id>/<item id>` |
| Where a vault in a storage folder went | `2secret/v1/vault-moved/<vault id>` |
| Password of the WebDAV server a vault is kept on | `2secret/v1/webdav-password/<vault id>` |

An item moved by the server to another vault, or replaced by a different
item's ciphertext, fails to decrypt. The decrypted item id is also checked.

## What the server stores

| Data | Visible to the server? |
|---|---|
| E-mail address, display name | yes (needed for sign-in and sharing) |
| Salt and Argon2id parameters | yes (needed to derive keys on new devices) |
| Authentication key | only a server-side Argon2id hash of it |
| Account keyset | encrypted (account key under MUK) |
| Public keys (X25519, ML-KEM-768) | yes |
| Vault names, descriptions and icons | **no** (encrypted) |
| Profile photo | **no** (encrypted with the account key) |
| Item titles, usernames, passwords, URLs, notes, files | **no** (encrypted) |
| Number of vaults/items, size class of each item (padded), modification times, deletions | yes (metadata) |
| Devices (their names) and when each was last used | yes |
| Who shares which vault with whom, and with which role; how often a vault's key was replaced | yes |
| Content of share links | **no** (encrypted with a key that only the link holds) |
| Share links' expiry, views left, whether they have a password, their proof | yes (the proof as a SHA-256 hash) |
| Emergency contacts, their waiting periods and requests | yes |
| Vault keys for emergency contacts | **no** (sealed to the contact's public keys) |
| Agents elsewhere: their X25519, ML-KEM-768, Ed25519 and (from 1.22, given by the owner's app) ML-DSA-65 public keys, which account, when paired and last seen; the hashes of open pairing codes | yes |
| What an agent elsewhere asks and is answered; its name and the computer it runs on | **no** (sealed to the account, signed by the agent with Ed25519 and ML-DSA-65; answers encrypted with a key from the request; the record encrypted with the account key). The server sees sizes and times |

**Unknown accounts:** the pre-login endpoint answers unknown e-mail addresses
with stable fake salts (derived from a per-installation server secret), and
failed logins for unknown addresses take as long as real ones, so signing in
does not reveal whether an address has an account. Two things do, as with
most services: signing up with an address that is taken, and looking up an
address to share a vault with (signed in). Both are limited: 30 look-ups an
hour per account, and 30 taken addresses an hour per client address. The
address goes in the request body, not the URL, so it is in no proxy log.

**Storage limit:** a server can limit the storage per account
(`--account-storage-mb`, 20 MB on the 2Secret server). It counts everything
the server keeps for the account: the vaults it owns (shared vaults count for
their owner) with every item row, deleted ones too, the members' wrapped
keys, its share links, the keys it left for emergency contacts, its agents
elsewhere and their open requests, and its profile photo. A wrapped key must
have the size of one, and one sync request makes at most 1000 changes, so
nobody can fill the server's disk or hold its database for long.

## Authentication and sessions

Signing in sends the 32-byte authentication key over TLS. The server stores
`Argon2id(auth key, random salt)` and compares in constant time. A successful
login returns a random 256-bit bearer token; the server stores only its
SHA-256. Tokens expire after 30 days of inactivity and after 365 days
however often they are used (both configurable); they can be revoked per
device, or all but the current one at once. Changing the master password
signs out all other devices and the agents elsewhere, and cancels open
pairing codes. Failed logins are rate limited per e-mail address and client
address (10 per 15 minutes); every login counts per client address (30 per
15 minutes, IPv6 per /64, and 120 per /48), before the password hash runs,
and at most two hashes run at once per client address.

On the device the token is stored encrypted with the account key, so a copied
profile file cannot be used to talk to the server either.

## Sharing

To share a vault, the sharer fetches the recipient's public keys from the
server, wraps the vault key to them and uploads the wrapped key together with
a role (`viewer`, `editor`, `manager`). The server enforces roles for every
write.

**Invitations.** Anyone can seal a key to an account's public key, and a
server can make up a "shared" vault too. So a vault shared with an account
waits as an **invitation** until the account accepts it: its apps show the
vault's name, whose vault it is and the fingerprint of their keys, and use
nothing of it (no items, no autofill) before. The server does not even send
its items. Accepting stores the vault key wrapped with the recipient's own
account key, which only the recipient's devices can make: the account's other
devices then add the vault without asking again, while a vault whose key is
still sealed stays an invitation. Declining leaves the vault. A vault said to
be the account's own but sealed to it is ignored. Opening emergency access is
itself the consent for the vaults it gives (see *Emergency access*).

### Quantum-resistant sharing

Vault keys are wrapped with a **hybrid** of X25519 and ML-KEM-768 (the NIST
post-quantum standard, FIPS 203), the same approach as Signal's PQXDH and
Apple's iMessage PQ3:

```
x_ss  = X25519(ephemeral private key, recipient X25519 public key)
pq_ss, kem_ct = ML-KEM-768.Encaps(recipient ML-KEM public key)
key   = HKDF(ikm  = pq_ss ‖ x_ss,
             salt = epk ‖ recipient X25519 pk ‖ SHA-256(recipient ML-KEM pk) ‖ SHA-256(kem_ct),
             info = "2secret/v1/hybrid-sealed-box")
wrapped vault key = XChaCha20-Poly1305(key, vault key, AD = "2secret/v1/vault-key/<vault id>")
```

An attacker has to break **both** X25519 and ML-KEM-768 to recover a vault
key, so recording shared vaults today and decrypting them with a future
quantum computer ("harvest now, decrypt later") does not work, and a flaw in
the young ML-KEM would still leave X25519's protection in place.

Nothing is sealed to an X25519 public key of small order, and no box whose
ephemeral key has a small order is opened: with such a key the X25519 shared
secret does not depend on the other side's private key, so anyone could work
it out. Keys that 2Secret generates never have a small order; only a forged
key does.

The hybrid ciphertext only lives on the server until the recipient's next
sync: their device then re-wraps the vault key with its own account key
(256-bit symmetric) and replaces its copy on the server. Personal and shared
vaults therefore rest on 256-bit symmetric keys only.

Accounts created with 2Secret 1.0 publish their ML-KEM public key on their
first sync with 1.1. Since 1.18 nothing is sealed to X25519 alone: an account
without an ML-KEM key gets no vault key (sharing, a replaced key, emergency
access) until it updates. The apps and the command line say so when you
share a vault with it, replace a vault's key or add it as an emergency
contact. Up to
1.17, vaults shared with such an account fell back to X25519 alone; that
key was re-wrapped symmetrically on the recipient's next sync, and the next
replacement of the vault key is sealed hybrid. This also means a server that
leaves out someone's ML-KEM key, on the very first contact, gets a refusal
instead of a vault key sealed to X25519 alone.

### Fingerprints

The apps show the recipient's **public key fingerprint** (e.g.
`3F9A-77C1-0B2E-91D4`), the first 8 bytes of SHA-256 over both public keys.
Comparing it out of band protects against a malicious server substituting
its own keys. A fingerprint changes once, when an account created with 1.0
publishes its ML-KEM key.

**Known keys.** A device remembers the public keys of every account it
sealed a vault key to (sharing a vault, replacing its key, an emergency
contact; `known_accounts` in the profile). From then on the server has to
report the same keys for that account: an X25519 key that differs, or an
ML-KEM key that is gone, means nothing is sealed to them and the apps say so
(the person compares the new fingerprint through another channel and can
then trust the new keys; `2secret account trust-keys` on the command line).
An ML-KEM key appearing next to the same X25519 key is taken, as accounts
from 1.0 publish one once. So a server that puts its own keys in someone's
place gets nothing, except on the very first contact with that account:
compare the fingerprint then.

### Revocation and key rotation

Removing someone stops the server from sending them further updates, and the
vault immediately gets a **new key**: the remover's device generates a random
vault key, re-encrypts the vault name and every item with it, wraps it for
each remaining member (hybrid sealed, as above) and uploads everything in one
request. The server applies it all or nothing, and only if the vault's member
list and items still match what the client saw, so nobody is left behind and
no item stays under the old key. Whatever is added or changed afterwards is
unreadable with the key the removed person had, even with a copy of the
server database.

Each vault key has a generation number. Writes encrypted under an older
generation (from a device that was offline during the rotation) are refused;
that device receives the new key on its next sync, re-encrypts its pending
changes and sends them again, so no edit is lost. Managers can also replace
a vault's key on request, for example after someone left on their own.

A device never takes back a key a vault had before: it remembers the keys
it replaced, so a server cannot bring back the key a removed person still
knows. It also refuses a key sealed to its public key for a vault that has
no other members: only the account's own devices could replace that key,
and they wrap it with the account key, so such a key can only be a server's
doing (anyone can seal to a public key). The apps mention every replaced
and every refused key.

**Proof of the old key.** Whoever replaces a vault's key lists the keys it
replaced in the vault's new metadata, which is encrypted with the new key:
newest first, at most 16, each as
`SHA-256("2secret/v1/vault-key-ancestor" ‖ key)`, cut to 128 bits. A device
takes a replaced key only if that list holds the key the device has now. Only
someone who had that key can work out its entry, and a server never has a
vault key, so a key a server makes up for a shared vault is refused: it
cannot read what the members write from then on. A device that missed a
replacement or two still finds its key further down the list.

Vaults whose key was last replaced by 2Secret 1.16.2 or older have no such
list: a device takes their next key as it comes, as before, and asks for
proof once a replacement brings it (a device that first sees the vault after
such a replacement too). A member who replaces a key with 2Secret 1.16.2 or
older makes one without proof, which updated devices refuse; updating and
replacing the key again fixes that. The proof shows that whoever made the key
had the one before it, not who they are: a removed member, who still knows
the key from before their removal, could make a key with valid proof
together with a server that hands it to the other members instead of the
replacement that removed them. (After restoring a server backup from before a key was replaced, such
a vault does not sync on the devices that have the newer key; export it there
and import it into a new vault.)

What rotation cannot undo: the removed person may have kept copies of what
they could already see. Change the passwords that matter after removing
someone.

### Share links

An item (or the fields of it the user picks; one-time passwords only when
picked, attachments and passkeys never) can be shared with someone without
2Secret at a link `https://<server>/s/<id>#<key>`:

- The device encrypts the shared fields with **AES-256-GCM** (the item id of
  the link as associated data) under `SHA-256("2secret/share/v1/key" ‖ link
  key [‖ PBKDF2-HMAC-SHA256(password, "2secret share " ‖ id, 600 000)])`. The
  256-bit random link key is only in the link's fragment, which browsers never
  send to a server. The optional password is for links sent through a channel
  others can read; it is sent another way.
- The server stores the ciphertext, the expiry (at most 30 days), the number
  of views left (or none) and the SHA-256 of the proof
  `SHA-256("2secret/share/v1/proof" ‖ content key)`. It gives out the
  ciphertext only to a request with that proof (compared in constant time),
  so a link without its fragment, a guessed id or a wrong password neither
  reads it nor uses up its views, and a copy of the server's database holds
  nothing that does either. Ten wrong proofs delete the link; opening is rate
  limited per address. It deletes the link after its last view, when it
  expires and when its owner revokes it.
- A link password only helps against someone who has the link: whoever has
  the link *and* a copy of the server's database can try passwords offline
  (600 000 PBKDF2 rounds each), so give such a link a strong password.
- The page at `/s/<id>` is served by the sync server itself (no third-party
  code) and decrypts in the browser with WebCrypto, which has AES-GCM,
  SHA-256 and PBKDF2 but neither XChaCha20-Poly1305 nor Argon2id; hence these
  choices here. It shows the content with `textContent` only, and only
  `http(s)` addresses become links.
- The owner's list of links shows the item's title, encrypted with the
  account key (associated data `2secret/v1/share-label`).

What a link cannot undo: whoever opened it may keep a copy. A server that is
compromised while a link is valid can serve a page that leaks the key, as
with any web vault; links that expire soon and can be opened once limit that.

### Emergency access

An account can trust up to ten other accounts on the same server as
**emergency contacts**, each with a waiting period of 1 to 90 days:

- The owner's device seals the key of every vault the account owns to the
  contact's public keys (hybrid, exactly as when sharing; compare the
  fingerprint) and uploads it. Its devices keep this up to date on every sync:
  new vaults and replaced keys are sealed again. The server cannot open these
  keys and holds them back. Unlike a shared vault's key, they stay sealed to
  the contact's public keys for as long as the arrangement lasts. A contact
  whose account has no ML-KEM key yet (2Secret 1.0, never updated) gets no
  keys until it updates; keys sealed to X25519 alone by 1.17 or earlier are
  sealed hybrid again when the vault's key is replaced.
- The contact asks for access. The owner's apps show the request; the owner
  can approve it at once or deny it. Without either, the server grants it when
  the waiting period has passed. Then the contact can open the vaults: the
  server makes them a **viewer** of each vault whose current key it holds,
  and they read it like a shared vault (they cannot change anything). The
  device that opened it adds those vaults, and ones the owner creates later,
  without an invitation, until the access ends.
- Denying a request after access was given, ending the access or removing the
  contact takes the contact out of those vaults, and the owner's device gives
  them new keys (see *Revocation and key rotation*). Vaults that were shared
  with the account by others are never part of it.

The waiting period is enforced by the server: a server that colludes with the
contact can give access early. It cannot read the vaults on its own. Nobody
gets the account itself, its master password or its Secret Key.

## Passkeys

Passkeys (WebAuthn credentials) are stored inside items, so their private
keys are end-to-end encrypted and synced like everything else. 2Secret acts
as a software authenticator for *synced* passkeys: "none" attestation, the
backup-eligible and backed-up flags set, user verification by unlocking
2Secret, and a signature counter that stays 0.

A new passkey gets the strongest algorithm the website accepts. 2Secret goes
through its own order and takes the first algorithm the website lists in
`pubKeyCredParams`; the website's order does not count:

1. ML-DSA-65 (COSE -49), ML-DSA-87 (-50), ML-DSA-44 (-48): FIPS 204
   ML-DSA, pure mode with an empty context, over authenticator data ‖ client
   data hash. The public key is a COSE `AKP` key (kty 7, RFC 9964).
2. RS256 (-257): RSASSA-PKCS1-v1_5 with SHA-256 and a new 3072-bit key, a
   COSE `RSA` key (kty 3, RFC 8230).
3. ES256 (-7): ECDSA P-256 with SHA-256, a COSE `EC2` key. Also when the
   website lists no algorithm at all.

2Secret never makes EdDSA passkeys (-8, -19). When a website lists only
algorithms 2Secret does not make, the browser extension leaves the request to
the browser, and Windows hears that 2Secret cannot make that passkey (Windows
itself is limited to RS256 and ES256, see below). A passkey keeps its
algorithm: it always signs with
the algorithm stored with it, and existing passkeys are not changed. The
private key is stored as PKCS #8: P-256 and RSA keys in their usual PKCS #8
form, ML-DSA keys in the seed form of RFC 9881 (only the 32-byte seed
ξ, from which the full key is derived when signing). The seed form is the
smallest, is what Apple's CryptoKit reads, and cannot hold an expanded key
that does not match its seed. RSA signatures use blinding, and ML-DSA
signatures the hedged (randomized) variant.

AutoFill on iOS and macOS signs in with ES256 and RS256 passkeys, and with
ML-DSA-65 and ML-DSA-87 passkeys from iOS 26 and macOS 26 (CryptoKit has no
ML-DSA-44); otherwise it says it cannot use the passkey there. An older
version of 2Secret syncs and shows RSA and ML-DSA passkeys like any other and
keeps them unchanged, but cannot sign in with them: it reads every private
key as P-256 and reports a damaged passkey.

In the browser extension, a small script in top-level `https` pages wraps
`navigator.credentials.create()` and `.get()`. It reads nothing from the
page; it forwards only the WebAuthn request. 2Secret then opens its own
window, where you decide: save or use a passkey, use another device or
security key (the browser takes over), or cancel. The page's origin is taken
from the browser, never from the page, and a website can only create or use
passkeys for its own domain or a parent domain that is not a public suffix
(`alice.github.io` can never use a passkey for `github.io`). The answer goes
back only to the page that asked, and only while it is still open. Passkey
suggestions in the username field (conditional mediation) and iframes stay
with the browser. *Settings → Passkeys in this browser* turns this off.

On Windows 11 (version 24H2 or later, with the updates of November 2025),
the desktop app can also be a passkey provider for Windows itself
(*Settings → Security → Passkeys in Windows*): Edge, Chrome and apps that
use Windows' passkey API (`webauthn.dll`) then save passkeys in 2Secret and
sign in with them, through Windows' plugin authenticator API
(`webauthnplugin.h` in github.com/microsoft/webauthn).

- Windows only accepts a provider with package identity. Releases signed for
  this include a small identity package (a package "with external location":
  it holds no files, only the identity and the COM server, and points at the
  folder of 2Secret). 2Secret registers it for the current user when the
  feature is turned on and restarts once; until then it runs without
  identity. Windows then lists 2Secret under *Settings → Accounts →
  Passkeys → Advanced options*, where the person turns it on too (Windows
  asks for Windows Hello). The package is a `win32App` package, so files and
  the registry are not virtualized and 2Secret works as before.
- Windows sends each request to 2Secret's COM server (`IPluginAuthenticator`)
  and signs it with a key it made for 2Secret at registration. 2Secret checks
  that signature (over the SHA-256 of the request, with the public key it
  asks Windows for) before it reads the request, and refuses unsigned ones,
  so another program cannot ask for a passkey by calling the COM server
  itself.
- A request names the website (relying party ID) and carries the hash of the
  client data; the browser checked the website against the page. 2Secret
  never sees the page and refuses relying party IDs that are no host name,
  but it cannot check the website itself: as with Windows Hello's own
  passkeys, a program that calls Windows' passkey API names the website.
  2Secret shows the website and asks.
- Nothing happens without the person's choice in 2Secret's own window. When
  2Secret is locked, it asks to unlock first, which is the user
  verification. When it was unlocked already, Windows Hello confirms the
  person (`WebAuthNPluginPerformUserVerification`) before 2Secret answers.
- The answer comes from the same software authenticator as above ("none"
  attestation, the same flags), over the client data hash Windows passed
  on, and Windows encodes it. A new passkey is saved in the vault before
  Windows gets the answer. Windows' passkey API (`webauthn.h`) names only
  ECDSA and RSA algorithms, so a passkey made through Windows is RS256 when
  the website accepts it and ES256 otherwise, never ML-DSA; 2Secret tells
  Windows the same in its authenticator information. Signing in through
  Windows uses the passkey's own algorithm, whichever it is.
- So Windows can offer them (in its passkey list and in autofill), 2Secret
  gives Windows the website, user name, display name, user handle and
  credential id of each passkey in the vault, never a private key. Windows
  keeps that list while 2Secret is locked; choosing a passkey from it asks to
  unlock. Turning the feature off or removing the account from the device
  removes the list.
- Windows asks whether 2Secret is locked (`GetLockStatus`) and may cancel a
  request (`CancelOperation`), which closes 2Secret's question.

Passkeys can be imported from Bitwarden JSON exports. 2Secret takes the
algorithm from the private key itself (P-256, RSA of at least 2048 bits, or
ML-DSA in the seed form), not from Bitwarden's `keyAlgorithm` field, and
skips a passkey with any other key, with a warning. `2secret get --json`
leaves passkey private keys out unless `--reveal` is given.

## Sync and conflicts

Each vault has a server-side revision counter. Clients upload changes with the
revision they were based on; stale writes are rejected as conflicts and
resolved on the client: the most recently edited version wins and the other
version's password is preserved in the item's password history, so a
conflict never silently loses a password. Deletions are tombstones.

## Vaults in storage folders

A vault can be kept in a folder that iCloud Drive, Dropbox, Google Drive,
OneDrive or Syncthing keeps in sync, instead of on the server
([VAULT-FOLDER.md](VAULT-FOLDER.md)). Its files hold the same ciphertexts
as the server would: items encrypted with the vault key, the vault key
wrapped with the account key. A device accepts a folder only if its
`vault.json` names its own account and holds a key wrapped with its own
account key (a key sealed to the account's public key is refused, since
anyone can make one). Deletions are encrypted tombstones, so the storage
service cannot fake one; a missing or unreadable file is never taken as a
deletion.

### What a storage folder sees

| Data | Visible to the storage service? |
|---|---|
| Vault names, descriptions, icons; item titles, usernames, passwords, URLs, notes | **no** (encrypted) |
| The account id and the vault id | yes (in `vault.json`) |
| Item ids and device tags (random names, in the file names) | yes |
| Number of items, size of each item, when files change, which device changed them | yes (metadata) |
| The vault's folder name (the vault name the person typed, as it was then, and the start of its id) | yes |

A WebDAV server sees the same, plus the user name and password it gave out
(which it knows anyway). 2Secret only talks to it over HTTPS (plain HTTP
only on `localhost`). The password is stored encrypted with the vault key,
on the devices, in a server placeholder's metadata and in `moved.json`, so
the account's devices can open the vault; use an app password that opens
nothing else.

The storage service (or anyone with access to the folder) cannot read or
change a vault, but it can withhold files, bring back older versions of a
file or delete files. A device's own copy takes part in every merge, so
an older version brought back loses against the newer one the device has;
a deleted file is written again by a device that still has it.

On iPhone, iPad and Android, 2Secret reaches only the folders the person
chose in the system's folder picker. What it keeps to open such a folder
again (a bookmark on iOS, a document tree address on Android) stays in
`picked-folders.json` in the app's own data folder and is never sent
anywhere; Android's own storage cannot replace a file atomically, so files
are written in place, and a half-written file is skipped like any
unreadable one.

## On the device

- **Profile** (`profile.json`): account record, encrypted keyset, encrypted
  vaults and items, encrypted sync token. Written atomically with
  owner-only permissions (`0600`), with one backup copy.
- **Device secrets** (`device.json`): the Secret Key. Kept separate so the
  profile can be backed up or synced by other means without the Secret Key.
  On iPhone and iPad it is excluded from iCloud and computer backups (on
  Android everything is in the app's no-backup storage), so a backup never
  holds the Secret Key next to the encrypted vault.
- Web vault and extension: both live in the browser's IndexedDB for the
  vault (or extension) origin.
- Decrypted keys and items exist only in memory while unlocked and are wiped
  (zeroized) when the app locks. Rust's memory safety rules out whole classes
  of bugs (buffer overflows, use-after-free) in the crypto and parsing code.
- **Auto-lock** after inactivity (default 10 minutes).
- **Biometric unlock** (optional; macOS, iOS, Windows, Android 9 and newer):
  the account key is stored encrypted with a random 256-bit device key that
  the operating system releases only after Touch ID, Face ID, Windows Hello
  or a fingerprint or face on Android. On iOS and
  macOS the device key is a keychain item that the Secure Enclave opens only
  for the currently enrolled face or fingers, on this device, while a
  passcode (on a Mac: a login password) is set; on a Mac it is in the data
  protection keychain, as the login keychain knows no such protection (2Secret
  before 1.9.4 kept it there; the app moves it on the next unlock). On
  Windows the device key is derived (HKDF) from a Windows Hello signature
  (RSA, PKCS #1 v1.5, deterministic) over a fixed challenge and is never
  stored. Windows creates and keeps the private key in the PC's TPM, which
  limits how many wrong PINs can be tried; on a PC without a TPM it
  protects the key with software only, and someone with a copy of the disk
  can then try PIN after PIN offline. *Settings* shows which: Windows'
  attestation that the key is in the TPM, else whether the PC has a TPM at
  all, with a warning when it has none. Windows Hello always accepts the
  Windows Hello PIN as well as a face or fingerprint, so anyone who knows
  the PIN can unlock 2Secret on that PC. The option *Master password after
  a restart* (Windows; off by default) stores no encrypted account key at
  all, only the device key encrypting nothing (to recognise it): nothing on
  the disk opens the vault then, not even with the device key. While the
  app is locked it keeps the account key in its own memory, sealed with
  `CryptProtectMemory` for this process only, and releases it after a
  Windows Hello signature whose device key matches; after a restart of the
  app or the PC the master password is needed first. Turning the option on
  or off asks Windows Hello once. On Android the device key is stored encrypted
  (AES-256-GCM) in the app's no-backup storage, with an Android Keystore key
  (in the phone's secure hardware where it has one) that works only right
  after a strong (class 3) fingerprint or face check, for every single use
  (the system's `BiometricPrompt` with that key's cipher; not the PIN), and
  that Android voids for good when a fingerprint or face is added or all
  are removed. The master password is required again every 14 days
  (a reminder, not a cryptographic limit: the date is kept next to the
  encrypted key), and turning the feature off or removing the account
  deletes the device key. With biometric unlock on, the device key alone
  opens the vault on that device: its protection rests on the Secure Enclave,
  the TPM (or Windows' software protection on a PC without one) or Android
  Keystore, not on the master password. With *Master password after a
  restart* on, that holds only while the app runs.
- **AutoFill on iOS and macOS** (only while biometric unlock is on): the app
  shares the logins, passkeys, one-time password secrets and website icons
  AutoFill may fill and show with its extension through a file in the app
  group, encrypted with ChaCha20-Poly1305 under a new random key on every
  write (the app's theme choice sits next to it unencrypted, so the panel
  matches the app before the vault is unlocked). The key is a
  keychain item that opens only after Face ID or Touch ID with the current
  enrolment, on this device; on macOS it is in the data protection keychain,
  shared only with the extension (same Team ID and access group), and the
  extension runs in the App Sandbox. The extension cannot change the vault
  and stops filling after the same 14 days. The system receives websites,
  user names and passkey IDs for its suggestions, never passwords, keys or
  one-time password secrets. Details:
  [APP-STORE.md](APP-STORE.md#how-autofill-works).
- **AutoFill on Android** (Android 9 and newer, only while biometric unlock
  is on and 2Secret is the phone's AutoFill service): the app writes the
  logins with a password (title, user name, password, the registrable
  domains of their websites and the apps of their `androidapp://`
  addresses; no passkeys, one-time password secrets or notes) to a file in
  its no-backup storage. Every write encrypts it with AES-256-GCM under a
  new random key, and that key with RSA-OAEP (SHA-256) to an Android
  Keystore key pair: encrypting needs no check, so the app writes without
  asking, but the private key decrypts only right after a strong (class 3)
  fingerprint or face check, for every single use, and Android voids it when
  a fingerprint or face is added or all are removed. On a login screen the
  service offers only "Fill with 2Secret", which holds no login: Android
  then opens 2Secret's own screen (not reachable for other apps), which asks
  for the fingerprint or face, decrypts, and lists the logins whose domain
  the page's host is or ends in (or whose app is the app asking; on a web
  page the browser's package never counts); the others only on request.
  Nothing is filled before the person taps a login, and Android gets only
  that one. The service does not fill in 2Secret itself, stops after the
  same 14 days, cannot change the vault and saves nothing. Turning biometric
  unlock off, removing the account from the device or choosing another
  AutoFill service removes the file and the key.
- **Setup links** (`otpauth://`): a link that opens the app is only read; its
  secret is saved, encrypted like any field, once you choose a login for it.
  On Windows, Linux and the BSDs a link starts a second 2Secret process,
  which hands it to the running app through a file in the data directory
  (readable only by you) and wakes it through a local socket or named pipe
  that carries nothing else.
- **Quick Access** (desktop): the small search window gets titles, user
  names and websites of the items, never passwords, codes or keys; the main
  window copies the secret you pick, with the usual clipboard clearing. The
  window is closed and its list dropped when the vault locks.
- **SSH agent** (desktop, off by default): programs reach it through a Unix
  socket in the data directory (`0600`, in a folder only you can open) or,
  on Windows, through the pipe of the OpenSSH agent (`openssh-ssh-agent`;
  remote clients are refused, and other users cannot write to it). It lists
  the public keys of SSH Key items while the vault is unlocked and signs
  only after you allow it in 2Secret, which shows the program that asks and
  the key; *until 2Secret locks* skips the question for that key. Private
  keys are decrypted in memory for one signature and never leave 2Secret;
  adding keys, removing keys and agent extensions are refused. RSA keys sign
  with SHA-256 or SHA-512 only.
- **Agent Access** (desktop, off by default): AI tools (Claude Code,
  Cursor, any MCP client) reach the vault through `2secret mcp`, which talks
  to the app over a Unix socket in the data directory (`access.sock`, `0600`)
  or, on Windows, a named pipe per user. Each tool has its own 32-byte seed:
  it is the tool's Ed25519 key, and its ML-DSA-65 key follows from it
  (HKDF-SHA256, a FIPS 204 seed). The tool proves both with two signatures
  over a nonce from the app and a hash of both keys (protocol 2), and the
  app checks both. The app remembers the ML-DSA-65 key the first time; a
  tool allowed before 1.22 is asked about once (*Remember the new key of
  this agent?*), so a forged Ed25519 signature alone cannot pin a key of
  someone else. From then on a connection of that tool without the same
  ML-DSA-65 key is refused: it cannot fall back to Ed25519 alone. The app shows the program on
  the other end and the program that started it (as the operating system
  reports them) and asks before the tool may connect. From then on the tool
  can search titles, user names, websites and tags, never values of
  concealed or one-time password fields and never notes. Every secret (a
  field, a one-time code, saving or changing an item) needs the user's
  consent in the app: once, for these items until 2Secret locks (kept in
  memory), or for these items for 8 hours (stored). Optionally the app asks
  for Touch ID, Face ID, Windows Hello or a fingerprint or face before it
  answers. The record of
  agents, permissions and the log of every request is encrypted with the
  account key (`agents.json`) and dropped from memory at lock, when pending
  questions are refused. `run_command` gives a program the values of `2s://`
  references and replaces them by the references in the output the model
  reads; the master password and shell session never reach the program.
  **Agents elsewhere** (desktop and phone): an agent on another computer
  pairs with a code from the app (a random seed, from which a token for the
  server and a secret the server never sees follow, plus a hash of the
  account's public keys). The agent makes X25519, ML-KEM-768, Ed25519 and
  ML-DSA-65 keys from one random root (HKDF-SHA256; the ML-DSA-65 key from
  a FIPS 204 seed), checks the account keys the server hands it against the
  code, and seals the secret and its keys to the account; the app that made
  the code opens the proof, compares, and only then stores an encrypted
  record of the agent (name, keys, fingerprint over all four keys) on the
  server for every device of the account. The ML-DSA-65 key is only in the
  sealed proof and the encrypted record; the server never sees it. Requests
  are sealed to the account, signed inside with both the agent's Ed25519
  and its ML-DSA-65 key over the same message, and carry a fresh reply key;
  answers are encrypted with it. The app takes a request only when both
  signatures verify against the pinned record, so a forger has to break
  Ed25519 and ML-DSA-65 both (Ed25519 alone could fall to a quantum
  computer). A marker in the request sets this layout apart from the older
  Ed25519-only one, which the app refuses, so a request cannot be
  downgraded to one signature. An agent paired before agents signed with
  ML-DSA-65 has no ML-DSA-65 key in its record: the app refuses all its
  requests and tells the owner, and the agent, to pair it again. The server
  verifies two signed headers (Ed25519 and ML-DSA-65, over the same bytes)
  for routing and limits only; it gets the ML-DSA-65 key from the owner's
  app, with the confirmation or, for an agent confirmed before 1.22, once
  from the record, and keeps it (another key is refused). Once an agent has
  sent a valid ML-DSA-65 header, the server refuses its calls with Ed25519
  alone. The app does not rely on the headers, and the server cannot read,
  forge or alter a request or an answer. The agent's keys live in `remote-<name>.json` on
  its computer (`0600`). See [AGENT-PROTOCOL.md](AGENT-PROTOCOL.md).
  An agent may also ask 2Secret to sign the user in on a website in the
  user's own browser (`fill`): after consent the app hands the user name,
  password and current one-time code of that one item, once, to the browser
  extension, and the agent only hears whether it was filled. The extension
  reaches the app through 2Secret's own program as a *native messaging host*
  (started by the browser, talking to the app over the same socket as a
  connection of role `browser`); the app only accepts that role from a
  program with the same name and size as itself, and such a connection can
  do nothing but wait for logins and report. The manifest that tells each
  browser to start 2Secret names only the 2Secret extension (its store id,
  plus development ids the user enters). Logins in flight are wiped from
  memory when the browser answers, after 30 seconds, and at lock.
  See [AGENTS.md](AGENTS.md).
- **QR codes on the screen** (desktop): *Scan QR code* takes a screenshot of
  the screens in memory, reads the QR code and drops the image; under
  Wayland the screenshot portal saves a file, which 2Secret deletes right
  after reading it.
- **Clipboard**: copied secrets are cleared after a configurable time
  (default 90 s) if the clipboard still contains them. The desktop apps and
  the CLI mark them as secret, so Windows' clipboard history and cloud
  clipboard and clipboard managers on Linux and macOS leave them out. Browsers only allow
  reading the clipboard after a permission prompt, so the web vault and the
  extension clear it without checking.
- **CLI sessions** (`eval "$(2secret unlock)"`) store the account key
  encrypted with a random key that lives only in the shell's environment
  variable, and expire after 30 minutes of inactivity.
- **Browser extension**: to avoid re-entering the master password every time
  the popup opens, the account key is kept in `chrome.storage.session` —
  browser memory that is only accessible to the extension and cleared when the
  browser closes — until the auto-lock time passes. Autofill injects a small
  self-contained function into the active tab only when you click *Fill*, or
  when you allow a named AI agent's request in the desktop app (the login
  then comes from the app through 2Secret's own native messaging host, and
  the extension fills and submits the active tab that belongs to the item's
  website; see *Agent Access* above). Logins and one-time codes never pass
  through a content script and are never stored or logged by the extension.
  Right before filling, the tab's address and the address of every frame are
  checked again against the item's websites, so credentials never reach a
  frame from another site (an ad, a hostile embed) or a page the tab
  navigated to after the popup opened. Websites are matched by registrable
  domain using the Public Suffix List (`alice.github.io` never matches
  `mallory.github.io`; an item for `github.io` itself only matches
  `github.io`), an `https` item is never filled into an `http` page, and an
  item URL with a port only matches that port. AutoFill on iPhone, iPad,
  Mac and Android suggests logins by the same registrable domains.

## Updates

The desktop and Android apps can check for updates; this is off by default
and only contacts GitHub. An update is installed only if its manifest
carries an Ed25519 signature from a key built into the app and, once the app
has an ML-DSA-65 key built in, an ML-DSA signature as well (post-quantum:
both must be forged to get an update in), is for a newer
version (no downgrades), and the installer comes from that version's GitHub
release with exactly the signed size and SHA-256. The downloaded update is
verified again right before it is installed. Details:
[UPDATES.md](UPDATES.md).

## Profiles

The apps can keep two accounts (profiles) on one device. They share
nothing: each has its own encrypted storage, Secret Key, server session and
biometric key. Switching keeps the profile you leave unlocked in memory
until the app locks (auto-lock or *Lock*), which locks both. A sync that is
running when you switch is bound to its account and stops instead of
touching the other profile.

## Website icons

When a login is saved, the apps fetch the icon of its website straight from
that website over HTTPS: the home page for the icons it links to, else
`/favicon.ico`, and for a login on a subdomain without an icon of its own
(`login.example.com`) the same from the main domain (`example.com`). The
request looks like one from a browser, as many websites turn others away.
No icon service is involved and no cookies are sent. Only
public host names are contacted, never IP addresses (in any notation, such
as `127.1`) or local names, also not after a redirect, so an item someone shares with you cannot make your device
contact your own network. The website learns your IP address, as when you
visit it. The bytes must be an image by their content; an icon larger than
24 KB is scaled down to a small PNG (at most 512 KB is downloaded, and images
over 4096 pixels are not decoded). The icon is stored encrypted with the
item, so other devices (the web
vault and the browser extension too, which cannot fetch icons themselves)
show it without asking the website again. Turn it off in *Settings →
Appearance → Website icons*.

## Master password and key derivation policy

- Master passwords need at least 12 characters and a "good" zxcvbn rating
  (name and e-mail address count against it).
- Argon2id parameters are stored per account so they can be raised later.
  Clients refuse to derive keys, and servers refuse to store accounts, with
  parameters below 19 MiB of memory and 2 passes, so a hostile or outdated
  server cannot talk a client into weak key derivation.
- Every encrypted JSON blob (items, vault names, keys, tokens) is padded with
  JSON whitespace to a size class before encryption: 256-byte steps up to
  4 KiB, 4 KiB steps up to 64 KiB, then 64 KiB steps.

## Lessons from the LastPass breaches

| What went wrong at LastPass | How 2Secret handles it |
|---|---|
| Stolen vault backups could be attacked offline; weak master passwords fell first | The Secret Key adds 130 random bits to every account: the server database alone is useless for guessing passwords |
| Website URLs were stored unencrypted, revealing which sites every user has | Titles, URLs, usernames, notes and vault names are all encrypted; item sizes are padded |
| Old accounts kept 1–5,000 PBKDF2 iterations for years | Argon2id (64 MiB, 3 passes) from day one, with an enforced minimum on client and server |
| Short master passwords (8 characters) were allowed | At least 12 characters and a "good" strength rating |
| Older vaults used AES-ECB/CBC without integrity protection | Authenticated encryption (XChaCha20-Poly1305) with every ciphertext bound to its place (associated data) |
| Browser extension bugs let web pages and iframes trigger fills or read data | Fill only on an explicit click, or after the user allows a named AI agent's request in the desktop app (the browser side is verified to be 2Secret itself); page and every frame re-checked against the item; pages can only ask for a passkey, which opens 2Secret for the user to decide |
| Access to the vault storage by a compromised engineer exposed everything | The server never holds a key that decrypts anything; self-hosters keep their own infrastructure |

## Web vault hardening

`2secret-server` serves the web vault with a strict Content-Security-Policy
(`script-src 'self' 'wasm-unsafe-eval'`, no inline scripts, no `eval`,
`frame-ancestors 'none'`), `X-Frame-Options: DENY`, `nosniff`,
`Referrer-Policy: no-referrer` and `Cache-Control: no-store`. The only
third-party connection allowed is the optional Have I Been Pwned range API.

## Exports

Encrypted backups use a password-only envelope: Argon2id (default parameters)
+ XChaCha20-Poly1305. Plain JSON/CSV exports contain secrets in clear text and
the apps warn about this. The 2Secret JSON exports (encrypted or not) keep
passkeys with their algorithm; CSV has no column for passkeys and leaves them
out.

## Known limitations

- Vaults in storage folders and on WebDAV servers cannot be shared and are
  not part of emergency access. Storage folders work in the desktop apps,
  the command line and, through the system's folder picker, on iPhone, iPad
  (iCloud Drive and folders on the device) and Android (folders on the
  device); WebDAV servers everywhere but the web vault. The vault's folder name contains its name as
  it was when the folder was made. A device that was away for more than 90
  days can bring back items deleted meanwhile (tombstones are cleared after
  90 days).

- The first time a device seals a vault key to an account (sharing, an
  emergency contact, a member it had not seen before when replacing a key),
  it takes that account's public keys as the server reports them; compare
  the fingerprint then (see *Fingerprints*). A replaced vault key proves
  that whoever made it had the key before it, not who they are, and vaults
  whose key was last replaced by 2Secret 1.16.2 or older take their next key
  without proof (see *Revocation and key rotation*).
- Metadata listed above (counts, size classes, timestamps, sharing graph,
  e-mail addresses) is visible to the server operator.
- The apps, the command line and the agent connect with rustls on aws-lc-rs,
  which offers the post-quantum key exchange X25519MLKEM768 (ML-KEM-768 with
  X25519, as browsers do) first and falls back to X25519 or P-256 for
  servers without it; `sync.2secret.app`, behind Cloudflare, supports it.
  Whether a self-hosted server does depends on the reverse proxy in front of
  it. The web vault and the browser extension use the browser's TLS. Either
  way, the data inside the connection is end-to-end encrypted with 256-bit
  symmetric keys and the hybrid scheme above. A quantum-resistant key
  exchange keeps recorded traffic (the login's authentication key, the
  metadata) from being decrypted later; the certificates that identify the
  server are still classic, as on the whole web.
- Whoever runs a server, including the 2Secret server `sync.2secret.app`
  (and Cloudflare, which it is reached through), sees the metadata above and
  IP addresses, never vault contents. Encrypted backups (*Settings → Backup
  & export*) keep your data independent of any server.
- The web vault is only as trustworthy as the server that serves its code,
  and what stands in front of it (the 2Secret server is reached through
  Cloudflare). If you do not trust those, use the desktop/mobile apps or the
  extension, whose code does not come from the server. Its Content Security
  Policy allows inline styles (the interface sets them); scripts only from
  the server itself.
- Windows Hello accepts the Windows Hello PIN, and on a PC without a TPM
  that PIN can be guessed offline from a copy of the disk. With biometric
  unlock on, that PIN then opens the vault on that PC, unless *Master
  password after a restart* is on and 2Secret was restarted since. While
  2Secret is locked with that option on, the account key is in the app's
  memory, sealed with `CryptProtectMemory`: other programs of the same user
  cannot unseal it, but a program that can read or inject into 2Secret's
  memory (debugger rights, administrator) can.
- Agent Access treats an AI tool like any other program of the user: an
  agent that also controls the computer can click *Allow* itself (the
  optional biometric question helps, but a Windows Hello PIN or a Linux
  desktop without biometrics is no barrier to it), and a value read with
  `read_field` is in the AI provider's conversation from then on. A login
  that 2Secret fills in the browser for an agent can be read from the page
  by an agent that drives that browser until the page is submitted. The
  program identity shown is what the operating system reports about the
  socket's peer; code signatures are not checked yet.
- Agents elsewhere: the server learns which agent asked when and how large
  the question and answer were (never their content); the permissions and
  the log of such an agent live on the device that answered, not on all
  devices; a phone answers only while 2Secret is open there (there are no
  push notifications); and an agent elsewhere that may fill a login
  receives that login on its own computer, so that computer has to be
  trusted with what the user allows. Until an agent elsewhere has made one
  call with an ML-DSA-65 header (an agent before 1.22), the server takes
  its calls with Ed25519 alone: whoever could forge Ed25519 signatures could
  use up such an agent's limits, but not get a request past the app, which
  checks the ML-DSA-65 signature inside the request too.
- Agent Access protocol 1 (Ed25519 alone) is still taken in 1.22 from a
  tool for which the app remembers no ML-DSA-65 key.
- 2Secret has not yet had an independent security audit. Reviews are very
  welcome.
