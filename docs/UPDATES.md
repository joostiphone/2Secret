# Updates

The desktop and Android apps can look for new versions themselves. This is
**off by default**: nothing is checked until you click *Check now* or turn
on automatic updates (*Settings → Updates*). Checking contacts GitHub, where
2Secret is published, once a day; no account or vault data is sent.

## What happens per platform

| Installed as | With automatic updates on |
|---|---|
| Windows, with `2Secret_<version>_x64-setup.exe` (the default per-user installation) | The new setup is downloaded and verified. The next time 2Secret starts (or right away with *Restart now*), it quits, the setup runs silently and 2Secret starts again. |
| macOS, `2Secret.app` in a folder you may write to (`/Applications` for administrators) | The new disk image is downloaded and verified. At the next start (or *Restart now*) its app replaces the current one, after `codesign --verify`, and is started. |
| Linux AppImage | The new AppImage is downloaded and verified, and replaces the old file at the next start (or *Restart now*). |
| Windows `.msi` in *Program Files* (releases up to 1.7.0) | The app says a new version is available and *Download* gets the setup, which offers to remove the `.msi` version, so one 2Secret is left. |
| macOS app in a read-only place, Linux `.deb` / `.rpm`, the BSDs | The app says a new version is available and *Download* opens it; install it as usual (or with your package manager). |
| Android | The app says a new version is available and *Download* opens the new `.apk`; Android asks you to confirm the installation. |
| iOS, web vault, browser extension | Updated by the App Store, your server and the browser's extension store; no updater in the app. |

If an installation at start does not finish (for example because the setup
was stopped), 2Secret does not try it again at every start: it says so under
*Settings → Updates*, and you can download the version yourself.

## Security

An update could replace everything that protects your vault, so the apps
install nothing on the word of the network alone:

- Every release has an `update.json` with the version, the release page and,
  per platform, the installer's URL, size and SHA-256, and two signatures
  over its exact bytes: `update.json.sig` (**Ed25519**) and
  `update.json.mldsa.sig` (**ML-DSA-65**, FIPS 204, a post-quantum signature
  that a quantum computer can't forge either).
- The apps contain the public keys that may sign updates
  (`crates/core/src/update_keys.txt` and `update_keys_mldsa.txt`) and
  require **both** signatures: forging one of the two is not enough. A
  manifest with any other signature, or one missing, is rejected. (Versions
  built while `update_keys_mldsa.txt` lists no key check Ed25519 only.)
- The installer must come from that version's GitHub release
  (`https://github.com/joostiphone/2Secret/releases/download/v<version>/`) and
  match the signed size and SHA-256 exactly. Downloads are size-limited and
  HTTPS-only.
- Only **newer** versions are installed, so an old but validly signed
  manifest cannot downgrade the app to a version with known problems.
- A downloaded update is kept in a folder only you can read and is verified
  again, signature included, right before it is installed.

This protects against tampered downloads, mirrors, interception of the
connection and a release asset replaced afterwards. Because installers are
only accepted from this repository's releases over HTTPS, the private key
alone is not enough to push an update either. Someone who can run the
Release workflow, or who has both private keys, can sign an update; keep the
`UPDATE_SIGNING_KEY` and `UPDATE_SIGNING_KEY_MLDSA` secrets and the
repository's write access to people you trust, and require two-factor
authentication on GitHub.

Servers set up with `deploy/proxmox/install.sh` check both signatures too
before their nightly update, with OpenSSL. OpenSSL checks ML-DSA from
version 3.5 (Debian 13); on a system with an older OpenSSL the script checks
the Ed25519 signature only and says so.

## Checking a download

Downloads that do not update themselves (`.deb`, `.rpm`, the browser
extension, the CLI and server archives) can be checked by hand. Every
release has `SHA256SUMS`, signed with the same Ed25519 key as `update.json`
into `SHA256SUMS.sig`. With OpenSSL 3, in the folder with the downloads:

```sh
# The public key from crates/core/src/update_keys.txt, as a PEM file.
{ printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'
  printf '%s' szLMLOdfhjWs5oMdLfeXR23tZEpjEjn1D+lJFRDBWFY= | openssl base64 -d -A; } > 2secret.der
openssl base64 -d -A -in SHA256SUMS.sig > SHA256SUMS.bin
openssl pkeyutl -verify -pubin -keyform DER -inkey 2secret.der -rawin \
  -in SHA256SUMS -sigfile SHA256SUMS.bin          # "Signature Verified Successfully"
sha256sum --check --ignore-missing SHA256SUMS     # every file you downloaded: OK
```

Releases up to 1.9.1 have no `SHA256SUMS.sig`.

Releases signed with ML-DSA also have `SHA256SUMS.mldsa.sig`. With OpenSSL
3.5 or newer:

```sh
# The public key from crates/core/src/update_keys_mldsa.txt, as a DER file.
{ printf '\x30\x82\x07\xb2\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12\x03\x82\x07\xa1\x00'
  printf '%s' "<the key>" | openssl base64 -d -A; } > 2secret-mldsa.der
openssl base64 -d -A -in SHA256SUMS.mldsa.sig > SHA256SUMS.mldsa.bin
openssl pkeyutl -verify -pubin -keyform DER -inkey 2secret-mldsa.der -rawin \
  -in SHA256SUMS -sigfile SHA256SUMS.mldsa.bin    # "Signature Verified Successfully"
```

## For maintainers: the signing keys

The **Release** workflow writes `update.json`
(`scripts/update-manifest.py`) and signs it with the private key in the
repository secret `UPDATE_SIGNING_KEY` (`scripts/sign-update.sh`), then
checks the signature against `update_keys.txt` so a release is never signed
with a key the apps reject. Without the secret the release has no
`update.json` and the apps do not offer it as an update (the workflow shows a
warning).

Once `update_keys_mldsa.txt` lists a key, the workflow also signs with the
ML-DSA-65 key in `UPDATE_SIGNING_KEY_MLDSA`, with the apps' own code
(`crates/core/examples/update-signing.rs`), and checks that signature
against `update_keys_mldsa.txt` in the same way. Without that secret, or
with a key the apps would reject, the release stops: apps built with the
key would not take a release without its signature.

Set it up once: *Settings → Secrets and variables → Actions → New repository
secret*, name `UPDATE_SIGNING_KEY`, value the complete PEM file including the
`-----BEGIN PRIVATE KEY-----` and `-----END PRIVATE KEY-----` lines. Keep an
offline backup of the key (for example in 2Secret itself) and delete other
copies.

### A new key

To make a key (OpenSSL 3; on macOS `brew install openssl@3`):

```sh
openssl genpkey -algorithm ed25519 -out 2secret-update-signing-key.pem
openssl pkey -in 2secret-update-signing-key.pem -pubout -outform DER | tail -c 32 | base64
```

The second command prints the public key. Before the first release with the
updater, replacing the key in `update_keys.txt` is enough. Later, installed
apps only trust the keys they were built with, so change keys in two steps:

1. Add the new public key to `update_keys.txt` (keep the old one) and release
   a version still signed with the **old** key.
2. Once people have that version, put the new private key in
   `UPDATE_SIGNING_KEY`, and remove the old public key from
   `update_keys.txt` in a later release.

If the private key leaks, remove its public key from `update_keys.txt` and
release a version signed with a new key straight away; apps that are still
older will not update automatically to it and need a manual download once.

### The ML-DSA key

To make the key (needs Rust, from a checkout of this repository):

```sh
cargo run -q -p twosecret-core --example update-signing -- keygen 2secret-update-mldsa.key
```

It writes the private key (a 32-byte seed, base64) to the file, readable by
you only, and prints the public key. Put the file's contents in the
repository secret `UPDATE_SIGNING_KEY_MLDSA` **before** the public key goes
into `update_keys_mldsa.txt` and `UPDATE_KEYS_MLDSA` in
`deploy/proxmox/install.sh` (a test checks that both list the same keys):
from the first release with the public key, the workflow signs with ML-DSA
and those apps require it. Keep an offline backup, as with the Ed25519 key.
`UPDATE_SIGNING_KEY_MLDSA=… cargo run -q -p twosecret-core --example
update-signing -- public` prints the public key of a private key, to check a
backup. Changing or revoking the ML-DSA key works in the same two steps as
for Ed25519, in `update_keys_mldsa.txt`.
