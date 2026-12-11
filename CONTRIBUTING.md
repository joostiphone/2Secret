# Contributing to 2Secret

Thanks for helping! Bug reports, translations, reviews of the security design
and pull requests are all welcome.

## Development setup

```sh
rustup toolchain install stable
rustup target add wasm32-unknown-unknown
cargo install dioxus-cli --version 0.7.10 --locked   # or: cargo binstall dioxus-cli@0.7.10

# Linux only, for the desktop app:
sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev libxdo-dev libayatana-appindicator3-dev librsvg2-dev
```

## Checks before opening a pull request

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The client crate contains end-to-end tests that start a real server and run
the complete crypto; the CLI crate runs the real binary.

## Guidelines

- Keep `twosecret-core` free of I/O and platform code so it keeps working on
  every target (including WebAssembly).
- Never log or print secrets. Wrap new secret types so they are zeroized on
  drop and redacted in `Debug` output.
- Changes to cryptography or the sync protocol need tests and an update of
  [docs/SECURITY.md](docs/SECURITY.md) or [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- UI text goes through `i18n::t("key")`; add English and Dutch strings to
  `crates/app/src/i18n.rs` (a test fails when a key is missing).

## Translations

Adding a language means adding a variant to `Lang` and a column to the table
in `crates/app/src/i18n.rs`.

By contributing you agree that your contributions are licensed under the
Functional Source License, Version 1.1, ALv2 Future License (FSL-1.1-ALv2,
see [LICENSE.md](LICENSE.md)), like the rest of 2Secret.

## Other platforms

`scripts/cross-check.sh` lints the apps for macOS, iOS, Windows and Android
from any machine (`pip install ziglang` first), so code for Touch ID, Face
ID or Windows Hello is checked without a Mac or a Windows PC.

## Screenshots

`scripts/screenshots.sh` regenerates `docs/screenshots`: English and Dutch,
light and dark, desktop and phone, from demo data on a temporary local server.
It also writes `docs/screenshots/manifest.json`, which the 2secret.app website
imports. It needs Node.js with Playwright and Chromium. Run it after visible
UI changes and commit the result.

## Releasing

1. Update the version in `Cargo.toml` and add a section to `CHANGELOG.md`.
   Write `ios/AppStore/testflight/en-US.txt` and `nl-NL.txt` for the
   TestFlight testers: what is new in this build and what to test, with
   `2Secret <version>` on the first line and at most 4000 characters. The
   release refuses a version without them; once Apple has processed the
   build they become its *What to Test* text in TestFlight.
2. Start the **Release** workflow from the Actions tab (*Run workflow*, enter
   e.g. `v1.2.3`) or push a tag `v1.2.3`.
3. The workflow builds all installers and the Docker image and publishes the
   release with all downloads attached. Versions with a suffix (`v1.3.0-beta.1`)
   become pre-releases.

### Signing updates

The apps only update to releases with a signed `update.json`, which the
workflow makes when the repository secret `UPDATE_SIGNING_KEY` holds the
Ed25519 private key (PEM) belonging to a public key in
`crates/core/src/update_keys.txt`. Once `crates/core/src/update_keys_mldsa.txt`
lists an ML-DSA key, the secret `UPDATE_SIGNING_KEY_MLDSA` must hold its
private key too, or the release stops. See [docs/UPDATES.md](docs/UPDATES.md)
for setting them up and changing keys.

### Signing the macOS app

Without further setup the macOS app is signed ad hoc, and people have to allow
it once under *System Settings → Privacy & Security*. With an Apple Developer
Program membership the release workflow (`scripts/macos-sign.sh`) signs it
with your Developer ID, adds the AutoFill extension (Safari and other apps
fill from 2Secret, see `macos/`) and has Apple notarize it, so it opens
without warnings. Add these repository secrets (*Settings → Secrets and
variables → Actions*):

| Secret | Value |
|---|---|
| `APPLE_CERTIFICATE` | Your *Developer ID Application* certificate with its private key, exported from Keychain Access as `.p12` and base64 encoded (`base64 -i certificate.p12 \| pbcopy`) |
| `APPLE_CERTIFICATE_PASSWORD` | The password you chose when exporting the `.p12` |
| `APPLE_TEAM_ID` | Your 10-character Team ID (developer.apple.com → *Account → Membership details*) |

Create the certificate on a Mac in Xcode (*Settings → Accounts → Manage
Certificates → + → Developer ID Application*) or on developer.apple.com.
Only the Account Holder can; Apple does not let API keys create one.

The App Store Connect API key of the iOS build (`APP_STORE_CONNECT_KEY`,
`APP_STORE_CONNECT_KEY_ID`, `APP_STORE_CONNECT_ISSUER_ID`, see
[docs/APP-STORE.md](docs/APP-STORE.md)) is used too: `scripts/appstore.py
developer-id` makes Developer ID provisioning profiles for
`io.github.joostiphone.twosecret` and `.autofill` (named
`2Secret-DeveloperID-CI` and `2Secret-AutoFill-DeveloperID-CI`), which allow
the AutoFill entitlement, and the key notarizes. Without the key the app is
signed without AutoFill and only notarized with these two secrets:

| Secret | Value |
|---|---|
| `APPLE_ID` | The Apple ID of the developer account |
| `APPLE_PASSWORD` | An app-specific password for that Apple ID (account.apple.com → *Sign-In and Security*) |

Apple can take hours, sometimes days, to notarize the first submissions of a
new team. The release waits at most an hour for the app and ten minutes for
the disk image, then publishes them signed but not stapled; macOS finds the
ticket online once Apple has accepted it, and until then asks to allow the
app once under *Privacy & Security*.

### Signing the Windows identity package

2Secret can be a passkey provider for Windows 11 (*Settings → Security →
Passkeys in Windows*, `crates/app/src/windows_passkeys.rs`). Windows only
accepts a provider with package identity, which 2Secret gets from a small
identity package next to the program (`crates/app/windows/identity/`). The
package must be signed, and Windows installs it only when it trusts the
certificate. Without the secrets below the release is built as before, and
the app says the feature is not available in that installation.

| Secret | Value |
|---|---|
| `WINDOWS_IDENTITY_CERTIFICATE` | The code signing certificate with its private key as `.pfx`, base64 encoded |
| `WINDOWS_IDENTITY_CERTIFICATE_PASSWORD` | The password of the `.pfx` |

With them, the release workflow runs `scripts/windows-identity-package.ps1`
(MakeAppx and SignTool from the Windows SDK), the setup includes the package
and its logos, and the program gets the manifest that names the package
(`crates/app/windows/2Secret.exe.manifest`, added to `Dioxus.toml` as
`extra_rc`). An optional repository variable `WINDOWS_TIMESTAMP_URL` (a
timestamp server of the certificate's issuer) keeps the signature valid
after the certificate expires.

The certificate's subject must be exactly the `Publisher` in
`crates/app/windows/identity/AppxManifest.xml`, which is `CN=2Secret`, and
the `publisher` in `2Secret.exe.manifest`; the script refuses a certificate
that does not match. For a certificate with another subject, change both.

- **For everyone**: a code signing certificate from a certification authority
  that Windows trusts, exported as `.pfx`. (Azure Trusted Signing and keys in
  a hardware token sign through their own tools instead of a `.pfx`; the
  signing step in the script would change accordingly.)
- **For testing on your own PC**: on that PC, run
  `scripts\windows-identity-package.ps1 -NewTestCertificate -Password <password>`
  from a PowerShell in the repository (with the Windows SDK installed). It
  makes a self-signed certificate with subject `CN=2Secret`, trusts it for
  your Windows user only (*Trusted People*), and prints how to turn the `.pfx`
  into the secret. Keep the `.pfx` private. On PCs that do not trust it,
  turning the feature on says that Windows does not trust the package.

To test: install the setup of such a release, open *Settings → Security →
Passkeys in Windows* and turn it on. 2Secret registers the package and
restarts, then registers with Windows and opens *Settings → Accounts →
Passkeys → Advanced options*, where you turn 2Secret on. `Get-AppxPackage
io.github.joostiphone.twosecret` shows the registered package; the
uninstaller removes it.

### Signing the Android app

Releases include the Android app only when a signing key is configured
(debug builds can be read over USB and are never published). Create a key
once and **keep a backup**: updates must be signed with the same key, or
Android refuses to install them over the existing app.

```sh
keytool -genkeypair -v -keystore 2secret-release.jks -keyalg RSA -keysize 4096 \
  -validity 10000 -alias 2secret
base64 -w0 2secret-release.jks    # macOS: base64 -i 2secret-release.jks
```

Use letters and digits only for the passwords, then add these repository
secrets:

| Secret | Value |
|---|---|
| `ANDROID_KEYSTORE_BASE64` | The base64 output above |
| `ANDROID_KEYSTORE_PASSWORD` | The keystore password |
| `ANDROID_KEY_ALIAS` | `2secret` (the `-alias` above) |
| `ANDROID_KEY_PASSWORD` | The key password |

The release then gets `2Secret_<version>_android-arm64.apk` (install
directly) and `.aab` (for Google Play, where this key becomes the upload
key). Build locally with `scripts/android.sh` and the same environment
variables.
