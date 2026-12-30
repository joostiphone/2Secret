<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.png">
    <img src="assets/banner-light.png" alt="2Secret: free password manager you can check. End-to-end encrypted. Host it yourself.">
  </picture>
</p>

<p align="center">
  <b>A free password manager with public source code – one Rust codebase for macOS, Windows, Linux, the BSDs, iOS, Android, the web and your browser.</b>
</p>

<p align="center">
  <a href="https://github.com/joostiphone/2Secret/actions/workflows/ci.yml"><img src="https://github.com/joostiphone/2Secret/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE.md"><img src="https://img.shields.io/badge/license-FSL--1.1--ALv2-blue" alt="License: FSL-1.1-ALv2"></a>
  <img src="https://img.shields.io/badge/made%20with-Rust-orange" alt="Rust">
</p>

---

**🇳🇱 Nederlands:** [lees verder in het Nederlands](#-nederlands) ↓

<p align="center">
  <img src="docs/screenshots/en-light-item.png" width="49%" alt="Item details with live one-time code">
  <img src="docs/screenshots/en-dark-item.png" width="49%" alt="Dark theme">
  <img src="docs/screenshots/en-light-watchtower.png" width="49%" alt="Watchtower">
  <img src="docs/screenshots/en-light-share.png" width="49%" alt="Sharing a vault, with key fingerprints">
</p>

2Secret keeps your passwords, credit cards, notes, identities, SSH keys and
other secrets end-to-end encrypted. It works like 1Password – master password
**plus** a Secret Key, vaults you can share with family or colleagues,
Watchtower, a password generator, one-time codes and browser autofill – but it
is free, its source code is public, and you can host the sync server yourself.

## Features

| | |
|---|---|
| 🔐 **Two-Secret Key Derivation** | Master password (Argon2id) combined with a 130-bit Secret Key that never leaves your devices. A stolen server database is useless for guessing passwords. |
| 🧱 **End-to-end encryption** | Every item is encrypted with 256-bit keys (XChaCha20-Poly1305), per-vault keys, quantum-resistant hybrid encryption (X25519 + ML-KEM-768) for sharing. The server only sees ciphertext, padded to hide exact sizes. |
| 🔗 **Share via link** | Share an item with someone without 2Secret: an end-to-end encrypted link that expires (1 hour to 30 days), can be limited to a number of views and can ask for a password. |
| 🆘 **Emergency access** | Trust someone with read access to your vaults for when you cannot give it: they ask, and get it after a waiting period you choose unless you deny it. |
| 🗂️ **Vaults & sharing** | Multiple vaults; share a vault with other people on your server as *viewer*, *editor* or *manager*; a vault shared with you waits as an invitation, with the sharer's key fingerprint, until you accept it; leave or revoke access at any time. |
| 🧾 **19 item types** | Logins, passwords, secure notes, credit cards, identities, bank accounts (IBAN/BIC), crypto wallets, software licenses, SSH keys, API credentials, databases, servers, Wi-Fi routers, e-mail accounts, passports, driver licenses, memberships, reward programs and documents – plus custom fields, tags, favorites and encrypted file attachments. Two items for the same thing (say, after an import) can be merged into one, choosing per field where they differ; no password is lost. |
| ⏱️ **One-time passwords** | Built-in TOTP authenticator (RFC 6238, SHA-1/256/512, Steam Guard) with live codes. Setup links (`otpauth://`) open 2Secret on Windows, Linux and Mac, the desktop apps read setup QR codes straight from the screen, and on iPhone and iPad QR codes scanned with the camera work too (*Set Up Codes In*). |
| 🛡️ **Watchtower** | Finds weak, reused and old passwords, unencrypted (`http://`) sites, expired and expiring cards/documents, and – opt-in – passwords from data breaches via Have I Been Pwned (k-anonymity: only 5 hash characters leave your device). A warning you can't act on (a router that takes no longer password) can be ignored for that item, with a reason; it is saved with the item, so it holds on every device, and comes back when the password changes. A breached password can't be ignored. |
| 📊 **Dashboard** | After unlocking: your favourites, recent changes, vaults and security score at a glance, without showing any secrets. Or start with all items, favourites or Watchtower. |
| 🎲 **Password generator** | Random passwords, memorable passphrases (EFF wordlist) and PINs with entropy and strength estimates (zxcvbn). In the item editor each password can have its own rules (length, character sets), which the item keeps for the next new password. SSH Key items can generate a new key pair (OpenSSH format): 4096-bit RSA, or Ed25519. |
| 🔄 **Sync** | Offline-first; automatic sync with conflict resolution (no password is ever lost – the losing version goes into the password history). |
| 🧩 **Browser extension** | Chrome, Edge, Brave and Firefox: suggestions for the current site, one-click fill of username, password and one-time code. Connected to the desktop app it also signs you in for AI agents ([details](docs/EXTENSION.md)). |
| 🖼️ **Website icons** | Logins show their website's icon, fetched by the apps straight from the website (no icon service in between) and synced end-to-end encrypted with the login. |
| 🔑 **Passkeys** | Save passkeys in your vault and sign in with them from the browser extension and AutoFill on iPhone, iPad and Mac; end-to-end encrypted and synced. A new passkey gets the strongest algorithm the website accepts: post-quantum ML-DSA, then RS256, then ES256 (see [SECURITY.md](docs/SECURITY.md#passkeys)). On Windows 11 (24H2 and later) 2Secret can be Windows' passkey provider, for Edge, Chrome and apps, in releases that include the signed Windows package. Import from Bitwarden. |
| 📲 **AutoFill** | iPhone, iPad and Mac: fill passwords, passkeys and verification codes in Safari and other apps after Face ID or Touch ID, without a browser extension. On the Mac this needs macOS 14 and a release signed with a Developer ID; verification codes need iOS 18 or macOS 15. Android 9 and newer: fill user names and passwords in other apps and browsers after your fingerprint or face. |
| 👥 **Profiles** | Keep two accounts in the apps, for example a personal one and one for work on another server, and switch between them from the top of the sidebar. |
| 🖥️ **Menu bar & system tray** | On the desktop 2Secret keeps an icon in the menu bar (macOS) or the system tray (Windows, Linux) to open it, lock it or quit; closing the window keeps it running there. It can start there when you log in. |
| 🔐 **SSH agent** | `ssh` and `git` use the SSH keys in your vault (Ed25519, ECDSA, RSA) after you allow it in 2Secret; the private keys never leave it. |
| 🤖 **Agent Access** | AI tools (Claude Code, Claude Desktop, Cursor, Codex, any MCP client) use your items through `2secret mcp`: searching needs no question, every secret needs your yes in the app, programs get secrets through `2s://` references without the model seeing them, an agent in your browser gets signed in by 2Secret without ever seeing the password, an agent on another computer asks through your sync server (which cannot read what passes) and you answer on your computer or phone, and everything is logged ([details](docs/AGENTS.md)). |
| ⚡ **Quick Access** | `Ctrl+Shift+Space` (`⇧⌘Space` on the Mac) anywhere: find an item and copy its password, user name or one-time code without opening 2Secret. |
| ⌨️ **Keyboard friendly** | `Ctrl/⌘+F` search, `Ctrl/⌘+N` new item, `Ctrl/⌘+L` lock, `Esc` closes dialogs. |
| 💻 **CLI for developers** | `2secret read 2s://vault/item/field`, `2secret run -- cmd` and `2secret inject` keep secrets out of config files and CI. |
| 📥 **Import / export** | Import from 1Password (`.1pux`, CSV), Bitwarden (JSON, CSV), LastPass, Chrome, Edge, Firefox, Safari, KeePass (XML), KeePassXC, Dashlane; export to encrypted backups, JSON or CSV. |
| 🔒 **Auto-lock & clipboard clearing** | Configurable lock timeout; copied secrets are wiped from the clipboard. Unlock with Touch ID, Face ID, Windows Hello or, on Android, your fingerprint or face. |
| ⬆️ **Signed updates** | Opt-in: the desktop apps install new versions themselves, Android says when one is available. Only updates signed with 2Secret's key are installed ([details](docs/UPDATES.md)). |
| 🌍 **English & Nederlands** | The apps follow your system language. |
| 🏠 **Sync your way** | Per vault: the 2Secret server (`sync.2secret.app`), your own server – one small binary or Docker image that also serves the web vault –, only this device, a folder in iCloud Drive, Dropbox, Google Drive, OneDrive or Syncthing (desktop apps and CLI; on phones iCloud Drive and folders on the device), or a WebDAV server such as Nextcloud or a NAS – always end-to-end encrypted. Move a vault from one to the other at any time. |
| 💾 **Backups** | Encrypted backups of all vaults in one file, with a reminder now and then. |

## Platforms

All apps share one Rust codebase ([Dioxus](https://dioxuslabs.com) UI + the `twosecret-core` crate).

| Platform | App | How |
|---|---|---|
| macOS | desktop app (`.app`, `.dmg`) | `dx bundle --platform desktop` |
| Windows | desktop app (setup `.exe`) | `dx bundle --platform desktop` |
| Linux | desktop app (`.deb`, `.rpm`, AppImage) | `dx bundle --platform desktop` |
| FreeBSD, OpenBSD, NetBSD | desktop app, CLI, server | `cargo build` (WebKitGTK) |
| iOS / iPadOS | native app, [in the App Store](https://apps.apple.com/app/id6822261327) | `dx bundle --platform ios` (on macOS with Xcode) |
| Android | native app (`.apk`, `.aab`) | `scripts/android.sh` (Android SDK + NDK) |
| Web | web vault in any browser (WebAssembly) | served by `2secret-server` |
| Browsers | extension for Chrome, Edge, Brave, Firefox ([EXTENSION.md](docs/EXTENSION.md)) | `extension/build.sh` |
| Terminal | `2secret` CLI | `cargo install --path crates/cli` |

## Quick start

### 1. Choose where to sync (optional)

A local-only vault works without any server, and the apps can sync through the
2Secret server (`sync.2secret.app`) without any setup. To run your own server
instead – it also serves the web vault:

```sh
docker compose -f deploy/docker-compose.yml up -d     # with automatic HTTPS via Caddy
# or
docker run -p 8743:8743 -v 2secret-data:/data ghcr.io/joostiphone/2secret:latest
```

See [docs/SELF-HOSTING.md](docs/SELF-HOSTING.md) for TLS, invite-only sign-ups, backups and systemd, and
[docs/PUBLIC-SERVER.md](docs/PUBLIC-SERVER.md) for a server for many people on Proxmox with a Cloudflare Tunnel.

### 2. Install an app

On iPhone and iPad, get [2Secret in the App Store](https://apps.apple.com/app/id6822261327) (a small one-time price,
no subscription). For the other platforms, download a build from the
[releases](https://github.com/joostiphone/2Secret/releases), or build one:

```sh
# Desktop (macOS, Windows, Linux, BSD) – Linux needs libwebkit2gtk-4.1-dev, libgtk-3-dev, libxdo-dev
# (and libayatana-appindicator3-1 for the icon in the system tray)
cargo run --release -p twosecret-app

# Command line tool and server
cargo install --path crates/cli
cargo install --path crates/server
```

Create an account, **save your Emergency Kit** (it contains your Secret Key), and
you are done. On other devices choose *Sign in to an existing account*.

### 3. The CLI

```sh
2secret account create --server https://vault.example.com
eval "$(2secret unlock)"                     # unlock this shell for 30 minutes
2secret add login --title GitHub --username octocat --generate --url github.com
2secret list
2secret read "2s://Personal/GitHub/password"
DATABASE_PASSWORD="2s://Work/Postgres/password" 2secret run -- ./deploy.sh
2secret import ~/Downloads/1PasswordExport.1pux
2secret watchtower --breach-check
```

Full reference: [docs/CLI.md](docs/CLI.md).

## Not (yet) included

Compared with 1Password, these are missing today – contributions welcome:

- Biometric unlock on Linux and in the browser (the master password is required there).
- Creating passkeys outside the browser extension and Windows 11; using them on Android, and in the Linux apps outside the browser.
- Filling verification codes and saving new logins through AutoFill on Android (it fills user names and passwords).
- An independent security audit.

## Security

2Secret's design follows 1Password's published security model:

- **Two secrets.** Keys are derived from your master password *and* a random
  Secret Key (`2S-XXXXXX-…`) generated on your device. The server never has
  enough information to brute-force your password.
- **Zero knowledge.** Item contents, titles, URLs, vault names and even the
  sync token are encrypted before they leave your device.
- **Modern primitives.** Argon2id (64 MiB, 3 passes), HKDF-SHA256,
  XChaCha20-Poly1305 with context-bound associated data; vault sharing with
  a post-quantum hybrid of X25519 and ML-KEM-768 (FIPS 203).
- **Defence in depth.** Server-side Argon2id over the authentication key,
  login rate limiting, strict Content-Security-Policy for the web vault,
  owner-only file permissions, secrets zeroized in memory.

Read the full white paper in [docs/SECURITY.md](docs/SECURITY.md). Found a
vulnerability? Please follow [SECURITY.md](SECURITY.md).

## Building from source

Requirements: Rust 1.89+ (`rustup`), and for GUI builds the
[Dioxus CLI](https://dioxuslabs.com/learn/0.7/getting_started) `dx` 0.7.

```sh
cargo test --workspace --exclude twosecret-app   # core, client, server, CLI (incl. end-to-end tests)

# Desktop
cargo run -p twosecret-app

# Web vault (output in crates/app/dist/public, serve it with 2secret-server --web-dir)
cd crates/app && dx bundle --platform web --release

# iOS (on macOS with Xcode)
cd crates/app && dx bundle --platform ios --release

# Browser extension (output in extension/dist)
./extension/build.sh

# FreeBSD / OpenBSD / NetBSD: install Rust plus the WebKitGTK 4.1 and GTK 3
# packages from your ports/packages collection, then:
cargo build --release -p twosecret-app -p twosecret-cli -p twosecret-server
```

## Project layout

```
crates/core     Crypto, vault & item model, sync merge, generator, TOTP, Watchtower, importers (no I/O, runs everywhere incl. WebAssembly)
crates/client   HTTP client and sync engine (native + WebAssembly)
crates/server   Zero-knowledge sync server (axum + SQLite) that also serves the web vault
crates/cli      The `2secret` command line tool
crates/app      The Dioxus app: desktop, web, iOS and the browser extension
extension/      Browser extension manifest and build script
deploy/         docker-compose, Caddyfile, systemd unit
docs/           Security white paper, self-hosting guide, CLI reference, architecture
```

More in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## License

2Secret is free to use, and its source code is public under the
[Functional Source License, Version 1.1, ALv2 Future License](LICENSE.md)
(FSL-1.1-ALv2). You may use, copy, change and share it for any purpose except
a competing use: making it available to others in a commercial product or
service that substitutes for 2Secret or offers the same or similar
functionality. Using 2Secret yourself, also inside your company, is allowed. Two years after each version is
published, that version is also available under the
[Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0).

Versions up to and including 1.19.0 were published under the MIT or Apache
2.0 license, at your option, and stay available under those terms.

Third-party code keeps its own license: `vendor/tao` is Apache 2.0 (see its
`LICENSE` file), and the Rust crates 2Secret builds on have their own licenses,
mostly MIT and Apache 2.0. The passphrase wordlist
is the [EFF large wordlist](https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases)
(CC BY 3.0 US); icons are from [Feather](https://feathericons.com) (MIT).

Using the 2Secret apps, the 2Secret server or the website means accepting
the [Terms of Use](https://2secret.app/terms). They say, among other things,
that 2Secret comes as is, and that as far as the law allows we are not liable
for damage, including from leaked or lost data. The apps link to them where
an account is made or signed in to, once on Home and under *Settings → About*.

---

## 🇳🇱 Nederlands

**2Secret** is een gratis wachtwoordmanager met openbare broncode – een volwaardig
alternatief voor 1Password, geschreven in één Rust-codebase voor macOS,
Windows, Linux, BSD, iOS, het web en je browser.

### Wat kan 2Secret?

- **Veilig door twee geheimen:** je hoofdwachtwoord (Argon2id) gecombineerd met
  een geheime sleutel van 130 bits die alleen op jouw apparaten staat. Zelfs
  met een gestolen serverdatabase kan niemand je wachtwoord raden.
- **End-to-end versleuteld:** alles wordt op je apparaat versleuteld
  (XChaCha20-Poly1305); de server ziet alleen versleutelde gegevens.
- **Kluizen en delen:** meerdere kluizen, te delen met gezin of collega's als
  *kijker*, *bewerker* of *beheerder*. Een kluis die met jou gedeeld wordt,
  wacht als uitnodiging (met de vingerafdruk van de deler) tot je hem
  accepteert. Delen is bestand tegen toekomstige kwantumcomputers
  (X25519 + ML-KEM-768).
- **19 soorten items:** logins, wachtwoorden, notities, creditcards,
  identiteiten, bankrekeningen (IBAN/BIC), crypto-wallets, licenties,
  SSH-sleutels, API-sleutels, databases, servers, wifi, paspoorten,
  rijbewijzen en meer – met eigen velden, labels, favorieten en versleutelde
  bijlagen.
- **Eenmalige codes (2FA/TOTP)** ingebouwd; de desktop-apps lezen de QR-code
  om ze in te stellen rechtstreeks van je scherm.
- **Watchtower:** waarschuwt voor zwakke, hergebruikte en oude wachtwoorden,
  onbeveiligde websites, verlopen passen en (optioneel) gelekte wachtwoorden
  via Have I Been Pwned. Een waarschuwing waar je niets aan kunt doen, negeer
  je per item, met een reden; een gelekt wachtwoord kun je niet negeren.
- **Items samenvoegen:** twee items voor hetzelfde (bijvoorbeeld na een
  import) voeg je samen tot één, en waar ze verschillen kies je per veld.
- **Wachtwoordgenerator** voor willekeurige wachtwoorden, wachtwoordzinnen en
  pincodes, en nieuwe SSH-sleutels (RSA van 4096 bits of Ed25519) in SSH-sleutel-items.
- **Synchronisatie** tussen al je apparaten via je eigen server, ook offline
  bruikbaar.
- **Browserextensie** (Chrome, Edge, Brave, Firefox) die inloggegevens en
  eenmalige codes automatisch invult, en passkeys bewaart en gebruikt. Een
  nieuwe passkey krijgt het sterkste algoritme dat de website accepteert:
  post-quantum ML-DSA, dan RS256, dan ES256.
- **Passkeys in Windows 11** (24H2 en nieuwer): Edge, Chrome en apps bewaren
  passkeys via Windows in 2Secret en loggen ermee in, in releases met het
  ondertekende Windows-pakket.
- **Opdrachtregel (CLI)** voor ontwikkelaars, met `2s://`-verwijzingen naar
  geheimen.
- **Importeren** uit 1Password, Bitwarden, LastPass, Chrome, Firefox, Safari,
  KeePass, Dashlane en meer.
- **Automatisch vergrendelen** en klembord wissen; ontgrendelen met Touch ID,
  Face ID, Windows Hello of, op Android, je vingerafdruk of gezicht.
- **Automatisch invullen** zonder browserextensie: op iPhone, iPad en Mac
  wachtwoorden, passkeys en verificatiecodes in Safari en andere apps na Face
  ID of Touch ID; op Android (9 en nieuwer) gebruikersnamen en wachtwoorden in
  andere apps en browsers na je vingerafdruk of gezicht.
- **Icoon in de menubalk** (Mac) of het systeemvak (Windows, Linux) om 2Secret
  te openen, te vergrendelen of af te sluiten; als je het venster sluit, blijft
  2Secret daar actief. Het kan daar starten als je inlogt.
- **SSH-agent:** `ssh` en `git` gebruiken de SSH-sleutels in je kluis nadat je
  dat in 2Secret toestaat; de privésleutels verlaten 2Secret nooit.
- **Snelzoeken:** druk overal op `Ctrl+Shift+Spatie` (`⇧⌘Spatie` op de Mac),
  zoek een item en kopieer het wachtwoord, de gebruikersnaam of de eenmalige
  code zonder 2Secret te openen.
- **Delen via link:** deel een item met iemand zonder 2Secret, via een
  end-to-end versleutelde link die verloopt (1 uur tot 30 dagen), een beperkt
  aantal keer te openen is en om een wachtwoord kan vragen.
- **Noodtoegang:** geef iemand die je vertrouwt leestoegang tot je kluizen voor
  als jij dat niet meer kunt: ze vragen erom en krijgen die na een wachttijd
  die jij kiest, tenzij je weigert.
- **Back-ups:** een versleutelde kopie van al je kluizen in één bestand, met af
  en toe een herinnering.
- **Synchroniseren zoals jij wilt, per kluis:** via de 2Secret-server
  (`sync.2secret.app`), je eigen server, alleen op dit apparaat, in een map in
  iCloud Drive, Dropbox, Google Drive, OneDrive of Syncthing (voorlopig in de
  desktop-apps en de opdrachtregel) of op een WebDAV-server zoals Nextcloud of
  een NAS (ook op je telefoon), altijd versleuteld. Een kluis verhuis je
  wanneer je wilt.
- **Updates** (als je het aanzet): de desktop-apps installeren nieuwe versies
  zelf, Android meldt ze. Alleen updates met de handtekening van 2Secret worden
  geïnstalleerd.
- **Nederlands en Engels.**

### Nog niet aanwezig

Biometrisch ontgrendelen op Linux en in de browser, passkeys aanmaken buiten
de browserextensie en Windows 11, een Safari-extensie, verificatiecodes invullen
en nieuwe logins bewaren via automatisch invullen op Android, en een onafhankelijke
beveiligingsaudit.

### Snel aan de slag

1. **Server (optioneel):** synchroniseer via de 2Secret-server
   (`sync.2secret.app`, niets in te stellen), of start een eigen server met
   `docker compose -f deploy/docker-compose.yml up -d` (automatische HTTPS).
   Zonder server werkt 2Secret gewoon lokaal op één apparaat. Zie
   [docs/SELF-HOSTING.md](docs/SELF-HOSTING.md).
2. **App:** op iPhone en iPad haal je [2Secret in de App Store](https://apps.apple.com/app/id6822261327)
   (eenmalig een klein bedrag, geen abonnement). Voor de andere platforms
   download je een versie bij *Releases* of bouw je hem zelf met
   `cargo run --release -p twosecret-app`.
3. **Account aanmaken:** kies een sterk hoofdwachtwoord en **bewaar je noodkit**
   (die bevat je geheime sleutel). Op een ander apparaat kies je *Inloggen op
   een bestaand account*.

> ⚠️ Je hoofdwachtwoord en geheime sleutel kunnen door niemand worden
> hersteld – ook niet door de beheerder van de server. Print de noodkit en
> bewaar hem op een veilige plek.

### Licentie

2Secret is gratis te gebruiken, en de broncode is openbaar onder de
[Functional Source License, versie 1.1, ALv2 Future License](LICENSE.md)
(FSL-1.1-ALv2). Je mag de code gebruiken, kopiëren, aanpassen en delen voor
elk doel behalve concurrerend gebruik: de software aan anderen aanbieden in
een commercieel product of een commerciële dienst die 2Secret vervangt of
hetzelfde of vrijwel hetzelfde doet. 2Secret zelf gebruiken, ook binnen je
bedrijf, mag. Twee jaar na
het uitbrengen valt elke versie ook onder de Apache License 2.0. Versies tot
en met 1.19.0 zijn uitgebracht onder de MIT- of Apache-2.0-licentie (naar
keuze) en blijven onder die voorwaarden beschikbaar.

Wie de apps, de 2Secret-server of de website gebruikt, gaat akkoord met de
[gebruiksvoorwaarden](https://2secret.app/nl/terms) (in het Engels).
