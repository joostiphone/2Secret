# Changelog

## Unreleased

- Post-quantum signatures for AI tools (#33). On 30 December 2026 NIST
  deprecated Ed25519 on its own; 2Secret now uses it only next to ML-DSA-65
  (FIPS 204), with both signatures checked.
  - **Agent Access** (`2secret mcp`, the browser connection): agent
    protocol 2. Each tool proves its key with an Ed25519 and an ML-DSA-65
    signature. The ML-DSA-65 key follows from the key file the tool already
    has, so nothing new is stored and the agent ids stay the same. A tool
    you allowed before asks once after the update (*Remember the new key of
    this agent?*); from then on 2Secret refuses it without that key.
    Protocol 1 (Ed25519 alone) still connects in this version, for a tool
    that never sent a post-quantum key; a later version refuses it.
  - **Agents elsewhere**: their calls to the sync server carry an ML-DSA-65
    signature next to the Ed25519 one (`X-2Secret-Agent-MLDSA`). The owner's
    app gives the server the agent's ML-DSA-65 key with the confirmation,
    and once for an agent confirmed before. Once an agent has signed a call
    with it, the server refuses its calls with Ed25519 alone. Requests
    themselves were already signed with both.
  - A newer `2secret` with an older app says to update the app.

## 1.21.0

- Watchtower: a warning can be ignored for one item, with a reason, for
  example a weak password on a router that takes no longer one (#27). The
  item then no longer counts for that warning or in the score, and the
  warning is listed under *Ignored warnings*, where *Show again* undoes it.
  It is saved in the item, end-to-end encrypted, so it holds on every
  device and for everyone the vault is shared with (it is about the item,
  not about one person's view of it). It ends by itself when what it was
  about changes: the password (weak, reused, old), the expiry date (expired,
  expiring soon) or the websites (unsecured website). A password found in a
  data breach can't be ignored. On the command line:
  `2secret watchtower --ignore ITEM KIND [--reason …]` and `--unignore`.
  A device with an older version that changes the item drops the ignore.
- Items can be merged (#26): *Merge with…* in an item's menu, or *Merge*
  with two items picked in the list. The item kept gets what the other one
  has: fields it lacks, websites, tags, notes, attachments, passkeys and
  password history. Where both have a different value (the title, the
  password, a field), you choose per field: this one, the other one, or
  both. A password not kept goes to the password history, and the other
  item goes to the trash. On the command line:
  `2secret merge KEEP OTHER [--take FIELD] [--both FIELD] [--dry-run]`.

## 1.20.3

- Settings on a phone: the buttons under Vaults now go on more lines. The
  third one, *Add a vault from a WebDAV server*, fell off the right edge of
  the screen on an iPhone and could not be reached.

## 1.20.2

- macOS: files can now be attached to an item. The file picker greyed out
  every file, so no file could be chosen (#25): without an `accept`
  attribute, Dioxus's file input asked rfd for files with the extension
  "*", and macOS's open panel matches that against no file. The desktop app
  now opens the system's file picker itself, without a filter, on macOS,
  Windows and Linux, and says so when a file is larger than 5 MB instead of
  reading it. The browser and the phone apps keep their file input.

## 1.20.1

- Linux AppImage: it now carries the processes WebKitGTK starts for web
  content and the network (`WebKitWebProcess`, `WebKitNetworkProcess`), next
  to the WebKitGTK library it already had (`scripts/appimage-webkit.sh`).
  Until now it started the computer's own, from
  `/usr/lib/x86_64-linux-gnu/webkit2gtk-4.1`: on Fedora and Arch Linux those
  are elsewhere, so the AppImage stopped at once, and with a different
  WebKitGTK version than the bundled one (Debian 13 since DSA-6728-1) the
  window stayed empty. The web content was also handled by the computer's
  WebKitGTK rather than the one in the AppImage.
- The Linux downloads are built on Debian 13 instead of the newest Ubuntu.
  The AppImage carries Debian's WebKitGTK 2.54.5, with the security fixes of
  DSA-6728-1 (Ubuntu still has 2.52.6), and needs glibc 2.39 or newer rather
  than 2.43, so it starts on Debian 13 and Ubuntu 24.04 again. Tested on
  Debian 13, Ubuntu 24.04 and 26.04, Fedora 45 and Arch Linux, with and
  without WebKitGTK installed. The `.deb` and `.rpm` keep using the
  computer's WebKitGTK.
- After updating itself, the AppImage starts the new version from the folder
  the old one was started from.

## 1.20.0

- New license: from this version on, 2Secret is published under the
  Functional Source License, Version 1.1, ALv2 Future License (FSL-1.1-ALv2,
  in `LICENSE.md`), in place of MIT or Apache 2.0. The source code stays
  public, and 2Secret stays free to use, also inside a company. Anyone may
  read, change and share the code, but not offer it, or something built on
  it, as a competing commercial product or service. Two years after its
  release, each version also becomes available under the Apache License 2.0.
  Versions up to and including 1.19.0 stay available under MIT or Apache 2.0.
- The app, the README, the browser extension and the App Store texts no
  longer call 2Secret open source; they say its source code is public.
- Fixed: fetching website icons no longer counts as a change. *Modified*
  and *Recently changed* (and `modified` in the CLI and for agents) show
  when you last changed an item yourself, while sync still takes the
  version with the icon. Items that already got their icon from *Fetch for
  all logins* keep showing the time of that fetch until you change them,
  as the earlier time was not kept.

## 1.19.0

- Windows Hello: *Settings* shows whether the key for it is in the PC's
  security chip (TPM), as Windows confirms, or whether the PC has one at
  all, with a warning on a PC without one (Windows then protects the key
  with software only, so a copy of the disk allows guessing the Windows
  Hello PIN). The text also says that the Windows Hello PIN unlocks 2Secret.
- New on Windows: *Master password after a restart*. No encrypted account
  key is stored then, so nothing on the disk opens the vault; Windows Hello
  only works while 2Secret keeps running, and after a restart of 2Secret or
  the PC the master password is needed first. Off by default.
- The security design no longer says the Windows Hello key always stays in
  the TPM: on a PC without one, Windows keeps it in software.
- serde 1.0.230 and ecdsa 0.17.1, as serde 1.0.229 and ecdsa 0.17.0 were
  withdrawn (yanked). serde's withdrawal was about the Rust versions it
  builds with; ecdsa 0.17.1 fixes P-521 signatures, which 2Secret does not
  use. Neither changes anything for 2Secret.

## 1.18.2

- serde_json 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650): with its
  `raw_value` feature, a crafted `"$serde_json::private::RawValue"` key could
  get past the nesting limit when parsing a `Value` (stack overflow), and a
  `RawValue` read from a `Map` skipped the JSON check. Only the server is
  built with that feature, and it reads requests into typed structs, not into
  `Value` or `RawValue`.

## 1.18.1

- rsa 0.10, p256 and p384 0.14 and ssh-key 0.7: constant-time big-integer
  arithmetic (crypto-bigint 0.7) for RSA and the NIST curves. Fixes
  RUSTSEC-2023-0071 (the Marvin timing side channel in rsa) and
  RUSTSEC-2026-0387 (timing variability in crypto-bigint 0.5). 2Secret signs
  with these keys on the device only: RS256 and ES256 passkeys and the
  desktop SSH agent, RSA already with a random blinding factor. Keys,
  signatures and their formats stay the same.

## 1.18.0

Measures after the NSA advisory of December 2026 to move to post-quantum
cryptography now, which lists EdDSA and elliptic curves other than P-384 and
P-521 (so X25519, Ed25519 and P-256) for replacement, with RSA of 3072 bits or
more and P-384 as the stopgap.

- Passkeys: a new passkey gets the strongest algorithm the website accepts,
  in this order: ML-DSA-65, ML-DSA-87, ML-DSA-44 (FIPS 204), RS256 with a
  3072-bit key, then ES256 (also when the website lists nothing). EdDSA is
  never used. Existing passkeys keep their algorithm. Passkeys made through
  Windows stay RS256 or ES256 (Windows defines no ML-DSA). AutoFill on
  iPhone, iPad and Mac signs in with RS256 passkeys, and with ML-DSA-65 and
  ML-DSA-87 passkeys from iOS and macOS 26. Bitwarden import takes the
  algorithm from the key; the 2Secret export keeps it. Older 2Secret versions
  keep RSA and ML-DSA passkeys but cannot sign in with them: update every
  device.
- Agents elsewhere sign every request with ML-DSA-65 next to Ed25519, and the
  apps only take a request when both signatures are valid. The ML-DSA key
  travels in the sealed pairing proof and the encrypted record, never to the
  server, so servers need no update. Agents paired before have to pair again:
  their requests are refused, the agent is told so (`-32010`), and the owner
  sees it under Settings → Agents elsewhere.
- Shared vaults and emergency access only seal vault keys to X25519 and
  ML-KEM-768 together. An account without an ML-KEM key (created with 1.0 and
  never updated) is refused until it updates, instead of getting a key sealed
  to X25519 alone. This also stops a server from leaving out someone's ML-KEM
  key to get such a key. Keys sealed to X25519 alone by earlier versions still
  open, and the next replacement of the vault key seals them hybrid.
- SSH: the tip from 1.17.0 turns around. It now only shows for RSA keys under
  3072 bits and makes a new 4096-bit RSA key. Generating an SSH key makes a
  4096-bit RSA key by default, with Ed25519 as a second choice
  (`2secret add ssh_key --generate`, `--key-type ed25519`).
- The SSH agent signs with RSA keys with a random blinding factor, against
  timing side channels such as Marvin (RUSTSEC-2023-0071). The signatures are
  the same.
- pin-project-lite 0.2.19 (earlier versions were yanked).

## 1.17.0

- Post-quantum connections: the apps, the command line and the agent make
  every HTTPS connection with rustls on aws-lc-rs, which offers the hybrid key
  exchange X25519MLKEM768 (ML-KEM-768 with X25519, as browsers do) first and
  falls back to X25519 or P-256 for servers without it. Traffic recorded
  today, such as the login's authentication key and the metadata, can't be
  decrypted later with a quantum computer. `sync.2secret.app` supports it.
  The vault was already end-to-end encrypted.
- Updates are signed with ML-DSA-65 (FIPS 204) next to Ed25519
  (`update.json.mldsa.sig`, `SHA256SUMS.mldsa.sig`). From this version on,
  the apps, and servers set up with `deploy/proxmox/install.sh`, only install
  an update whose two signatures are both valid; the server script checks
  ML-DSA with OpenSSL 3.5 (Debian 13) and Ed25519 alone, with a warning, on
  an older OpenSSL. Versions up to 1.16.4 update to 1.17.0 on the Ed25519
  signature as before. See docs/UPDATES.md.
- SSH Key items with an RSA key show a tip, with a button that makes an
  Ed25519 key in a new item (the same title with "(Ed25519)", websites and
  tags). The RSA item stays until you delete it.
- Nothing is sealed to an X25519 public key of small order any more (opening
  already refused such keys): with one, anyone could work out the key of the
  box. Keys that 2Secret makes never have a small order.
- cookie 0.18.3 (RUSTSEC-2026-0594). 2Secret was not affected: the code is
  not built.

## 1.16.4

- url 2.5.9 (RUSTSEC-2026-0592): `Url::origin()` on a `blob:` URL called
  itself without a limit, so a URL with thousands of `blob:` prefixes
  overflowed the stack and aborted the process. 2Secret's own code does not
  call it; reqwest, tao and tower-http use `url`.

## 1.16.3

- Shared vaults: a replaced vault key proves that whoever made it had the key
  before it. The vault's new metadata, encrypted with the new key, lists the
  keys it replaced, and a device takes a new key only if its own current key
  is on that list. A server, which never has a vault key, can therefore no
  longer put in a key of its own and read what the members write from then
  on. Vaults whose key was last replaced by 2Secret 1.16.2 or older take
  their next key as before, and ask for proof from then on; a key replaced
  with 1.16.2 or older is refused by updated devices, so members should
  update. See *Revocation and key rotation* in docs/SECURITY.md.
- Medium windows (iPad in portrait, Split View, a narrow window on the
  desktop): the sidebar, the item list and the bar at the top are rounded
  cards, as in wide windows since 1.16.2.
- The bar at the top of a page or an item lines up with the content below it
  also when the system shows scroll bars that take room (a Mac set to always
  show them, Windows, Linux): the content was centred in the room left next
  to the scroll bar, a few points left of the bar. The whole pane now scrolls,
  under the bar, which stays at the top.
- *Settings → About* links to the community on Reddit, r/2Secret.

## 1.16.2

- Wide windows (iPad in landscape, the desktop apps, the web vault): the bar
  at the top of a page or an item is a rounded card as wide as the content
  below it, so on the dashboard it lines up with the search field, and the
  item list is a rounded card next to the sidebar. Both have the rounding of
  the banners.

## 1.16.1

- Importing a 1Password export (.1pux) works again. 1.16.0 refused exports
  that 1Password wrote, with "export.data missing from .1pux file": its
  stricter zip check also refuses zip files that are fine, such as one that
  lists a folder twice. That check is gone; the size limit, the zip
  reader's checksum check and the JSON parser still keep a damaged file
  out. When export.data cannot be read, the message now says why instead of
  calling it missing.

## 1.16.0

- Windows 11: 2Secret can be a passkey provider for Windows (*Settings →
  Security → Passkeys in Windows*). Edge, Chrome and apps that use Windows'
  passkeys then save passkeys in 2Secret and sign in with them. 2Secret asks
  every time, after unlocking or with Windows Hello, and gives Windows only
  the websites and user names of the passkeys (to offer them), never the
  keys. Needs Windows 11 24H2 or later with the updates of November 2025,
  and a release with the signed Windows identity package; 2Secret restarts
  once when it is turned on, and is then turned on in Windows Settings too.
- Desktop: *Check for Updates…* in the menu bar (the 2Secret menu on macOS,
  *Help* on Windows and Linux) and in the menu of the icon in the menu bar
  or system tray, also before signing in and while 2Secret is locked. It
  opens the update window and checks right away. *About 2Secret* sits next
  to it, with the version and the links of *Settings → About*.
- Updates: when GitHub, where the releases are, answers with a server
  error or does not answer, 2Secret tries twice more before giving up, and
  then says so in plain words instead of "504 Gateway Timeout".
- Importing a 1Password export (.1pux) refuses a zip file whose entries
  read differently from what its directory says.
- A rounder sidebar: on wide windows it is a card with rounded corners, and
  its items are softer.
- *Settings → Appearance → Sidebar*: a light sidebar for the light theme, a
  soft grey panel with the open item as a white card. With the dark theme
  the sidebar stays dark.
- **Android: unlock with your fingerprint or face** (Android 9 and newer),
  under *Settings → Security*. The device key is kept with an Android
  Keystore key that only works right after a strong fingerprint or face
  check, and that Android voids when a fingerprint or face is added or all
  are removed. The master password is still needed every 14 days.
- **Android: AutoFill.** 2Secret fills user names and passwords in other
  apps and browsers. Turn it on under *Settings → Security → AutoFill*
  (with unlocking with fingerprint or face on); in Chrome, also choose
  filling with another service in Chrome's settings. On a login screen pick
  *Fill with 2Secret*, confirm with your fingerprint or face and choose the
  login: the logins for the website or app come first, all others on
  request. Nothing reaches Android or the other app before that check, the
  logins it fills from are stored encrypted, and AutoFill stops after 14
  days without the master password.
- Android release builds keep the methods Rust calls in the app's activity
  (the folder picker and the above) when R8 shrinks the app.

## 1.15.2

- iPhone and iPad: no more black or white screen after the app was in the
  background for a while. iOS ends the process that draws the app's page
  when it needs memory, and the page stayed empty until the app was closed
  by hand. 2Secret now notices and ends too, so it starts again the next
  time it is opened, on the lock screen. Because iOS often tells only when
  the app comes back, it can close once as you open it; tap it again.
- rustix 1.1.6 (RUSTSEC-2026-0486, in a function 2Secret does not use).

## 1.15.1

- Terms of Use. Using 2Secret means accepting the
  [Terms of Use](https://2secret.app/terms) (in English): 2Secret comes as
  is, and as far as the law allows, the developer is not liable for damage,
  also not from leaked, stolen or lost data. The apps say so under *Create
  account* and *Sign in*, once on Home (for devices that were signed in
  already) and under *Settings → About*, next to the privacy policy;
  `2secret account create` and `signin` and `2secret --help` say so too.

## 1.15.0

Security: a review of the sync server, and everything it found fixed.

- Shared vaults are invitations. A vault someone shares with you waits on
  Home (`2secret vault invitations` on the command line) with its name, who
  shares it and the fingerprint of their keys, until you accept or decline
  it; nothing of it is shown or filled in before. Anyone can seal a key to
  your public key, and a server could make up a "shared" vault, so this is
  what keeps strangers' vaults out of your autofill. Accepting on one device
  is enough: it stores the key wrapped with your account key, and your other
  devices add the vault by themselves. Opening emergency access counts as
  accepting the vaults it gives.
- The storage limit counts everything the server keeps for an account: its
  vaults with every item (deleted ones too), members' keys, share links,
  keys for emergency contacts, agents elsewhere and the profile photo. A
  "vault key" must have the size of one. The 2Secret server allows 20 MB per
  account.
- One sync request makes at most 1000 changes, so nobody can hold the
  server's database for seconds; the apps send 500 at a time and keep going,
  so large imports still sync at once.
- Sign-ins count against the per-address limit before the password hash
  runs, at most two hashes run at once per address, and IPv6 also counts per
  /48. Calls with a wrong agent signature count against the caller, not the
  agent.
- Looking up an e-mail address to share with is limited to 30 an hour and
  sent in the request body (no address in URLs or proxy logs); so is the
  pairing code of an agent elsewhere. docs/SECURITY.md now says which
  requests reveal whether an address has an account.
- Sessions end after 365 days however often they are used
  (`--session-max-days`); Settings → Devices can sign out all other devices;
  a new master password also signs out agents elsewhere.
- Server: SQLite 3.54.1 (RUSTSEC-2026-0459; the server only opens its own
  database, so it was not exposed). The server warns when it seems to run
  behind a proxy without `--client-ip-header`, and a request that panicked
  no longer leaves the database unusable.
- Public server installer (deploy/proxmox/install.sh): automatic security
  updates of the system and cloudflared, its own updates come signed with
  the release, no more installing from unsigned checksums, and a tighter
  systemd sandbox. docker-compose and the self-hosting examples pass the
  client's address from the proxy, so one person cannot block sign-ins for
  everyone behind it.
- Every GitHub Action in the build is pinned to a commit.
- Building 2Secret needs Rust 1.89 or newer.

## 1.14.2

- iPhone and iPad AutoFill: filling no longer stops at "keychain error
  -25308". The panel asked for Face ID or Touch ID before it was on screen,
  which iOS refuses; it now waits until it is shown, asks once more when the
  system still refuses, and otherwise offers *Try again* with a message in
  plain words.

## 1.14.1

- iPhone and iPad: Face ID and Touch ID no longer say "not available right
  now" when the app asks too early (while it is still coming to the front):
  it waits until it is in front and asks again once. The messages say why
  it is not available (locked after too many attempts; set up anew after
  fingerprints or a face changed, which turns biometric unlock off until it
  is turned on again).
- "Could not reach the server" says why: the name was not found, the
  connection was refused or timed out, or the certificate was not trusted.

## 1.14.0

- **Vaults in folders on iPhone, iPad and Android**, through the system's
  folder picker: on iPhone and iPad iCloud Drive and folders on the device
  (also one that Möbius Sync keeps in sync), on Android folders on the phone
  (for instance one that Syncthing-Fork or FolderSync keeps in sync). Create
  a vault there, move one there, or add one from a folder (*Settings →
  Vaults*). A vault that a computer moved to iCloud Drive shows *Choose the
  folder*; after choosing it once, vaults moved there later are found by
  themselves. The Dropbox, Google Drive and OneDrive apps do not let other
  apps choose a folder on phones; a direct connection to those services is
  planned.
- Desktops also find a vault made on a phone in `<service>/2Secret/`.

## 1.13.0

- **Where each vault is kept, per vault**: with the account on its sync
  server (as before), only on this device, or in a folder that iCloud Drive,
  Dropbox, Google Drive, OneDrive, Syncthing or a network share keeps in
  sync, for example the work vault in iCloud Drive and the private vault on
  the sync server. Choose it when creating a vault; choosing a service shows
  where it works and where it does not (iCloud Drive has no app for Linux or
  Android, and in this version folder vaults work in the desktop apps and the
  command line only).
- **Moving a vault** between the server, this device and folders (the vault
  menu, *Settings → Vaults*, `2secret vault move`). Everything is copied and
  checked before the old place is cleared, and the vault keeps its id and
  key, so the account's other devices follow it: other desktops find it in
  their own iCloud Drive or Dropbox folder, phones and the web vault show
  where it went.
- A vault in a folder is encrypted as on the server; every device writes only
  its own files, so storage apps make no conflicted copies, and versions are
  merged like conflicts on the server (newest edit wins, no password lost).
  Deletions are encrypted, and a missing or half-downloaded file is never
  taken as one. The format: [docs/VAULT-FOLDER.md](docs/VAULT-FOLDER.md).
- Command line: `vault create --device` and `--folder <folder>
  [--service …]`, `vault move <vault> --to server|device|folder`, `vault
  attach <folder>`, a *location* column in `vault list`, and `sync` for
  folder vaults (also in an account without a server).
- **Vaults on a WebDAV server**: Nextcloud, ownCloud, a Synology or QNAP
  NAS, Koofr, Fastmail and others, in the same encrypted format, in the
  desktop apps, on iPhone, iPad and Android and on the command line (not in
  the web vault). The server's address is enough for Nextcloud and
  ownCloud; *Test the connection* says whether it works. Moving a vault to a
  WebDAV server takes the account's other devices along by themselves,
  phones included: the (encrypted) password travels with the vault.
  *Settings → Vaults → Add a vault from a WebDAV server*, and `vault create
  --webdav <url> --user <name>`, `vault move <vault> --to webdav <url>`,
  `vault attach --webdav <url>`.
- Shared vaults stay on the server, and emergency access covers vaults on
  the server only.
- **iPhone, iPad and Android**: slide a finger along the tab bar to move
  between Home, Items and Watchtower, as in iOS 26: the glass follows the
  finger, the section under it lights up and opens where you let go.
- **Watchtower**: the score ring sweeps from a light to a deep colour as it
  fills up, with a soft glow and a knob at its end, and a scale shows where
  the score is between *Needs attention* and *Fantastic*. The dashboard has
  the same ring.
- Update every device: versions before 1.13 see a vault that moved away from
  the server as an empty vault, and what they put in it is moved to where
  the vault is now.
- CI: the browser extension's tests run on Ubuntu 24.04 (Playwright has no
  Chromium for 26.04 yet), and a test of agent pairing codes no longer fails
  now and then.

## 1.12.2

- **Android app in the releases**: a signed `.apk` for phones and tablets
  with Android 7 or newer and a 64-bit ARM processor, and an `.aab` for app
  stores. Download the `.apk` and open it; Android asks to allow your browser
  to install it. With update checks on, the app says when a newer version is
  out.
- **iPhone and iPad**: 2Secret is in the App Store. The README and the
  release notes link to it.
- Release notes: without an Android app in a release, its rows are left out
  of the downloads, and they say that the Mac app is signed with a Developer
  ID and notarized, instead of how to open an app macOS cannot verify.
- `scripts/appstore.py status` (the *App Store status* workflow) also shows
  in how many countries the app is for sale, its price and whether the
  public App Store shows it yet.
- README: a banner for GitHub's light and dark theme.

## 1.12.1

- **Quick Access in 2Secret's own look**: a floating panel with rounded
  corners and a shadow (on macOS and Windows; on Linux a plain window), the
  2Secret logo next to the search field, the number of matches, pill
  buttons for the user name, password and code, and clearer keyboard hints.
  A click beside the panel closes it.
- Fixed: on the Mac, *Quick Access* from the menu bar icon (and the
  shortcut) did nothing after Quick Access had been used once while the
  2Secret window was closed; it appeared only when something else brought
  2Secret to the front. *Open 2Secret* from the icon had the same problem
  then.

## 1.12.0

**Agent Access, part three**: an AI agent on another computer asks your
2Secret through your sync server, and you answer on your computer or phone.

- **Agents elsewhere** (*Settings → Agents elsewhere*, desktop and phone).
  Pair an agent that does not run on your computer (Claude Code in the
  cloud, an agent on a server, a second machine) with a code 2Secret shows:
  `2secret agent pair <code>` there, *Confirm agent* here after comparing the
  fingerprint. From then on `2secret mcp --remote` on that computer gives the
  AI tool the same tools as a local agent, and every question (a password,
  a one-time code, saving an item) comes to your unlocked 2Secret, on the
  desktop or the phone; the first answer counts. The sync server relays
  sealed, signed envelopes it cannot read or forge: it sees which agent
  asked when and how large the question was, never what. Revoke an agent on
  any device. Needs a server with 2Secret 1.12 (`sync.2secret.app` has it);
  the protocol is in `docs/AGENT-PROTOCOL.md`.
- **Signing in from elsewhere** (`fill_login`, `2secret agent fill`): with
  the browser on the agent's computer started with
  `--remote-debugging-port`, 2Secret there puts the login you allowed into
  the tab that belongs to the item's website and submits it; the model never
  sees the password. Chrome, Edge, Brave and Chromium.
- Server: tables and routes for agents elsewhere, limits `--max-agents` and
  `--max-agent-requests` (`TWOSECRET_MAX_AGENTS`,
  `TWOSECRET_MAX_AGENT_REQUESTS`), signed agent header with replay
  protection, long-polls.
- Command line: `2secret agent pair`, `unpair`, `fill`; `2secret mcp
  --remote [NAME] [--cdp …]`; `2secret agent status` lists pairings.

## 1.11.1

- **AutoFill on the Mac and iPhone in 2Secret's own look**: the panel that
  opens when you fill a password, passkey or verification code now has the
  app's logo, colours and theme (light, dark or system, as set in 2Secret),
  shows the website it is for, and lists logins with their website icons.
  The Touch ID and Face ID dialog says what happens ("2Secret is trying to
  unlock your vault for github.com") instead of "fill with 2Secret". A Touch
  ID given a moment ago is reused for a few minutes when the system keeps the
  extension running, so two fills in a row ask once.

## 1.11.0

**Agent Access, part two**: an AI agent in your browser gets signed in by
2Secret, without ever seeing the password.

- **Sign in for an agent** (`fill_login`). An AI agent that works in your
  browser (Claude for Chrome, Perplexity Comet, ChatGPT Atlas, a browser
  driven by Playwright or Browser Use) asks 2Secret to sign in with an item
  on the page it has open. 2Secret asks you ("Claude wants to sign in to
  github.com with “GitHub” in Chrome"), with the same choices as for other
  requests and the optional Touch ID, Face ID or Windows Hello question.
  After *Allow* the browser extension fills the sign-in page that is the
  active tab (only a tab that belongs to the item's website, never one the
  agent names) and submits it. The agent only hears that it was filled, or
  why not. Logged as *fill in the browser*.
- **Browser connection** (*Settings → Desktop app → Browser connection*):
  one button sets the extension up to talk to the app in Chrome, Chromium,
  Brave, Microsoft Edge, Vivaldi, Arc and Firefox on macOS, Windows and
  Linux. 2Secret itself is the browser's native messaging host; the app
  only accepts that connection from its own program, and the browser can do
  nothing but wait for the logins you allow. The connected browsers are
  listed with the agents and can be revoked there.
- **Browser extension 1.11**: connects to the app when it is set up
  (permissions `nativeMessaging` and `alarms`), one copy of the fill code for
  the popup and the background, and a fixed id for the store and unpacked
  builds alike. The Fill button is unchanged and still never submits.
- Command line: `2secret agent status` also shows which browsers are set up;
  `agent_status` lists the connected browsers.
- Windows: the app no longer builds as a console program.
- Documentation: *Filling a login in your browser* in `docs/AGENTS.md`,
  `docs/EXTENSION.md` (building, ids, publishing in the stores),
  `docs/SECURITY.md`.

## 1.10.0

**Agent Access**: AI tools use your vault, you stay in charge.

- **AI agents in the desktop apps** (*Settings → Desktop app → AI agents*,
  off by default). Claude Code, Claude Desktop, Cursor, Codex, Gemini CLI and
  any other tool that speaks the Model Context Protocol connect through
  `2secret mcp`. The first time a tool connects 2Secret asks whether it may,
  and shows the program behind it. A connected tool can search the titles,
  user names, websites and tags of your items; it never gets a password,
  one-time code or note without asking.
- **Every secret needs your yes.** Reading a field, getting a one-time code,
  saving or changing an item: 2Secret shows which tool asks, for which item
  and fields, and why. Allow it once, for these items until 2Secret locks, or
  for these items for 8 hours. Optionally 2Secret asks for Touch ID, Face ID
  or Windows Hello first. Deny is the default; Enter and Escape refuse.
- **Programs get secrets, the model does not.** The tool can run a program
  with `2s://` references in its environment (`run_command`): 2Secret asks
  once for all of them, the program gets the values, and in the output the
  tool reads the values are replaced by their references. A new login can be
  saved with a password 2Secret generates, so the tool never sees it.
- **Agents, permissions and a log** in the settings: which tools are
  connected (each with its own key), what they may do without asking, and
  every request with your answer. Revoke a tool there. Everything is
  encrypted with your account key and forgotten from memory when 2Secret
  locks, when open questions are refused.
- Command line: `2secret mcp` (and `--standalone` for use without the app:
  only searching and generating), `2secret agent status`. New crate
  `twosecret-agent`. See `docs/AGENTS.md`.

## 1.9.4

Security improvements from a review of the cryptography against a stolen
server database, a stolen device and a hostile server.

- **Known keys.** The apps and the command line remember the public keys of
  everyone you sealed a vault key to (sharing a vault, replacing its key,
  an emergency contact). When the server later reports other keys for that
  person, nothing is sent to them and the app shows both fingerprints; you
  can trust the new keys after comparing them (`2secret account trust-keys`
  on the command line). Until now a server could put its own keys in
  someone's place, for an emergency contact even without you doing
  anything.
- **Replaced vault keys.** A vault key that the server offers sealed to
  your public key for a vault without other members is refused: only your
  own devices could replace that key, and they do so with your account
  key. Every replaced or refused key is mentioned after the sync.
- **Mac: the Touch ID key is in the protected keychain.** The key that
  unlocks 2Secret with Touch ID was in the login keychain, which has no
  Touch ID protection of its own, so a copy of the Mac's disk opened with
  the login password alone. It is now a keychain item that the Secure
  Enclave releases only after Touch ID with the enrolled fingers, on this
  Mac, like on the iPhone. The app moves the key on the next unlock. (On
  the iPhone the key was already protected this way; if that protection
  cannot be set up, the key is now not stored at all.)
- Server: the database keeps a hash of each share link's proof instead of
  the proof itself, so a copy of the database can neither open a link nor
  use up its views. Links made before this version keep working.
- Server: the per-address count of failed sign-ins is forgotten after its
  window, like the other limits.
- `docs/SECURITY.md` says more precisely what the server stores and which
  limits apply.
- Dependencies: tokio 1.54.1 (RUSTSEC-2026-0386), clipboard-win 5.4.3. The
  advisory on crypto-bigint 0.5 (RUSTSEC-2026-0387, timing variability in
  P-256 arithmetic) waits for ssh-key 0.7; P-256 only signs on the device,
  after a click or consent (see `deny.toml`).
- The iOS simulator check looks for the app's process directly instead of
  asking `launchctl`, which once took too long on a busy runner.

## 1.9.3

A new look on phones, and the iPhone app fills iPhone Duo.

- **Phones** (the iPhone and Android apps, the web vault on a phone): the
  Dashboard, Items and Watchtower are in a floating tab bar of glass at the
  bottom of the screen, with a search button beside it, in the style of
  Liquid Glass in iOS 26. The buttons at the top are glass too, and the
  content scrolls on under the tab bar, the status bar and the Dynamic
  Island, which blur it softly. The other sections stay in the menu.
- iPhone: the status bar is light or dark with the app's theme, also when
  the iPhone's own setting differs, and dialogs stay clear of the Dynamic
  Island and the home indicator.
- **Menus on items and vaults**: a long press (phones, tablets) or a right
  click (computers) on an item gives its menu: copy the username, password
  or one-time password, favorite, edit, rename, move, duplicate, share via
  link, select, move to the trash. A vault in the menu has one too: a new
  item in it, edit, share, delete or leave.
- **Several items at once**: select items (the select button above the
  list, *Select* in an item's menu, or Ctrl/Cmd+click) to favorite, move
  or trash them together, or in the trash to restore or delete them.
- Search shows your favorites first, then the items with the words in
  their title (the apps, Quick Access and `2secret list`).
- The menu's categories, vaults and tags fold away with a tap on their
  heading; tags start folded.
- Website icons: *Fetch for all logins* goes on when you leave Settings and
  shows how far it is. It asks several websites at a time, each once for
  all its logins, tries the main domain for a login on a subdomain, takes
  sharper icons and scales down those over 24 KB instead of skipping them.
- **iPhone Duo**: 2Secret fills the whole screen, open and closed. Until
  now iPhone Duo showed it at the size of a regular iPhone. Open, the list
  and the item show side by side with the fold between them.
- The iPhone and iPad app is built with Xcode 27.1 and starts with the
  scene life cycle that iOS 27 asks of apps.

## 1.9.2

Security fixes from a review of the apps, the server and the way releases
are made.

- iPhone and iPad: the Secret Key is no longer included in iCloud and
  computer backups, so a backup never holds it next to the encrypted vault.
- AutoFill (iPhone, iPad, Mac) and the browser extension: on websites where
  everyone gets a subdomain of their own (such as `github.io`), a login is
  only offered on its own site, never on someone else's.
- The apps connect to a sync server only over `https://` (plain `http://`
  only to a server on the same device).
- A vault never goes back to a key it had before, so a server cannot give a
  removed member access to new items again.
- Copied passwords stay out of Windows' clipboard history and cloud
  clipboard, and out of clipboard managers on Linux and macOS.
- Website icons are fetched from public websites only, also when an address
  is an IP address written in a short form.
- The server checks the encrypted data it stores, so one account cannot
  disrupt syncing for others, limits sign-in attempts and password checks
  per address, and removes invisible characters from names.
- Updated libraries: rustls, the import of zip and XML files, and SQLite
  3.53.2 in the server.
- Every release's `SHA256SUMS` is signed (`SHA256SUMS.sig`), so downloads
  that do not update themselves can be checked: see *Checking a download*
  in `docs/UPDATES.md`.

For people who run their own server:

- The invite codes of the examples (`change-me…`) no longer let anyone sign
  up: choose your own.
- `install.sh` reads the client's address from `CF-Connecting-IP` only with
  a Cloudflare Tunnel; set `--ip-header` for another proxy.

## 1.9.1

- **Foldables and medium screens** (the inner display of iPhone Duo, tablets
  in portrait, small windows): the list and the item show side by side, at
  equal widths so the fold falls between them; on a foldable that reports its
  fold, the split is right at the fold. The menu opens next to the list.
- iPhone and iPad: the app keeps clear of the status bar, camera and home
  indicator on every side, also in landscape.
- Phones and tablets: the menu, buttons and other things you tap are at least
  44 points high, so they are easy to hit with a finger.

## 1.9.0

- **Quick Access** on the desktop: press Ctrl+Shift+Space (⇧⌘Space on the
  Mac) anywhere to find an item and copy its password (Enter), user name
  (Shift+Enter) or one-time code (Ctrl/⌘+Enter) without opening 2Secret;
  Alt/⌥+Enter shows the item in 2Secret. It is also in the menu of the icon
  in the menu bar or system tray. Under Wayland, where apps cannot register a
  shortcut, set one in the desktop's settings that runs `2-secret
  --quick-access`. *Settings → Desktop app* turns it off.
- **Start at login** (*Settings → Desktop app*): 2Secret starts in the menu
  bar or system tray when you log in, without its window.
- Linux: what 2Secret copies stays on the clipboard also without a
  clipboard manager (until it is cleared after the time you chose).
- *Settings → Desktop app* holds the icon, starting at login and Quick
  Access.
- **Scan a QR code from the screen** (desktop): *Scan QR code* in the item
  editor sets up a one-time password from the QR code a website shows for
  two-step verification, and fills in the title and user name of a new item.
  2Secret hides its window for a moment and reads the screens; the
  screenshot never leaves memory. macOS asks once for permission to record
  the screen, Wayland desktops may ask too.
- **SSH agent** (desktop, *Settings → Desktop app*): `ssh`, `git` and other
  programs log in and sign with the keys of SSH Key items (Ed25519, ECDSA,
  RSA; also passphrase-protected OpenSSH keys and RSA keys in PEM). 2Secret
  asks every time, naming the program and the key, or once per key until it
  locks; the private keys never leave 2Secret. On macOS and Linux point
  `IdentityAgent` in `~/.ssh/config` at the socket shown in the settings; on
  Windows it is the agent of the OpenSSH client of Windows (stop the
  *OpenSSH Authentication Agent* service).
- **Share via link** (all apps and `2secret share`): share an item, or the
  fields of it you pick, with someone without 2Secret. They open the link in
  any browser; it is end-to-end encrypted with a key that only the link
  holds, works for 1 hour to 30 days, can be limited to 1, 3 or 10 views and
  can ask for a password you send another way. *Settings → Sync* lists your
  links and revokes them (`2secret shares`). Needs a sync server with this
  version.
- **Emergency access** (all apps, `2secret emergency`): trust people on the
  same server with read access to the vaults you own, for when you cannot
  give it yourself. They ask for it and get it after the waiting period you
  chose (1 to 30 days in the apps) unless you deny it; you can also approve
  at once. Your apps show the request. Ending the access gives the vaults new
  keys. Needs a sync server with this version.
- CLI: a password prompt no longer asks again forever when there is no input
  left.
- Desktop: while its window is hidden in the menu bar or system tray, 2Secret
  no longer pauses at its next screen update (the window draws nothing
  then), so Quick Access, syncing and locking keep working.

## 1.8.0

- 2Secret has an icon in the menu bar (macOS) or the system tray (Windows,
  Linux). Its menu opens 2Secret, locks the vault or quits; on Windows a click
  on the icon opens 2Secret too. Closing the window keeps 2Secret running
  there, and it still locks after the auto-lock time. *Settings → Appearance*
  turns the icon off, and closing the window then quits 2Secret as before.
  Linux shows the icon through AppIndicator (on GNOME the AppIndicator
  extension); the `.deb` and `.rpm` now install its library.
- Starting 2Secret while it already runs brings its window to the front
  instead of opening a second 2Secret (Windows, Linux; macOS did this
  already), also when the window is hidden in the system tray.
- A field you add to an item with the kind *Password* gets *Generate
  password*, *Password rules* and the strength meter too, like the item's
  own password.

## 1.7.1

- Windows: 2Secret comes as one setup (`2Secret_<version>_x64-setup.exe`)
  from now on, no longer also as an `.msi`. The setup installs 2Secret for
  your user, without administrator rights, and can update itself. The `.msi`
  installed 2Secret for everyone in *Program Files*, and the two did not
  replace each other, so you could end up with two copies. When the `.msi`
  version (up to 1.7.0) is installed, the setup offers to remove it, so one
  2Secret is left; Windows asks for permission, and your vault stays where it
  is. *Download* under *Settings → Updates* in the `.msi` version gets this
  setup.

## 1.7.0

- Password rules per password: next to *Generate password* in the item
  editor, *Password rules* sets how that password is made: random,
  memorable or a PIN, its length (also exactly, from 4 to 128 characters),
  and upper case, lower case, digits, symbols and look-alike characters.
  Every change makes a new password right away. The item keeps the rules,
  encrypted and synced, so the next new password for it follows them too;
  *Use as default* makes them the generator's defaults. Versions before this
  one keep the password but forget its rules when they save the item.
- The password generator takes an exact length next to its slider.

## 1.6.3

- *Settings → About* shows where 2Secret is installed, and on Windows
  whether it is the setup for your user (which can update itself) or the
  MSI for everyone on the PC. The two install into different folders, so
  installing the MSI next to the setup leaves the setup's version as it was.

## 1.6.2

- Windows Hello: turning it on (or unlocking with it) could fail with error
  0x80098044. Windows opened its prompt behind 2Secret, and a face confirmed
  there after a few seconds no longer counted. 2Secret now brings the prompt
  to the front, and asks once more when Windows still turns it down.

## 1.6.1

- Setup links on Windows, Linux and the BSDs: `otpauth://` links on websites
  open 2Secret too, which adds the one-time password to a login. 2Secret
  registers itself for them for your user when no other app opens them;
  *Settings → Security → Setup links for one-time passwords* makes 2Secret
  the app for them. A link opened while 2Secret runs goes to that window.

## 1.6.0

- Verification codes in AutoFill: on iPhone and iPad with iOS 18 and on the
  Mac with macOS 15, Safari and other apps fill one-time codes from 2Secret
  after Face ID or Touch ID, from the logins that have a one-time password.
  *Settings → General → AutoFill & Passwords* then lists 2Secret for
  "Passkeys, passwords and codes" (if it does not after updating, turn
  2Secret off and on there once). Open 2Secret once after updating, so
  AutoFill gets the one-time passwords.
- Setting up codes: 2Secret can be chosen under *Set Up Codes In* in the same
  settings. Setup links (`otpauth://`) on websites and QR codes scanned with
  the camera then open 2Secret, which adds the one-time password to the login
  you choose or starts a new login with it.

## 1.5.1

- Dashboard: the apps open with an overview after unlocking: a greeting,
  search, the number of items, favourites and vaults, the Watchtower score
  with breached, weak and reused passwords, your favourites, recent changes,
  the vaults and the categories. It shows no passwords or other secrets.
  *Settings → Appearance → Start screen* chooses what you see after
  unlocking: the dashboard, all items, favourites or Watchtower. The browser
  extension keeps opening with the list, which suggests logins for the open
  website.
- iPhone and iPad: after typing the master password the app no longer stays
  shifted up under the status bar (iOS left the page scrolled when the
  keyboard closed), the app fits above the keyboard while you type, and text
  fields no longer zoom in when you tap them.

## 1.5.0

- AutoFill on the Mac: Safari and other apps fill passwords and sign in with
  passkeys from 2Secret after Touch ID, without a browser extension, like on
  iPhone and iPad. Turn on unlocking with Touch ID in 2Secret, then 2Secret
  in *System Settings → General → AutoFill & Passwords*. Needs macOS 14 and a
  release signed with a Developer ID: the release workflow then adds the
  extension (`macos/`) with Developer ID provisioning profiles from the App
  Store Connect API, and can notarize with that API key instead of an Apple
  ID. *Settings → Security* says where to turn AutoFill on (also on iOS).
- The macOS app is signed with a Developer ID and notarized by Apple, so it
  opens without allowing it under *Privacy & Security* first (once Apple has
  notarized it: the first submissions of a new developer account can take
  Apple days, and the release no longer waits for that). macOS may ask once
  for your login password to let the new version use its keychain item for
  Touch ID unlock; choose *Always Allow*.
- Profiles: the apps keep up to two accounts side by side, for example your
  own and one for work on another server. Switch at the top of the sidebar
  or on the lock screen; the profile you leave stays unlocked in the
  background until the app locks, which locks both. Each profile has its own
  Secret Key and its own biometric unlock. Not in the web vault or the
  browser extension. On iOS and macOS AutoFill fills from the profile that
  last wrote its logins with biometric unlock on.
- Website icons: logins show the icon of their website. The apps fetch it
  straight from the website when you save a login (over HTTPS, public host
  names only, no icon service) and keep it encrypted with the login, so
  other devices, the web vault and the browser extension show it too.
  *Settings → Appearance → Website icons* turns it off and fetches icons for
  the logins you already have.
- Profile photo: *Settings → Account → Add photo*. The app makes a small
  square picture of it, encrypts it with your account key and syncs it to
  your other devices through the new `PUT /account/avatar` (servers from
  this version; with an older server it stays on the device).
- Vault icons: choose an icon when creating or editing a vault. It is part
  of the vault's encrypted details, so everyone with access sees it.
- Links in the app (an item's websites, *What's new*, the project page) open
  in the browser on macOS, iOS and Linux; clicking them did nothing there.
- Browser extension: a new passkey is stored before its window closes. The
  window could close first, and then the website had the passkey but 2Secret
  did not.
- Server: the limits forget client addresses and e-mail addresses as soon as
  their window has passed (a day for sign-ups, 15 minutes for failed
  sign-ins), instead of when the server restarts.
- `deploy/proxmox/install.sh` keeps the journal for 14 days.

## 1.4.2

- The 2Secret server `sync.2secret.app` runs: the apps offer it again, and
  it is the default when creating an account, signing in or connecting.
- Server: `--trusted-proxies` (`TWOSECRET_TRUSTED_PROXIES`) believes the
  client address header from reverse proxies on other machines, such as
  cloudflared in another container, so limits per address keep working.
  `deploy/proxmox/install.sh` has `--listen` and `--trusted-proxy` for it.

## 1.4.1

- The apps offer the 2Secret server (`sync.2secret.app`) once it runs. Until
  then a new account is kept *only on this device* by default, and signing in
  or connecting asks for your own server's address.

## 1.4.0

- The 2Secret server: when creating an account, signing in or connecting,
  choose *2Secret server* (`sync.2secret.app`, nothing to set up), *your own
  server* or *only on this device*.
- Backups: *Settings → Backup & export* shows when you last made a backup on
  this device, and 2Secret reminds you now and then (every month by default,
  adjustable) to make an encrypted backup of all vaults, so you keep your data
  even if a device or server is lost for good.
- Server limits for servers that are open to everyone: storage per account
  (what does not fit stays on the device, nothing is lost), new accounts per
  address per day, a maximum number of accounts, and the client's address
  from a local proxy (`--account-storage-mb`, `--signups-per-ip`,
  `--max-accounts`, `--client-ip-header`). The apps show your storage use.
- `deploy/proxmox`: creates a Proxmox LXC container with the server, a
  Cloudflare Tunnel, nightly database backups and signed automatic updates
  (docs/PUBLIC-SERVER.md). Releases now also list the server and web vault in
  the signed `update.json`.

## 1.3.0

- Updates from within the app (*Settings → Updates*), off by default. On
  Windows (setup installation), macOS and the Linux AppImage, 2Secret can
  install new versions itself when it starts; elsewhere, including Android,
  it says when a new version is available and opens the download. Only
  updates signed with 2Secret's key, for a newer version and with the signed
  SHA-256 are installed (docs/UPDATES.md).

## 1.2.0

- iOS AutoFill: fill passwords and sign in with passkeys in Safari and apps,
  after Face ID or Touch ID (needs *Unlock with Face ID* in the app).
- The iOS app can be published on the App Store: an Xcode project with the
  AutoFill extension (`ios/`), store texts and screenshots in English and
  Dutch, and automatic uploads to TestFlight (see docs/APP-STORE.md).
- Android app (Android 7 and newer), attached to releases as a signed `.apk`
  and an `.aab` for app stores. Its data stays out of Android's cloud backups.
- Passkeys: the browser extension offers to save new passkeys in 2Secret and
  signs in with them; you can always choose another device or security key
  instead. Passkeys are end-to-end encrypted and sync with the vault, and
  can be imported from Bitwarden. Firefox 128 or newer is needed.
- Unlock with Touch ID (macOS), Face ID or Touch ID (iOS) and Windows Hello
  (*Settings → Security*). The master password is still needed every 14 days.
- Removing someone from a shared vault gives the vault a new key: everything
  is re-encrypted, so what is added or changed afterwards is unreadable with
  the key they had. Managers can also replace a vault's key themselves
  (*Share → Replace vault key*, `2secret vault rotate-key`).
- New items without a chosen vault go to your personal vault, never to a
  vault that is shared with others.
- Fresh screenshots in English and Dutch (`scripts/screenshots.sh`).

## 1.1.0

Quantum-resistant sharing:

- Vault keys shared with other people are wrapped with a hybrid of X25519 and
  ML-KEM-768 (FIPS 203), so recorded traffic or a stolen server database
  cannot be decrypted later with a quantum computer. The recipient's device
  re-wraps the key with its own 256-bit account key on its next sync.
- Accounts publish their ML-KEM public key automatically on their first sync
  with this version; their fingerprint changes once when that happens.
- New Secret Keys have 130 bits of entropy (26 random characters instead of
  25). Existing Secret Keys keep working.
- Update every device: 2Secret 1.0 cannot open a vault shared with the new
  scheme until the recipient has synced once with 1.1.

Security hardening, informed by the LastPass breaches:

- Browser extension: right before filling, the page and every frame are
  checked against the item's websites, so credentials never reach a frame
  from another site or a page the tab navigated to after the popup opened.
- Websites are matched by registrable domain using the Public Suffix List,
  `https` items are never filled into `http` pages, ports are respected.
- Master passwords need at least 12 characters and a "good" strength rating.
- Clients and servers refuse Argon2id parameters below 19 MiB / 2 passes.
- Encrypted data is padded to size classes, so the server no longer learns
  exact item sizes.

## 1.0.2

- The Docker image is also available for ARM64 (Raspberry Pi, ARM servers).
- The release workflow can sign and notarize the macOS app with an Apple
  Developer ID (see CONTRIBUTING.md); without one it stays signed ad hoc.

## 1.0.1

- macOS: separate downloads for Apple silicon and Intel Macs; the app is
  signed ad hoc, so macOS offers *Open Anyway* instead of reporting it as
  damaged, and it declares macOS 11 as the minimum version.

## 1.0.0

First release of 2Secret.

- Two-Secret Key Derivation (Argon2id + Secret Key), XChaCha20-Poly1305
  encryption, X25519 vault sharing.
- Apps for macOS, Windows, Linux, the BSDs, iOS and the web from one Rust
  codebase, in English and Dutch.
- Browser extension for Chrome, Edge, Brave and Firefox with autofill.
- `2secret` CLI with secret references (`2s://`), `run` and `inject`.
- Self-hostable zero-knowledge sync server with invite-only sign-ups.
- 19 item types, custom fields, attachments, tags, favorites, trash,
  password history.
- TOTP one-time passwords, password generator, Ed25519 SSH key generation,
  Watchtower with Have I Been Pwned breach check.
- Import from 1Password, Bitwarden, LastPass, Chrome, Firefox, Safari,
  KeePass, KeePassXC and Dashlane; encrypted and plain exports.
