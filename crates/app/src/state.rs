//! Global application state and the actions that change it.

use dioxus::prelude::*;
use serde::{Deserialize, Serialize};
use twosecret_client::SessionAccess;
use twosecret_core::biometric::BiometricUnlock;
use twosecret_core::crypto::SecretKey;
use twosecret_core::generator::GeneratorOptions;
use twosecret_core::item::{Category, Item};
use twosecret_core::profile::{DeviceSecrets, Profile, DEVICE_KEY, PROFILE_KEY};
use twosecret_core::session::Session;
use twosecret_core::util::now;
use twosecret_core::watchtower::IssueKind;

use crate::biometric;
use crate::extension;
use crate::i18n::{t, Lang, LANG};
use crate::platform;

const PREFS_KEY: &str = "prefs";

#[derive(Clone, PartialEq, Debug)]
pub enum Phase {
    Loading,
    Welcome,
    Create,
    SignIn,
    /// Account just created: show the Secret Key / Emergency Kit.
    NewAccount {
        secret_key: String,
    },
    Locked,
    Unlocked,
}

#[derive(Clone, PartialEq, Debug)]
pub enum Nav {
    /// The dashboard: an overview of the vaults.
    Home,
    All,
    Favorites,
    Category(Category),
    Vault(String),
    Tag(String),
    Trash,
    Watchtower(Option<IssueKind>),
    Generator,
    Settings,
}

impl Nav {
    pub fn is_page(&self) -> bool {
        matches!(self, Nav::Home | Nav::Watchtower(_) | Nav::Generator | Nav::Settings)
    }
}

/// What the apps show after unlocking (Settings → Appearance).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartScreen {
    #[default]
    Dashboard,
    All,
    Favorites,
    Watchtower,
}

impl StartScreen {
    pub const ALL: [StartScreen; 4] =
        [StartScreen::Dashboard, StartScreen::All, StartScreen::Favorites, StartScreen::Watchtower];

    pub fn id(&self) -> &'static str {
        match self {
            StartScreen::Dashboard => "dashboard",
            StartScreen::All => "all",
            StartScreen::Favorites => "favorites",
            StartScreen::Watchtower => "watchtower",
        }
    }

    pub fn nav(&self) -> Nav {
        match self {
            StartScreen::Dashboard => Nav::Home,
            StartScreen::All => Nav::All,
            StartScreen::Favorites => Nav::Favorites,
            StartScreen::Watchtower => Nav::Watchtower(None),
        }
    }
}

/// The first screen after unlocking. The browser extension always starts
/// with the list, which suggests the logins for the open website.
pub fn start_nav() -> Nav {
    if extension::ENABLED {
        Nav::All
    } else {
        PREFS.peek().start_screen.nav()
    }
}

/// Which pane is visible on narrow (phone) screens.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Pane {
    Nav,
    List,
    Detail,
}

/// An item being created or edited.
#[derive(Clone, PartialEq, Debug)]
pub struct Draft {
    pub item: Item,
    pub vault_id: String,
    pub is_new: bool,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Toast {
    pub id: u64,
    pub text: String,
    pub error: bool,
}

#[derive(Clone, Default, PartialEq, Debug)]
pub struct SyncStatus {
    pub running: bool,
    pub requested: bool,
    pub error: Option<String>,
    pub needs_reauth: bool,
}

/// How a vault kept in a storage folder is doing (desktop apps).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FolderStatus {
    pub synced_at: Option<i64>,
    pub error: Option<String>,
    /// The folder is not there (moved, not connected, not downloaded).
    pub not_found: bool,
    /// Files the storage app is still downloading.
    pub waiting: usize,
}

/// Whether this build can keep vaults in storage folders: the desktop apps,
/// and the iPhone, iPad and Android apps (through the system's folder
/// picker).
pub const FOLDER_VAULTS: bool = cfg!(any(
    all(feature = "desktop", not(any(target_os = "ios", target_os = "android"))),
    all(feature = "mobile", any(target_os = "ios", target_os = "android"))
));
/// Whether folders are chosen in the system's folder picker (iPhone, iPad,
/// Android) rather than by their path.
pub const PICK_FOLDERS: bool = cfg!(all(feature = "mobile", any(target_os = "ios", target_os = "android")));
/// Whether this build can keep vaults on WebDAV servers: every app but the
/// web vault and the extension (browsers reach few WebDAV servers).
pub const DAV_VAULTS: bool = cfg!(not(target_arch = "wasm32"));

#[derive(Clone, PartialEq, Debug)]
pub enum Modal {
    NewItem,
    NewVault,
    EditVault(String),
    ShareVault(String),
    DeleteVault(String),
    /// Move a vault to the server, this device or a storage folder.
    MoveVault(String),
    /// Add a vault that is on a WebDAV server.
    AttachWebDav,
    MoveItem(String),
    /// Merge another item into this one; the other one when already chosen
    /// (two items picked in the list).
    MergeItem(String, Option<String>),
    /// Ignore a Watchtower warning for an item.
    IgnoreIssue(String, IssueKind),
    /// Move several items (picked in the list) to another vault.
    MoveItems(Vec<String>),
    RenameItem(String),
    /// Share an item at a link for someone without 2Secret.
    ShareItem(String),
    DeleteItem(String),
    /// Delete several items in the trash for good.
    DeleteItems(Vec<String>),
    Reauth,
    ForgetDevice,
    Backup,
    /// Add a one-time password from an `otpauth://` link to a login.
    SetUpCode(String),
    /// The server reports other public keys for someone than this device
    /// knew; the person can trust the new keys after comparing them.
    KeysChanged(twosecret_core::profile::KeyChange),
    /// Pair an AI agent on another computer (`remote_agents`).
    PairAgent,
    /// Desktop: the update check from the menu bar (`app_menu`), also
    /// before signing in and while locked.
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    Updates,
    /// Desktop: "About 2Secret" from the menu bar: the version and the
    /// links of Settings → About, also before signing in.
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    About,
}

/// What a menu opened with a long press or a right click is for.
#[derive(Clone, PartialEq, Debug)]
pub enum MenuFor {
    Item(String),
    Vault(String),
}

/// A menu of an item or a vault, at the point where it was opened.
#[derive(Clone, PartialEq, Debug)]
pub struct Menu {
    pub target: MenuFor,
    pub x: f64,
    pub y: f64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

/// The colour of the sidebar in the light theme; the dark theme always has
/// a dark one.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Sidebar {
    #[default]
    Dark,
    Light,
}

impl Sidebar {
    pub const ALL: [Sidebar; 2] = [Sidebar::Dark, Sidebar::Light];

    pub fn id(&self) -> &'static str {
        match self {
            Sidebar::Dark => "dark",
            Sidebar::Light => "light",
        }
    }
}

impl Theme {
    pub fn id(&self) -> &'static str {
        match self {
            Theme::System => "system",
            Theme::Light => "light",
            Theme::Dark => "dark",
        }
    }
}

/// Non-secret user preferences (stored unencrypted).
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    pub lang: Option<Lang>,
    pub theme: Theme,
    pub sidebar: Sidebar,
    /// Minutes of inactivity before locking; 0 = never.
    pub auto_lock_minutes: u32,
    /// Seconds before copied secrets are cleared; 0 = never.
    pub clipboard_clear_secs: u32,
    pub generator: GeneratorOptions,
    /// Check for (and where possible install) new versions once a day.
    pub auto_update: bool,
    /// When a backup (export) was last made on this device.
    pub last_backup_at: i64,
    /// When the backup reminder was last put off ("Later").
    pub backup_snoozed_at: i64,
    /// Remind about a backup after this many days; 0 = never.
    pub backup_reminder_days: u32,
    /// Fetch the icons of the websites of logins (from those websites).
    pub website_icons: bool,
    /// The profile shown last ([`SLOT`]).
    pub active_profile: usize,
    pub start_screen: StartScreen,
    /// Desktop: the icon in the menu bar or system tray (`tray`); closing the
    /// window then keeps 2Secret running there.
    pub tray: bool,
    /// Desktop: the Quick Access shortcut (`quick`).
    pub quick_access: bool,
    /// Desktop: the SSH agent (`ssh_agent`).
    pub ssh_agent: bool,
    /// Desktop: Agent Access for AI tools (`agent_access`).
    pub agent_access: bool,
    /// Desktop: ask for Touch ID / Face ID / Windows Hello before an agent
    /// gets a secret (when biometric unlock is set up).
    pub agent_biometric: bool,
    /// Desktop: the browser extension is connected to the app through the
    /// native messaging host (`native_host`), so agents can fill logins.
    pub browser_host: bool,
    /// Desktop: ids of development builds of the extension that may connect
    /// (the store build is always allowed).
    pub extension_ids: Vec<String>,
    /// Windows 11: 2Secret is a passkey provider for Windows
    /// (`windows_passkeys`). Also set while 2Secret restarts to finish
    /// turning it on.
    pub windows_passkeys: bool,
    /// The sections of the menu that are folded away ("categories",
    /// "vaults", "tags"); never the names in them, which are not stored
    /// unencrypted.
    pub folded: Vec<String>,
    /// The version of the Terms of Use ([`TERMS_VERSION`]) this device
    /// showed: on the sign-up or sign-in screen, or once on Home.
    pub terms_seen: u32,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            lang: None,
            theme: Theme::System,
            sidebar: Sidebar::Dark,
            auto_lock_minutes: 10,
            clipboard_clear_secs: 90,
            generator: GeneratorOptions::default(),
            auto_update: false,
            last_backup_at: 0,
            backup_snoozed_at: 0,
            backup_reminder_days: 30,
            website_icons: true,
            active_profile: 0,
            start_screen: StartScreen::default(),
            tray: true,
            quick_access: true,
            ssh_agent: false,
            agent_access: false,
            agent_biometric: true,
            browser_host: false,
            extension_ids: Vec::new(),
            windows_passkeys: false,
            // Tags can be many: folded until opened.
            folded: vec!["tags".to_string()],
            terms_seen: 0,
        }
    }
}

pub static PHASE: GlobalSignal<Phase> = Signal::global(|| Phase::Loading);
pub static SESSION: GlobalSignal<Option<Session>> = Signal::global(|| None);
pub static PREFS: GlobalSignal<Prefs> = Signal::global(Prefs::default);
pub static NAV: GlobalSignal<Nav> = Signal::global(|| Nav::All);
pub static SELECTED: GlobalSignal<Option<String>> = Signal::global(|| None);
pub static EDITING: GlobalSignal<Option<Draft>> = Signal::global(|| None);
pub static SEARCH: GlobalSignal<String> = Signal::global(String::new);
/// The search field (for the Ctrl/Cmd+F shortcut).
pub static SEARCH_EL: GlobalSignal<Option<std::rc::Rc<MountedData>>> = Signal::global(|| None);
/// Bumped when the search text is changed programmatically.
pub static SEARCH_RESET: GlobalSignal<u32> = Signal::global(|| 0);
pub static TOAST: GlobalSignal<Option<Toast>> = Signal::global(|| None);
pub static SYNC: GlobalSignal<SyncStatus> = Signal::global(SyncStatus::default);
/// Vaults in storage folders, by id.
pub static FOLDERS: GlobalSignal<std::collections::HashMap<String, FolderStatus>> =
    Signal::global(std::collections::HashMap::new);
pub static ACTIVITY: GlobalSignal<i64> = Signal::global(now);
pub static MODAL: GlobalSignal<Option<Modal>> = Signal::global(|| None);
pub static BUSY: GlobalSignal<Option<String>> = Signal::global(|| None);
pub static PANE: GlobalSignal<Pane> = Signal::global(|| Pane::List);
/// The menu of an item or a vault, opened with a long press or a right click
/// (`ContextMenu`).
pub static MENU: GlobalSignal<Option<Menu>> = Signal::global(|| None);
/// The items picked in the list to act on together; `None`: not picking.
pub static PICKED: GlobalSignal<Option<std::collections::HashSet<String>>> = Signal::global(|| None);
/// URL of the active browser tab (extension only).
pub static TAB_URL: GlobalSignal<Option<String>> = Signal::global(|| None);
/// Emergency access as the server said at the last sync (none: not
/// connected, or a server without it).
pub static EMERGENCY: GlobalSignal<Option<twosecret_core::api::EmergencyOverview>> = Signal::global(|| None);
/// Emergency contacts for whom the server reported other public keys than
/// this device knew at the last sync: no vault key went to them.
pub static KEY_WARNINGS: GlobalSignal<Vec<twosecret_core::profile::KeyChange>> = Signal::global(Vec::new);
/// Breach counts from the last Have I Been Pwned check (item id → count).
pub static BREACHES: GlobalSignal<Option<std::collections::HashMap<String, u64>>> = Signal::global(|| None);

/// A one-time password from an `otpauth://` link (`code_setup`), until the
/// vault is unlocked and its dialog opens.
pub static CODE_SETUP: GlobalSignal<Option<String>> = Signal::global(|| None);

/// Extension: the passkey request this window was opened for.
pub static PASSKEY: GlobalSignal<Option<extension::PasskeyRequest>> = Signal::global(|| None);

/// Load preferences and decide the first screen.
/// Profiles on this device: the apps keep up to two accounts side by side,
/// for example a personal one and one for work on another server, each with
/// its own storage, Secret Key and biometric unlock. Profile 0 uses the
/// storage keys from before there were profiles.
pub const MAX_PROFILES: usize = 2;
/// Not in the web vault, which belongs to its server, nor in the browser
/// extension.
pub const MULTI_PROFILE: bool = cfg!(not(target_arch = "wasm32"));
/// The profile shown.
pub static SLOT: GlobalSignal<usize> = Signal::global(|| 0);
/// The other profile while it stays unlocked in the background, so
/// switching back is instant. Locking locks it too.
pub static PARKED: GlobalSignal<Option<(usize, Session)>> = Signal::global(|| None);

/// The storage key of a profile's `base` record ("profile", "profile-2").
fn slot_key(base: &str, slot: usize) -> String {
    if slot == 0 {
        base.to_string()
    } else {
        format!("{base}-{}", slot + 1)
    }
}

pub fn active_key(base: &str) -> String {
    slot_key(base, *SLOT.peek())
}

pub fn load_profile_in(slot: usize) -> Option<Profile> {
    let json = platform::storage().read(&slot_key(PROFILE_KEY, slot)).ok().flatten()?;
    Profile::from_json(&json).ok()
}

/// Whether a profile is set up in `slot` (without reading the whole vault).
pub fn profile_exists(slot: usize) -> bool {
    platform::storage().read(&slot_key(DEVICE_KEY, slot)).ok().flatten().is_some()
}

/// The other profile on this device, if there is one.
pub fn other_profile() -> Option<usize> {
    let active = *SLOT.peek();
    (0..MAX_PROFILES).find(|slot| *slot != active && MULTI_PROFILE && profile_exists(*slot))
}

/// A profile as the profile menu and the lock screen show it.
#[derive(Clone, PartialEq, Debug)]
pub struct ProfileEntry {
    pub slot: usize,
    pub name: String,
    pub email: String,
    /// Only known while the profile is unlocked (it is encrypted).
    pub photo: Option<String>,
    pub active: bool,
}

pub fn profiles() -> Vec<ProfileEntry> {
    let active = *SLOT.peek();
    (0..MAX_PROFILES)
        .filter(|slot| (*slot == active || MULTI_PROFILE) && profile_exists(*slot))
        .filter_map(|slot| {
            let (name, email, photo) = if slot == active && SESSION.peek().is_some() {
                let session = SESSION.peek();
                let s = session.as_ref()?;
                (s.account().name.clone(), s.account().email.clone(), s.avatar())
            } else if let Some((_, s)) = PARKED.peek().as_ref().filter(|(p, _)| *p == slot) {
                (s.account().name.clone(), s.account().email.clone(), s.avatar())
            } else {
                let p = load_profile_in(slot)?;
                (p.account.name, p.account.email, None)
            };
            Some(ProfileEntry { slot, name, email, photo, active: slot == active })
        })
        .collect()
}

/// Show another profile: the open one stays unlocked in the background; the
/// other one opens unlocked if it was, else on its lock screen (or, for an
/// empty slot, on the welcome screen to add a profile).
pub fn switch_profile(slot: usize) {
    let current = *SLOT.peek();
    if !MULTI_PROFILE || slot >= MAX_PROFILES || slot == current {
        return;
    }
    let open = SESSION.write().take();
    let parked = PARKED.write().take();
    if let Some(session) = open {
        *PARKED.write() = Some((current, session));
    }
    reset_view();
    *SLOT.write() = slot;
    PREFS.write().active_profile = slot;
    save_prefs();
    match parked {
        Some((s, session)) if s == slot => {
            *SESSION.write() = Some(session);
            *PHASE.write() = Phase::Unlocked;
            touch();
            request_sync();
        }
        _ => {
            crate::components::onboarding::offer_biometric_again();
            *PHASE.write() = if profile_exists(slot) { Phase::Locked } else { Phase::Welcome };
        }
    }
}

/// Start adding a second profile (create an account or sign in).
pub fn add_profile() {
    if let Some(free) = (0..MAX_PROFILES).find(|slot| !profile_exists(*slot)) {
        switch_profile(free);
    }
}

/// Forget what the screen showed of a profile.
fn reset_view() {
    *EDITING.write() = None;
    *SELECTED.write() = None;
    *MENU.write() = None;
    *PICKED.write() = None;
    clear_search();
    *MODAL.write() = None;
    *NAV.write() = start_nav();
    *BREACHES.write() = None;
    *EMERGENCY.write() = None;
    KEY_WARNINGS.write().clear();
    *SYNC.write() = SyncStatus::default();
    *PANE.write() = Pane::List;
}

/// The stored preferences (the defaults when there are none).
pub fn stored_prefs() -> Prefs {
    platform::storage().read(PREFS_KEY).ok().flatten().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

pub fn init() {
    let prefs = stored_prefs();
    *LANG.write() = prefs.lang.unwrap_or_else(|| Lang::from_code(&platform::system_language()));
    if MULTI_PROFILE {
        let wanted = prefs.active_profile.min(MAX_PROFILES - 1);
        *SLOT.write() = if profile_exists(wanted) {
            wanted
        } else {
            (0..MAX_PROFILES).find(|slot| profile_exists(*slot)).unwrap_or(0)
        };
    }
    *PREFS.write() = prefs;
    *NAV.write() = start_nav();
    let has_account = load_profile().is_some() && device_secrets().is_some();
    if !has_account {
        *PHASE.write() = Phase::Welcome;
        if extension::ENABLED {
            // No 2Secret account yet: leave passkeys to the browser.
            spawn(async move {
                if let Some(request) = extension::pending_passkey().await {
                    extension::answer_passkey(&request.rid, extension::PasskeyAnswer::Fallback).await;
                }
            });
        }
        return;
    }
    if !extension::ENABLED {
        *PHASE.write() = Phase::Locked;
        return;
    }
    // Extension popups are short-lived: reuse an unlock from the last minutes.
    spawn(async move {
        *PASSKEY.write() = extension::pending_passkey().await;
        let profile = load_profile();
        let cached = match &profile {
            Some(p) => extension::cached_unlock(&p.account.id).await,
            None => None,
        };
        match (profile, cached) {
            (Some(p), Some(key)) => match Session::open_with_account_key(p, key) {
                Ok(session) => {
                    *SESSION.write() = Some(session);
                    *PHASE.write() = Phase::Unlocked;
                    touch();
                    request_sync();
                }
                Err(_) => *PHASE.write() = Phase::Locked,
            },
            _ => *PHASE.write() = Phase::Locked,
        }
    });
}

/// Extension: keep the vault unlocked across popup openings until auto-lock.
pub fn remember_unlock() {
    if !extension::ENABLED {
        return;
    }
    let Some((id, key)) = SESSION.peek().as_ref().map(|s| (s.account().id.clone(), s.account_key().clone())) else {
        return;
    };
    let minutes = PREFS.peek().auto_lock_minutes as i64;
    let ttl = if minutes == 0 { 12 * 3600 } else { minutes * 60 };
    dioxus::core::spawn_forever(async move { extension::remember_unlock(&id, &key, ttl).await });
}

thread_local! {
    static LAST_REMEMBER: std::cell::Cell<i64> = const { std::cell::Cell::new(0) };
}

/// The Terms of Use: using 2Secret means accepting them. Raise the version
/// when they change in a way users should hear about; Home then says so once.
pub const TERMS_VERSION: u32 = 1;

/// The Terms of Use and the privacy policy on 2secret.app, in the language
/// of the app (the terms themselves are in English).
pub fn legal_url(page: &str) -> String {
    match *crate::i18n::LANG.read() {
        crate::i18n::Lang::Nl => format!("https://2secret.app/nl/{page}"),
        crate::i18n::Lang::En => format!("https://2secret.app/{page}"),
    }
}

/// This device has shown the current Terms of Use.
pub fn terms_shown() {
    if PREFS.peek().terms_seen < TERMS_VERSION {
        PREFS.write().terms_seen = TERMS_VERSION;
        save_prefs();
    }
}

pub fn save_prefs() {
    let json = serde_json::to_string(&*PREFS.read()).unwrap_or_default();
    let _ = platform::storage().write(PREFS_KEY, &json);
}

pub fn set_lang(lang: Lang) {
    *LANG.write() = lang;
    PREFS.write().lang = Some(lang);
    save_prefs();
}

/// The profile shown, as stored (locked).
pub fn load_profile() -> Option<Profile> {
    load_profile_in(*SLOT.peek())
}

/// Store the profile shown.
pub fn save_profile(profile: &Profile) -> Result<(), String> {
    platform::storage().write(&active_key(PROFILE_KEY), &profile.to_json()).map_err(|e| e.to_string())
}

pub fn device_secrets() -> Option<DeviceSecrets> {
    let json = platform::storage().read(&active_key(DEVICE_KEY)).ok().flatten()?;
    DeviceSecrets::from_json(&json).ok()
}

pub fn secret_key() -> Option<SecretKey> {
    device_secrets().and_then(|d| d.secret_key().ok())
}

/// Store a brand new account on this device and open it.
pub fn adopt_session(session: Session, sk: &SecretKey) -> Result<(), String> {
    let acc = session.account();
    // The same e-mail address on two servers is fine; the same account twice is not.
    if other_profile().and_then(load_profile_in).is_some_and(|p| p.account.id == acc.id) {
        return Err(t("profiles.already_here").to_string());
    }
    platform::storage()
        .write(&active_key(DEVICE_KEY), &DeviceSecrets::new(&acc.id, &acc.email, sk).to_json())
        .map_err(|e| e.to_string())?;
    save_profile(session.profile())?;
    *SESSION.write() = Some(session);
    *NAV.write() = start_nav();
    *SELECTED.write() = None;
    touch();
    remember_unlock();
    Ok(())
}

/// Write the (encrypted) profile to storage.
pub fn persist() {
    let json = SESSION.read().as_ref().map(|s| s.profile().to_json());
    if let Some(json) = json {
        if let Err(e) = platform::storage().write(&active_key(PROFILE_KEY), &json) {
            toast_err(&format!("{}: {e}", t("err.save")));
        }
    }
    refresh_autofill();
}

/// iOS and macOS: give the AutoFill extension the current logins and
/// passkeys. Android: give the AutoFill service the current logins, while
/// 2Secret is the phone's AutoFill service (else the store goes). Only while
/// biometric unlock is on: the extension and the service open them with
/// Face ID, Touch ID or a fingerprint or face, and stop after the same 14
/// days without the master password.
pub fn refresh_autofill() {
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    {
        let Some(config) = biometric_unlock() else { return };
        let cache = SESSION.peek().as_ref().map(|s| s.autofill_cache(config.password_entered_at));
        if let Some(cache) = cache {
            crate::apple_autofill::write_theme(PREFS.peek().theme.id());
            crate::apple_autofill::write(&cache);
        }
    }
    #[cfg(target_os = "android")]
    {
        let Some(config) = biometric_unlock() else { return };
        if !crate::android_autofill::active() {
            crate::android_autofill::clear();
            return;
        }
        let store = SESSION.peek().as_ref().map(|s| s.android_autofill(config.password_entered_at));
        if let Some(store) = store {
            crate::android_autofill::write(&store);
        }
    }
}

/// Whether this app fetches website icons: not in the browser, where websites
/// do not let other pages read their icons.
pub const FETCHES_ICONS: bool = cfg!(not(target_arch = "wasm32"));

/// Fetch website icons for these items, if they have a public website
/// without an icon for it (and the setting is on). Each website is asked
/// once, however many logins it has, a few websites at a time, and goes on
/// when the screen that asked is left (Settings shows how far it is). Each
/// icon is saved, encrypted, with its item; other devices get it through
/// sync.
pub fn fetch_icons(ids: Vec<String>) {
    #[cfg(not(target_arch = "wasm32"))]
    icons::fetch(ids);
    #[cfg(target_arch = "wasm32")]
    let _ = ids;
}

/// How far fetching website icons is: websites done and websites in all.
pub static ICON_PROGRESS: GlobalSignal<Option<(usize, usize)>> = Signal::global(|| None);

#[cfg(not(target_arch = "wasm32"))]
mod icons {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    use dioxus::prelude::*;
    use twosecret_core::favicon::WebsiteIcon;

    use super::{persist, request_sync, toast, ICON_PROGRESS, PREFS, SESSION};
    use crate::i18n::t;

    /// Websites asked at the same time.
    const WORKERS: usize = 6;

    /// A website to ask, for the items of one account.
    struct Site {
        account: String,
        host: String,
        ids: Vec<String>,
    }

    #[derive(Default)]
    struct Queue {
        sites: VecDeque<Site>,
        workers: usize,
        done: usize,
        total: usize,
        /// Icons waiting to be saved with their items.
        fetched: Vec<(String, WebsiteIcon)>,
        /// Items given an icon since the last save to storage, and in all.
        unsaved: usize,
        found: usize,
    }

    thread_local! {
        static QUEUE: RefCell<Queue> = RefCell::new(Queue::default());
    }

    pub fn fetch(ids: Vec<String>) {
        if !PREFS.peek().website_icons {
            return;
        }
        let (account, wanted): (String, Vec<(String, String)>) = {
            let session = SESSION.peek();
            let Some(session) = session.as_ref() else { return };
            let wanted = ids
                .into_iter()
                .filter_map(|id| {
                    let item = session.item(&id)?;
                    let writable =
                        session.item_vault(&id).and_then(|v| session.vault(v)).is_some_and(|v| v.role.can_write());
                    if !writable || item.is_trashed() || !twosecret_core::favicon::wants_icon(item) {
                        return None;
                    }
                    Some((twosecret_core::favicon::icon_host(item)?, id))
                })
                .collect();
            (session.account().id.clone(), wanted)
        };
        if wanted.is_empty() {
            return;
        }
        let start = QUEUE.with_borrow_mut(|q| {
            // What another profile still had to fetch goes.
            q.sites.retain(|site| site.account == account);
            for (host, id) in wanted {
                match q.sites.iter_mut().find(|site| site.host == host) {
                    Some(site) if !site.ids.contains(&id) => site.ids.push(id),
                    Some(_) => {}
                    None => {
                        q.total += 1;
                        q.sites.push_back(Site { account: account.clone(), host, ids: vec![id] });
                    }
                }
            }
            let start = WORKERS.saturating_sub(q.workers).min(q.sites.len());
            q.workers += start;
            start
        });
        show_progress();
        for _ in 0..start {
            // `spawn_forever`: fetching goes on when the screen is left.
            dioxus::core::spawn_forever(work());
        }
    }

    async fn work() {
        while let Some(site) = QUEUE.with_borrow_mut(|q| q.sites.pop_front()) {
            // Locked, or the other profile: its websites are left for later.
            let current = SESSION.peek().as_ref().map(|s| s.account().id.clone());
            let icon = if current.as_deref() == Some(site.account.as_str()) {
                twosecret_client::favicon::fetch(&site.host).await
            } else {
                None
            };
            QUEUE.with_borrow_mut(|q| {
                q.done += 1;
                if let Some(icon) = icon {
                    q.fetched.extend(site.ids.into_iter().map(|id| (id, icon.clone())));
                }
            });
            save(false);
            show_progress();
        }
        let last = QUEUE.with_borrow_mut(|q| {
            q.workers -= 1;
            q.workers == 0
        });
        if last {
            save(true);
            let (found, total) = QUEUE.with_borrow_mut(|q| {
                let summary = (q.found, q.total);
                *q = Queue::default();
                summary
            });
            *ICON_PROGRESS.write() = None;
            if total > 1 {
                toast(&t("settings.website_icons_done").replace("{n}", &found.to_string()));
            }
        }
    }

    /// Saves the fetched icons with their items, ten websites at a time (each
    /// save draws the list again) and to storage now and then.
    fn save(finished: bool) {
        let batch = QUEUE.with_borrow_mut(|q| {
            if finished || q.fetched.len() >= 10 {
                std::mem::take(&mut q.fetched)
            } else {
                Vec::new()
            }
        });
        let saved = if batch.is_empty() {
            0
        } else {
            SESSION
                .write()
                .as_mut()
                .map(|s| batch.into_iter().filter(|(id, icon)| s.set_icon(id, icon.clone()).is_ok()).count())
                .unwrap_or(0)
        };
        let store = QUEUE.with_borrow_mut(|q| {
            q.found += saved;
            q.unsaved += saved;
            let store = q.unsaved > 0 && (finished || q.unsaved >= 50);
            if store {
                q.unsaved = 0;
            }
            store
        });
        if store {
            persist();
            request_sync();
        }
    }

    fn show_progress() {
        let progress = QUEUE.with_borrow(|q| (q.done, q.total));
        if progress.1 > 0 && *ICON_PROGRESS.peek() != Some(progress) {
            *ICON_PROGRESS.write() = Some(progress);
        }
    }
}

/// Show an item from outside the list (the dashboard, a dialog).
pub fn open_item(id: &str) {
    clear_search();
    *NAV.write() = Nav::All;
    *EDITING.write() = None;
    *SELECTED.write() = Some(id.to_string());
    *PANE.write() = Pane::Detail;
}

pub fn clear_search() {
    if !SEARCH.peek().is_empty() {
        *SEARCH.write() = String::new();
        *SEARCH_RESET.write() += 1;
    }
}

pub fn touch() {
    let ts = now();
    if *ACTIVITY.peek() != ts {
        *ACTIVITY.write() = ts;
    }
    if extension::ENABLED && SESSION.peek().is_some() && ts - LAST_REMEMBER.with(|c| c.get()) > 30 {
        LAST_REMEMBER.with(|c| c.set(ts));
        remember_unlock();
    }
}

pub fn toast(text: &str) {
    show_toast(text, false);
}

pub fn toast_err(text: &str) {
    show_toast(text, true);
}

fn show_toast(text: &str, error: bool) {
    let id = TOAST.peek().as_ref().map(|t| t.id + 1).unwrap_or(1);
    *TOAST.write() = Some(Toast { id, text: text.to_string(), error });
    // `spawn_forever`: the timer must survive the component that showed it.
    dioxus::core::spawn_forever(async move {
        platform::sleep_ms(if error { 6000 } else { 2600 }).await;
        if TOAST.peek().as_ref().map(|t| t.id) == Some(id) {
            *TOAST.write() = None;
        }
    });
}

pub fn busy(text: &str) {
    *BUSY.write() = Some(text.to_string());
}

pub fn unbusy() {
    *BUSY.write() = None;
}

/// Human readable, translated error message.
pub fn core_error(e: &twosecret_core::Error) -> String {
    use twosecret_core::Error as E;
    match e {
        E::WrongPassword => t("err.wrong_password").into(),
        E::InvalidSecretKey(_) => t("err.secret_key").into(),
        E::PermissionDenied(_) => t("err.permission").into(),
        E::FolderNotFound(path) => format!("{} ({path})", t("err.folder_not_found")),
        E::FolderOtherAccount => t("err.folder_other_account").into(),
        E::VaultShared => t("err.vault_shared").into(),
        E::NeedsUpdate(who) => {
            let who = if who.is_empty() { t("err.other_account") } else { who.as_str() };
            t("err.needs_update").replace("{who}", who)
        }
        other => other.to_string(),
    }
}

/// Show an error from the server or the session: someone's changed keys get
/// their own dialog (the person can compare and trust the new keys), every
/// other error goes to `show`.
pub fn report_error(e: &twosecret_client::Error, show: impl FnOnce(String)) {
    match e {
        twosecret_client::Error::Core(twosecret_core::Error::KeyChanged(change)) => {
            *MODAL.write() = Some(Modal::KeysChanged(change.clone()));
        }
        other => show(client_error(other)),
    }
}

/// Take the keys the server reports now for an account whose keys changed,
/// after the person compared the new fingerprint: the next action with the
/// account remembers them, and a sync sends emergency keys again.
pub fn trust_new_keys(account_id: &str) {
    if let Some(s) = SESSION.write().as_mut() {
        s.forget_known_keys(account_id);
    }
    KEY_WARNINGS.write().retain(|c| c.account_id != account_id);
    persist();
    request_sync();
}

pub fn client_error(e: &twosecret_client::Error) -> String {
    use twosecret_client::Error as E;
    match e {
        E::Core(c) => core_error(c),
        E::Unauthorized => t("err.session_expired").into(),
        E::Network(detail) => format!("{} ({detail})", t("err.network")),
        E::Api { code, .. } if code == "webdav_auth" => t("err.webdav_auth").into(),
        E::Api { code, .. } if code == "webdav_not_found" => t("err.webdav_not_found").into(),
        E::Api { code, message, .. } if code.starts_with("webdav") => message.clone(),
        E::Api { status: 401, .. } => t("err.wrong_credentials").into(),
        E::Api { status: 429, .. } => t("err.rate_limited").into(),
        E::Api { code, .. } if code == "storage_quota" => t("err.storage_quota").into(),
        E::Api { message, .. } => message.clone(),
        E::NotLinked => t("err.not_linked").into(),
        E::Protocol(m) => m.clone(),
        E::InsecureServer => t("err.insecure_server").into(),
    }
}

/// Run a change against the unlocked session, then save and schedule a sync.
pub fn mutate<T>(f: impl FnOnce(&mut Session) -> twosecret_core::Result<T>) -> Option<T> {
    let result = {
        let mut guard = SESSION.write();
        let session = guard.as_mut()?;
        f(session)
    };
    match result {
        Ok(v) => {
            persist();
            request_sync();
            Some(v)
        }
        Err(e) => {
            toast_err(&core_error(&e));
            None
        }
    }
}

/// Lock: forget all decrypted data.
pub fn lock() {
    if extension::ENABLED {
        LAST_REMEMBER.with(|c| c.set(0));
        dioxus::core::spawn_forever(extension::forget_unlock());
    }
    hold_for_biometric(*SLOT.peek(), SESSION.peek().as_ref());
    if let Some((slot, session)) = PARKED.peek().as_ref() {
        hold_for_biometric(*slot, Some(session));
    }
    *SESSION.write() = None;
    // Locking locks every profile.
    *PARKED.write() = None;
    reset_view();
    *PHASE.write() = if load_profile().is_some() { Phase::Locked } else { Phase::Welcome };
}

const BIOMETRIC_KEY: &str = "biometric";
/// The encrypted record of AI agents, their permissions and the log
/// (`agent_access`).
pub const AGENTS_KEY: &str = "agents";

fn stored_biometric_unlock() -> Option<BiometricUnlock> {
    stored_biometric_unlock_in(*SLOT.peek())
}

fn stored_biometric_unlock_in(slot: usize) -> Option<BiometricUnlock> {
    let json = platform::storage().read(&slot_key(BIOMETRIC_KEY, slot)).ok().flatten()?;
    BiometricUnlock::from_json(&json).ok()
}

/// Windows Hello with the master password after a restart: no account key
/// is stored, so keep it in memory while the profile in `slot` is locked
/// (`biometric::hold`).
fn hold_for_biometric(slot: usize, session: Option<&Session>) {
    let Some(session) = session else { return };
    let config = stored_biometric_unlock_in(slot)
        .filter(|c| c.account_id == session.account().id && c.needs_password_after_restart());
    if let Some(config) = config {
        biometric::hold(&config.account_id, session.account_key());
    }
}

/// Biometric unlock settings of the account on this device, if turned on.
pub fn biometric_unlock() -> Option<BiometricUnlock> {
    let config = stored_biometric_unlock()?;
    (config.account_id == load_profile()?.account.id).then_some(config)
}

pub fn save_biometric_unlock(config: &BiometricUnlock) {
    let _ = platform::storage().write(&active_key(BIOMETRIC_KEY), &config.to_json());
}

/// Turn biometric unlock off and let the operating system forget the key.
pub fn disable_biometric_unlock() {
    if let Some(config) = stored_biometric_unlock() {
        biometric::delete_device_key(&config.account_id);
        biometric::forget_held(&config.account_id);
    }
    let _ = platform::storage().delete(&active_key(BIOMETRIC_KEY));
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    crate::apple_autofill::clear();
    #[cfg(target_os = "android")]
    crate::android_autofill::clear();
}

/// The master password was just entered: biometric unlock keeps working for
/// another [`BiometricUnlock::MAX_DAYS`] days.
pub fn password_entered() {
    if let Some(mut config) = biometric_unlock() {
        config.password_entered();
        save_biometric_unlock(&config);
        refresh_autofill();
    }
}

/// "{kind}" in a translated text replaced by the biometric method's name,
/// with a capital when it starts the text (Android's "fingerprint or face").
pub fn with_kind(text: &str, kind: biometric::Kind) -> String {
    fill_kind(text, kind.label())
}

fn fill_kind(text: &str, label: &str) -> String {
    match text.strip_prefix("{kind}") {
        Some(rest) => {
            let mut chars = label.chars();
            let first: String = chars.next().map(|c| c.to_uppercase().chain(chars).collect()).unwrap_or_default();
            format!("{first}{}", rest.replace("{kind}", label))
        }
        None => text.replace("{kind}", label),
    }
}

/// Remove the profile shown from this device; the other one, if any, stays.
pub fn forget_device() {
    disable_biometric_unlock();
    crate::windows_passkeys::forget();
    let _ = platform::storage().delete(&active_key(PROFILE_KEY));
    let _ = platform::storage().delete(&active_key(DEVICE_KEY));
    let _ = platform::storage().delete(&active_key(AGENTS_KEY));
    *SESSION.write() = None;
    reset_view();
    match other_profile() {
        Some(other) => {
            // Keep the other profile as it was (unlocked or not).
            let parked = PARKED.write().take();
            *SLOT.write() = other;
            PREFS.write().active_profile = other;
            save_prefs();
            match parked {
                Some((slot, session)) if slot == other => {
                    *SESSION.write() = Some(session);
                    *PHASE.write() = Phase::Unlocked;
                }
                _ => *PHASE.write() = Phase::Locked,
            }
        }
        None => {
            lock();
            *PHASE.write() = Phase::Welcome;
        }
    }
}

/// Days between "Later" and the next backup reminder.
const BACKUP_SNOOZE_DAYS: i64 = 7;

/// Whether to remind about making a backup now.
pub fn backup_due(prefs: &Prefs, has_items: bool) -> bool {
    let ts = now();
    has_items
        && prefs.backup_reminder_days > 0
        && ts - prefs.last_backup_at >= prefs.backup_reminder_days as i64 * 86_400
        && ts - prefs.backup_snoozed_at >= BACKUP_SNOOZE_DAYS * 86_400
}

/// Save a backup of all vaults: encrypted with `password`, or, for `json`
/// and `csv`, readable. Returns where it went.
pub async fn save_backup(format: &str, password: String) -> Result<String, String> {
    let Some(data) = SESSION.peek().as_ref().map(|s| s.export(None, false)) else {
        return Err(t("err.no_account").into());
    };
    busy(t("busy.exporting"));
    let date = twosecret_core::util::format_date(now());
    let (name, mime, content) = match format {
        "json" => (format!("2Secret-export-{date}.json"), "application/json", Ok(data.to_json())),
        "csv" => (format!("2Secret-export-{date}.csv"), "text/csv", data.to_csv().map_err(|e| e.to_string())),
        _ => {
            let r = platform::run_heavy(move || data.to_encrypted(&password).map_err(|e| e.to_string())).await;
            (format!("2Secret-backup-{date}.json"), "application/json", r)
        }
    };
    let result = match content {
        Ok(c) => platform::save_file(&name, mime, c.as_bytes()).await,
        Err(e) => Err(e),
    };
    unbusy();
    if result.is_ok() {
        PREFS.write().last_backup_at = now();
        save_prefs();
    }
    result
}

/// Copy a value and clear the clipboard later.
pub fn copy(value: String, what: &str) {
    let what = what.to_string();
    let clear_after = PREFS.peek().clipboard_clear_secs;
    dioxus::core::spawn_forever(async move {
        if platform::copy_text(&value).await {
            toast(&format!("{} {}", what, t("toast.copied")));
            if clear_after > 0 {
                platform::sleep_ms(clear_after as u64 * 1000).await;
                platform::clear_clipboard_if(&value).await;
            }
        } else {
            toast_err(t("err.clipboard"));
        }
        let mut v = value;
        zeroize::Zeroize::zeroize(&mut v);
    });
}

pub fn request_sync() {
    if SESSION.peek().as_ref().is_some_and(|s| s.server().is_some()) {
        SYNC.write().requested = true;
    }
}

/// The open session for a sync, bound to its account: after a switch to
/// the other profile (or locking) the sync stops instead of touching it.
struct GlobalSession {
    account_id: String,
}

impl SessionAccess for GlobalSession {
    fn with_session<R>(&mut self, f: impl FnOnce(&mut Session) -> R) -> twosecret_client::Result<R> {
        let mut guard = SESSION.write();
        match guard.as_mut() {
            Some(s) if s.account().id == self.account_id => Ok(f(s)),
            _ => Err(twosecret_client::Error::Protocol("locked".into())),
        }
    }
}

/// Synchronise with the server (if any) and the storage folders of vaults
/// kept in one.
pub async fn run_sync(show_result: bool) {
    run_server_sync(show_result).await;
    #[cfg(not(target_arch = "wasm32"))]
    run_folder_sync(show_result).await;
}

/// Synchronise the vaults kept in folders (storage apps' folders on the
/// desktop, WebDAV servers everywhere but the web). Each folder on its own:
/// one that is missing does not stop the others.
#[cfg(not(target_arch = "wasm32"))]
pub async fn run_folder_sync(show_result: bool) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static RUNNING: AtomicBool = AtomicBool::new(false);
    let wanted = SESSION.peek().as_ref().map(|s| {
        let any =
            s.profile().vaults.iter().any(|v| v.location.is_folder()) || s.vaults().iter().any(|v| v.is_placeholder());
        (s.account().id.clone(), any)
    });
    let Some((account_id, true)) = wanted else { return };
    if BUSY.peek().is_some() || RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    let result =
        twosecret_client::folder::sync_folders_with(&mut GlobalSession { account_id: account_id.clone() }).await;
    RUNNING.store(false, Ordering::SeqCst);
    if SESSION.peek().as_ref().is_none_or(|s| s.account().id != account_id) {
        return;
    }
    match result {
        Ok(outcomes) => {
            let before = FOLDERS.peek().clone();
            let mut folders = std::collections::HashMap::new();
            let mut first_error = None;
            for o in &outcomes {
                let mut status = FolderStatus { waiting: o.waiting, ..Default::default() };
                match &o.result {
                    Ok(_) => status.synced_at = Some(now()),
                    Err(e) => {
                        status.synced_at = before.get(&o.vault_id).and_then(|b| b.synced_at);
                        status.not_found = o.not_found();
                        status.error = Some(client_error(e));
                        first_error.get_or_insert_with(|| client_error(e));
                    }
                }
                folders.insert(o.vault_id.clone(), status);
            }
            if before != folders {
                *FOLDERS.write() = folders;
            }
            persist();
            let gone = SELECTED
                .peek()
                .as_ref()
                .is_some_and(|id| SESSION.peek().as_ref().is_some_and(|s| s.item(id).is_none()));
            if gone && EDITING.peek().is_none() {
                *SELECTED.write() = None;
            }
            if let (true, Some(e)) = (show_result, first_error) {
                toast_err(&e);
            }
        }
        Err(twosecret_client::Error::Protocol(m)) if m == "locked" => {}
        Err(e) => {
            if show_result {
                toast_err(&client_error(&e));
            }
        }
    }
}

/// Synchronise with the server (no-op for local accounts).
async fn run_server_sync(show_result: bool) {
    let linked = SESSION.peek().as_ref().map(|s| s.server().is_some() && s.server_token().is_some());
    match linked {
        Some(true) => {}
        Some(false) => {
            if show_result && SESSION.peek().as_ref().is_some_and(|s| s.server().is_some()) {
                SYNC.write().needs_reauth = true;
                *MODAL.write() = Some(Modal::Reauth);
            }
            return;
        }
        None => return,
    }
    if SYNC.peek().running || BUSY.peek().is_some() {
        return;
    }
    {
        let mut s = SYNC.write();
        s.running = true;
        s.requested = false;
    }
    let Some(account_id) = SESSION.peek().as_ref().map(|s| s.account().id.clone()) else {
        SYNC.write().running = false;
        return;
    };
    let result = twosecret_client::sync_with(&mut GlobalSession { account_id: account_id.clone() }).await;
    // Switched to the other profile meanwhile: its status is not ours.
    if SESSION.peek().as_ref().is_none_or(|s| s.account().id != account_id) {
        SYNC.write().running = false;
        return;
    }
    let mut status = SYNC.write();
    status.running = false;
    match result {
        Ok(report) => {
            status.error =
                (report.over_quota > 0).then(|| t("sync.over_quota").replace("{n}", &report.over_quota.to_string()));
            status.needs_reauth = false;
            drop(status);
            if report.emergency.is_some() && *EMERGENCY.peek() != report.emergency {
                *EMERGENCY.write() = report.emergency.clone();
            }
            if *KEY_WARNINGS.peek() != report.untrusted_contacts {
                *KEY_WARNINGS.write() = report.untrusted_contacts.clone();
            }
            persist();
            // The selected item may have been deleted remotely.
            let gone = SELECTED
                .peek()
                .as_ref()
                .is_some_and(|id| SESSION.peek().as_ref().is_some_and(|s| s.item(id).is_none()));
            if gone && EDITING.peek().is_none() {
                *SELECTED.write() = None;
            }
            if show_result && report.over_quota > 0 {
                toast_err(&t("sync.over_quota").replace("{n}", &report.over_quota.to_string()));
            } else if show_result {
                toast(&format!("{} ↑{} ↓{}", t("toast.synced"), report.uploaded, report.downloaded + report.deleted));
            }
            // Vault keys that changed hands are worth a word, always.
            let names = |ids: &[String]| {
                let session = SESSION.peek();
                let Some(s) = session.as_ref() else { return String::new() };
                ids.iter().filter_map(|id| s.vault(id).map(|v| v.name)).collect::<Vec<_>>().join(", ")
            };
            if !report.keys_refused_in.is_empty() {
                toast_err(&t("sync.key_refused").replace("{vaults}", &names(&report.keys_refused_in)));
            } else if !report.keys_replaced.is_empty() {
                toast(&t("sync.key_replaced").replace("{vaults}", &names(&report.keys_replaced)));
            } else if report.invitations_new > 0 {
                toast(t("sync.invited"));
            }
        }
        Err(twosecret_client::Error::Protocol(m)) if m == "locked" => {}
        Err(e) => {
            let unauthorized = matches!(e, twosecret_client::Error::Unauthorized);
            status.error = Some(client_error(&e));
            status.needs_reauth = unauthorized;
            drop(status);
            if show_result {
                toast_err(&client_error(&e));
            }
        }
    }
}

/// Work on an independent copy of the session for multi-step server
/// operations, then install the result. The UI is blocked meanwhile.
pub fn session_copy() -> Option<Session> {
    SESSION.peek().as_ref().and_then(|s| s.try_clone().ok())
}

/// Online unlock for linked accounts (handles master password changes made
/// on another device and expired sessions). Runs Argon2id off the UI thread.
pub async fn unlock_online(profile: Profile, password: String) -> Result<Session, String> {
    let sk = secret_key().ok_or_else(|| t("err.no_account").to_string())?;
    let url = profile.server.as_ref().map(|s| s.url.clone()).ok_or_else(|| t("err.not_linked").to_string())?;
    let email = profile.account.email.clone();
    let pre = twosecret_client::prelogin(&url, &email).await.map_err(|e| client_error(&e))?;
    let salt = twosecret_core::util::unb64(&pre.salt).map_err(|e| core_error(&e))?;
    let keys =
        platform::run_heavy(move || twosecret_core::crypto::derive_keys(&password, &sk, &email, &salt, &pre.kdf))
            .await
            .map_err(|e| core_error(&e))?;
    twosecret_client::unlock_online_with_keys(profile, &keys, &platform::device_name()).await.map_err(|e| match e {
        twosecret_client::Error::Api { status: 401, .. } | twosecret_client::Error::Core(_) => {
            t("err.wrong_password").to_string()
        }
        other => client_error(&other),
    })
}

/// Extension: fill the active tab with an item's username, password and
/// current one-time code, then close the popup.
pub fn fill_item(id: &str) {
    let Some((user, pw, code, rules)) = SESSION.peek().as_ref().and_then(|s| s.item(id)).map(|i| {
        let code = i
            .totp_secret()
            .and_then(|t| twosecret_core::totp::Totp::parse(t).ok())
            .map(|t| t.now().0)
            .unwrap_or_default();
        let rules = twosecret_core::util::fill_rules(&i.urls);
        (i.username().unwrap_or("").to_string(), i.password().unwrap_or("").to_string(), code, rules)
    }) else {
        return;
    };
    if rules.is_empty() {
        toast_err(t("ext.wrong_site"));
        return;
    }
    dioxus::core::spawn_forever(async move {
        match extension::fill(&user, &pw, &code, &rules).await {
            extension::FillResult::Filled => {
                if !code.is_empty() && !pw.is_empty() {
                    // The code is usually asked on the next page: keep it ready.
                    platform::copy_text(&code).await;
                }
                extension::close();
            }
            extension::FillResult::WrongSite => toast_err(t("ext.wrong_site")),
            extension::FillResult::NothingToFill => toast_err(t("ext.nothing_to_fill")),
        }
    });
}

pub fn install_session(session: Session) {
    // Only over the same account (the other profile may be shown by now).
    if SESSION.peek().as_ref().is_some_and(|s| s.account().id != session.account().id) {
        return;
    }
    *SESSION.write() = Some(session);
    persist();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_screen_preference() {
        // Preferences from before the dashboard open it.
        let old: Prefs = serde_json::from_str(r#"{"theme":"dark","auto_lock_minutes":5}"#).unwrap();
        assert_eq!(old.start_screen, StartScreen::Dashboard);
        assert_eq!(old.start_screen.nav(), Nav::Home);
        assert!(old.tray);
        assert!(old.quick_access);
        for start in StartScreen::ALL {
            let json = serde_json::to_string(&Prefs { start_screen: start, ..Prefs::default() }).unwrap();
            assert!(json.contains(&format!("\"start_screen\":\"{}\"", start.id())));
            assert_eq!(serde_json::from_str::<Prefs>(&json).unwrap().start_screen, start);
        }
    }

    #[test]
    fn biometric_names_in_texts() {
        assert_eq!(fill_kind("Unlock with {kind}", "Face ID"), "Unlock with Face ID");
        assert_eq!(fill_kind("{kind} is off", "Touch ID"), "Touch ID is off");
        // Android's name is a description: a capital only where it starts a sentence.
        let label = "fingerprint or face";
        assert_eq!(
            fill_kind("{kind} is locked; then {kind} works", label),
            "Fingerprint or face is locked; then fingerprint or face works"
        );
        assert_eq!(fill_kind("Use {kind} instead", label), "Use fingerprint or face instead");
        assert_eq!(fill_kind("{kind} staat aan", "vingerafdruk of gezicht"), "Vingerafdruk of gezicht staat aan");
    }

    #[test]
    fn profile_storage_keys() {
        // The first profile keeps the keys from before there were profiles.
        assert_eq!(slot_key(PROFILE_KEY, 0), PROFILE_KEY);
        assert_eq!(slot_key(DEVICE_KEY, 1), format!("{DEVICE_KEY}-2"));
        assert_eq!(slot_key(BIOMETRIC_KEY, 1), "biometric-2");
        // Valid file names for the native storage.
        let dir = std::env::temp_dir().join(format!("2secret-slots-{}", std::process::id()));
        let storage = twosecret_core::storage::FileStorage::new(&dir).unwrap();
        use twosecret_core::storage::Storage;
        storage.write(&slot_key(PROFILE_KEY, 1), "{}").unwrap();
        assert_eq!(storage.read(&slot_key(PROFILE_KEY, 1)).unwrap().as_deref(), Some("{}"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
