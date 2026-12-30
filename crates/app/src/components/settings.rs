//! Settings: account, sync, security, appearance, import/export and more.

use dioxus::prelude::*;
use twosecret_core::api::DeviceInfo;
use twosecret_core::biometric::BiometricUnlock;
use twosecret_core::import::{self, ImportFormat};

use crate::biometric;
use crate::components::shell::{nav_title, relative_time};
use crate::components::widgets::*;
use crate::i18n::{t, Lang, LANG};
use crate::icons::{either, vault_icon, AccountAvatar, Icon};
use crate::platform;
use crate::state::*;

#[component]
pub fn SettingsPage() -> Element {
    rsx! {
        div { class: "toolbar",
            button { class: "icon-btn mobile-only", onclick: move |_| *PANE.write() = Pane::Nav, Icon { name: "menu" } }
            span { class: "grow", style: "font-weight:600;font-size:16px", {t("nav.settings")} }
        }
        div { class: "detail-scroll",
            div { class: "detail-inner",
                AccountSection {}
                SyncSection {}
                VaultsSection {}
                crate::components::emergency::EmergencySection {}
                SecuritySection {}
                AppearanceSection {}
                DesktopSection {}
                RemoteAgentsSection {}
                ImportSection {}
                ExportSection {}
                UpdatesSection {}
                AboutSection {}
                DangerSection {}
            }
        }
    }
}

/// `1.2 MB` (decimal units, like the server's limit), `1,2 MB` in Dutch.
fn format_size(bytes: u64) -> String {
    let (value, unit) = match bytes {
        b if b >= 1_000_000_000 => (b as f64 / 1e9, "GB"),
        b if b >= 1_000_000 => (b as f64 / 1e6, "MB"),
        b => (b as f64 / 1e3, "kB"),
    };
    let text = format!("{value:.1} {unit}");
    if LANG() == Lang::Nl {
        text.replace('.', ",")
    } else {
        text
    }
}

#[component]
fn SectionTitle(text: String) -> Element {
    rsx! { div { class: "section-title", "{text}" } }
}

#[component]
fn AccountSection() -> Element {
    let mut show_sk = use_signal(|| false);
    let mut changing = use_signal(|| false);
    let session = SESSION.read();
    let Some(s) = session.as_ref() else { return rsx! {} };
    let account = s.account().clone();
    let photo = s.avatar();
    let server = s.server().map(|l| l.url.clone());
    let fingerprint = s.public_keys().fingerprint();
    drop(session);
    let sk = secret_key();
    let sk_text = sk.as_ref().map(|k| if show_sk() { k.formatted() } else { k.masked() }).unwrap_or_default();

    let download_kit = move |_| {
        let (Some(sk), Some((name, email, server))) = (
            secret_key(),
            SESSION
                .peek()
                .as_ref()
                .map(|s| (s.account().name.clone(), s.account().email.clone(), s.server().map(|l| l.url.clone()))),
        ) else {
            return;
        };
        let html = twosecret_core::emergency_kit::html(&name, &email, server.as_deref(), &sk);
        spawn(async move {
            match platform::save_file("2Secret-Emergency-Kit.html", "text/html", html.as_bytes()).await {
                Ok(w) => toast(&format!("{} {w}", t("toast.saved_to"))),
                Err(e) => toast_err(&e),
            }
        });
    };

    rsx! {
        div { class: "section",
            SectionTitle { text: t("settings.account") }
            div { class: "settings-row",
                AccountAvatar { name: account.name.clone(), photo: photo.clone(), size: 44 }
                div { class: "k",
                    div { class: "t", "{account.name}" }
                    div { class: "d", "{account.email}" }
                }
                label { class: "btn small", title: t("settings.photo_desc"),
                    {either(photo.is_some(), t("settings.photo_change"), t("settings.photo_add"))}
                    input { r#type: "file", accept: "image/*", class: "file-input",
                        onchange: move |e| {
                            let files = e.files();
                            spawn(async move {
                                let Some(f) = files.into_iter().next() else { return };
                                let bytes = match f.read_bytes().await {
                                    Ok(b) => b.to_vec(),
                                    Err(err) => return toast_err(&err.to_string()),
                                };
                                match platform::run_heavy(move || crate::avatar::prepare(&bytes)).await {
                                    Ok(url) => {
                                        if mutate(|s| s.set_avatar(Some(&url))).is_some() {
                                            toast(t("settings.photo_saved"));
                                        }
                                    }
                                    Err(_) => toast_err(t("settings.photo_invalid")),
                                }
                            });
                        }
                    }
                }
                if photo.is_some() {
                    button { class: "btn small", onclick: move |_| { mutate(|s| s.set_avatar(None)); }, {t("common.remove")} }
                }
            }
            div { class: "settings-row",
                div { class: "k",
                    div { class: "t", {t("common.secret_key")} }
                    div { class: "d mono", "{sk_text}" }
                }
                button { class: "icon-btn", onclick: move |_| show_sk.toggle(), Icon { name: either(show_sk(), "eye-off", "eye"), size: 16 } }
                button { class: "icon-btn", onclick: move |_| { if let Some(k) = secret_key() { copy(k.formatted(), t("common.secret_key")); } },
                    Icon { name: "copy", size: 16 }
                }
            }
            div { class: "settings-row",
                div { class: "k",
                    div { class: "t", {t("settings.emergency_kit")} }
                    div { class: "d", {t("settings.emergency_kit_desc")} }
                }
                button { class: "btn small", onclick: download_kit, Icon { name: "download", size: 15 } {t("common.download")} }
            }
            div { class: "settings-row",
                div { class: "k",
                    div { class: "t", {t("settings.change_password")} }
                    div { class: "d", {t("settings.change_password_desc")} }
                }
                button { class: "btn small", onclick: move |_| changing.toggle(), {t("common.change")} }
            }
            if changing() {
                ChangePasswordForm { done: move |_| changing.set(false) }
            }
            div { class: "settings-row",
                div { class: "k",
                    div { class: "t", {t("settings.fingerprint")} }
                    div { class: "d mono", "{fingerprint}" }
                }
            }
            if let Some(url) = server {
                div { class: "settings-row",
                    div { class: "k",
                        div { class: "t", {t("common.server")} }
                        div { class: "d", "{url}" }
                    }
                }
            }
        }
    }
}

#[component]
fn ChangePasswordForm(done: EventHandler<()>) -> Element {
    let mut current = use_signal(String::new);
    let mut new = use_signal(String::new);
    let mut confirm = use_signal(String::new);
    let mut error = use_signal(|| None::<String>);
    let submit = move |_| {
        let (cur, nw, cf) = (current(), new(), confirm());
        let context = SESSION
            .peek()
            .as_ref()
            .map(|s| (s.profile().account.name.clone(), s.profile().account.email.clone()))
            .unwrap_or_default();
        if let Err(problem) = twosecret_core::session::check_master_password(&nw, &[&context.0, &context.1]) {
            error.set(Some(
                match problem {
                    twosecret_core::session::PasswordProblem::TooShort => t("create.err_short"),
                    twosecret_core::session::PasswordProblem::TooWeak => t("create.err_weak"),
                }
                .into(),
            ));
            return;
        }
        if nw != cf {
            error.set(Some(t("create.err_mismatch").into()));
            return;
        }
        let (Some(session), Some(sk)) = (session_copy(), secret_key()) else { return };
        error.set(None);
        spawn(async move {
            busy(t("busy.changing_password"));
            let (mut session, change) = platform::run_heavy(move || {
                let c = session.prepare_password_change(&cur, &nw, &sk);
                (session, c)
            })
            .await;
            let change = match change {
                Ok(c) => c,
                Err(e) => {
                    unbusy();
                    error.set(Some(core_error(&e)));
                    return;
                }
            };
            let result = twosecret_client::submit_password_change(&mut session, &change).await;
            unbusy();
            match result {
                Ok(()) => {
                    install_session(session);
                    password_entered();
                    toast(t("toast.password_changed"));
                    done.call(());
                }
                Err(e) => error.set(Some(client_error(&e))),
            }
        });
    };
    rsx! {
        div { class: "section-body", style: "padding-top:12px;border-bottom:1px solid var(--border)",
            if let Some(err) = error() { div { class: "error-box", "{err}" } }
            div { class: "form-group",
                label { class: "label", {t("settings.current_password")} }
                PasswordInput { value: current(), oninput: move |v| current.set(v) }
            }
            div { class: "form-group",
                label { class: "label", {t("settings.new_password")} }
                PasswordInput { value: new(), oninput: move |v| new.set(v) }
                StrengthMeter { password: new() }
            }
            div { class: "form-group",
                label { class: "label", {t("create.confirm")} }
                PasswordInput { value: confirm(), oninput: move |v| confirm.set(v) }
            }
            div { class: "info-box small", {t("settings.change_password_info")} }
            div { class: "row",
                button { class: "btn primary", onclick: submit, {t("settings.change_password")} }
                button { class: "btn ghost", onclick: move |_| done.call(()), {t("common.cancel")} }
            }
        }
    }
}

#[component]
fn SyncSection() -> Element {
    let mut devices = use_signal(|| None::<Vec<DeviceInfo>>);
    let mut connecting = use_signal(|| false);
    // (used, limit) on the server, when it says.
    let mut storage = use_signal(|| None::<(u64, Option<u64>)>);
    use_hook(move || {
        let client = SESSION.peek().as_ref().and_then(|s| twosecret_client::client_for(s).ok());
        if let Some(client) = client {
            spawn(async move {
                if let Ok(account) = client.account().await {
                    storage.set(account.storage_used.map(|used| (used, account.storage_quota)));
                }
            });
        }
    });
    let session = SESSION.read();
    let Some(s) = session.as_ref() else { return rsx! {} };
    let link = s.server().cloned();
    let signed_in = s.server_token().is_some();
    let pending = s.profile().has_pending_changes();
    drop(session);
    let status = SYNC.read().clone();

    let load_devices = move |_| {
        let client = SESSION.peek().as_ref().and_then(|s| twosecret_client::client_for(s).ok());
        let Some(client) = client else { return };
        spawn(async move {
            match client.devices().await {
                Ok(list) => devices.set(Some(list)),
                Err(e) => toast_err(&client_error(&e)),
            }
        });
    };

    rsx! {
        div { class: "section",
            SectionTitle { text: t("settings.sync") }
            match link {
                None => rsx! {
                    div { class: "settings-row",
                        div { class: "k",
                            div { class: "t", {t("settings.local_only")} }
                            div { class: "d", {t("settings.local_only_desc")} }
                        }
                        button { class: "btn small primary", onclick: move |_| connecting.toggle(), Icon { name: "cloud", size: 15 } {t("settings.connect")} }
                    }
                    if connecting() {
                        ConnectForm { done: move |_| connecting.set(false) }
                    }
                },
                Some(link) => rsx! {
                    div { class: "settings-row",
                        div { class: "k",
                            div { class: "t", "{link.url}" }
                            div { class: "d",
                                if !signed_in {
                                    span { class: "danger-text", {t("sync.signed_out")} }
                                } else if let Some(err) = status.error.clone() {
                                    span { class: "danger-text", "{err}" }
                                } else if let Some(ts) = link.last_sync_at {
                                    "{t(\"sync.synced\")} {relative_time(ts)}"
                                } else {
                                    {t("sync.never")}
                                }
                                if pending { " · {t(\"settings.pending\")}" }
                            }
                        }
                        if signed_in && !status.needs_reauth {
                            button { class: "btn small", disabled: status.running, onclick: move |_| { dioxus::core::spawn_forever(run_sync(true)); },
                                Icon { name: "refresh", size: 15 }
                                {t("sync.now")}
                            }
                        } else {
                            button { class: "btn small primary", onclick: move |_| *MODAL.write() = Some(Modal::Reauth), {t("settings.sign_in_again")} }
                        }
                    }
                    if let Some((used, quota)) = storage() {
                        div { class: "settings-row",
                            div { class: "k",
                                div { class: "t", {t("settings.storage")} }
                                div { class: "d",
                                    match quota {
                                        Some(q) => t("settings.storage_of").replace("{used}", &format_size(used)).replace("{quota}", &format_size(q)),
                                        None => format_size(used),
                                    }
                                }
                            }
                        }
                    }
                    if signed_in {
                        div { class: "settings-row",
                            div { class: "k",
                                div { class: "t", {t("settings.devices")} }
                                div { class: "d", {t("settings.devices_desc")} }
                            }
                            button { class: "btn small", onclick: load_devices, {t("common.show")} }
                        }
                        if devices().is_some_and(|l| l.len() > 1) {
                            div { class: "settings-row",
                                div { class: "k" }
                                button { class: "btn small danger",
                                    onclick: move |_| {
                                        let client = SESSION.peek().as_ref().and_then(|s| twosecret_client::client_for(s).ok());
                                        let Some(client) = client else { return };
                                        spawn(async move {
                                            match client.revoke_other_devices().await {
                                                Ok(()) => {
                                                    devices.with_mut(|l| if let Some(l) = l { l.retain(|x| x.current) });
                                                    toast(t("toast.signed_out_others"));
                                                }
                                                Err(e) => toast_err(&client_error(&e)),
                                            }
                                        });
                                    },
                                    {t("settings.sign_out_others")}
                                }
                            }
                        }
                        if let Some(list) = devices() {
                            for d in list {
                                div { class: "settings-row", key: "{d.id}",
                                    Icon { name: "smartphone", size: 16 }
                                    div { class: "k",
                                        div { class: "t", "{d.name}" if d.current { " ({t(\"settings.this_device\")})" } }
                                        div { class: "d", "{t(\"settings.last_used\")} {platform::local_time(d.last_used_at)}" }
                                    }
                                    if !d.current {
                                        button { class: "btn small danger",
                                            onclick: move |_| {
                                                let client = SESSION.peek().as_ref().and_then(|s| twosecret_client::client_for(s).ok());
                                                let Some(client) = client else { return };
                                                let id = d.id.clone();
                                                spawn(async move {
                                                    match client.revoke_device(&id).await {
                                                        Ok(()) => {
                                                            devices.with_mut(|l| if let Some(l) = l { l.retain(|x| x.id != id) });
                                                            toast(t("toast.device_removed"));
                                                        }
                                                        Err(e) => toast_err(&client_error(&e)),
                                                    }
                                                });
                                            },
                                            {t("settings.sign_out_device")}
                                        }
                                    }
                                }
                            }
                        }
                        ShareLinksRows {}
                        div { class: "settings-row",
                            div { class: "k",
                                div { class: "t", {t("settings.sign_out")} }
                                div { class: "d", {t("settings.sign_out_desc")} }
                            }
                            button { class: "btn small",
                                onclick: move |_| {
                                    let Some(mut s) = session_copy() else { return };
                                    spawn(async move {
                                        busy(t("busy.working"));
                                        let _ = twosecret_client::sign_out(&mut s).await;
                                        install_session(s);
                                        unbusy();
                                        SYNC.write().needs_reauth = true;
                                    });
                                },
                                Icon { name: "logout", size: 15 }
                                {t("settings.sign_out")}
                            }
                        }
                    }
                },
            }
        }
    }
}

/// The account's share links (`2secret shares`): open them, revoke them.
#[component]
fn ShareLinksRows() -> Element {
    let mut links = use_signal(|| None::<Vec<twosecret_client::ShareLink>>);
    let load = move |_| {
        let Some(session) = session_copy() else { return };
        spawn(async move {
            match twosecret_client::share_links(&session).await {
                Ok(list) => links.set(Some(list)),
                Err(e) => toast_err(&client_error(&e)),
            }
        });
    };
    rsx! {
        div { class: "settings-row",
            div { class: "k",
                div { class: "t", {t("link.list")} }
                div { class: "d", {t("link.list_desc")} }
            }
            button { class: "btn small", onclick: load, {t("common.show")} }
        }
        if let Some(list) = links() {
            if list.is_empty() {
                div { class: "settings-row", div { class: "k", div { class: "d", {t("link.none")} } } }
            }
            for l in list {
                div { class: "settings-row", key: "{l.id}",
                    Icon { name: "share", size: 16 }
                    div { class: "k",
                        div { class: "t", "{l.label}" }
                        div { class: "d",
                            {t("link.until").replace("{date}", &platform::local_time(l.expires_at))}
                            match l.views_left {
                                Some(1) => format!(" · {}", t("link.left_once")),
                                Some(n) => format!(" · {}", t("link.left_n").replace("{n}", &n.to_string())),
                                None => String::new(),
                            }
                            if l.password { " · {t(\"link.with_password\")}" }
                        }
                    }
                    button { class: "btn small danger",
                        onclick: move |_| {
                            let Some(session) = session_copy() else { return };
                            let id = l.id.clone();
                            spawn(async move {
                                match twosecret_client::revoke_share_link(&session, &id).await {
                                    Ok(()) => {
                                        links.with_mut(|list| if let Some(list) = list { list.retain(|x| x.id != id) });
                                        toast(t("link.revoked"));
                                    }
                                    Err(e) => toast_err(&client_error(&e)),
                                }
                            });
                        },
                        {t("link.revoke")}
                    }
                }
            }
        }
    }
}

#[component]
fn ConnectForm(done: EventHandler<()>) -> Element {
    let (initial, initial_url) = ServerChoice::initial(false);
    let choice = use_signal(|| initial);
    let server = use_signal(move || initial_url.clone());
    let mut invite = use_signal(String::new);
    let mut password = use_signal(String::new);
    let mut error = use_signal(|| None::<String>);
    let submit = move |_| {
        let url = choice().url(&server()).unwrap_or_default();
        let inv = if choice() == ServerChoice::Custom { invite() } else { String::new() };
        let pw = password();
        if url.trim().is_empty() || pw.is_empty() {
            error.set(Some(t("signin.err_fields").into()));
            return;
        }
        let (Some(session), Some(sk)) = (session_copy(), secret_key()) else { return };
        error.set(None);
        spawn(async move {
            busy(t("busy.registering"));
            let (mut session, keys) = platform::run_heavy(move || {
                let k = session.verify_password(&pw, &sk);
                (session, k)
            })
            .await;
            let keys = match keys {
                Ok(k) => k,
                Err(e) => {
                    unbusy();
                    error.set(Some(core_error(&e)));
                    return;
                }
            };
            let inv = (!inv.trim().is_empty()).then(|| inv.trim().to_string());
            let result = twosecret_client::connect_with_keys(
                &mut session,
                &url,
                &keys,
                inv.as_deref(),
                &platform::device_name(),
            )
            .await;
            unbusy();
            match result {
                Ok(_) => {
                    install_session(session);
                    toast(t("toast.connected"));
                    done.call(());
                }
                Err(e) => error.set(Some(client_error(&e))),
            }
        });
    };
    rsx! {
        div { class: "section-body", style: "padding-top:12px",
            if let Some(err) = error() { div { class: "error-box", "{err}" } }
            label { class: "label", {t("common.server")} }
            ServerPicker { choice, custom: server }
            if choice() == ServerChoice::Custom {
                div { class: "form-group",
                    label { class: "label", {t("create.invite")} }
                    input { class: "input", initial_value: "{invite}", placeholder: t("common.optional"), oninput: move |e| invite.set(e.value()) }
                }
            }
            div { class: "form-group",
                label { class: "label", {t("common.master_password")} }
                PasswordInput { value: password(), oninput: move |v| password.set(v) }
            }
            div { class: "row",
                button { class: "btn primary", onclick: submit, {t("settings.connect")} }
                button { class: "btn ghost", onclick: move |_| done.call(()), {t("common.cancel")} }
            }
        }
    }
}

#[component]
fn VaultsSection() -> Element {
    let vaults = SESSION.read().as_ref().map(|s| s.vaults()).unwrap_or_default();
    let linked = SESSION.read().as_ref().is_some_and(|s| s.server().is_some());
    rsx! {
        div { class: "section",
            SectionTitle { text: t("nav.vaults") }
            for v in vaults {
                div { class: "settings-row", key: "{v.id}",
                    Icon { name: vault_icon(&v.icon, v.is_shared()), size: 18 }
                    div { class: "k",
                        div { class: "t", "{v.name}" }
                        div { class: "d",
                            "{v.item_count} {t(\"vault.items\")} · {crate::i18n::role_name(v.role)}"
                            if v.is_shared() { " · {v.member_count} {t(\"vault.members\")}" }
                            " · {crate::components::location::location_label(&v, linked)}"
                        }
                    }
                    if v.is_owner && !v.is_shared() && !v.is_placeholder() && (linked || FOLDER_VAULTS || DAV_VAULTS || !v.location.is_account()) {
                        button { class: "icon-btn", title: t("move.menu"), onclick: { let id = v.id.clone(); move |_| *MODAL.write() = Some(Modal::MoveVault(id.clone())) },
                            Icon { name: "upload", size: 16 }
                        }
                    }
                    if linked && v.role.can_manage() && v.location.is_account() && !v.is_placeholder() {
                        button { class: "icon-btn", title: t("vault.share"), onclick: { let id = v.id.clone(); move |_| *MODAL.write() = Some(Modal::ShareVault(id.clone())) },
                            Icon { name: "share", size: 16 }
                        }
                    }
                    if v.role.can_manage() && !v.is_placeholder() {
                        button { class: "icon-btn", title: t("vault.edit"), onclick: { let id = v.id.clone(); move |_| *MODAL.write() = Some(Modal::EditVault(id.clone())) },
                            Icon { name: "edit", size: 16 }
                        }
                    }
                    if !v.is_placeholder() {
                        button { class: "icon-btn", title: if v.is_owner { t("vault.delete") } else { t("vault.leave") },
                            onclick: { let id = v.id.clone(); move |_| *MODAL.write() = Some(Modal::DeleteVault(id.clone())) },
                            Icon { name: "trash", size: 16 }
                        }
                    }
                }
            }
            // Three long buttons: on a phone they go on more lines.
            div { class: "settings-row wrap",
                button { class: "btn small", onclick: move |_| *MODAL.write() = Some(Modal::NewVault), Icon { name: "plus", size: 14 } {t("vault.new")} }
                if FOLDER_VAULTS {
                    button { class: "btn small", onclick: move |_| crate::components::location::choose_folder_for(None),
                        Icon { name: "folder", size: 14 } {t("location.add_folder")}
                    }
                }
                if DAV_VAULTS {
                    button { class: "btn small", onclick: move |_| *MODAL.write() = Some(Modal::AttachWebDav),
                        Icon { name: "server", size: 14 } {t("location.add_webdav")}
                    }
                }
            }
        }
    }
}

/// Extension: offer 2Secret for passkeys, or leave them to the browser.
#[component]
fn PasskeysRow() -> Element {
    let mut enabled = use_signal(|| true);
    use_hook(move || spawn(async move { enabled.set(crate::extension::passkeys_enabled().await) }));
    rsx! {
        div { class: "settings-row",
            div { class: "k",
                div { class: "t", {t("settings.passkeys")} }
                div { class: "d", {t("settings.passkeys_desc")} }
            }
            button { class: either(enabled(), "btn small", "btn small primary"),
                onclick: move |_| {
                    let on = !enabled();
                    enabled.set(on);
                    spawn(async move { crate::extension::set_passkeys_enabled(on).await });
                },
                {either(enabled(), t("common.turn_off"), t("common.turn_on"))}
            }
        }
    }
}

/// Counts turning biometric unlock on or off here, for the rows that depend
/// on it (AutoFill on Android).
static BIOMETRIC_TOGGLED: GlobalSignal<u32> = Signal::global(|| 0);

/// Turn unlocking with Touch ID / Face ID / Windows Hello / a fingerprint or
/// face on or off.
#[component]
fn BiometricRow() -> Element {
    let kind = use_hook(biometric::available);
    let mut enabled = use_signal(|| biometric_unlock().is_some());
    let Some(kind) = kind else { return rsx! {} };
    let windows_hello = kind == biometric::Kind::WindowsHello;
    let toggle = move |_| {
        if enabled() {
            disable_biometric_unlock();
            enabled.set(false);
            *BIOMETRIC_TOGGLED.write() += 1;
            toast(&with_kind(t("settings.biometric_off"), kind));
            return;
        }
        let Some((account_id, account_key)) =
            SESSION.peek().as_ref().map(|s| (s.account().id.clone(), s.account_key().clone()))
        else {
            return;
        };
        spawn(async move {
            let reason = t("settings.biometric_reason").to_string();
            let id = account_id.clone();
            match platform::run_heavy(move || biometric::create_device_key(&id, &reason)).await {
                Ok(device_key) => {
                    save_biometric_unlock(&BiometricUnlock::new(&account_id, &account_key, &device_key));
                    refresh_autofill();
                    enabled.set(true);
                    *BIOMETRIC_TOGGLED.write() += 1;
                    toast(&with_kind(t("settings.biometric_on"), kind));
                }
                Err(e) => biometric_error(e, kind),
            }
        });
    };
    let desc = if windows_hello {
        t("settings.biometric_desc_windows").to_string()
    } else {
        with_kind(t("settings.biometric_desc"), kind)
    };
    rsx! {
        div { class: "settings-row",
            div { class: "k",
                div { class: "t", {with_kind(t("settings.biometric"), kind)} }
                div { class: "d", "{desc}" }
                if windows_hello && enabled() {
                    WindowsHelloProtection {}
                }
            }
            button { class: either(enabled(), "btn small", "btn small primary"), onclick: toggle,
                {either(enabled(), t("common.turn_off"), t("common.turn_on"))}
            }
        }
        if windows_hello && enabled() {
            RestartPasswordRow { kind }
        }
    }
}

/// Tell the person why biometric unlock could not be asked or changed.
fn biometric_error(e: biometric::Error, kind: biometric::Kind) {
    match e {
        biometric::Error::Cancelled => {}
        biometric::Error::NotNow => toast_err(&with_kind(t("lock.biometric_not_now"), kind)),
        biometric::Error::Unavailable(biometric::Why::Lockout) => {
            toast_err(&with_kind(t("lock.biometric_lockout"), kind))
        }
        biometric::Error::Unavailable(_) => toast_err(&with_kind(t("settings.biometric_unavailable"), kind)),
        biometric::Error::Failed(msg) => toast_err(&msg),
    }
}

/// Windows: whether the Windows Hello key is in the PC's TPM security chip,
/// with a warning when the PC has none.
#[component]
fn WindowsHelloProtection() -> Element {
    let mut protection = use_signal(|| None::<biometric::Protection>);
    use_hook(move || {
        let Some(account_id) = biometric_unlock().map(|c| c.account_id) else { return };
        spawn(async move {
            protection.set(platform::run_heavy(move || biometric::protection(&account_id)).await);
        });
    });
    match protection() {
        Some(biometric::Protection::Tpm) => rsx! { div { class: "d", {t("settings.biometric_tpm")} } },
        Some(biometric::Protection::HasTpm) => rsx! { div { class: "d", {t("settings.biometric_has_tpm")} } },
        Some(biometric::Protection::Software) => {
            rsx! { div { class: "d warn-text", {t("settings.biometric_no_tpm")} } }
        }
        None => rsx! {},
    }
}

/// Windows: ask for the master password after a restart of 2Secret or the
/// PC, so that nothing on the disk opens the vault (`BiometricUnlock::
/// needs_password_after_restart`). Changing it asks Windows Hello once.
#[component]
fn RestartPasswordRow(kind: biometric::Kind) -> Element {
    let mut on = use_signal(|| biometric_unlock().is_some_and(|c| c.needs_password_after_restart()));
    let mut asking = use_signal(|| false);
    let toggle = move |_| {
        let (Some(mut config), Some(account_key)) =
            (biometric_unlock(), SESSION.peek().as_ref().map(|s| s.account_key().clone()))
        else {
            return;
        };
        if asking() {
            return;
        }
        asking.set(true);
        let turn_on = !on();
        spawn(async move {
            let (id, reason) = (config.account_id.clone(), t("settings.biometric_reason").to_string());
            let device_key = platform::run_heavy(move || biometric::device_key(&id, &reason)).await;
            asking.set(false);
            let device_key = match device_key {
                Ok(key) => key,
                Err(e) => return biometric_error(e, kind),
            };
            if let Err(e) = config.set_password_after_restart(turn_on, &account_key, &device_key) {
                toast_err(&core_error(&e));
                return;
            }
            save_biometric_unlock(&config);
            if !turn_on {
                biometric::forget_held(&config.account_id);
            }
            on.set(turn_on);
            toast(t(if turn_on { "settings.restart_password_on" } else { "settings.restart_password_off" }));
        });
    };
    rsx! {
        div { class: "settings-row",
            div { class: "k",
                div { class: "t", {t("settings.restart_password")} }
                div { class: "d", {t("settings.restart_password_desc")} }
            }
            button { class: either(on(), "btn small", "btn small primary"), disabled: asking(), onclick: toggle,
                {either(on(), t("common.turn_off"), t("common.turn_on"))}
            }
        }
    }
}

/// Where to turn on AutoFill in Safari and other apps (iOS, and macOS builds
/// that include the extension), or in other apps and browsers (Android).
#[component]
fn AutofillRow() -> Element {
    #[cfg(target_os = "android")]
    if crate::android_autofill::available() {
        return rsx! { AndroidAutofillRow {} };
    }
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    if crate::apple_autofill::available() {
        let desc =
            t(if cfg!(target_os = "macos") { "settings.autofill_desc_macos" } else { "settings.autofill_desc_ios" });
        return rsx! {
            div { class: "settings-row",
                div { class: "k",
                    div { class: "t", {t("settings.autofill")} }
                    div { class: "d", {desc} }
                }
            }
        };
    }
    rsx! {}
}

/// Android: whether 2Secret is the phone's AutoFill service, and a way to
/// make it one (Android's own screen for it: apps cannot choose themselves).
#[cfg(target_os = "android")]
#[component]
fn AndroidAutofillRow() -> Element {
    // Asked on every render: it can change in Android's settings meanwhile.
    let mut checked = use_signal(|| 0u32);
    checked();
    let active = crate::android_autofill::active();
    let kind = use_hook(biometric::available).unwrap_or(biometric::Kind::AndroidBiometric);
    use_hook(move || {
        // Turned off in Android's settings: the store goes too.
        if !active {
            crate::android_autofill::clear();
        }
    });
    let turn_on = move |_| {
        if !crate::android_autofill::open_settings() {
            toast_err(t("settings.autofill_android_failed"));
            return;
        }
        // Android's screen says nothing back: look until 2Secret is chosen.
        spawn(async move {
            for _ in 0..240 {
                platform::sleep_ms(500).await;
                if crate::android_autofill::active() {
                    checked += 1;
                    refresh_autofill();
                    return;
                }
            }
        });
    };
    BIOMETRIC_TOGGLED(); // re-rendered when biometric unlock is turned on or off
    let biometric_on = biometric_unlock().is_some();
    rsx! {
        div { class: "settings-row",
            div { class: "k",
                div { class: "t", {t("settings.autofill_android")} }
                div { class: "d", {with_kind(t("settings.autofill_android_desc"), kind)} }
                if !biometric_on {
                    div { class: "d warn-text", {with_kind(t("settings.autofill_android_needs_biometric"), kind)} }
                }
                if active {
                    div { class: "d", {t("settings.autofill_android_stop")} }
                }
            }
            if active {
                span { class: "muted", {t("settings.autofill_android_on")} }
            } else {
                button { class: "btn small primary", onclick: turn_on, {t("common.turn_on")} }
            }
        }
    }
}

/// Windows 11: 2Secret as a passkey provider (`windows_passkeys`).
#[cfg(all(windows, feature = "desktop"))]
use crate::windows_passkeys::SettingsRow as WindowsPasskeysRow;
#[cfg(not(all(windows, feature = "desktop")))]
#[component]
fn WindowsPasskeysRow() -> Element {
    rsx! {}
}

/// Windows, Linux and the BSDs: whether `otpauth://` setup links open 2Secret
/// (`link_handler`).
#[cfg(all(feature = "desktop", not(target_os = "macos")))]
#[component]
fn SetupLinksRow() -> Element {
    use crate::link_handler::{handler, register, Handler};
    let mut ours = use_signal(|| None::<bool>);
    use_hook(move || {
        spawn(async move {
            let handler = crate::platform::run_heavy(handler).await;
            ours.set(Some(handler == Handler::TwoSecret));
        })
    });
    let make_default = move |_| {
        spawn(async move {
            if crate::platform::run_heavy(register).await {
                ours.set(Some(true));
                toast(t("settings.setup_links_on"));
            } else {
                toast_err(t("settings.setup_links_failed"));
            }
        });
    };
    rsx! {
        div { class: "settings-row",
            div { class: "k",
                div { class: "t", {t("settings.setup_links")} }
                div { class: "d", {t("settings.setup_links_desc")} }
            }
            match ours() {
                Some(true) => rsx! { span { class: "muted", {t("settings.setup_links_on")} } },
                Some(false) => rsx! { button { class: "btn small", onclick: make_default, {t("settings.setup_links_use")} } },
                None => rsx! {},
            }
        }
    }
}

/// macOS and iOS: 2Secret is chosen under *Set Up Codes In* in the system
/// settings; the web vault and Android open no setup links.
#[cfg(not(all(feature = "desktop", not(target_os = "macos"))))]
#[component]
fn SetupLinksRow() -> Element {
    rsx! {}
}

#[component]
fn SecuritySection() -> Element {
    let prefs = PREFS.read().clone();
    rsx! {
        div { class: "section",
            SectionTitle { text: t("settings.security") }
            div { class: "settings-row",
                div { class: "k",
                    div { class: "t", {t("settings.auto_lock")} }
                    div { class: "d", {t("settings.auto_lock_desc")} }
                }
                select { class: "input",
                    onchange: move |e| { if let Ok(n) = e.value().parse() { PREFS.write().auto_lock_minutes = n; save_prefs(); } },
                    for (m , label) in [(1u32, "1 min"), (5, "5 min"), (10, "10 min"), (30, "30 min"), (60, "1 h"), (240, "4 h"), (0, t("settings.never"))] {
                        option { key: "{m}", value: "{m}", selected: prefs.auto_lock_minutes == m, "{label}" }
                    }
                }
            }
            BiometricRow {}
            AutofillRow {}
            WindowsPasskeysRow {}
            SetupLinksRow {}
            if crate::extension::ENABLED {
                PasskeysRow {}
            }
            div { class: "settings-row",
                div { class: "k",
                    div { class: "t", {t("settings.clipboard")} }
                    div { class: "d", {t("settings.clipboard_desc")} }
                }
                select { class: "input",
                    onchange: move |e| { if let Ok(n) = e.value().parse() { PREFS.write().clipboard_clear_secs = n; save_prefs(); } },
                    for (secs , label) in [(30u32, "30 s"), (60, "1 min"), (90, "90 s"), (180, "3 min"), (0, t("settings.never"))] {
                        option { key: "{secs}", value: "{secs}", selected: prefs.clipboard_clear_secs == secs, "{label}" }
                    }
                }
            }
            div { class: "settings-row",
                div { class: "k",
                    div { class: "t", {t("lock.lock_now")} }
                }
                button { class: "btn small", onclick: move |_| lock(), Icon { name: "lock", size: 15 } {t("lock.lock_now")} }
            }
        }
    }
}

#[component]
fn AppearanceSection() -> Element {
    let prefs = PREFS.read().clone();
    let current_lang = LANG();
    rsx! {
        div { class: "section",
            SectionTitle { text: t("settings.appearance") }
            div { class: "settings-row",
                div { class: "k", div { class: "t", {t("settings.language")} } }
                select { class: "input",
                    onchange: move |e| {
                        if let Some(l) = Lang::ALL.into_iter().find(|l| l.code() == e.value()) { set_lang(l); }
                    },
                    for l in Lang::ALL {
                        option { key: "{l.code()}", value: "{l.code()}", selected: l == current_lang, "{l.name()}" }
                    }
                }
            }
            div { class: "settings-row",
                div { class: "k", div { class: "t", {t("settings.theme")} } }
                select { class: "input",
                    onchange: move |e| {
                        PREFS.write().theme = match e.value().as_str() { "light" => Theme::Light, "dark" => Theme::Dark, _ => Theme::System };
                        save_prefs();
                        #[cfg(any(target_os = "ios", target_os = "macos"))]
                        crate::apple_autofill::write_theme(PREFS.peek().theme.id());
                    },
                    for (th , label) in [(Theme::System, t("settings.theme_system")), (Theme::Light, t("settings.theme_light")), (Theme::Dark, t("settings.theme_dark"))] {
                        option { key: "{th.id()}", value: "{th.id()}", selected: prefs.theme == th, "{label}" }
                    }
                }
            }
            if !crate::extension::ENABLED {
                div { class: "settings-row",
                    div { class: "k",
                        div { class: "t", {t("settings.sidebar")} }
                        div { class: "d", {t("settings.sidebar_desc")} }
                    }
                    select { class: "input",
                        onchange: move |e| {
                            if let Some(sidebar) = Sidebar::ALL.into_iter().find(|s| s.id() == e.value()) {
                                PREFS.write().sidebar = sidebar;
                                save_prefs();
                            }
                        },
                        for sidebar in Sidebar::ALL {
                            option { key: "{sidebar.id()}", value: "{sidebar.id()}", selected: prefs.sidebar == sidebar,
                                {t(match sidebar { Sidebar::Dark => "settings.sidebar_dark", Sidebar::Light => "settings.sidebar_light" })}
                            }
                        }
                    }
                }
            }
            if !crate::extension::ENABLED {
                div { class: "settings-row",
                    div { class: "k",
                        div { class: "t", {t("settings.start_screen")} }
                        div { class: "d", {t("settings.start_screen_desc")} }
                    }
                    select { class: "input",
                        onchange: move |e| {
                            if let Some(start) = StartScreen::ALL.into_iter().find(|s| s.id() == e.value()) {
                                PREFS.write().start_screen = start;
                                save_prefs();
                            }
                        },
                        for start in StartScreen::ALL {
                            option { key: "{start.id()}", value: "{start.id()}", selected: prefs.start_screen == start,
                                {nav_title(&start.nav())}
                            }
                        }
                    }
                }
            }
            if FETCHES_ICONS {
                WebsiteIconsRow {}
            }
        }
    }
}

/// Desktop: the icon in the menu bar or system tray, starting at login,
/// Quick Access.
#[cfg(feature = "desktop")]
#[component]
fn DesktopSection() -> Element {
    rsx! {
        div { class: "section",
            SectionTitle { text: t("settings.desktop") }
            TrayRow {}
            AutostartRow {}
            QuickAccessRow {}
            crate::ssh_agent::SshAgentRow {}
            crate::agent_access::AgentAccessRow {}
            crate::native_host::BrowserRow {}
        }
    }
}

/// The web vault, the extension and the phone apps run differently.
#[cfg(not(feature = "desktop"))]
#[component]
fn DesktopSection() -> Element {
    rsx! {}
}

#[cfg(any(feature = "desktop", feature = "mobile"))]
use crate::remote_agents::RemoteAgentsSection;
/// Only the desktop and the phone apps answer agents elsewhere.
#[cfg(not(any(feature = "desktop", feature = "mobile")))]
#[component]
fn RemoteAgentsSection() -> Element {
    rsx! {}
}

/// The icon in the menu bar or system tray (`tray`).
#[cfg(feature = "desktop")]
#[component]
fn TrayRow() -> Element {
    if !cfg!(any(target_os = "windows", target_os = "linux", target_os = "macos")) {
        return rsx! {};
    }
    let on = PREFS.read().tray;
    let supported = crate::tray::supported();
    let title = if cfg!(target_os = "macos") { t("settings.tray_mac") } else { t("settings.tray") };
    rsx! {
        div { class: "settings-row",
            div { class: "k",
                div { class: "t", {title} }
                div { class: "d", {either(supported, t("settings.tray_desc"), t("settings.tray_unsupported"))} }
            }
            if supported {
                button { class: either(on, "btn small", "btn small primary"),
                    onclick: move |_| {
                        PREFS.write().tray = !on;
                        save_prefs();
                    },
                    {either(on, t("common.turn_off"), t("common.turn_on"))}
                }
            }
        }
    }
}

/// Start 2Secret at login (`autostart`).
#[cfg(feature = "desktop")]
#[component]
fn AutostartRow() -> Element {
    let mut on = use_signal(|| None::<bool>);
    use_hook(move || {
        spawn(async move {
            on.set(Some(crate::platform::run_heavy(crate::autostart::enabled).await));
        })
    });
    let tray = PREFS.read().tray && crate::tray::supported();
    let desc = match (tray, cfg!(target_os = "macos")) {
        (true, true) => t("settings.autostart_desc_mac"),
        (true, false) => t("settings.autostart_desc"),
        (false, _) => t("settings.autostart_desc_window"),
    };
    let toggle = move |_| {
        let wanted = on() != Some(true);
        spawn(async move {
            if crate::platform::run_heavy(move || crate::autostart::set(wanted)).await {
                on.set(Some(wanted));
            } else {
                toast_err(t("settings.autostart_failed"));
            }
        });
    };
    rsx! {
        div { class: "settings-row",
            div { class: "k",
                div { class: "t", {t("settings.autostart")} }
                div { class: "d", {desc} }
            }
            if let Some(enabled) = on() {
                button { class: either(enabled, "btn small", "btn small primary"), onclick: toggle,
                    {either(enabled, t("common.turn_off"), t("common.turn_on"))}
                }
            }
        }
    }
}

/// Quick Access (`quick`).
#[cfg(feature = "desktop")]
#[component]
fn QuickAccessRow() -> Element {
    let on = PREFS.read().quick_access;
    let taken = crate::quick::SHORTCUT_TAKEN();
    let wayland = cfg!(all(unix, not(target_os = "macos")))
        && std::env::var("XDG_SESSION_TYPE").is_ok_and(|s| s.eq_ignore_ascii_case("wayland"));
    let desc = t("settings.quick_desc").replace("{shortcut}", &crate::quick::shortcut_label());
    rsx! {
        div { class: "settings-row",
            div { class: "k",
                div { class: "t", {t("settings.quick")} }
                div { class: "d", "{desc}" }
                if on && taken {
                    div { class: "d warn-text", {t("settings.quick_taken")} }
                }
                if on && wayland {
                    div { class: "d", {t("settings.quick_wayland")} " " code { "2-secret {crate::quick::ARG}" } }
                }
            }
            button { class: either(on, "btn small", "btn small primary"),
                onclick: move |_| {
                    PREFS.write().quick_access = !on;
                    save_prefs();
                },
                {either(on, t("common.turn_off"), t("common.turn_on"))}
            }
        }
    }
}

/// Fetch website icons (on by default), also for the logins already there.
#[component]
fn WebsiteIconsRow() -> Element {
    let on = PREFS.read().website_icons;
    let progress = *ICON_PROGRESS.read();
    let fetch_all = move |_| {
        let ids: Vec<String> = SESSION
            .peek()
            .as_ref()
            .map(|s| s.all_items().map(|(_, item)| item.id.clone()).collect())
            .unwrap_or_default();
        fetch_icons(ids);
        toast(t("settings.website_icons_started"));
    };
    rsx! {
        div { class: "settings-row",
            div { class: "k",
                div { class: "t", {t("settings.website_icons")} }
                div { class: "d", {t("settings.website_icons_desc")} }
            }
            if let Some((done, total)) = progress {
                span { class: "muted small",
                    {t("settings.website_icons_progress").replace("{done}", &done.to_string()).replace("{total}", &total.to_string())}
                }
            } else if on {
                button { class: "btn small", onclick: fetch_all, {t("settings.website_icons_all")} }
            }
            button { class: either(on, "btn small", "btn small primary"),
                onclick: move |_| {
                    PREFS.write().website_icons = !on;
                    save_prefs();
                },
                {either(on, t("common.turn_off"), t("common.turn_on"))}
            }
        }
    }
}

#[component]
fn ImportSection() -> Element {
    let mut file = use_signal(|| None::<(String, Vec<u8>)>);
    let mut format = use_signal(|| None::<ImportFormat>);
    let mut target = use_signal(|| "auto".to_string());
    let mut password = use_signal(String::new);
    let mut error = use_signal(|| None::<String>);
    let vaults = SESSION.read().as_ref().map(|s| s.vaults()).unwrap_or_default();
    let needs_password = file().as_ref().is_some_and(|(_, d)| {
        twosecret_core::crypto::PasswordEnvelope::is_envelope(&String::from_utf8_lossy(&d[..d.len().min(4096)]))
    });

    let run_import = move |_| {
        let Some((name, data)) = file() else { return };
        let fmt = format().or_else(|| import::detect(&name, &data));
        let Some(fmt) = fmt else {
            error.set(Some(t("import.unknown_format").into()));
            return;
        };
        let pw = password();
        let tgt = target();
        error.set(None);
        spawn(async move {
            busy(t("busy.importing"));
            let parsed = platform::run_heavy(move || {
                import::import(&data, fmt, if pw.is_empty() { None } else { Some(pw.as_str()) })
            })
            .await;
            unbusy();
            match parsed {
                Ok(result) => {
                    let warnings = result.warnings.len();
                    let target = if tgt == "auto" { None } else { Some(tgt) };
                    if let Some(summary) = mutate(move |s| s.import(result, target.as_deref())) {
                        toast(&format!(
                            "{} {} · {} {}",
                            summary.imported,
                            t("import.imported"),
                            summary.skipped_duplicates,
                            t("import.duplicates")
                        ));
                        if warnings > 0 {
                            toast_err(&format!("{warnings} {}", t("import.warnings")));
                        }
                        file.set(None);
                        password.set(String::new());
                    }
                }
                Err(e) => error.set(Some(core_error(&e))),
            }
        });
    };

    rsx! {
        div { class: "section",
            SectionTitle { text: t("settings.import") }
            div { class: "section-body",
                p { class: "small muted", {t("import.desc")} }
                if let Some(err) = error() { div { class: "error-box", "{err}" } }
                div { class: "form-group",
                    input { r#type: "file", accept: ".csv,.json,.1pux,.xml,.txt",
                        onchange: move |e| {
                            let files = e.files();
                            spawn(async move {
                                if let Some(f) = files.into_iter().next() {
                                    match f.read_bytes().await {
                                        Ok(b) => file.set(Some((f.name(), b.to_vec()))),
                                        Err(err) => toast_err(&err.to_string()),
                                    }
                                }
                            });
                        }
                    }
                }
                if let Some((name, data)) = file() {
                    div { class: "form-group",
                        label { class: "label", {t("import.format")} }
                        select { class: "input",
                            onchange: move |e| format.set(ImportFormat::parse(&e.value())),
                            option { value: "auto", selected: format().is_none(),
                                "{t(\"import.auto\")}" if let Some(d) = import::detect(&name, &data) { ": {d.name()}" }
                            }
                            for f in ImportFormat::ALL {
                                option { key: "{f.id()}", value: "{f.id()}", selected: format() == Some(f), "{f.name()}" }
                            }
                        }
                    }
                    div { class: "form-group",
                        label { class: "label", {t("import.target")} }
                        select { class: "input", onchange: move |e| target.set(e.value()),
                            option { value: "auto", {t("import.target_auto")} }
                            for v in vaults.iter().filter(|v| v.role.can_write()) {
                                option { key: "{v.id}", value: "{v.id}", "{v.name}" }
                            }
                        }
                    }
                    if needs_password {
                        div { class: "form-group",
                            label { class: "label", {t("import.password")} }
                            PasswordInput { value: password(), oninput: move |v| password.set(v) }
                        }
                    }
                    button { class: "btn primary", onclick: run_import, Icon { name: "upload", size: 15 } {t("import.run")} }
                }
            }
        }
    }
}

/// Encrypted backups (with a reminder) and readable exports.
#[component]
fn ExportSection() -> Element {
    let mut format = use_signal(|| "encrypted".to_string());
    let mut password = use_signal(String::new);
    let mut confirm = use_signal(String::new);
    let mut reset = use_signal(|| 0u32);
    let mut error = use_signal(|| None::<String>);
    let prefs = PREFS.read().clone();
    let last =
        if prefs.last_backup_at > 0 { relative_time(prefs.last_backup_at) } else { t("backup.never").to_string() };
    let run_export = move |_| {
        let fmt = format();
        let (pw, cf) = (password(), confirm());
        if fmt == "encrypted" {
            if let Err(e) = check_backup_password(&pw, &cf) {
                error.set(Some(e));
                return;
            }
        }
        error.set(None);
        spawn(async move {
            match save_backup(&fmt, pw).await {
                Ok(w) => {
                    toast(&format!("{} {w}", t("toast.saved_to")));
                    password.set(String::new());
                    confirm.set(String::new());
                    reset += 1;
                }
                Err(e) => error.set(Some(e)),
            }
        });
    };
    rsx! {
        div { class: "section",
            SectionTitle { text: t("settings.export") }
            div { class: "settings-row",
                div { class: "k",
                    div { class: "t", {t("backup.last")} }
                    div { class: "d", "{last}" }
                }
            }
            div { class: "settings-row",
                div { class: "k",
                    div { class: "t", {t("backup.remind")} }
                    div { class: "d", {t("backup.remind_desc")} }
                }
                select { class: "input",
                    onchange: move |e| { if let Ok(n) = e.value().parse() { PREFS.write().backup_reminder_days = n; save_prefs(); } },
                    for (days , label) in [(14u32, t("backup.every_2_weeks")), (30, t("backup.every_month")), (90, t("backup.every_3_months")), (0, t("settings.never"))] {
                        option { key: "{days}", value: "{days}", selected: prefs.backup_reminder_days == days, "{label}" }
                    }
                }
            }
            div { class: "section-body",
                p { class: "small muted", style: "margin-top:0;line-height:1.5", {t("backup.explain")} }
                if let Some(err) = error() { div { class: "error-box", "{err}" } }
                div { class: "form-group",
                    select { class: "input", onchange: move |e| format.set(e.value()),
                        option { value: "encrypted", selected: format() == "encrypted", {t("export.encrypted")} }
                        option { value: "json", selected: format() == "json", {t("export.json")} }
                        option { value: "csv", selected: format() == "csv", {t("export.csv")} }
                    }
                }
                if format() == "encrypted" {
                    div { class: "form-group",
                        label { class: "label", {t("export.password")} }
                        PasswordInput { value: password(), oninput: move |v| password.set(v), reset: reset() }
                    }
                    div { class: "form-group",
                        label { class: "label", {t("create.confirm")} }
                        PasswordInput { value: confirm(), oninput: move |v| confirm.set(v), reset: reset() }
                    }
                } else {
                    div { class: "warn-box small", {t("export.plain_warning")} }
                }
                button { class: "btn", onclick: run_export, Icon { name: "download", size: 15 } {t("export.run")} }
            }
        }
    }
}

/// A backup password must be at least 8 characters and typed twice the same.
pub fn check_backup_password(password: &str, confirm: &str) -> Result<(), String> {
    if password.chars().count() < 8 {
        Err(t("create.err_short").into())
    } else if password != confirm {
        Err(t("create.err_mismatch").into())
    } else {
        Ok(())
    }
}

#[component]
fn UpdatesSection() -> Element {
    use crate::updater::{self, Mode};
    let mode = use_hook(updater::mode);
    if mode == Mode::Off {
        return rsx! {};
    }
    let auto = PREFS.read().auto_update;
    let toggle = move |_| {
        let on = !PREFS.peek().auto_update;
        PREFS.write().auto_update = on;
        save_prefs();
        if on {
            spawn(updater::check(true));
        }
    };
    let (auto_title, auto_desc) = match mode {
        Mode::Install => (t("update.auto_install"), t("update.auto_install_desc")),
        _ => (t("update.auto_notify"), t("update.auto_notify_desc")),
    };
    rsx! {
        div { class: "section",
            SectionTitle { text: t("update.title") }
            UpdateStatusRow {}
            div { class: "settings-row",
                div { class: "k",
                    div { class: "t", {auto_title} }
                    div { class: "d", {auto_desc} }
                }
                button { class: either(auto, "btn small", "btn small primary"), onclick: toggle,
                    {either(auto, t("common.turn_off"), t("common.turn_on"))}
                }
            }
        }
    }
}

/// The version, what the last check found and what can be done about it:
/// in Settings and in the window "Check for Updates…" of the menu bar opens.
#[component]
fn UpdateStatusRow() -> Element {
    use crate::updater::{self, Status, STATUS};
    let status = STATUS.read().clone();
    let version = twosecret_core::VERSION;
    let with_version = |key: &str, v: &str| t(key).replace("{version}", v);
    let text = match &status {
        Status::Idle => t("update.idle").to_string(),
        Status::Checking => t("update.checking").to_string(),
        Status::UpToDate => t("update.up_to_date").to_string(),
        Status::Available { version, installable: true, .. } => with_version("update.available", version),
        Status::Available { version, .. } => {
            format!("{} {}", with_version("update.available", version), t("update.manual"))
        }
        Status::Downloading { version } => with_version("update.downloading", version),
        Status::Ready { version, .. } => with_version("update.ready", version),
        Status::Failed(e) => format!("{} {e}", t("update.failed")),
    };
    let notes = match &status {
        Status::Available { notes, .. } | Status::Ready { notes, .. } => Some(notes.clone()),
        _ => None,
    };
    rsx! {
        div { class: "settings-row",
            div { class: "k",
                div { class: "t", "2Secret {version}" }
                div { class: "d", "{text}" }
                if let Some(url) = notes {
                    div { class: "d",
                        a { href: "#", onclick: move |e| { e.prevent_default(); platform::open_url(&url); }, {t("update.whats_new")} }
                    }
                }
            }
            match status {
                Status::Available { installable: true, .. } => rsx! {
                    button { class: "btn small primary", onclick: move |_| { spawn(updater::install()); }, Icon { name: "download", size: 15 } {t("update.install")} }
                },
                Status::Available { download, .. } => rsx! {
                    button { class: "btn small primary", onclick: move |_| platform::open_url(&download), Icon { name: "download", size: 15 } {t("update.download")} }
                },
                Status::Ready { .. } => rsx! {
                    button { class: "btn small primary", onclick: move |_| updater::restart(), {t("update.restart")} }
                },
                Status::Checking | Status::Downloading { .. } => rsx! {
                    button { class: "btn small", disabled: true, {t("update.check")} }
                },
                _ => rsx! {
                    button { class: "btn small", onclick: move |_| { spawn(updater::check(false)); }, {t("update.check")} }
                },
            }
        }
    }
}

/// Desktop: "Check for Updates…" in the menu bar, signed in or not.
#[component]
pub fn UpdatesModal() -> Element {
    rsx! {
        ModalFrame { title: t("update.title"),
            footer: rsx! {
                button { class: "btn", onclick: move |_| *MODAL.write() = None, {t("common.close")} }
            },
            UpdateStatusRow {}
        }
    }
}

#[component]
fn AboutSection() -> Element {
    rsx! {
        div { class: "section",
            SectionTitle { text: t("settings.about") }
            div { class: "section-body", AboutBody {} }
        }
    }
}

/// Desktop: "About 2Secret" in the menu bar, signed in or not.
#[component]
pub fn AboutModal() -> Element {
    rsx! {
        ModalFrame { title: t("menu.about"),
            footer: rsx! {
                button { class: "btn", onclick: move |_| *MODAL.write() = None, {t("common.close")} }
            },
            AboutBody {}
        }
    }
}

/// The version, what 2Secret is and its links: in Settings and in the
/// window "About 2Secret" of the menu bar opens.
#[component]
fn AboutBody() -> Element {
    let version = twosecret_core::VERSION;
    let platform_name = match platform::kind() {
        platform::Kind::Desktop => std::env::consts::OS,
        platform::Kind::Web => "web",
        platform::Kind::Mobile => "mobile",
    };
    rsx! {
                p { style: "margin-top:0", strong { "2Secret {version}" } " · {platform_name}" }
                InstallLocation {}
                p { class: "small muted", style: "line-height:1.6", {t("about.text")} }
                p { class: "small",
                    a { href: "#", onclick: move |e| { e.prevent_default(); platform::open_url("https://github.com/joostiphone/2Secret"); }, "github.com/joostiphone/2Secret" }
                    " · FSL-1.1-ALv2"
                }
                p { class: "small",
                    {t("about.community")}
                    " "
                    a { href: "#", onclick: move |e| { e.prevent_default(); platform::open_url("https://www.reddit.com/r/2Secret/"); }, "r/2Secret" }
                }
                p { class: "small",
                    a { href: "#", onclick: move |e| { e.prevent_default(); platform::open_url(&legal_url("terms")); }, {t("about.terms")} }
                    " · "
                    a { href: "#", onclick: move |e| { e.prevent_default(); platform::open_url(&legal_url("privacy")); }, {t("about.privacy")} }
                }
    }
}

/// Desktop: where this 2Secret is installed, so a second installation (the
/// Windows setup next to an .msi of 1.7.0 or older, say) shows which one runs.
#[component]
fn InstallLocation() -> Element {
    #[cfg(feature = "desktop")]
    if let Some(location) = install_location() {
        // Windows: the .msi (up to 1.7.0) installed into Program Files for
        // everyone, the setup installs into the user's folder, where 2Secret
        // can update itself.
        #[cfg(windows)]
        let kind = {
            let program_files = std::env::var("ProgramFiles").unwrap_or_default().to_lowercase();
            let msi = !program_files.is_empty() && location.to_lowercase().starts_with(&program_files);
            format!(" · {}", t(if msi { "about.install_msi" } else { "about.install_setup" }))
        };
        #[cfg(not(windows))]
        let kind = String::new();
        return rsx! {
            p { class: "small muted", style: "overflow-wrap:anywhere",
                {t("about.installed_in")} " " span { class: "mono", "{location}" } "{kind}"
            }
        };
    }
    rsx! {}
}

/// The program's folder on Windows, the app bundle on macOS, the AppImage
/// or the program on Linux and the BSDs.
#[cfg(feature = "desktop")]
fn install_location() -> Option<String> {
    if let Some(appimage) = std::env::var_os("APPIMAGE").filter(|_| cfg!(target_os = "linux")) {
        return Some(std::path::PathBuf::from(appimage).display().to_string());
    }
    let exe = std::env::current_exe().ok()?;
    let location = if cfg!(windows) {
        exe.parent()?.to_path_buf()
    } else if cfg!(target_os = "macos") {
        exe.ancestors().find(|p| p.extension().is_some_and(|e| e == "app")).unwrap_or(&exe).to_path_buf()
    } else {
        exe
    };
    Some(location.display().to_string())
}

#[component]
fn DangerSection() -> Element {
    let mut deleting = use_signal(|| false);
    let mut password = use_signal(String::new);
    let linked = SESSION.read().as_ref().is_some_and(|s| s.server().is_some() && s.server_token().is_some());
    let delete_account = move |_| {
        let pw = password();
        let (Some(session), Some(sk)) = (session_copy(), secret_key()) else { return };
        spawn(async move {
            busy(t("busy.working"));
            let (mut session, keys) = platform::run_heavy(move || {
                let k = session.verify_password(&pw, &sk);
                (session, k)
            })
            .await;
            let result = match keys {
                Ok(k) => twosecret_client::delete_server_account_with_keys(&mut session, &k)
                    .await
                    .map_err(|e| client_error(&e)),
                Err(e) => Err(core_error(&e)),
            };
            unbusy();
            match result {
                Ok(()) => {
                    install_session(session);
                    deleting.set(false);
                    toast(t("toast.account_deleted"));
                }
                Err(e) => toast_err(&e),
            }
        });
    };
    rsx! {
        div { class: "section",
            SectionTitle { text: t("settings.danger") }
            if linked {
                div { class: "settings-row",
                    div { class: "k",
                        div { class: "t", {t("settings.delete_account")} }
                        div { class: "d", {t("settings.delete_account_desc")} }
                    }
                    button { class: "btn small danger", onclick: move |_| deleting.toggle(), {t("common.delete")} }
                }
                if deleting() {
                    div { class: "section-body",
                        div { class: "form-group",
                            label { class: "label", {t("common.master_password")} }
                            PasswordInput { value: password(), oninput: move |v| password.set(v) }
                        }
                        button { class: "btn danger", onclick: delete_account, {t("settings.delete_account_confirm")} }
                    }
                }
            }
            div { class: "settings-row",
                div { class: "k",
                    div { class: "t", {t("settings.forget")} }
                    div { class: "d", {t("settings.forget_desc")} }
                }
                button { class: "btn small danger", onclick: move |_| *MODAL.write() = Some(Modal::ForgetDevice), {t("settings.forget_button")} }
            }
        }
    }
}
