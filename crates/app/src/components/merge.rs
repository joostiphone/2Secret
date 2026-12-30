//! Merge two items into one (`twosecret_core::merge`): pick the other item,
//! choose per field where they differ, and the other one goes to the trash.

use std::collections::{HashMap, HashSet};

use dioxus::prelude::*;
use twosecret_core::item::{FieldKind, Item};
use twosecret_core::merge::{conflicts, Conflict, Pick, TITLE};

use crate::components::widgets::*;
use crate::i18n::{field_label, t};
use crate::icons::{either, Icon, ItemAvatar};
use crate::state::*;

fn close() {
    *MODAL.write() = None;
}

/// The items `id` can be merged with: not in the trash, in a vault this
/// person can change, matching `query`; those for the same website or with
/// the same title first.
fn candidates(id: &str, query: &str) -> Vec<Item> {
    let session = SESSION.peek();
    let Some(s) = session.as_ref() else { return Vec::new() };
    let Some(this) = s.item(id) else { return Vec::new() };
    let host = this.host();
    let title = this.title.trim().to_lowercase();
    let mut out: Vec<Item> = s
        .all_items()
        .filter(|(v, i)| i.id != id && !i.is_trashed() && s.vault(v).is_some_and(|v| v.role.can_write()))
        .filter(|(_, i)| i.matches(query))
        .map(|(_, i)| i.clone())
        .collect();
    out.sort_by_key(|i| {
        let same_site = host.is_some() && i.host() == host;
        let same_title = i.title.trim().to_lowercase() == title;
        (!same_site, !same_title, i.title.to_lowercase())
    });
    out.truncate(50);
    out
}

/// The name of a conflicting field, as the item view shows it.
fn conflict_label(keep: &Item, c: &Conflict) -> String {
    if c.key == TITLE {
        return t("merge.title_field").to_string();
    }
    keep.fields.iter().find(|f| f.id == c.key).map(field_label).unwrap_or_else(|| c.label.clone())
}

/// A value of a conflict: hidden ones as dots until shown.
fn shown(kind: FieldKind, value: &str, reveal: bool) -> String {
    if kind.is_secret() && !reveal {
        "••••••••".into()
    } else {
        value.to_string()
    }
}

/// Merge another item into `id`. `other`: the other item when it is already
/// chosen (two items picked in the list).
#[component]
pub fn MergeItemModal(id: String, other: Option<String>) -> Element {
    let mut keep = use_signal(|| id.clone());
    let mut other = use_signal(|| other.clone());
    let mut query = use_signal(String::new);
    let mut picks = use_signal(HashMap::<String, Pick>::new);
    let mut revealed = use_signal(HashSet::<String>::new);

    let items = {
        let session = SESSION.read();
        let s = session.as_ref();
        let get = |id: &str| s.and_then(|s| s.item(id).cloned());
        (get(&keep()), other().as_deref().and_then(get))
    };
    let (Some(kept), chosen) = items else { return rsx! {} };

    let Some(second) = chosen else {
        // Step one: which item goes into this one.
        let list = candidates(&keep(), &query());
        return rsx! {
            ModalFrame { title: t("merge.title"),
                p { {t("merge.pick").replace("{title}", &kept.title)} }
                input { class: "input", placeholder: t("list.search"), value: "{query}", autofocus: true,
                    oninput: move |e| query.set(e.value()),
                }
                div { style: "margin-top:12px",
                    if list.is_empty() {
                        p { class: "muted", {t("merge.none")} }
                    }
                    for item in list {
                        button { class: "choice compact", key: "{item.id}",
                            onclick: {
                                let id = item.id.clone();
                                move |_| {
                                    picks.write().clear();
                                    other.set(Some(id.clone()));
                                }
                            },
                            ItemAvatar { category: item.category, title: item.title.clone(), size: 32,
                                icon: item.icon.as_ref().and_then(|i| i.safe_image()).map(str::to_string) }
                            div { class: "grow", style: "min-width:0;text-align:left",
                                div { class: "t", "{item.title}" }
                                div { class: "d", "{item.subtitle()}" }
                            }
                        }
                    }
                }
            }
        };
    };

    // Step two: what to keep where they differ.
    let found = conflicts(&kept, &second);
    let merge = {
        let (keep_id, other_id) = (kept.id.clone(), second.id.clone());
        move |_| {
            let chosen = picks();
            if mutate(|s| s.merge_into(&keep_id, &other_id, &chosen)).is_some() {
                *SELECTED.write() = Some(keep_id.clone());
                *PICKED.write() = None;
                toast(t("toast.merged"));
                close();
            }
        }
    };
    let swap = {
        let (keep_id, other_id) = (kept.id.clone(), second.id.clone());
        move |_| {
            keep.set(other_id.clone());
            other.set(Some(keep_id.clone()));
            picks.write().clear();
        }
    };
    rsx! {
        ModalFrame { title: t("merge.title"),
            footer: rsx! {
                button { class: "btn", onclick: move |_| other.set(None), {t("common.back")} }
                button { class: "btn primary", onclick: merge,
                    Icon { name: "merge", size: 16 }
                    {t("merge.do")}
                }
            },
            p { {t("merge.into").replace("{other}", &second.title).replace("{keep}", &kept.title)} }
            button { class: "btn ghost small", onclick: swap,
                Icon { name: "refresh", size: 14 }
                {t("merge.swap").replace("{other}", &second.title)}
            }
            if found.is_empty() {
                p { class: "muted", {t("merge.no_conflicts")} }
            } else {
                p { class: "muted", {t("merge.conflicts")} }
            }
            for c in found {
                {
                    let key = c.key.clone();
                    let picked = picks.read().get(&key).copied().unwrap_or_default();
                    let reveal = revealed.read().contains(&key);
                    let label = conflict_label(&kept, &c);
                    let option = move |pick: Pick| {
                        let key = key.clone();
                        move |_| {
                            picks.write().insert(key.clone(), pick);
                        }
                    };
                    let toggle = {
                        let key = c.key.clone();
                        move |_| {
                            let mut r = revealed.write();
                            if !r.remove(&key) {
                                r.insert(key.clone());
                            }
                        }
                    };
                    rsx! {
                        div { key: "{c.key}", style: "margin:14px 0",
                            div { style: "display:flex;align-items:center;gap:8px;margin-bottom:6px",
                                div { class: "label grow", style: "margin:0", "{label}" }
                                if c.kind.is_secret() {
                                    button { class: "icon-btn", title: t("common.show"), onclick: toggle,
                                        Icon { name: either(reveal, "eye-off", "eye"), size: 16 }
                                    }
                                }
                            }
                            button { class: if picked == Pick::Keep { "choice compact on" } else { "choice compact" },
                                onclick: option(Pick::Keep),
                                div { style: "min-width:0;text-align:left",
                                    div { class: "d", "{kept.title}" }
                                    div { class: "t mono", style: "overflow-wrap:anywhere", {shown(c.kind, &c.keep, reveal)} }
                                }
                            }
                            button { class: if picked == Pick::Other { "choice compact on" } else { "choice compact" },
                                onclick: option(Pick::Other),
                                div { style: "min-width:0;text-align:left",
                                    div { class: "d", "{second.title}" }
                                    div { class: "t mono", style: "overflow-wrap:anywhere", {shown(c.kind, &c.other, reveal)} }
                                }
                            }
                            if c.can_keep_both() {
                                button { class: if picked == Pick::Both { "choice compact on" } else { "choice compact" },
                                    onclick: option(Pick::Both),
                                    div { style: "text-align:left", div { class: "t", {t("merge.both")} } }
                                }
                            }
                        }
                    }
                }
            }
            p { class: "muted small", {t("merge.explain").replace("{other}", &second.title)} }
        }
    }
}
