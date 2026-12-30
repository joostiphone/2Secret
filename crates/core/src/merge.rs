//! Merge two items into one, for example the same login saved twice or
//! brought in twice by an import.
//!
//! The item kept gets everything of the other one that it lacks: fields,
//! websites, tags, notes, attachments, passkeys and the password history.
//! Where both have a different value, [`conflicts`] lists it and the person
//! picks per field what the merged item holds ([`Pick`]). No password is
//! lost: the password that is not kept goes to the password history.
//! [`Session::merge_into`](crate::Session::merge_into) saves the result and
//! moves the other item to the trash.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::item::{Field, FieldKind, Item};

/// The [`Conflict::key`] of the title.
pub const TITLE: &str = "title";

/// What the merged item holds where both items have a different value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Pick {
    /// The value of the item kept.
    #[default]
    Keep,
    /// The value of the other item.
    Other,
    /// Both: the other value goes in an extra field with the same name.
    Both,
}

impl Pick {
    pub fn parse(s: &str) -> Option<Pick> {
        match s.trim().to_lowercase().as_str() {
            "keep" => Some(Pick::Keep),
            "other" => Some(Pick::Other),
            "both" => Some(Pick::Both),
            _ => None,
        }
    }
}

/// A field (or the title) that has a different value in each item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conflict {
    /// The id of the field in the item kept, or [`TITLE`].
    pub key: String,
    pub label: String,
    pub kind: FieldKind,
    /// The value in the item kept.
    pub keep: String,
    /// The value in the other item.
    pub other: String,
}

impl Conflict {
    /// An item has one title: there is no "both".
    pub fn can_keep_both(&self) -> bool {
        self.key != TITLE
    }
}

/// The same field in both items: the same id (the fields of the templates),
/// or custom fields of the same kind and name.
fn same_field(a: &Field, b: &Field) -> bool {
    a.id == b.id
        || (a.is_custom() && b.is_custom() && a.kind == b.kind && a.label.trim().eq_ignore_ascii_case(b.label.trim()))
}

/// Pair the other item's fields that have a value with the kept item's
/// fields: the index of the same field in `keep`, or `None` for a field it
/// lacks. Each field of `keep` is paired once.
fn pairs<'a>(keep: &Item, other: &'a Item) -> Vec<(Option<usize>, &'a Field)> {
    let mut used = vec![false; keep.fields.len()];
    other
        .fields
        .iter()
        .filter(|f| !f.value.trim().is_empty())
        .map(|o| {
            let i = (0..keep.fields.len()).find(|&i| !used[i] && same_field(&keep.fields[i], o));
            if let Some(i) = i {
                used[i] = true;
            }
            (i, o)
        })
        .collect()
}

/// Where the two items differ: the title, and the fields both have with a
/// different value. Everything else is combined without asking.
pub fn conflicts(keep: &Item, other: &Item) -> Vec<Conflict> {
    let mut out = Vec::new();
    if !keep.title.trim().eq_ignore_ascii_case(other.title.trim()) && !other.title.trim().is_empty() {
        out.push(Conflict {
            key: TITLE.into(),
            label: "Title".into(),
            kind: FieldKind::Text,
            keep: keep.title.clone(),
            other: other.title.clone(),
        });
    }
    for (i, o) in pairs(keep, other) {
        let Some(k) = i.map(|i| &keep.fields[i]) else { continue };
        if !k.value.trim().is_empty() && k.value.trim() != o.value.trim() {
            out.push(Conflict {
                key: k.id.clone(),
                label: k.label.clone(),
                kind: k.kind,
                keep: k.value.clone(),
                other: o.value.clone(),
            });
        }
    }
    out
}

/// `other` merged into `keep`, with `picks` (by [`Conflict::key`]) deciding
/// the conflicts; a conflict without a pick keeps the value of `keep`.
pub fn merge(keep: &Item, other: &Item, picks: &HashMap<String, Pick>) -> Item {
    let pick = |key: &str| picks.get(key).copied().unwrap_or_default();
    let mut merged = keep.clone();
    if pick(TITLE) == Pick::Other && !other.title.trim().is_empty() {
        merged.title = other.title.clone();
    }

    let mut extra: Vec<Field> = Vec::new();
    for (i, o) in pairs(keep, other) {
        let Some(i) = i else {
            extra.push(o.clone());
            continue;
        };
        let k = &mut merged.fields[i];
        if k.value.trim().is_empty() {
            k.value = o.value.clone();
            k.generator = k.generator.take().or_else(|| o.generator.clone());
            continue;
        }
        if k.value.trim() == o.value.trim() {
            continue;
        }
        match pick(&k.id) {
            Pick::Keep => {}
            Pick::Other => {
                k.value = o.value.clone();
                k.generator = o.generator.clone();
            }
            Pick::Both => {
                let mut f = Field::custom(&k.label, k.kind, &o.value);
                f.section = k.section.clone();
                f.generator = o.generator.clone();
                extra.push(f);
            }
        }
    }
    for mut f in extra {
        // The other item's field may have an id the merged one already has.
        if merged.fields.iter().any(|m| m.id == f.id) {
            let fresh = Field::custom(&f.label, f.kind, "");
            f.id = fresh.id.clone();
        }
        merged.fields.push(f);
    }

    // No password is lost: the ones not kept go to the password history.
    crate::sync::merge_password_history(&mut merged, other);
    crate::sync::merge_password_history(&mut merged, keep);
    if merged.password().is_some() && merged.password() == other.password() && merged.password() != keep.password() {
        merged.password_changed_at = other.password_changed_at;
    }

    for url in &other.urls {
        if !url.trim().is_empty() && !merged.urls.iter().any(|u| u.trim().eq_ignore_ascii_case(url.trim())) {
            merged.urls.push(url.clone());
        }
    }
    for tag in &other.tags {
        if !merged.tags.iter().any(|t| t.trim().eq_ignore_ascii_case(tag.trim())) {
            merged.tags.push(tag.clone());
        }
    }
    let (ours, theirs) = (merged.notes.trim().to_string(), other.notes.trim());
    if ours.is_empty() {
        merged.notes = other.notes.clone();
    } else if !theirs.is_empty() && !ours.contains(theirs) {
        merged.notes = format!("{ours}\n\n{theirs}");
    }
    for a in &other.attachments {
        if !merged.attachments.iter().any(|m| m.id == a.id || (m.name == a.name && m.data == a.data)) {
            merged.attachments.push(a.clone());
        }
    }
    for p in &other.passkeys {
        if !merged.passkeys.iter().any(|m| m.credential_id == p.credential_id) {
            merged.passkeys.push(p.clone());
        }
    }
    merged.favorite |= other.favorite;
    if other.created_at > 0 && (merged.created_at == 0 || other.created_at < merged.created_at) {
        merged.created_at = other.created_at;
    }
    if merged.icon.is_none() {
        merged.icon = other.icon.clone();
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::item::{Attachment, Category};

    fn picks(list: &[(&str, Pick)]) -> HashMap<String, Pick> {
        list.iter().map(|(k, p)| (k.to_string(), *p)).collect()
    }

    #[test]
    fn lists_only_real_conflicts() {
        let mut a = Item::login("GitHub", "joost", "old-password-1", Some("https://github.com"));
        let mut b = Item::login("github.com", "joost", "new-password-2", Some("https://github.com/login"));
        a.fields.push(Field::custom("PIN", FieldKind::Concealed, "1234"));
        b.fields.push(Field::custom("pin", FieldKind::Concealed, "1234"));
        b.fields.push(Field::custom("Recovery", FieldKind::Text, "abc"));
        let keys: Vec<String> = conflicts(&a, &b).into_iter().map(|c| c.key).collect();
        assert_eq!(keys, vec![TITLE.to_string(), "password".to_string()]);
        // The same title in other letters is no conflict.
        b.title = "GITHUB".into();
        assert_eq!(conflicts(&a, &b).len(), 1);
        a.set_value("password", "");
        assert!(conflicts(&a, &b).is_empty());
    }

    #[test]
    fn combines_everything_and_keeps_every_password() {
        let mut a = Item::login("GitHub", "joost", "old-password-1", Some("https://github.com"));
        a.tags = vec!["work".into()];
        a.notes = "First note".into();
        a.created_at = 200;
        let mut b = Item::login("GitHub (import)", "", "new-password-2", Some("https://github.com/login"));
        b.tags = vec!["Work".into(), "dev".into()];
        b.notes = "Second note".into();
        b.favorite = true;
        b.created_at = 100;
        b.set_value("totp", "JBSWY3DPEHPK3PXP");
        b.attachments.push(Attachment::new("codes.txt", "text/plain", b"123").unwrap());
        b.password_history.push(crate::item::PasswordHistoryEntry { value: "older-password-0".into(), changed_at: 50 });

        let merged = merge(&a, &b, &HashMap::new());
        assert_eq!(merged.id, a.id);
        assert_eq!(merged.title, "GitHub");
        assert_eq!(merged.username(), Some("joost"));
        assert_eq!(merged.password(), Some("old-password-1"));
        assert_eq!(merged.totp_secret(), Some("JBSWY3DPEHPK3PXP"));
        assert_eq!(merged.urls, vec!["https://github.com", "https://github.com/login"]);
        assert_eq!(merged.tags, vec!["work", "dev"]);
        assert_eq!(merged.notes, "First note\n\nSecond note");
        assert_eq!(merged.attachments.len(), 1);
        assert!(merged.favorite);
        assert_eq!(merged.created_at, 100);
        let history: Vec<&str> = merged.password_history.iter().map(|h| h.value.as_str()).collect();
        assert!(history.contains(&"new-password-2") && history.contains(&"older-password-0"));

        // Taking the other password puts the kept one in the history.
        let merged = merge(&a, &b, &picks(&[(TITLE, Pick::Other), ("password", Pick::Other)]));
        assert_eq!(merged.title, "GitHub (import)");
        assert_eq!(merged.password(), Some("new-password-2"));
        assert!(merged.password_history.iter().any(|h| h.value == "old-password-1"));
        assert!(!merged.password_history.iter().any(|h| h.value == "new-password-2"));
    }

    #[test]
    fn keeps_both_values() {
        let mut a = Item::new(Category::Server, "Server");
        a.fields.push(Field::custom("Note", FieldKind::Text, "one"));
        let mut b = Item::new(Category::Server, "Server");
        b.fields.push(Field::custom("Note", FieldKind::Text, "two"));
        b.fields.push(Field::custom("Note", FieldKind::Text, "three"));
        let key = conflicts(&a, &b)[0].key.clone();
        let merged = merge(&a, &b, &picks(&[(&key, Pick::Both)]));
        let notes: Vec<&str> = merged.fields.iter().filter(|f| f.label == "Note").map(|f| f.value.as_str()).collect();
        assert_eq!(notes, vec!["one", "two", "three"]);
        let mut ids: Vec<&str> = merged.fields.iter().map(|f| f.id.as_str()).collect();
        let n = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), n, "every field keeps its own id");
    }
}
