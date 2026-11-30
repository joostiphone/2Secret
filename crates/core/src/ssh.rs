//! SSH key generation for SSH Key items.

use rand::rngs::OsRng;
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};
use zeroize::Zeroizing;

use crate::item::{Category, Item};
use crate::{Error, Result};

/// A freshly generated key pair in OpenSSH formats.
pub struct SshKeyPair {
    pub private_key: Zeroizing<String>,
    pub public_key: String,
    pub fingerprint: String,
    pub key_type: String,
}

/// Generate a new Ed25519 key pair.
pub fn generate_ed25519(comment: &str) -> Result<SshKeyPair> {
    let mut key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).map_err(|e| Error::invalid(e.to_string()))?;
    key.set_comment(comment);
    let private_key = key.to_openssh(LineEnding::LF).map_err(|e| Error::invalid(e.to_string()))?;
    let public_key = key.public_key().to_openssh().map_err(|e| Error::invalid(e.to_string()))?;
    Ok(SshKeyPair {
        private_key,
        public_key,
        fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        key_type: "ed25519".into(),
    })
}

/// Fill an SSH Key item with a new key pair.
pub fn fill_item(item: &mut Item, comment: &str) -> Result<()> {
    if item.category != Category::SshKey {
        return Err(Error::invalid("only SSH Key items can hold a generated key"));
    }
    let pair = generate_ed25519(comment)?;
    item.set_value("private_key", &pair.private_key);
    item.set_value("public_key", &pair.public_key);
    item.set_value("fingerprint", &pair.fingerprint);
    item.set_value("key_type", &pair.key_type);
    Ok(())
}

/// Whether an SSH Key item holds an RSA key, judged by its public key, key
/// type or private key. Ed25519 keys are smaller and faster, and a new way to
/// factor large numbers, which would break RSA, would not affect them.
pub fn is_rsa(item: &Item) -> bool {
    if item.category != Category::SshKey {
        return false;
    }
    let public = item.value("public_key").unwrap_or_default().trim_start();
    let key_type = item.value("key_type").unwrap_or_default().to_ascii_lowercase();
    let private = item.value("private_key").unwrap_or_default();
    public.starts_with("ssh-rsa ")
        || key_type.contains("rsa")
        || private.contains("BEGIN RSA PRIVATE KEY")
        || (private.contains("BEGIN OPENSSH PRIVATE KEY")
            && PrivateKey::from_openssh(private.trim()).is_ok_and(|k| matches!(k.algorithm(), Algorithm::Rsa { .. })))
}

/// A new SSH Key item with an Ed25519 key to take the place of `old` (which
/// stays, until nothing uses it anymore): the same title with "(Ed25519)",
/// websites and tags, and the comment of the old public key.
pub fn ed25519_successor(old: &Item) -> Result<Item> {
    let title = old.title.trim();
    let mut item = Item::new(Category::SshKey, &format!("{title} (Ed25519)"));
    item.urls = old.urls.clone();
    item.tags = old.tags.clone();
    // "ssh-rsa AAAA… comment": the comment says whose key it is.
    let public = old.value("public_key").unwrap_or_default();
    let comment = public.split_whitespace().skip(2).collect::<Vec<_>>().join(" ");
    let comment = if !comment.is_empty() {
        comment
    } else if !title.is_empty() {
        title.to_string()
    } else {
        "2secret".to_string()
    };
    fill_item(&mut item, &comment)?;
    Ok(item)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ssh_item(field: &str, value: &str) -> Item {
        let mut item = Item::new(Category::SshKey, "Old server");
        item.set_value(field, value);
        item
    }

    #[test]
    fn recognises_rsa_keys() {
        assert!(is_rsa(&ssh_item("public_key", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ old@server")));
        assert!(is_rsa(&ssh_item("key_type", "RSA")));
        assert!(is_rsa(&ssh_item(
            "private_key",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEow…\n-----END RSA PRIVATE KEY-----"
        )));
        let mut ed = Item::new(Category::SshKey, "New");
        fill_item(&mut ed, "x").unwrap();
        assert!(!is_rsa(&ed));
        assert!(!is_rsa(&Item::new(Category::SshKey, "Empty")));
        let mut login = Item::new(Category::Login, "Site");
        login.set_value("key_type", "rsa");
        assert!(!is_rsa(&login));
    }

    #[cfg(feature = "ssh-agent")]
    #[test]
    fn recognises_an_openssh_rsa_private_key_alone() {
        let key = PrivateKey::random(&mut OsRng, Algorithm::Rsa { hash: None }).unwrap();
        let pem = key.to_openssh(LineEnding::LF).unwrap();
        assert!(is_rsa(&ssh_item("private_key", &pem)));
    }

    #[test]
    fn an_ed25519_successor_keeps_websites_tags_and_comment() {
        let mut old = ssh_item("public_key", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ deploy@build server");
        old.urls = vec!["https://git.example.com".into()];
        old.tags = vec!["work".into()];
        let new = ed25519_successor(&old).unwrap();
        assert_eq!(new.title, "Old server (Ed25519)");
        assert_eq!((new.urls.clone(), new.tags.clone()), (old.urls.clone(), old.tags.clone()));
        assert!(new.value("public_key").unwrap().starts_with("ssh-ed25519 "));
        assert!(new.value("public_key").unwrap().ends_with(" deploy@build server"));
        assert!(!is_rsa(&new));
        assert_ne!(new.id, old.id);
    }

    #[test]
    fn generates_openssh_keys() {
        let pair = generate_ed25519("me@laptop").unwrap();
        assert!(pair.private_key.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(pair.public_key.starts_with("ssh-ed25519 "));
        assert!(pair.public_key.ends_with(" me@laptop"));
        assert!(pair.fingerprint.starts_with("SHA256:"));
        let parsed = PrivateKey::from_openssh(pair.private_key.as_bytes()).unwrap();
        assert_eq!(parsed.public_key().to_openssh().unwrap(), pair.public_key);

        let mut item = Item::new(Category::SshKey, "Server");
        fill_item(&mut item, "x").unwrap();
        assert!(item.value("public_key").unwrap().starts_with("ssh-ed25519"));
        assert!(fill_item(&mut Item::new(Category::Login, "x"), "x").is_err());
    }
}
