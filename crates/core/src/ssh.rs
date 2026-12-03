//! SSH key generation for SSH Key items, and the tip for RSA keys that are
//! too small.

use base64::Engine;
use rand::rngs::OsRng;
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey};
use zeroize::Zeroizing;

use crate::item::{Category, Item};
use crate::{Error, Result};

/// The size of the RSA keys 2Secret makes.
pub const RSA_BITS: usize = 4096;

/// RSA keys smaller than this get the tip to make a new key. Since the NSA's
/// advice of December 2026 to move to post-quantum cryptography right away,
/// RSA of 3072 bits or more is the stopgap for keys that cannot be
/// post-quantum yet, and 256-bit elliptic curves (Ed25519, P-256) are no
/// longer advised in its place.
pub const MIN_RSA_BITS: usize = 3072;

/// The kinds of key 2Secret can make for an SSH Key item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    /// RSA with [`RSA_BITS`] bits (the default).
    Rsa,
    Ed25519,
}

impl KeyKind {
    /// `rsa` or `ed25519`, as in an SSH Key item's key type field.
    pub fn id(self) -> &'static str {
        match self {
            KeyKind::Rsa => "rsa",
            KeyKind::Ed25519 => "ed25519",
        }
    }

    pub fn parse(s: &str) -> Option<KeyKind> {
        match s.trim().to_ascii_lowercase().as_str() {
            "rsa" | "rsa4096" | "rsa-4096" => Some(KeyKind::Rsa),
            "ed25519" => Some(KeyKind::Ed25519),
            _ => None,
        }
    }
}

/// A freshly generated key pair in OpenSSH formats.
pub struct SshKeyPair {
    pub private_key: Zeroizing<String>,
    pub public_key: String,
    pub fingerprint: String,
    pub key_type: String,
}

/// Generate a new key pair. An RSA key takes a moment (about a second on a
/// computer, longer on a phone or in a browser).
pub fn generate(kind: KeyKind, comment: &str) -> Result<SshKeyPair> {
    let algorithm = match kind {
        // ssh-key makes 4096-bit RSA keys.
        KeyKind::Rsa => Algorithm::Rsa { hash: None },
        KeyKind::Ed25519 => Algorithm::Ed25519,
    };
    let mut key = PrivateKey::random(&mut OsRng, algorithm).map_err(|e| Error::invalid(e.to_string()))?;
    key.set_comment(comment);
    let private_key = key.to_openssh(LineEnding::LF).map_err(|e| Error::invalid(e.to_string()))?;
    let public_key = key.public_key().to_openssh().map_err(|e| Error::invalid(e.to_string()))?;
    Ok(SshKeyPair {
        private_key,
        public_key,
        fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        key_type: kind.id().into(),
    })
}

/// Generate a new Ed25519 key pair.
pub fn generate_ed25519(comment: &str) -> Result<SshKeyPair> {
    generate(KeyKind::Ed25519, comment)
}

/// Fill an SSH Key item with a new key pair of the given kind.
pub fn fill_item(item: &mut Item, comment: &str, kind: KeyKind) -> Result<()> {
    if item.category != Category::SshKey {
        return Err(Error::invalid("only SSH Key items can hold a generated key"));
    }
    let pair = generate(kind, comment)?;
    item.set_value("private_key", &pair.private_key);
    item.set_value("public_key", &pair.public_key);
    item.set_value("fingerprint", &pair.fingerprint);
    item.set_value("key_type", &pair.key_type);
    Ok(())
}

/// Whether an SSH Key item holds an RSA key, judged by its public key, key
/// type or private key.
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

/// The size in bits of the RSA key in an SSH Key item, from its public key,
/// an OpenSSH private key or a PKCS #1 private key (`BEGIN RSA PRIVATE KEY`).
/// `None` when the item holds no RSA key whose size can be read (a private
/// key protected with a passphrase still has its public key in the clear).
pub fn rsa_bits(item: &Item) -> Option<usize> {
    if item.category != Category::SshKey {
        return None;
    }
    let public = item.value("public_key").unwrap_or_default();
    if let Ok(key) = PublicKey::from_openssh(public.trim()) {
        if let Some(rsa) = key.key_data().rsa() {
            return modulus_bits(rsa.n.as_positive_bytes()?);
        }
    }
    let private = item.value("private_key").unwrap_or_default();
    if private.contains("BEGIN OPENSSH PRIVATE KEY") {
        if let Ok(key) = PrivateKey::from_openssh(private.trim()) {
            if let Some(rsa) = key.public_key().key_data().rsa() {
                return modulus_bits(rsa.n.as_positive_bytes()?);
            }
        }
    }
    if private.contains("BEGIN RSA PRIVATE KEY") {
        return pkcs1_modulus_bits(private);
    }
    None
}

/// Whether an SSH Key item holds an RSA key of fewer than [`MIN_RSA_BITS`]
/// bits: the apps suggest making a new, larger key in its place.
pub fn rsa_too_small(item: &Item) -> bool {
    is_rsa(item) && rsa_bits(item).is_some_and(|bits| bits < MIN_RSA_BITS)
}

fn modulus_bits(n: &[u8]) -> Option<usize> {
    let first = n.iter().position(|b| *b != 0)?;
    Some((n.len() - first) * 8 - n[first].leading_zeros() as usize)
}

/// The modulus size of a PEM `RSA PRIVATE KEY` (PKCS #1: a SEQUENCE of the
/// version and then the modulus, both INTEGERs).
fn pkcs1_modulus_bits(pem: &str) -> Option<usize> {
    let body: String = pem
        .lines()
        .skip_while(|l| !l.contains("BEGIN RSA PRIVATE KEY"))
        .skip(1)
        .take_while(|l| !l.contains("END RSA PRIVATE KEY"))
        .filter(|l| !l.contains(':'))
        .collect::<String>()
        .split_whitespace()
        .collect();
    let der = base64::engine::general_purpose::STANDARD.decode(body).ok()?;
    let (tag, seq, _) = der_item(&der)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, _, rest) = der_item(seq)?;
    if tag != 0x02 {
        return None;
    }
    let (tag, modulus, _) = der_item(rest)?;
    if tag != 0x02 {
        return None;
    }
    modulus_bits(modulus)
}

/// One DER element: (tag, contents, what follows).
fn der_item(der: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = der.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n].iter().fold(0usize, |acc, b| (acc << 8) | *b as usize);
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// A new SSH Key item with a 4096-bit RSA key to take the place of `old`
/// (which stays, until nothing uses it anymore): the same title with
/// "(RSA 4096)", websites and tags, and the comment of the old public key.
pub fn rsa_successor(old: &Item) -> Result<Item> {
    let title = old.title.trim();
    let mut item = Item::new(Category::SshKey, &format!("{title} (RSA {RSA_BITS})"));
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
    fill_item(&mut item, &comment, KeyKind::Rsa)?;
    Ok(item)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::public::{KeyData, RsaPublicKey};
    use ssh_key::Mpint;

    fn ssh_item(field: &str, value: &str) -> Item {
        let mut item = Item::new(Category::SshKey, "Old server");
        item.set_value(field, value);
        item
    }

    /// An `ssh-rsa` public key line with a modulus of `bits` bits (not a
    /// real key: only its size matters here).
    fn rsa_public_line(bits: usize) -> String {
        let mut n = vec![0xa5u8; bits.div_ceil(8)];
        let spare = n.len() * 8 - bits;
        n[0] = (0xffu8 >> spare) & !(0x7fu8 >> spare);
        let key = RsaPublicKey {
            e: Mpint::from_positive_bytes(&[1, 0, 1]).unwrap(),
            n: Mpint::from_positive_bytes(&n).unwrap(),
        };
        let mut line = PublicKey::from(KeyData::Rsa(key)).to_openssh().unwrap();
        line.push_str(" old@server");
        line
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
        fill_item(&mut ed, "x", KeyKind::Ed25519).unwrap();
        assert!(!is_rsa(&ed));
        assert!(!is_rsa(&Item::new(Category::SshKey, "Empty")));
        let mut login = Item::new(Category::Login, "Site");
        login.set_value("key_type", "rsa");
        assert!(!is_rsa(&login));
    }

    #[test]
    fn reads_the_size_of_an_rsa_public_key() {
        for bits in [1024, 2047, 2048, 3071, 3072, 4096] {
            let item = ssh_item("public_key", &rsa_public_line(bits));
            assert_eq!(rsa_bits(&item), Some(bits));
            assert_eq!(rsa_too_small(&item), bits < MIN_RSA_BITS, "{bits} bits");
        }
        let mut ed = Item::new(Category::SshKey, "New");
        fill_item(&mut ed, "x", KeyKind::Ed25519).unwrap();
        assert_eq!(rsa_bits(&ed), None);
        assert!(!rsa_too_small(&ed));
        // RSA by its key type alone: the size is unknown, so no tip.
        assert!(!rsa_too_small(&ssh_item("key_type", "RSA")));
        assert_eq!(rsa_bits(&Item::new(Category::Login, "Site")), None);
    }

    #[test]
    fn reads_the_size_of_a_pkcs1_private_key() {
        // SEQUENCE { INTEGER 0, INTEGER modulus (2048 bits), INTEGER 65537 }
        let mut modulus = vec![0x00, 0xc3];
        modulus.extend(std::iter::repeat_n(0x5a, 255));
        let mut body = vec![0x02, 0x01, 0x00, 0x02, 0x82, 0x01, 0x01];
        body.extend(&modulus);
        body.extend([0x02, 0x03, 0x01, 0x00, 0x01]);
        let mut der = vec![0x30, 0x82, (body.len() >> 8) as u8, body.len() as u8];
        der.extend(body);
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let pem =
            format!("-----BEGIN RSA PRIVATE KEY-----\n{}\n{}\n-----END RSA PRIVATE KEY-----\n", &b64[..64], &b64[64..]);
        let item = ssh_item("private_key", &pem);
        assert_eq!(rsa_bits(&item), Some(2048));
        assert!(rsa_too_small(&item));
        assert_eq!(
            rsa_bits(&ssh_item(
                "private_key",
                "-----BEGIN RSA PRIVATE KEY-----\nnot base64\n-----END RSA PRIVATE KEY-----"
            )),
            None
        );
    }

    #[test]
    fn reads_the_size_of_an_openssh_rsa_private_key_alone() {
        let kp = ssh_key::private::RsaKeypair::random(&mut OsRng, 2048).unwrap();
        let key = PrivateKey::new(ssh_key::private::KeypairData::from(kp), "old@server").unwrap();
        let pem = key.to_openssh(LineEnding::LF).unwrap();
        let item = ssh_item("private_key", &pem);
        assert!(is_rsa(&item));
        assert_eq!(rsa_bits(&item), Some(2048));
        assert!(rsa_too_small(&item));
    }

    #[test]
    fn an_rsa_successor_keeps_websites_tags_and_comment() {
        let mut old = ssh_item("public_key", &rsa_public_line(2048).replace(" old@server", " deploy@build server"));
        old.urls = vec!["https://git.example.com".into()];
        old.tags = vec!["work".into()];
        let new = rsa_successor(&old).unwrap();
        assert_eq!(new.title, "Old server (RSA 4096)");
        assert_eq!((new.urls.clone(), new.tags.clone()), (old.urls.clone(), old.tags.clone()));
        assert!(new.value("public_key").unwrap().starts_with("ssh-rsa "));
        assert!(new.value("public_key").unwrap().ends_with(" deploy@build server"));
        assert_eq!(new.value("key_type"), Some("rsa"));
        assert_eq!(rsa_bits(&new), Some(RSA_BITS));
        assert!(is_rsa(&new) && !rsa_too_small(&new));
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
        fill_item(&mut item, "x", KeyKind::Ed25519).unwrap();
        assert!(item.value("public_key").unwrap().starts_with("ssh-ed25519"));
        assert!(fill_item(&mut Item::new(Category::Login, "x"), "x", KeyKind::Rsa).is_err());
        assert_eq!(KeyKind::parse("RSA"), Some(KeyKind::Rsa));
        assert_eq!(KeyKind::parse("ed25519"), Some(KeyKind::Ed25519));
        assert_eq!(KeyKind::parse("dsa"), None);
    }
}
