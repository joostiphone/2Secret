//! Signed updates.
//!
//! Every release carries `update.json`, which lists the installer the apps
//! update with for each platform, with its size and SHA-256, and two
//! signatures over its exact bytes: `update.json.sig` (Ed25519) and
//! `update.json.mldsa.sig` (ML-DSA-65, FIPS 204, which a quantum computer
//! can't forge). The Release workflow makes them with the private keys in
//! the `UPDATE_SIGNING_KEY` and `UPDATE_SIGNING_KEY_MLDSA` repository
//! secrets. An app only installs an update when:
//!
//! - the Ed25519 signature verifies with one of the public keys built into
//!   the app ([`public_keys`]), and so does the ML-DSA signature as soon as
//!   the app has ML-DSA keys built in ([`ml_dsa_public_keys`]): a changed
//!   manifest, or one from anywhere else, is rejected, and forging one
//!   signature is not enough;
//! - its version is newer than the running one, so an old (validly signed)
//!   manifest cannot downgrade the app to a version with known problems;
//! - the installer comes from this version's GitHub release and has exactly
//!   the signed size and SHA-256.

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, VerifyingKey};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::util::{hex, unb64};
use crate::{Error, Result};

/// The newest release's manifest (GitHub redirects to the release).
pub const MANIFEST_URL: &str = "https://github.com/joostiphone/2Secret/releases/latest/download/update.json";
/// Its signature.
pub const SIGNATURE_URL: &str = "https://github.com/joostiphone/2Secret/releases/latest/download/update.json.sig";
/// Its ML-DSA-65 signature.
pub const ML_DSA_SIGNATURE_URL: &str =
    "https://github.com/joostiphone/2Secret/releases/latest/download/update.json.mldsa.sig";
/// Largest ML-DSA signature file the apps download (3309 bytes in base64).
pub const MAX_ML_DSA_SIGNATURE_SIZE: u64 = 8 * 1024;
/// All releases, for people who update by hand.
pub const RELEASES_URL: &str = "https://github.com/joostiphone/2Secret/releases";
/// Largest manifest and installer the apps download.
pub const MAX_MANIFEST_SIZE: u64 = 64 * 1024;
pub const MAX_FILE_SIZE: u64 = 512 * 1024 * 1024;

/// Platform names in `update.json`.
pub mod target {
    /// The NSIS installer (`2Secret_<version>_x64-setup.exe`).
    pub const WINDOWS_X64: &str = "windows-x64";
    pub const MACOS_ARM64: &str = "macos-arm64";
    pub const MACOS_X64: &str = "macos-x64";
    pub const LINUX_X64_APPIMAGE: &str = "linux-x64-appimage";
    pub const ANDROID_ARM64: &str = "android-arm64";
    /// `2secret-v<version>-x86_64-unknown-linux-gnu.tar.gz` (server and CLI).
    pub const SERVER_LINUX_X64: &str = "server-linux-x64";
    /// `2secret-web-v<version>.tar.gz`, the web vault.
    pub const WEB: &str = "web";
}

const KEYS: &str = include_str!("update_keys.txt");
const ML_DSA_KEYS: &str = include_str!("update_keys_mldsa.txt");

/// The public keys whose signature the apps accept (more than one while the
/// signing key is being changed).
pub fn public_keys() -> Vec<[u8; 32]> {
    KEYS.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| unb64(l).ok()?.try_into().ok())
        .collect()
}

/// The ML-DSA-65 public keys whose signature the apps also require (1952
/// bytes each). None means only the Ed25519 signature is checked.
pub fn ml_dsa_public_keys() -> Vec<Vec<u8>> {
    ML_DSA_KEYS
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| unb64(l).ok())
        .filter(|k| EncodedVerifyingKey::<MlDsa65>::try_from(k.as_slice()).is_ok())
        .collect()
}

/// The keys an update has to be signed with: one of the Ed25519 keys, and
/// one of the ML-DSA keys if there are any.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Keys {
    pub ed25519: Vec<[u8; 32]>,
    pub ml_dsa: Vec<Vec<u8>>,
}

impl Keys {
    /// The keys built into this version.
    pub fn built_in() -> Self {
        Keys { ed25519: public_keys(), ml_dsa: ml_dsa_public_keys() }
    }
}

/// Whether `signature` (base64) is an ML-DSA-65 signature over `message`
/// by one of `keys`: pure ML-DSA with an empty context, as OpenSSL 3.5 makes
/// and checks them.
pub fn ml_dsa_verify(message: &[u8], signature: &str, keys: &[Vec<u8>]) -> bool {
    let Some(sig) = unb64(signature.trim())
        .ok()
        .and_then(|b| EncodedSignature::<MlDsa65>::try_from(b.as_slice()).ok())
        .and_then(|e| ml_dsa::Signature::<MlDsa65>::decode(&e))
    else {
        return false;
    };
    keys.iter().any(|k| {
        EncodedVerifyingKey::<MlDsa65>::try_from(k.as_slice())
            .is_ok_and(|e| ml_dsa::VerifyingKey::<MlDsa65>::decode(&e).verify_with_context(message, b"", &sig))
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// The version, without "v" (`1.3.0`).
    pub version: String,
    /// Release date (`2026-10-13`).
    #[serde(default)]
    pub date: String,
    /// The release page, with the release notes.
    pub url: String,
    /// Installer per platform ([`target`]).
    pub files: BTreeMap<String, Asset>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asset {
    pub url: String,
    pub size: u64,
    /// Lower-case hex.
    pub sha256: String,
}

/// A manifest whose signature was verified, with the signed bytes (the apps
/// keep them next to a downloaded update and verify them again before
/// installing it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Update {
    pub manifest: Manifest,
    pub json: Vec<u8>,
    /// Ed25519, base64.
    pub signature: String,
    /// ML-DSA-65, base64; there when the release has one.
    pub ml_dsa_signature: Option<String>,
}

impl Update {
    /// Verify `json` with the built-in public keys.
    pub fn verify(json: Vec<u8>, signature: &str, ml_dsa_signature: Option<&str>) -> Result<Update> {
        Self::verify_with(json, signature, ml_dsa_signature, &Keys::built_in())
    }

    pub fn verify_with(json: Vec<u8>, signature: &str, ml_dsa_signature: Option<&str>, keys: &Keys) -> Result<Update> {
        let not_signed = || Error::invalid("the update is not signed with 2Secret's key");
        let bytes: [u8; 64] = unb64(signature.trim()).ok().and_then(|b| b.try_into().ok()).ok_or_else(not_signed)?;
        let sig = Signature::from_bytes(&bytes);
        let valid = keys
            .ed25519
            .iter()
            .any(|k| VerifyingKey::from_bytes(k).is_ok_and(|key| key.verify_strict(&json, &sig).is_ok()));
        if !valid {
            return Err(not_signed());
        }
        // Once the app has ML-DSA keys, a manifest without a valid ML-DSA
        // signature is rejected: leaving it out must not get round it.
        if !keys.ml_dsa.is_empty() && !ml_dsa_signature.is_some_and(|s| ml_dsa_verify(&json, s, &keys.ml_dsa)) {
            return Err(not_signed());
        }
        let manifest: Manifest = serde_json::from_slice(&json)?;
        manifest.check()?;
        Ok(Update {
            manifest,
            json,
            signature: signature.trim().to_string(),
            ml_dsa_signature: ml_dsa_signature.map(|s| s.trim().to_string()),
        })
    }
}

impl Manifest {
    /// The installer for a platform.
    pub fn file(&self, target: &str) -> Option<&Asset> {
        self.files.get(target)
    }

    pub fn is_newer_than(&self, version: &str) -> bool {
        is_newer(&self.version, version)
    }

    /// Signed is not enough: the files must come from this version's release.
    fn check(&self) -> Result<()> {
        let bad = |what: &str| Error::invalid(format!("update manifest: {what}"));
        if parse_version(&self.version).is_none() {
            return Err(bad("invalid version"));
        }
        if self.url != format!("{RELEASES_URL}/tag/v{}", self.version) {
            return Err(bad("unexpected release page"));
        }
        let prefix = format!("{RELEASES_URL}/download/v{}/", self.version);
        for asset in self.files.values() {
            let name = asset.url.strip_prefix(&prefix).ok_or_else(|| bad("file outside the release"))?;
            let name_ok = !name.is_empty()
                && !name.starts_with('.')
                && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-+".contains(c));
            if !name_ok {
                return Err(bad("invalid file name"));
            }
            if asset.size == 0 || asset.size > MAX_FILE_SIZE {
                return Err(bad("invalid file size"));
            }
            if asset.sha256.len() != 64 || !asset.sha256.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')) {
                return Err(bad("invalid SHA-256"));
            }
        }
        Ok(())
    }
}

impl Asset {
    /// The file name (the last part of the URL; checked when verifying).
    pub fn name(&self) -> &str {
        self.url.rsplit('/').next().unwrap_or_default()
    }

    /// Check a download against the signed size and SHA-256.
    pub fn verify(&self, bytes: &[u8]) -> Result<()> {
        if bytes.len() as u64 != self.size || hex(&Sha256::digest(bytes)) != self.sha256 {
            return Err(Error::invalid("the downloaded update does not match its signature"));
        }
        Ok(())
    }
}

/// `1.2.3`, `v1.2.3` or `1.2.3-rc.1` as (major, minor, patch, is a release).
pub fn parse_version(version: &str) -> Option<(u64, u64, u64, bool)> {
    let version = version.strip_prefix('v').unwrap_or(version);
    let (numbers, pre) = match version.split_once('-') {
        Some((n, p)) => (n, Some(p)),
        None => (version, None),
    };
    let mut parts = numbers.split('.').map(|p| p.parse::<u64>().ok());
    let (major, minor, patch) = (parts.next()??, parts.next()??, parts.next()??);
    if parts.next().is_some() || pre.is_some_and(str::is_empty) {
        return None;
    }
    Some((major, minor, patch, pre.is_none()))
}

/// Whether `candidate` is a newer version than `current`. Pre-releases of the
/// same version count as older than the release.
pub fn is_newer(candidate: &str, current: &str) -> bool {
    match (parse_version(candidate), parse_version(current)) {
        (Some(a), Some(b)) => a > b,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn manifest(version: &str) -> Manifest {
        let bytes = b"installer".to_vec();
        let mut files = BTreeMap::new();
        files.insert(
            target::WINDOWS_X64.to_string(),
            Asset {
                url: format!("{RELEASES_URL}/download/v{version}/2Secret_{version}_x64-setup.exe"),
                size: bytes.len() as u64,
                sha256: hex(&Sha256::digest(&bytes)),
            },
        );
        Manifest {
            version: version.into(),
            date: "2026-10-13".into(),
            url: format!("{RELEASES_URL}/tag/v{version}"),
            files,
        }
    }

    fn ed25519_only(keys: &[[u8; 32]]) -> Keys {
        Keys { ed25519: keys.to_vec(), ml_dsa: Vec::new() }
    }

    fn sign(m: &Manifest, key: &SigningKey) -> (Vec<u8>, String) {
        let json = serde_json::to_vec_pretty(m).unwrap();
        let sig = crate::util::b64(&key.sign(&json).to_bytes());
        (json, sig)
    }

    #[test]
    fn built_in_key_parses() {
        assert_eq!(public_keys().len(), 1);
        assert!(VerifyingKey::from_bytes(&public_keys()[0]).is_ok());
        // Every listed ML-DSA key is one (none is skipped for being malformed).
        let listed = ML_DSA_KEYS.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).count();
        assert_eq!(ml_dsa_public_keys().len(), listed);
    }

    fn ml_dsa_key(seed: u8) -> ml_dsa::SigningKey<MlDsa65> {
        ml_dsa::SigningKey::from_seed(&[seed; 32].into())
    }

    fn ml_dsa_public(seed: u8) -> Vec<u8> {
        use ml_dsa::Keypair;
        ml_dsa_key(seed).verifying_key().encode().to_vec()
    }

    fn ml_dsa_sign(json: &[u8], seed: u8) -> String {
        use ml_dsa::Signer;
        let signature: ml_dsa::Signature<MlDsa65> = ml_dsa_key(seed).sign(json);
        crate::util::b64(signature.encode().as_slice())
    }

    #[test]
    fn with_ml_dsa_keys_both_signatures_are_required() {
        let k = key(1);
        let keys = Keys { ed25519: vec![k.verifying_key().to_bytes()], ml_dsa: vec![ml_dsa_public(2)] };
        let (json, sig) = sign(&manifest("1.3.0"), &k);
        let pq = ml_dsa_sign(&json, 2);

        let update = Update::verify_with(json.clone(), &sig, Some(&pq), &keys).unwrap();
        assert_eq!(update.ml_dsa_signature.as_deref(), Some(pq.as_str()));
        // Leaving the ML-DSA signature out, or one by another key, or over
        // other bytes, is refused; so is a good ML-DSA signature with a bad
        // Ed25519 one.
        assert!(Update::verify_with(json.clone(), &sig, None, &keys).is_err());
        assert!(Update::verify_with(json.clone(), &sig, Some(&ml_dsa_sign(&json, 3)), &keys).is_err());
        assert!(Update::verify_with(json.clone(), &sig, Some(&ml_dsa_sign(b"other", 2)), &keys).is_err());
        assert!(Update::verify_with(json.clone(), &sig, Some("not base64!"), &keys).is_err());
        assert!(Update::verify_with(json.clone(), &sign(&manifest("1.3.0"), &key(9)).1, Some(&pq), &keys).is_err());
        // A second ML-DSA key (while changing keys) is accepted too.
        let two = Keys { ml_dsa: vec![ml_dsa_public(5), ml_dsa_public(2)], ..keys };
        assert!(Update::verify_with(json, &sig, Some(&pq), &two).is_ok());
    }

    const SERVER_SCRIPT: &str = include_str!("../../../deploy/proxmox/install.sh");

    /// The values of `NAME=(...)` in install.sh.
    fn script_array(name: &str) -> Vec<String> {
        let start = format!("{name}=(");
        let line = SERVER_SCRIPT.lines().find(|l| l.starts_with(&start)).unwrap_or_else(|| panic!("no {name}"));
        line[start.len()..].trim_end_matches(')').split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn the_server_update_script_trusts_the_same_keys() {
        let ed25519: Vec<String> = public_keys().iter().map(|k| crate::util::b64(k)).collect();
        assert_eq!(script_array("UPDATE_KEYS"), ed25519, "deploy/proxmox/install.sh UPDATE_KEYS");
        let ml_dsa: Vec<String> = ml_dsa_public_keys().iter().map(|k| crate::util::b64(k)).collect();
        assert_eq!(script_array("UPDATE_KEYS_MLDSA"), ml_dsa, "deploy/proxmox/install.sh UPDATE_KEYS_MLDSA");
    }

    #[test]
    fn the_server_update_script_builds_valid_ml_dsa_public_keys() {
        use ml_dsa::pkcs8::DecodePublicKey;
        // The bytes install.sh (and docs/UPDATES.md) put before a raw key.
        let line = SERVER_SCRIPT.lines().find(|l| l.contains(r"printf '\x30\x82\x07\xb2")).expect("the ML-DSA header");
        let escaped = line.split('\'').nth(1).unwrap();
        let header: Vec<u8> =
            escaped.split(r"\x").filter(|h| !h.is_empty()).map(|h| u8::from_str_radix(h, 16).unwrap()).collect();
        let raw = ml_dsa_public(2);
        let der = [header.as_slice(), &raw].concat();
        let parsed = ml_dsa::VerifyingKey::<MlDsa65>::from_public_key_der(&der).expect("a SubjectPublicKeyInfo");
        assert_eq!(parsed.encode().as_slice(), raw.as_slice());
    }

    #[test]
    fn the_server_update_script_test_signatures_are_valid() {
        // deploy/proxmox/testdata: the same files the script is tested with.
        const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/proxmox/testdata/");
        let read = |name: &str| std::fs::read_to_string(format!("{DIR}{name}")).unwrap().trim().to_string();
        let json = std::fs::read(format!("{DIR}update.json")).unwrap();
        // Test keys only: from the seeds 0x01 (Ed25519) and 0x02 (ML-DSA).
        assert_eq!(read("ed25519.pub"), crate::util::b64(&key(1).verifying_key().to_bytes()));
        assert_eq!(read("mldsa.pub"), crate::util::b64(&ml_dsa_public(2)));
        let sig = Signature::from_bytes(&unb64(&read("update.json.sig")).unwrap().try_into().unwrap());
        assert!(key(1).verifying_key().verify_strict(&json, &sig).is_ok());
        assert!(ml_dsa_verify(&json, &read("update.json.mldsa.sig"), &[ml_dsa_public(2)]));
        assert!(!ml_dsa_verify(b"other", &read("update.json.mldsa.sig"), &[ml_dsa_public(2)]));
    }

    #[test]
    fn verifies_signed_manifests_only() {
        let k = key(1);
        let keys = ed25519_only(&[k.verifying_key().to_bytes()]);
        let m = manifest("1.3.0");
        let (json, sig) = sign(&m, &k);
        let update = Update::verify_with(json.clone(), &sig, None, &keys).unwrap();
        assert_eq!(update.manifest, m);
        assert!(update.manifest.is_newer_than("1.2.0"));
        let asset = update.manifest.file(target::WINDOWS_X64).unwrap();
        assert_eq!(asset.name(), "2Secret_1.3.0_x64-setup.exe");
        assert!(asset.verify(b"installer").is_ok());
        assert!(asset.verify(b"installes").is_err());
        assert!(asset.verify(b"installer!").is_err());

        // Any change to the manifest breaks the signature.
        let mut tampered = json.clone();
        let at = tampered.iter().position(|&b| b == b'3').unwrap();
        tampered[at] = b'9';
        assert!(Update::verify_with(tampered, &sig, None, &keys).is_err());
        // Other keys, no key, garbage.
        assert!(Update::verify_with(json.clone(), &sign(&m, &key(2)).1, None, &keys).is_err());
        assert!(Update::verify_with(json.clone(), &sig, None, &Keys::default()).is_err());
        assert!(Update::verify_with(json.clone(), "not base64!", None, &keys).is_err());
        assert!(Update::verify_with(json.clone(), &crate::util::b64(&[0; 64]), None, &keys).is_err());
        // A second key (while changing keys) is accepted too.
        let two = ed25519_only(&[key(2).verifying_key().to_bytes(), keys.ed25519[0]]);
        assert!(Update::verify_with(json, &sig, None, &two).is_ok());
    }

    #[test]
    fn signed_files_must_come_from_the_release() {
        let k = key(1);
        let keys = ed25519_only(&[k.verifying_key().to_bytes()]);
        let reject = |m: Manifest| {
            let (json, sig) = sign(&m, &k);
            assert!(Update::verify_with(json, &sig, None, &keys).is_err(), "{m:?}");
        };
        let edit = |f: &dyn Fn(&mut Asset)| {
            let mut m = manifest("1.3.0");
            f(m.files.get_mut(target::WINDOWS_X64).unwrap());
            m
        };
        reject(edit(&|a| a.url = "https://example.com/2Secret_1.3.0_x64-setup.exe".into()));
        reject(edit(&|a| a.url = format!("{RELEASES_URL}/download/v1.2.0/2Secret_1.2.0_x64-setup.exe")));
        reject(edit(&|a| a.url = format!("{RELEASES_URL}/download/v1.3.0/../v1.0.0/x.exe")));
        reject(edit(&|a| a.url = format!("{RELEASES_URL}/download/v1.3.0/")));
        reject(edit(&|a| a.size = 0));
        reject(edit(&|a| a.size = MAX_FILE_SIZE + 1));
        reject(edit(&|a| a.sha256 = "AB".repeat(32)));
        let mut m = manifest("1.3.0");
        m.url = "https://example.com".into();
        reject(m);
        let mut m = manifest("1.3.0");
        m.version = "latest".into();
        reject(m);
    }

    /// The Release workflow signs with `openssl pkeyutl -sign -rawin` and
    /// writes the signature in base64; this vector was made that way with
    /// the test key below.
    #[test]
    fn accepts_openssl_signatures() {
        let public = key(7).verifying_key().to_bytes();
        assert_eq!(crate::util::b64(&public), "6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=");
        let sig = "1Awn4QuhItePOVmIqend4AbbCu/anQ+KWSYRHBGdR7JciqwJrORuO+SY6nt5/Tbidm15xutDczx2lZQHc0LqBQ==\n";
        let sig: [u8; 64] = unb64(sig.trim()).unwrap().try_into().unwrap();
        let key = VerifyingKey::from_bytes(&public).unwrap();
        assert!(key.verify_strict(br#"{"version":"9.9.9"}"#, &Signature::from_bytes(&sig)).is_ok());
    }

    #[test]
    fn versions() {
        assert_eq!(parse_version("v1.2.3"), Some((1, 2, 3, true)));
        assert_eq!(parse_version("1.2.3-rc.1"), Some((1, 2, 3, false)));
        assert_eq!(parse_version("1.2"), None);
        assert_eq!(parse_version("1.2.3.4"), None);
        assert_eq!(parse_version("1.2.3-"), None);
        assert!(is_newer("1.3.0", "1.2.9"));
        assert!(is_newer("1.10.0", "1.9.0"));
        assert!(is_newer("2.0.0", "1.99.99"));
        assert!(is_newer("1.3.0", "1.3.0-rc.1"));
        assert!(!is_newer("1.3.0-rc.1", "1.3.0"));
        assert!(!is_newer("1.2.0", "1.2.0"));
        assert!(!is_newer("1.1.9", "1.2.0"));
        assert!(!is_newer("garbage", "1.2.0"));
    }
}
