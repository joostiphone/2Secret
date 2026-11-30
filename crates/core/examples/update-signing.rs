//! The ML-DSA-65 key that signs update.json next to the Ed25519 one
//! (docs/UPDATES.md). Used by scripts/sign-update.sh in the Release
//! workflow, and once by hand to make the key:
//!
//! ```text
//! cargo run -q -p twosecret-core --example update-signing -- keygen <private key file>
//! UPDATE_SIGNING_KEY_MLDSA=… cargo run -q -p twosecret-core --example update-signing -- public
//! UPDATE_SIGNING_KEY_MLDSA=… cargo run -q -p twosecret-core --example update-signing -- sign <file>
//! cargo run -q -p twosecret-core --example update-signing -- verify <file> <signature file>
//! ```
//!
//! The private key is the 32-byte seed of FIPS 204 in base64. `sign` prints
//! the signature in base64: pure ML-DSA-65 with an empty context, as
//! OpenSSL 3.5 makes and checks them. `verify` checks a signature against the
//! keys built into the apps (crates/core/src/update_keys_mldsa.txt), with
//! the same code as the apps.

use std::process::ExitCode;

use ml_dsa::{Keypair, MlDsa65, Signer};
use twosecret_core::update::{ml_dsa_public_keys, ml_dsa_verify};
use twosecret_core::util::{b64, random_bytes, unb64};
use zeroize::Zeroizing;

const KEY_VAR: &str = "UPDATE_SIGNING_KEY_MLDSA";

fn signing_key(seed: &[u8; 32]) -> ml_dsa::SigningKey<MlDsa65> {
    ml_dsa::SigningKey::from_seed(&(*seed).into())
}

fn public_key(seed: &[u8; 32]) -> String {
    b64(signing_key(seed).verifying_key().encode().as_slice())
}

/// The private key from $UPDATE_SIGNING_KEY_MLDSA.
fn key_from_env() -> Result<Zeroizing<[u8; 32]>, String> {
    let text = Zeroizing::new(std::env::var(KEY_VAR).map_err(|_| format!("set {KEY_VAR} to the private key"))?);
    let bytes = Zeroizing::new(unb64(text.trim()).map_err(|_| format!("{KEY_VAR} is not base64"))?);
    let seed: [u8; 32] = bytes.as_slice().try_into().map_err(|_| format!("{KEY_VAR} is not a 32-byte ML-DSA seed"))?;
    Ok(Zeroizing::new(seed))
}

fn keygen(path: &str) -> Result<(), String> {
    use std::io::Write as _;
    let seed = Zeroizing::new(random_bytes::<32>());
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path).map_err(|e| format!("{path}: {e}"))?;
    let text = Zeroizing::new(format!("{}\n", b64(seed.as_slice())));
    file.write_all(text.as_bytes()).map_err(|e| format!("{path}: {e}"))?;
    println!("{}", public_key(&seed));
    eprintln!("Private key written to {path}: put its contents in the {KEY_VAR} secret, keep a copy offline.");
    eprintln!("The line above is the public key, for crates/core/src/update_keys_mldsa.txt.");
    Ok(())
}

fn sign(path: &str) -> Result<(), String> {
    let seed = key_from_env()?;
    let message = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let signature: ml_dsa::Signature<MlDsa65> = signing_key(&seed).sign(&message);
    println!("{}", b64(signature.encode().as_slice()));
    Ok(())
}

fn verify(path: &str, signature_path: &str) -> Result<(), String> {
    let message = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let signature = std::fs::read_to_string(signature_path).map_err(|e| format!("{signature_path}: {e}"))?;
    let keys = ml_dsa_public_keys();
    if keys.is_empty() {
        return Err("crates/core/src/update_keys_mldsa.txt lists no key".into());
    }
    if ml_dsa_verify(&message, &signature, &keys) {
        Ok(())
    } else {
        Err(format!("{signature_path} is not an ML-DSA signature of {path} by a key in update_keys_mldsa.txt"))
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["keygen", path] => keygen(path),
        ["public"] => key_from_env().map(|seed| println!("{}", public_key(&seed))),
        ["sign", path] => sign(path),
        ["verify", path, signature] => verify(path, signature),
        _ => Err("usage: update-signing keygen <file> | public | sign <file> | verify <file> <signature file>".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
