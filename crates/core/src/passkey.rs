//! Passkeys (WebAuthn credentials) kept in the vault, and the authenticator
//! side of WebAuthn: creating a passkey and signing in with one.
//!
//! 2Secret acts as a software authenticator for *synced* passkeys, like the
//! passkey providers of other password managers: "none" attestation, the
//! backup-eligible and backed-up flags set, and a signature counter that
//! stays 0. The private key is part of the encrypted item, so it is
//! end-to-end encrypted and syncs with the vault.
//!
//! A new passkey gets the strongest key type the website accepts
//! ([`ALGORITHMS`], whatever order the website lists them in): ML-DSA-65,
//! ML-DSA-87 or ML-DSA-44 (FIPS 204, post-quantum; COSE key type AKP of
//! RFC 9964), then RS256 with a 3072-bit RSA key (RFC 8230), then ES256
//! (ECDSA P-256 with SHA-256). Existing passkeys keep their key type; each
//! one signs with the algorithm stored in [`Passkey::algorithm`].
//!
//! Private keys are PKCS #8 (`PrivateKeyInfo`, DER): `ecPublicKey` with
//! P-256 for ES256, `rsaEncryption` (an `RSAPrivateKey`) for RS256, and for
//! ML-DSA the `id-ml-dsa-*` identifier with the 32-byte seed of FIPS 204 in
//! the seed form of RFC 9881 (`seed [0] IMPLICIT OCTET STRING`).

use ml_dsa::pkcs8 as pq_pkcs8;
use ml_dsa::{ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::Generate;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use rsa::traits::PublicKeyParts;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::util::{b64url, now, random_bytes, unb64url};
use crate::{Error, Result};

/// COSE algorithm identifier of ES256: ECDSA with P-256 and SHA-256.
pub const ES256: i64 = -7;
/// COSE algorithm identifier of RS256: RSASSA-PKCS1-v1_5 with SHA-256.
pub const RS256: i64 = -257;
/// COSE algorithm identifiers of ML-DSA (FIPS 204, RFC 9964).
pub const ML_DSA_44: i64 = -48;
pub const ML_DSA_65: i64 = -49;
pub const ML_DSA_87: i64 = -50;

/// The key types of new passkeys, strongest first. A new passkey gets the
/// first of these that the website lists, whatever order it lists them in.
/// Not EdDSA (Ed25519): elliptic curves of that size are what ES256 uses.
pub const ALGORITHMS: [i64; 5] = [ML_DSA_65, ML_DSA_87, ML_DSA_44, RS256, ES256];

/// The key types of new passkeys for requests from the operating system
/// ([`create_for_system`], Windows): Windows' WebAuthn API defines no
/// ML-DSA algorithm (`webauthn.h` lists ECDSA and RSA only), so passkeys
/// made through it stay RS256 or ES256.
pub const SYSTEM_ALGORITHMS: [i64; 2] = [RS256, ES256];

/// The size of the RSA keys of new RS256 passkeys.
const RSA_BITS: usize = 3072;

/// Identifies 2Secret as the authenticator ("AAGUID") in new passkeys.
pub const AAGUID: [u8; 16] =
    [0x2f, 0x5e, 0xc7, 0x1a, 0x93, 0x4b, 0x4e, 0x0d, 0xa6, 0x18, 0x5c, 0x2e, 0x7b, 0x90, 0xd4, 0x31];

const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_USER_VERIFIED: u8 = 0x04;
const FLAG_BACKUP_ELIGIBLE: u8 = 0x08;
const FLAG_BACKED_UP: u8 = 0x10;
const FLAG_ATTESTED_DATA: u8 = 0x40;

fn es256() -> i64 {
    ES256
}

/// The name of a COSE algorithm 2Secret makes passkeys with.
pub fn algorithm_name(algorithm: i64) -> Option<&'static str> {
    match algorithm {
        ES256 => Some("ES256"),
        RS256 => Some("RS256"),
        ML_DSA_44 => Some("ML-DSA-44"),
        ML_DSA_65 => Some("ML-DSA-65"),
        ML_DSA_87 => Some("ML-DSA-87"),
        _ => None,
    }
}

/// The key type of a new passkey: the first of `supported` (strongest
/// first) that the website lists in `requested`. A website that lists
/// nothing gets ES256, as before (WebAuthn's default list is ES256 and
/// RS256). `None` when the website accepts none of `supported`.
pub fn choose_algorithm(requested: &[i64], supported: &[i64]) -> Option<i64> {
    if requested.is_empty() {
        return supported.contains(&ES256).then_some(ES256);
    }
    supported.iter().copied().find(|alg| requested.contains(alg))
}

/// A passkey stored in an item. Binary values are base64url (no padding).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Passkey {
    pub credential_id: String,
    /// The website ("relying party") the passkey belongs to, e.g. `github.com`.
    pub rp_id: String,
    #[serde(default)]
    pub rp_name: String,
    pub user_handle: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub user_display_name: String,
    /// PKCS #8 private key (see the module documentation).
    pub private_key: String,
    /// The COSE algorithm the passkey signs with ([`ES256`], [`RS256`],
    /// [`ML_DSA_44`], [`ML_DSA_65`] or [`ML_DSA_87`]). Passkeys from before
    /// 2Secret knew other algorithms have none stored: ES256.
    #[serde(default = "es256")]
    pub algorithm: i64,
    #[serde(default)]
    pub counter: u32,
    pub created_at: i64,
}

impl std::fmt::Debug for Passkey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Passkey")
            .field("rp_id", &self.rp_id)
            .field("user_name", &self.user_name)
            .field("credential_id", &self.credential_id)
            .finish_non_exhaustive()
    }
}

/// What a page passed to `navigator.credentials.create()`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreationOptions {
    /// `rp.id`; defaults to the page's host.
    #[serde(default)]
    pub rp_id: Option<String>,
    #[serde(default)]
    pub rp_name: String,
    pub user_handle: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub user_display_name: String,
    pub challenge: String,
    /// `pubKeyCredParams[].alg`: the key types the website accepts. 2Secret
    /// picks from them in its own order ([`ALGORITHMS`]).
    #[serde(default)]
    pub algorithms: Vec<i64>,
    /// `excludeCredentials[].id`: passkeys the account already has.
    #[serde(default)]
    pub exclude_credentials: Vec<String>,
}

impl CreationOptions {
    /// The key type of the passkey [`create`] makes for these options;
    /// `None` when the website accepts none that 2Secret makes.
    pub fn algorithm(&self) -> Option<i64> {
        choose_algorithm(&self.algorithms, &ALGORITHMS)
    }
}

/// What a page passed to `navigator.credentials.get()`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestOptions {
    #[serde(default)]
    pub rp_id: Option<String>,
    pub challenge: String,
    /// `allowCredentials[].id`; empty means "any passkey for this site".
    #[serde(default)]
    pub allow_credentials: Vec<String>,
}

/// A new passkey's public part, as `navigator.credentials.create()` returns it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registration {
    pub credential_id: String,
    pub client_data_json: String,
    pub attestation_object: String,
    pub authenticator_data: String,
    /// SubjectPublicKeyInfo (`response.getPublicKey()`): `ecPublicKey`,
    /// `rsaEncryption` or `id-ml-dsa-*` (RFC 9881).
    pub public_key: String,
    /// The COSE algorithm of the new passkey.
    pub algorithm: i64,
}

/// A signed sign-in, as `navigator.credentials.get()` returns it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assertion {
    pub credential_id: String,
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
    pub user_handle: String,
}

fn decode(value: &str) -> Result<Vec<u8>> {
    unb64url(value.trim().trim_end_matches('='))
}

/// The relying party ID a page on `origin` may use: its own host, or a
/// parent domain of it that is not a public suffix (`co.uk`, `github.io`).
/// Only `https` origins qualify, and `http://localhost` for development.
pub fn rp_id_for(origin: &str, requested: Option<&str>) -> Result<String> {
    let invalid = || Error::invalid(format!("passkeys are not allowed for {origin}"));
    let url = url::Url::parse(origin).map_err(|_| invalid())?;
    let host = url.host_str().ok_or_else(invalid)?.trim_end_matches('.').to_lowercase();
    let localhost = host == "localhost" || host.ends_with(".localhost");
    match url.scheme() {
        "https" => {}
        "http" if localhost => {}
        _ => return Err(invalid()),
    }
    if host.parse::<std::net::IpAddr>().is_ok() || host.starts_with('[') {
        return Err(invalid());
    }
    let rp = match requested.map(|r| r.trim().trim_end_matches('.').to_lowercase()) {
        None => host.clone(),
        Some(r) if r.is_empty() => host.clone(),
        Some(r) => r,
    };
    let same_or_parent = rp == host || host.ends_with(&format!(".{rp}"));
    let registrable = localhost || psl::domain_str(&rp).is_some();
    if !same_or_parent || !registrable {
        return Err(Error::invalid(format!("{origin} may not use passkeys for {rp}")));
    }
    Ok(rp)
}

#[derive(Serialize)]
struct ClientData<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    challenge: String,
    origin: &'a str,
    #[serde(rename = "crossOrigin")]
    cross_origin: bool,
}

fn client_data_json(kind: &str, challenge: &str, origin: &str) -> Result<Vec<u8>> {
    let challenge = decode(challenge)?;
    if challenge.len() < 16 {
        return Err(Error::invalid("the challenge is too short"));
    }
    let origin = origin.trim_end_matches('/');
    Ok(serde_json::to_vec(&ClientData { kind, challenge: b64url(&challenge), origin, cross_origin: false })?)
}

/// A passkey request that the operating system passed on: Windows' plugin
/// authenticator API (`authenticatorMakeCredential` in CTAP terms). The
/// system, not 2Secret, checked which website or app may use `rp_id` and
/// hashed the client data, which 2Secret never sees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemCreation {
    pub rp_id: String,
    pub rp_name: String,
    pub user_handle: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    pub client_data_hash: Vec<u8>,
    /// The COSE algorithms the website accepts; empty means the default
    /// (ES256 and RS256).
    pub algorithms: Vec<i64>,
    /// Passkeys the account already has (credential ids).
    pub exclude_credentials: Vec<Vec<u8>>,
}

/// A sign-in that the operating system passed on (`authenticatorGetAssertion`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemSignIn {
    pub rp_id: String,
    pub client_data_hash: Vec<u8>,
    /// Credential ids the website accepts; empty means any for `rp_id`.
    pub allow_credentials: Vec<Vec<u8>>,
}

/// A request from the operating system, waiting for the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SystemRequest {
    Create(SystemCreation),
    SignIn(SystemSignIn),
}

impl SystemRequest {
    pub fn rp_id(&self) -> &str {
        match self {
            SystemRequest::Create(c) => &c.rp_id,
            SystemRequest::SignIn(s) => &s.rp_id,
        }
    }
}

/// What the system encodes into its `authenticatorGetAssertion` response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemAssertion {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    /// The signature over the authenticator data and the client data hash,
    /// with the passkey's algorithm: DER-encoded for ECDSA, as is for RSA and
    /// ML-DSA.
    pub signature: Vec<u8>,
    pub user_handle: Vec<u8>,
}

impl SystemSignIn {
    /// Whether the website accepts this passkey.
    pub fn allows(&self, passkey: &Passkey) -> bool {
        self.allow_credentials.is_empty()
            || self.allow_credentials.iter().any(|id| b64url(id) == passkey.credential_id.trim_end_matches('='))
    }
}

impl SystemCreation {
    /// Whether the account already has one of these passkeys.
    pub fn excludes(&self, passkey: &Passkey) -> bool {
        self.exclude_credentials.iter().any(|id| b64url(id) == passkey.credential_id.trim_end_matches('='))
    }

    /// The key type of the passkey [`create_for_system`] makes; `None` when
    /// the website accepts none of [`SYSTEM_ALGORITHMS`].
    pub fn algorithm(&self) -> Option<i64> {
        choose_algorithm(&self.algorithms, &SYSTEM_ALGORITHMS)
    }
}

/// A relying party ID as a system passes it on: the system checked it
/// against the website or app, this only refuses what no domain looks like.
fn check_system_rp_id(rp_id: &str) -> Result<()> {
    let plausible = !rp_id.is_empty()
        && rp_id.len() <= 253
        && rp_id.chars().all(|c| !c.is_whitespace() && !c.is_control() && !"/\\@:?#".contains(c));
    if plausible {
        Ok(())
    } else {
        Err(Error::invalid("invalid relying party ID"))
    }
}

fn check_client_data_hash(hash: &[u8]) -> Result<()> {
    if hash.len() == 32 {
        Ok(())
    } else {
        Err(Error::invalid("invalid client data hash"))
    }
}

/// A new key pair.
struct NewKey {
    /// PKCS #8.
    private_key: Zeroizing<Vec<u8>>,
    /// The COSE key (RFC 9052) for the attested credential data.
    cose_key: Vec<u8>,
    /// SubjectPublicKeyInfo.
    public_key: Vec<u8>,
}

fn encoding_failed<E>(_: E) -> Error {
    Error::invalid("could not encode the passkey")
}

fn unsupported(algorithm: i64) -> Error {
    Error::Unsupported(format!("passkeys with COSE algorithm {algorithm} (a newer version of 2Secret may know it)"))
}

fn no_algorithm() -> Error {
    Error::Unsupported("this website accepts no kind of passkey that 2Secret makes".into())
}

fn new_key(algorithm: i64) -> Result<NewKey> {
    match algorithm {
        ES256 => new_es256(),
        RS256 => new_rs256(),
        ML_DSA_44 => new_ml_dsa::<MlDsa44>(ML_DSA_44),
        ML_DSA_65 => new_ml_dsa::<MlDsa65>(ML_DSA_65),
        ML_DSA_87 => new_ml_dsa::<MlDsa87>(ML_DSA_87),
        other => Err(unsupported(other)),
    }
}

/// ECDSA P-256: COSE key type EC2 (RFC 9053).
fn new_es256() -> Result<NewKey> {
    let signing_key = SigningKey::generate_from_rng(&mut crate::rng::SysRng);
    let verifying_key = *signing_key.verifying_key();
    let point = verifying_key.to_sec1_point(false);
    let (x, y) = (point.x().ok_or(Error::Decryption)?, point.y().ok_or(Error::Decryption)?);

    let mut cose_key = Vec::with_capacity(77);
    cbor::map(&mut cose_key, 5);
    cbor::int(&mut cose_key, 1);
    cbor::int(&mut cose_key, 2); // kty: EC2
    cbor::int(&mut cose_key, 3);
    cbor::int(&mut cose_key, ES256); // alg
    cbor::int(&mut cose_key, -1);
    cbor::int(&mut cose_key, 1); // crv: P-256
    cbor::int(&mut cose_key, -2);
    cbor::bytes(&mut cose_key, x);
    cbor::int(&mut cose_key, -3);
    cbor::bytes(&mut cose_key, y);

    let private_key = signing_key.to_pkcs8_der().map_err(encoding_failed)?;
    let public_key = verifying_key.to_public_key_der().map_err(encoding_failed)?;
    Ok(NewKey {
        private_key: Zeroizing::new(private_key.as_bytes().to_vec()),
        cose_key,
        public_key: public_key.as_bytes().to_vec(),
    })
}

/// RSA with a new 3072-bit key: COSE key type RSA (RFC 8230).
fn new_rs256() -> Result<NewKey> {
    let key = rsa::PrivateKey::new(&mut crate::rng::SysRng, RSA_BITS)
        .map_err(|e| Error::invalid(format!("could not make an RSA key: {e}")))?;
    let public = key.to_public_key();
    let (n, e) = (public.n_bytes(), public.e_bytes());

    let mut cose_key = Vec::with_capacity(n.len() + 16);
    cbor::map(&mut cose_key, 4);
    cbor::int(&mut cose_key, 1);
    cbor::int(&mut cose_key, 3); // kty: RSA
    cbor::int(&mut cose_key, 3);
    cbor::int(&mut cose_key, RS256); // alg
    cbor::int(&mut cose_key, -1);
    cbor::bytes(&mut cose_key, &n); // n
    cbor::int(&mut cose_key, -2);
    cbor::bytes(&mut cose_key, &e); // e

    let private_key = key.to_pkcs8_der().map_err(encoding_failed)?;
    let public_key = public.to_public_key_der().map_err(encoding_failed)?;
    Ok(NewKey {
        private_key: Zeroizing::new(private_key.as_bytes().to_vec()),
        cose_key,
        public_key: public_key.as_bytes().to_vec(),
    })
}

/// ML-DSA from a new 32-byte seed: COSE key type AKP (RFC 9964), whose
/// `pub` is the encoded public key of FIPS 204.
fn new_ml_dsa<P: MlDsaParams>(algorithm: i64) -> Result<NewKey>
where
    ml_dsa::SigningKey<P>: pq_pkcs8::EncodePrivateKey,
    ml_dsa::VerifyingKey<P>: pq_pkcs8::EncodePublicKey,
{
    let seed = Zeroizing::new(ml_dsa::Seed::from(random_bytes::<32>()));
    let signing_key = ml_dsa::SigningKey::<P>::from_seed(&seed);
    let verifying_key = ml_dsa::Keypair::verifying_key(&signing_key);
    let encoded = verifying_key.encode();

    let mut cose_key = Vec::with_capacity(encoded.len() + 8);
    cbor::map(&mut cose_key, 3);
    cbor::int(&mut cose_key, 1);
    cbor::int(&mut cose_key, 7); // kty: AKP
    cbor::int(&mut cose_key, 3);
    cbor::int(&mut cose_key, algorithm); // alg
    cbor::int(&mut cose_key, -1);
    cbor::bytes(&mut cose_key, encoded.as_slice()); // pub

    let private_key = pq_pkcs8::EncodePrivateKey::to_pkcs8_der(&signing_key).map_err(encoding_failed)?;
    let public_key = pq_pkcs8::EncodePublicKey::to_public_key_der(&verifying_key).map_err(encoding_failed)?;
    Ok(NewKey {
        private_key: Zeroizing::new(private_key.as_bytes().to_vec()),
        cose_key,
        public_key: public_key.as_bytes().to_vec(),
    })
}

/// A new key pair of type `algorithm`: the passkey for the vault, the
/// authenticator data with the attested credential (public key) for the
/// website, and the public key as SubjectPublicKeyInfo.
fn new_credential(
    algorithm: i64,
    rp_id: String,
    rp_name: &str,
    user_handle: &[u8],
    user_name: &str,
    user_display_name: &str,
) -> Result<(Passkey, Vec<u8>, Vec<u8>)> {
    let key = new_key(algorithm)?;
    let credential_id: [u8; 16] = random_bytes();

    let flags = FLAG_USER_PRESENT | FLAG_USER_VERIFIED | FLAG_BACKUP_ELIGIBLE | FLAG_BACKED_UP | FLAG_ATTESTED_DATA;
    let mut auth_data = authenticator_data(&rp_id, flags, 0);
    auth_data.extend_from_slice(&AAGUID);
    auth_data.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&credential_id);
    auth_data.extend_from_slice(&key.cose_key);

    let passkey = Passkey {
        credential_id: b64url(&credential_id),
        rp_id,
        rp_name: rp_name.trim().to_string(),
        user_handle: b64url(user_handle),
        user_name: user_name.trim().to_string(),
        user_display_name: user_display_name.trim().to_string(),
        private_key: b64url(&key.private_key),
        algorithm,
        counter: 0,
        created_at: now(),
    };
    Ok((passkey, auth_data, key.public_key))
}

/// Create a passkey for a request from the operating system. Returns the
/// passkey for the vault and the new credential's authenticator data, which
/// the system encodes into its answer to the website.
pub fn create_for_system(request: &SystemCreation) -> Result<(Passkey, Vec<u8>)> {
    check_system_rp_id(&request.rp_id)?;
    check_client_data_hash(&request.client_data_hash)?;
    let algorithm = request.algorithm().ok_or_else(no_algorithm)?;
    if request.user_handle.is_empty() || request.user_handle.len() > 64 {
        return Err(Error::invalid("invalid user handle"));
    }
    let (passkey, auth_data, _) = new_credential(
        algorithm,
        request.rp_id.clone(),
        &request.rp_name,
        &request.user_handle,
        &request.user_name,
        &request.user_display_name,
    )?;
    Ok((passkey, auth_data))
}

/// Sign in with `passkey` for a request from the operating system.
pub fn sign_for_system(passkey: &Passkey, request: &SystemSignIn) -> Result<SystemAssertion> {
    check_client_data_hash(&request.client_data_hash)?;
    if request.rp_id != passkey.rp_id {
        return Err(Error::invalid(format!("this passkey is for {}, not {}", passkey.rp_id, request.rp_id)));
    }
    if !request.allows(passkey) {
        return Err(Error::invalid("the website did not ask for this passkey"));
    }
    let flags = FLAG_USER_PRESENT | FLAG_USER_VERIFIED | FLAG_BACKUP_ELIGIBLE | FLAG_BACKED_UP;
    let auth_data = authenticator_data(&request.rp_id, flags, passkey.counter);
    let signature = sign(passkey, &auth_data, &request.client_data_hash)?;
    Ok(SystemAssertion {
        credential_id: decode(&passkey.credential_id)?,
        authenticator_data: auth_data,
        signature,
        user_handle: decode(&passkey.user_handle)?,
    })
}

fn damaged() -> Error {
    Error::invalid("damaged passkey")
}

/// The signature over `auth_data` and the client data hash, with the
/// passkey's own algorithm (WebAuthn signs this message for every
/// algorithm).
fn sign(passkey: &Passkey, auth_data: &[u8], client_data_hash: &[u8]) -> Result<Vec<u8>> {
    let der = Zeroizing::new(decode(&passkey.private_key)?);
    let mut message = auth_data.to_vec();
    message.extend_from_slice(client_data_hash);
    match passkey.algorithm {
        ES256 => {
            let signing_key = SigningKey::from_pkcs8_der(&der).map_err(|_| damaged())?;
            let signature: Signature = signing_key.sign(&message);
            Ok(signature.to_der().as_bytes().to_vec())
        }
        RS256 => {
            let key = rsa::PrivateKey::from_pkcs8_der(&der).map_err(|_| damaged())?;
            // With a random blinding factor: without a random number
            // generator, rsa signs without one.
            let signature = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(key)
                .try_sign_with_rng(&mut crate::rng::SysRng, &message)
                .map_err(|_| damaged())?;
            Ok(signature.to_vec())
        }
        ML_DSA_44 => ml_dsa_sign::<MlDsa44>(&der, &message),
        ML_DSA_65 => ml_dsa_sign::<MlDsa65>(&der, &message),
        ML_DSA_87 => ml_dsa_sign::<MlDsa87>(&der, &message),
        other => Err(unsupported(other)),
    }
}

/// ML-DSA.Sign of FIPS 204 (Algorithm 2), pure mode with an empty context
/// string, so over `M' = 0 ‖ 0 ‖ message`; hedged with 32 fresh random bytes
/// (the default variant of FIPS 204).
fn ml_dsa_sign<P: MlDsaParams>(der: &[u8], message: &[u8]) -> Result<Vec<u8>>
where
    ExpandedSigningKey<P>: pq_pkcs8::DecodePrivateKey,
{
    let key: ExpandedSigningKey<P> = pq_pkcs8::DecodePrivateKey::from_pkcs8_der(der).map_err(|_| damaged())?;
    let rnd = Zeroizing::new(ml_dsa::B32::from(random_bytes::<32>()));
    let signature = key.sign_internal(&[&[0, 0], message], &rnd);
    Ok(signature.encode().to_vec())
}

impl Passkey {
    /// The private key as Apple's frameworks read it, for the AutoFill
    /// extension (`autofill`): PKCS #8 for ES256 (CryptoKit), the PKCS #1
    /// `RSAPrivateKey` for RS256 (the Security framework) and the 32-byte
    /// seed of FIPS 204 for ML-DSA (CryptoKit). `None` for a damaged key or
    /// an unknown algorithm.
    pub(crate) fn autofill_private_key(&self) -> Option<Zeroizing<Vec<u8>>> {
        let der = Zeroizing::new(decode(&self.private_key).ok()?);
        match self.algorithm {
            ES256 => SigningKey::from_pkcs8_der(&der).ok().map(|_| der),
            RS256 => {
                let key = rsa::PrivateKey::from_pkcs8_der(&der).ok()?;
                Some(Zeroizing::new(key.to_pkcs1_der().ok()?.as_bytes().to_vec()))
            }
            ML_DSA_44 => ml_dsa_seed::<MlDsa44>(&der),
            ML_DSA_65 => ml_dsa_seed::<MlDsa65>(&der),
            ML_DSA_87 => ml_dsa_seed::<MlDsa87>(&der),
            _ => None,
        }
    }
}

fn ml_dsa_seed<P: MlDsaParams>(der: &[u8]) -> Option<Zeroizing<Vec<u8>>>
where
    ml_dsa::SigningKey<P>: pq_pkcs8::DecodePrivateKey,
{
    let key: ml_dsa::SigningKey<P> = pq_pkcs8::DecodePrivateKey::from_pkcs8_der(der).ok()?;
    Some(Zeroizing::new(key.as_seed().to_vec()))
}

/// The COSE algorithm of a PKCS #8 private key that 2Secret can sign with:
/// P-256 (ES256), RSA of at least 2048 bits (RS256), or ML-DSA in the seed
/// form of RFC 9881 (a key with only the expanded private key is not
/// taken).
fn key_algorithm(der: &[u8]) -> Option<i64> {
    fn ml_dsa<P: MlDsaParams>(der: &[u8]) -> bool
    where
        ml_dsa::SigningKey<P>: pq_pkcs8::DecodePrivateKey,
    {
        <ml_dsa::SigningKey<P> as pq_pkcs8::DecodePrivateKey>::from_pkcs8_der(der).is_ok()
    }
    if SigningKey::from_pkcs8_der(der).is_ok() {
        Some(ES256)
    } else if let Ok(key) = rsa::PrivateKey::from_pkcs8_der(der) {
        (key.size() * 8 >= 2048).then_some(RS256)
    } else if ml_dsa::<MlDsa65>(der) {
        Some(ML_DSA_65)
    } else if ml_dsa::<MlDsa87>(der) {
        Some(ML_DSA_87)
    } else if ml_dsa::<MlDsa44>(der) {
        Some(ML_DSA_44)
    } else {
        None
    }
}

/// What 2Secret can do as an authenticator, as CTAP's
/// `authenticatorGetInfo` reply (CTAP 2.1, section 6.4): FIDO 2.0 and 2.1,
/// [`AAGUID`], discoverable credentials, user presence and verification,
/// and the algorithms of [`create_for_system`] ([`SYSTEM_ALGORITHMS`], most
/// preferred first). Windows reads it when 2Secret registers as a passkey
/// provider.
pub fn authenticator_info() -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    cbor::map(&mut out, 5);
    cbor::int(&mut out, 0x01); // versions
    cbor::array(&mut out, 2);
    cbor::text(&mut out, "FIDO_2_0");
    cbor::text(&mut out, "FIDO_2_1");
    cbor::int(&mut out, 0x03); // aaguid
    cbor::bytes(&mut out, &AAGUID);
    cbor::int(&mut out, 0x04); // options, keys in CTAP's canonical order
    cbor::map(&mut out, 3);
    for option in ["rk", "up", "uv"] {
        cbor::text(&mut out, option);
        cbor::bool(&mut out, true);
    }
    cbor::int(&mut out, 0x09); // transports
    cbor::array(&mut out, 1);
    cbor::text(&mut out, "internal");
    cbor::int(&mut out, 0x0a); // algorithms
    cbor::array(&mut out, SYSTEM_ALGORITHMS.len() as u64);
    for algorithm in SYSTEM_ALGORITHMS {
        cbor::map(&mut out, 2);
        cbor::text(&mut out, "alg");
        cbor::int(&mut out, algorithm);
        cbor::text(&mut out, "type");
        cbor::text(&mut out, "public-key");
    }
    out
}

/// Create a passkey for a page on `origin`.
pub fn create(origin: &str, options: &CreationOptions) -> Result<(Passkey, Registration)> {
    let rp_id = rp_id_for(origin, options.rp_id.as_deref())?;
    let algorithm = options.algorithm().ok_or_else(no_algorithm)?;
    let user_handle = decode(&options.user_handle)?;
    if user_handle.is_empty() || user_handle.len() > 64 {
        return Err(Error::invalid("invalid user handle"));
    }
    let client_data = client_data_json("webauthn.create", &options.challenge, origin)?;
    let (passkey, auth_data, public_key) = new_credential(
        algorithm,
        rp_id,
        &options.rp_name,
        &user_handle,
        &options.user_name,
        &options.user_display_name,
    )?;

    let mut attestation = Vec::with_capacity(auth_data.len() + 32);
    cbor::map(&mut attestation, 3);
    cbor::text(&mut attestation, "fmt");
    cbor::text(&mut attestation, "none");
    cbor::text(&mut attestation, "attStmt");
    cbor::map(&mut attestation, 0);
    cbor::text(&mut attestation, "authData");
    cbor::bytes(&mut attestation, &auth_data);

    let registration = Registration {
        credential_id: passkey.credential_id.clone(),
        client_data_json: b64url(&client_data),
        attestation_object: b64url(&attestation),
        authenticator_data: b64url(&auth_data),
        public_key: b64url(&public_key),
        algorithm,
    };
    Ok((passkey, registration))
}

/// Sign in to a page on `origin` with `passkey`.
pub fn assert(passkey: &Passkey, origin: &str, options: &RequestOptions) -> Result<Assertion> {
    let rp_id = rp_id_for(origin, options.rp_id.as_deref())?;
    if rp_id != passkey.rp_id {
        return Err(Error::invalid(format!("this passkey is for {}, not {rp_id}", passkey.rp_id)));
    }
    if !options.allow_credentials.is_empty()
        && !options.allow_credentials.iter().any(|c| c.trim_end_matches('=') == passkey.credential_id)
    {
        return Err(Error::invalid("the website did not ask for this passkey"));
    }
    let client_data = client_data_json("webauthn.get", &options.challenge, origin)?;
    let flags = FLAG_USER_PRESENT | FLAG_USER_VERIFIED | FLAG_BACKUP_ELIGIBLE | FLAG_BACKED_UP;
    let auth_data = authenticator_data(&rp_id, flags, passkey.counter);
    let signature = sign(passkey, &auth_data, &Sha256::digest(&client_data))?;

    Ok(Assertion {
        credential_id: passkey.credential_id.clone(),
        client_data_json: b64url(&client_data),
        authenticator_data: b64url(&auth_data),
        signature: b64url(&signature),
        user_handle: passkey.user_handle.clone(),
    })
}

/// A passkey from a Bitwarden JSON export (`login.fido2Credentials[]`).
/// The key type follows from the PKCS #8 key itself (Bitwarden makes ES256
/// keys; RS256 and ML-DSA keys are taken too). `None` for keys 2Secret
/// cannot sign with, such as Ed25519.
pub fn from_bitwarden(v: &serde_json::Value) -> Option<Passkey> {
    let text = |key: &str| v.get(key).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    // Credential ids are stored as a GUID, or as "b64." + base64url.
    let id = text("credentialId");
    let credential_id = match id.strip_prefix("b64.") {
        Some(b64) => decode(b64).ok()?,
        None => uuid::Uuid::parse_str(&id).ok()?.as_bytes().to_vec(),
    };
    let key = text("keyValue");
    let der = Zeroizing::new(decode(&key).or_else(|_| crate::util::unb64(&key)).ok()?);
    let algorithm = key_algorithm(&der)?;
    let user_handle = decode(&text("userHandle")).ok()?;
    let rp_id = text("rpId").to_lowercase();
    if rp_id.is_empty() || user_handle.is_empty() {
        return None;
    }
    Some(Passkey {
        credential_id: b64url(&credential_id),
        rp_id,
        rp_name: text("rpName"),
        user_handle: b64url(&user_handle),
        user_name: text("userName"),
        user_display_name: text("userDisplayName"),
        private_key: b64url(&der),
        algorithm,
        counter: text("counter").parse().unwrap_or(0),
        created_at: crate::util::parse_date(&text("creationDate")).unwrap_or_else(now),
    })
}

fn authenticator_data(rp_id: &str, flags: u8, counter: u32) -> Vec<u8> {
    let mut data = Vec::with_capacity(37);
    data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    data.push(flags);
    data.extend_from_slice(&counter.to_be_bytes());
    data
}

/// The few CBOR (RFC 8949) encodings WebAuthn needs.
mod cbor {
    fn head(out: &mut Vec<u8>, major: u8, len: u64) {
        let m = major << 5;
        match len {
            0..=23 => out.push(m | len as u8),
            24..=0xff => out.extend_from_slice(&[m | 24, len as u8]),
            0x100..=0xffff => {
                out.push(m | 25);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            }
            _ => {
                out.push(m | 26);
                out.extend_from_slice(&(len as u32).to_be_bytes());
            }
        }
    }

    pub fn int(out: &mut Vec<u8>, n: i64) {
        if n >= 0 {
            head(out, 0, n as u64);
        } else {
            head(out, 1, (-1 - n) as u64);
        }
    }

    pub fn bytes(out: &mut Vec<u8>, b: &[u8]) {
        head(out, 2, b.len() as u64);
        out.extend_from_slice(b);
    }

    pub fn text(out: &mut Vec<u8>, s: &str) {
        head(out, 3, s.len() as u64);
        out.extend_from_slice(s.as_bytes());
    }

    pub fn array(out: &mut Vec<u8>, items: u64) {
        head(out, 4, items);
    }

    pub fn map(out: &mut Vec<u8>, entries: u64) {
        head(out, 5, entries);
    }

    pub fn bool(out: &mut Vec<u8>, value: bool) {
        out.push(if value { 0xf5 } else { 0xf4 });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::VerifyingKey;
    use p256::pkcs8::DecodePublicKey;

    const ORIGIN: &str = "https://login.example.com";

    fn creation() -> CreationOptions {
        CreationOptions {
            rp_id: Some("example.com".into()),
            rp_name: "Example".into(),
            user_handle: b64url(b"user-1234"),
            user_name: "alex@example.com".into(),
            user_display_name: "Alex".into(),
            challenge: b64url(&[7u8; 32]),
            algorithms: vec![-8, ES256],
            exclude_credentials: vec![],
        }
    }

    /// A CBOR value, as far as WebAuthn uses them.
    #[derive(Debug, PartialEq)]
    enum Cbor {
        Int(i64),
        Bytes(Vec<u8>),
        Text(String),
        Array(Vec<Cbor>),
        Map(Vec<(Cbor, Cbor)>),
        Bool(bool),
    }

    /// One CBOR item from the start of `data`, and what follows it.
    fn read_cbor(data: &[u8]) -> (Cbor, &[u8]) {
        let (major, info) = (data[0] >> 5, data[0] & 0x1f);
        let (len, mut rest) = match info {
            0..=23 => (info as usize, &data[1..]),
            24 => (data[1] as usize, &data[2..]),
            25 => (u16::from_be_bytes([data[1], data[2]]) as usize, &data[3..]),
            26 => (u32::from_be_bytes(data[1..5].try_into().unwrap()) as usize, &data[5..]),
            _ => panic!("unexpected CBOR head {:#04x}", data[0]),
        };
        match major {
            0 => (Cbor::Int(len as i64), rest),
            1 => (Cbor::Int(-1 - len as i64), rest),
            2 => (Cbor::Bytes(rest[..len].to_vec()), &rest[len..]),
            3 => (Cbor::Text(String::from_utf8(rest[..len].to_vec()).unwrap()), &rest[len..]),
            4 => {
                let mut items = Vec::new();
                for _ in 0..len {
                    let (item, r) = read_cbor(rest);
                    items.push(item);
                    rest = r;
                }
                (Cbor::Array(items), rest)
            }
            5 => {
                let mut entries = Vec::new();
                for _ in 0..len {
                    let (key, r) = read_cbor(rest);
                    let (value, r) = read_cbor(r);
                    entries.push((key, value));
                    rest = r;
                }
                (Cbor::Map(entries), rest)
            }
            7 if len == 20 || len == 21 => (Cbor::Bool(len == 21), rest),
            _ => panic!("unexpected CBOR head {:#04x}", data[0]),
        }
    }

    fn get(map: &[(Cbor, Cbor)], key: i64) -> &Cbor {
        &map.iter().find(|(k, _)| *k == Cbor::Int(key)).unwrap_or_else(|| panic!("no {key} in the COSE key")).1
    }

    fn int(map: &[(Cbor, Cbor)], key: i64) -> i64 {
        match get(map, key) {
            Cbor::Int(v) => *v,
            other => panic!("{key} is {other:?}"),
        }
    }

    fn bytes(map: &[(Cbor, Cbor)], key: i64) -> Vec<u8> {
        match get(map, key) {
            Cbor::Bytes(b) => b.clone(),
            other => panic!("{key} is {other:?}"),
        }
    }

    /// The COSE key of the credential in authenticator data with attested
    /// credential data, which must end with it.
    fn attested_key(auth_data: &[u8]) -> Vec<(Cbor, Cbor)> {
        assert_eq!(auth_data[32], 0x5d, "UP, UV, BE, BS and AT");
        assert_eq!(&auth_data[37..53], &AAGUID);
        let id_length = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
        let (key, rest) = read_cbor(&auth_data[55 + id_length..]);
        assert!(rest.is_empty(), "nothing follows the credential public key");
        let Cbor::Map(key) = key else { panic!("the COSE key is a map") };
        key
    }

    /// The COSE key a website reads from a registration's attestation object.
    fn registered_key(registration: &Registration) -> Vec<(Cbor, Cbor)> {
        let attestation = decode(&registration.attestation_object).unwrap();
        let (attestation, rest) = read_cbor(&attestation);
        assert!(rest.is_empty());
        let Cbor::Map(attestation) = attestation else { panic!("the attestation object is a map") };
        assert_eq!(attestation[0], (Cbor::Text("fmt".into()), Cbor::Text("none".into())));
        assert_eq!(attestation[1], (Cbor::Text("attStmt".into()), Cbor::Map(vec![])));
        let (Cbor::Text(name), Cbor::Bytes(auth_data)) = &attestation[2] else { panic!("no authData") };
        assert_eq!(name, "authData");
        assert_eq!(*auth_data, decode(&registration.authenticator_data).unwrap());
        assert_eq!(b64url(&auth_data[55..71]), registration.credential_id);
        attested_key(auth_data)
    }

    /// Whether a signature verifies with a COSE public key, checked as a
    /// website does.
    fn cose_verifies(key: &[(Cbor, Cbor)], message: &[u8], signature: &[u8]) -> bool {
        match int(key, 3) {
            ES256 => {
                assert_eq!((key.len(), int(key, 1), int(key, -1)), (5, 2, 1), "EC2 on P-256");
                let point = [&[0x04][..], &bytes(key, -2), &bytes(key, -3)].concat();
                let public = VerifyingKey::from_sec1_bytes(&point).unwrap();
                public.verify(message, &Signature::from_der(signature).unwrap()).is_ok()
            }
            RS256 => {
                assert_eq!((key.len(), int(key, 1)), (4, 3), "RSA");
                let (n, e) = (bytes(key, -1), bytes(key, -2));
                assert_eq!(n.len(), 384, "3072 bits");
                assert!(n[0] >= 0x80, "3072 bits");
                assert_eq!(e, [1, 0, 1]);
                let public = rsa::PublicKey::new(
                    rsa::BoxedUint::from_be_slice_vartime(&n),
                    rsa::BoxedUint::from_be_slice_vartime(&e),
                )
                .unwrap();
                let signature = rsa::pkcs1v15::Signature::try_from(signature).unwrap();
                rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha256>::new(public).verify(message, &signature).is_ok()
            }
            ML_DSA_44 => ml_dsa_verifies::<MlDsa44>(key, message, signature),
            ML_DSA_65 => ml_dsa_verifies::<MlDsa65>(key, message, signature),
            ML_DSA_87 => ml_dsa_verifies::<MlDsa87>(key, message, signature),
            other => panic!("unexpected algorithm {other}"),
        }
    }

    fn ml_dsa_verifies<P: MlDsaParams>(key: &[(Cbor, Cbor)], message: &[u8], signature: &[u8]) -> bool {
        assert_eq!((key.len(), int(key, 1)), (3, 7), "AKP");
        let encoded = ml_dsa::EncodedVerifyingKey::<P>::try_from(bytes(key, -1).as_slice()).unwrap();
        let public = ml_dsa::VerifyingKey::<P>::decode(&encoded);
        let signature = ml_dsa::Signature::<P>::try_from(signature).unwrap();
        // Pure ML-DSA with an empty context, not with another one.
        assert!(!public.verify_with_context(message, b"other context", &signature));
        let verifies = public.verify_with_context(message, b"", &signature);
        assert_eq!(ml_dsa::Verifier::verify(&public, message, &signature).is_ok(), verifies);
        verifies
    }

    /// The SubjectPublicKeyInfo of a registration holds the COSE key.
    fn check_public_key_info(registration: &Registration, key: &[(Cbor, Cbor)]) {
        fn ml_dsa_key<P: MlDsaParams>(spki: &[u8]) -> Vec<u8>
        where
            ml_dsa::VerifyingKey<P>: pq_pkcs8::DecodePublicKey,
        {
            let public: ml_dsa::VerifyingKey<P> = pq_pkcs8::DecodePublicKey::from_public_key_der(spki).unwrap();
            public.encode().to_vec()
        }
        let spki = decode(&registration.public_key).unwrap();
        match registration.algorithm {
            ES256 => {
                let point = VerifyingKey::from_public_key_der(&spki).unwrap().to_sec1_point(false);
                assert_eq!(point.x().unwrap().as_slice(), bytes(key, -2));
                assert_eq!(point.y().unwrap().as_slice(), bytes(key, -3));
            }
            RS256 => {
                let public = rsa::PublicKey::from_public_key_der(&spki).unwrap();
                assert_eq!(public.n_bytes().to_vec(), bytes(key, -1));
                assert_eq!(public.e_bytes().to_vec(), bytes(key, -2));
            }
            ML_DSA_44 => assert_eq!(ml_dsa_key::<MlDsa44>(&spki), bytes(key, -1)),
            ML_DSA_65 => assert_eq!(ml_dsa_key::<MlDsa65>(&spki), bytes(key, -1)),
            ML_DSA_87 => assert_eq!(ml_dsa_key::<MlDsa87>(&spki), bytes(key, -1)),
            other => panic!("unexpected algorithm {other}"),
        }
    }

    #[test]
    fn every_algorithm_registers_and_signs_in() {
        for algorithm in ALGORITHMS {
            let name = algorithm_name(algorithm).unwrap();
            let mut options = creation();
            options.algorithms = vec![-8, algorithm];
            assert_eq!(options.algorithm(), Some(algorithm));
            let (passkey, reg) = create(ORIGIN, &options).unwrap();
            assert_eq!((passkey.algorithm, reg.algorithm), (algorithm, algorithm), "{name}");
            let key = registered_key(&reg);
            assert_eq!(int(&key, 3), algorithm, "{name}: alg in the COSE key");
            check_public_key_info(&reg, &key);

            // The private key is PKCS #8 of the passkey's own type.
            let der = decode(&passkey.private_key).unwrap();
            assert_eq!(key_algorithm(&der), Some(algorithm), "{name}");
            if let ML_DSA_44 | ML_DSA_65 | ML_DSA_87 = algorithm {
                // RFC 9881's seed form: id-ml-dsa-* and [0] with 32 bytes.
                assert_eq!(der.len(), 54, "{name}");
                assert_eq!(&der[7..17], &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03]);
                assert_eq!(der[17], [0x11, 0x12, 0x13][(-48 - algorithm) as usize], "{name}: OID");
                assert_eq!(&der[18..22], &[0x04, 0x22, 0x80, 0x20], "{name}: seed form");
            }

            // Sign-ins verify with the key the website stored.
            let request = RequestOptions {
                rp_id: Some("example.com".into()),
                challenge: b64url(&[9u8; 32]),
                allow_credentials: vec![passkey.credential_id.clone()],
            };
            let a = assert(&passkey, "https://example.com", &request).unwrap();
            let auth = decode(&a.authenticator_data).unwrap();
            assert_eq!(auth[32], 0x1d, "UP, UV, BE and BS");
            let message = [auth, Sha256::digest(decode(&a.client_data_json).unwrap()).to_vec()].concat();
            let signature = decode(&a.signature).unwrap();
            assert!(cose_verifies(&key, &message, &signature), "{name}");
            // ... and do not verify for another message.
            let mut changed = message.clone();
            changed[40] ^= 1;
            assert!(!cose_verifies(&key, &changed, &signature), "{name}");

            // So do sign-ins through the system.
            let hash = Sha256::digest(b"client data").to_vec();
            let system =
                SystemSignIn { rp_id: "example.com".into(), client_data_hash: hash.clone(), allow_credentials: vec![] };
            let s = sign_for_system(&passkey, &system).unwrap();
            assert!(cose_verifies(&key, &[s.authenticator_data, hash].concat(), &s.signature), "{name}");
        }
    }

    #[test]
    fn new_passkeys_get_the_strongest_algorithm_the_website_accepts() {
        let all = &ALGORITHMS;
        assert_eq!(choose_algorithm(&[ES256, RS256], all), Some(RS256));
        assert_eq!(choose_algorithm(&[-8, ES256, RS256], all), Some(RS256));
        assert_eq!(choose_algorithm(&[RS256, ES256, ML_DSA_44, ML_DSA_87], all), Some(ML_DSA_87));
        assert_eq!(choose_algorithm(&[ML_DSA_44, ML_DSA_87, ML_DSA_65], all), Some(ML_DSA_65));
        assert_eq!(choose_algorithm(&[ES256, ML_DSA_44], all), Some(ML_DSA_44));
        assert_eq!(choose_algorithm(&[-8, ES256], all), Some(ES256));
        assert_eq!(choose_algorithm(&[], all), Some(ES256), "WebAuthn's default, as before");
        assert_eq!(choose_algorithm(&[-8], all), None, "EdDSA only");
        assert_eq!(choose_algorithm(&[-8, -19, -35, -37], all), None, "Ed25519, P-384, PS256");
        // Windows' API knows no ML-DSA.
        assert_eq!(choose_algorithm(&[ML_DSA_65, ES256], &SYSTEM_ALGORITHMS), Some(ES256));
        assert_eq!(choose_algorithm(&[ML_DSA_65, ES256, RS256], &SYSTEM_ALGORITHMS), Some(RS256));
        assert_eq!(choose_algorithm(&[ML_DSA_65], &SYSTEM_ALGORITHMS), None);
        assert_eq!(choose_algorithm(&[], &SYSTEM_ALGORITHMS), Some(ES256));

        let mut options = creation();
        options.algorithms = vec![];
        let (passkey, reg) = create(ORIGIN, &options).unwrap();
        assert_eq!((passkey.algorithm, reg.algorithm), (ES256, ES256));
        options.algorithms = vec![-8, -19];
        assert!(matches!(create(ORIGIN, &options), Err(Error::Unsupported(_))));
        assert_eq!(algorithm_name(RS256), Some("RS256"));
        assert_eq!(algorithm_name(-8), None);
    }

    #[test]
    fn passkeys_sign_with_their_own_algorithm_only() {
        let (mut passkey, _) = create(ORIGIN, &creation()).unwrap();
        let request = RequestOptions {
            rp_id: Some("example.com".into()),
            challenge: b64url(&[3u8; 32]),
            allow_credentials: vec![],
        };
        assert!(assert(&passkey, ORIGIN, &request).is_ok());
        // A newer version's key type: a clear error, no panic.
        passkey.algorithm = -65000;
        assert!(matches!(assert(&passkey, ORIGIN, &request), Err(Error::Unsupported(_))));
        // A key of another type is refused, never used for another algorithm.
        for algorithm in [RS256, ML_DSA_44, ML_DSA_65, ML_DSA_87] {
            passkey.algorithm = algorithm;
            assert!(assert(&passkey, ORIGIN, &request).is_err(), "{algorithm}");
        }
        // Passkeys stored before the algorithm was chosen are ES256.
        let mut json = serde_json::to_value(&passkey).unwrap();
        json.as_object_mut().unwrap().remove("algorithm");
        let stored: Passkey = serde_json::from_value(json).unwrap();
        assert_eq!(stored.algorithm, ES256);
        assert!(assert(&stored, ORIGIN, &request).is_ok());
    }

    #[test]
    fn registration_has_the_webauthn_layout() {
        let (passkey, reg) = create(ORIGIN, &creation()).unwrap();
        assert_eq!(passkey.rp_id, "example.com");
        assert_eq!(passkey.user_name, "alex@example.com");

        let client: serde_json::Value = serde_json::from_slice(&decode(&reg.client_data_json).unwrap()).unwrap();
        assert_eq!(client["type"], "webauthn.create");
        assert_eq!(client["origin"], ORIGIN);
        assert_eq!(client["challenge"], b64url(&[7u8; 32]));

        let auth = decode(&reg.authenticator_data).unwrap();
        assert_eq!(&auth[..32], Sha256::digest(b"example.com").as_slice());
        assert_eq!(auth[32], 0x5d, "UP, UV, BE, BS and AT");
        assert_eq!(&auth[33..37], &[0, 0, 0, 0]);
        assert_eq!(&auth[37..53], &AAGUID);
        assert_eq!(u16::from_be_bytes([auth[53], auth[54]]), 16);
        assert_eq!(b64url(&auth[55..71]), passkey.credential_id);
        // COSE key: map(5) {1: 2, 3: -7, -1: 1, -2: x, -3: y}
        assert_eq!(&auth[71..79], &[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21]);
        assert_eq!(auth.len(), 71 + 77);

        let att = decode(&reg.attestation_object).unwrap();
        assert!(att.starts_with(&[0xa3, 0x63, b'f', b'm', b't', 0x64, b'n', b'o', b'n', b'e']));
        assert!(att.ends_with(&auth));

        // The public key that sites store is the one that verifies sign-ins.
        let public = VerifyingKey::from_public_key_der(&decode(&reg.public_key).unwrap()).unwrap();
        let options = RequestOptions {
            rp_id: Some("example.com".into()),
            challenge: b64url(&[9u8; 32]),
            allow_credentials: vec![],
        };
        let a = assert(&passkey, "https://example.com", &options).unwrap();
        let auth = decode(&a.authenticator_data).unwrap();
        assert_eq!(auth[32], 0x1d, "UP, UV, BE and BS");
        let mut message = auth.clone();
        message.extend_from_slice(&Sha256::digest(decode(&a.client_data_json).unwrap()));
        let signature = Signature::from_der(&decode(&a.signature).unwrap()).unwrap();
        public.verify(&message, &signature).unwrap();
        assert_eq!(a.user_handle, b64url(b"user-1234"));
    }

    #[test]
    fn sites_only_get_passkeys_for_their_own_domain() {
        assert_eq!(rp_id_for("https://login.example.com", None).unwrap(), "login.example.com");
        assert_eq!(rp_id_for("https://login.example.com", Some("example.com")).unwrap(), "example.com");
        assert!(rp_id_for("https://login.example.com", Some("other.com")).is_err());
        assert!(rp_id_for("https://evil-example.com", Some("example.com")).is_err());
        assert!(rp_id_for("https://alice.github.io", Some("github.io")).is_err(), "public suffix");
        assert!(rp_id_for("https://example.co.uk", Some("co.uk")).is_err(), "public suffix");
        assert!(rp_id_for("http://example.com", None).is_err(), "no https");
        assert!(rp_id_for("https://192.168.1.10", None).is_err(), "IP address");
        assert_eq!(rp_id_for("http://localhost:8080", None).unwrap(), "localhost");

        let (passkey, _) = create(ORIGIN, &creation()).unwrap();
        let options = RequestOptions { rp_id: None, challenge: b64url(&[1u8; 32]), allow_credentials: vec![] };
        assert!(assert(&passkey, "https://example.org", &options).is_err());
        // The page asked for a different passkey.
        let options = RequestOptions {
            rp_id: Some("example.com".into()),
            challenge: b64url(&[1u8; 32]),
            allow_credentials: vec![b64url(b"another credential")],
        };
        assert!(assert(&passkey, ORIGIN, &options).is_err());
    }

    fn system_creation() -> SystemCreation {
        SystemCreation {
            rp_id: "example.com".into(),
            rp_name: "Example".into(),
            user_handle: b"user-1234".to_vec(),
            user_name: "alex@example.com".into(),
            user_display_name: "Alex".into(),
            client_data_hash: Sha256::digest(b"client data").to_vec(),
            algorithms: vec![-8, ES256],
            exclude_credentials: vec![],
        }
    }

    #[test]
    fn system_requests_create_and_sign_in() {
        let (passkey, auth) = create_for_system(&system_creation()).unwrap();
        assert_eq!(passkey.rp_id, "example.com");
        assert_eq!(passkey.user_handle, b64url(b"user-1234"));
        assert_eq!(&auth[..32], Sha256::digest(b"example.com").as_slice());
        assert_eq!(auth[32], 0x5d, "UP, UV, BE, BS and AT");
        assert_eq!(&auth[37..53], &AAGUID);
        assert_eq!(b64url(&auth[55..71]), passkey.credential_id);
        // The COSE key in the authenticator data verifies the sign-in.
        let cose = &auth[71..];
        assert_eq!(cose.len(), 77);
        let mut point = vec![0x04];
        point.extend_from_slice(&cose[10..42]);
        point.extend_from_slice(&cose[45..77]);
        let public = VerifyingKey::from_sec1_bytes(&point).unwrap();

        let hash = Sha256::digest(b"other client data").to_vec();
        let request =
            SystemSignIn { rp_id: "example.com".into(), client_data_hash: hash.clone(), allow_credentials: vec![] };
        let a = sign_for_system(&passkey, &request).unwrap();
        assert_eq!(b64url(&a.credential_id), passkey.credential_id);
        assert_eq!(a.user_handle, b"user-1234");
        assert_eq!(a.authenticator_data[32], 0x1d, "UP, UV, BE and BS");
        let mut message = a.authenticator_data.clone();
        message.extend_from_slice(&hash);
        public.verify(&message, &Signature::from_der(&a.signature).unwrap()).unwrap();

        // Only for its own website, only when asked for and with a real hash.
        let other = SystemSignIn { rp_id: "example.org".into(), ..request.clone() };
        assert!(sign_for_system(&passkey, &other).is_err());
        let not_asked = SystemSignIn { allow_credentials: vec![b"another".to_vec()], ..request.clone() };
        assert!(!not_asked.allows(&passkey));
        assert!(sign_for_system(&passkey, &not_asked).is_err());
        let asked = SystemSignIn { allow_credentials: vec![a.credential_id.clone()], ..request.clone() };
        assert!(asked.allows(&passkey));
        let short = SystemSignIn { client_data_hash: vec![1; 16], ..request };
        assert!(sign_for_system(&passkey, &short).is_err());

        let mut excluding = system_creation();
        excluding.exclude_credentials = vec![a.credential_id];
        assert!(excluding.excludes(&passkey));
    }

    #[test]
    fn system_requests_get_rs256_but_no_ml_dsa() {
        let mut c = system_creation();
        c.algorithms = vec![ML_DSA_65, ES256, RS256];
        assert_eq!(c.algorithm(), Some(RS256));
        let (passkey, auth) = create_for_system(&c).unwrap();
        assert_eq!(passkey.algorithm, RS256);
        let key = attested_key(&auth);
        assert_eq!(int(&key, 3), RS256);
        let hash = Sha256::digest(b"other client data").to_vec();
        let request =
            SystemSignIn { rp_id: "example.com".into(), client_data_hash: hash.clone(), allow_credentials: vec![] };
        let a = sign_for_system(&passkey, &request).unwrap();
        assert!(cose_verifies(&key, &[a.authenticator_data, hash].concat(), &a.signature));
    }

    #[test]
    fn system_requests_are_checked() {
        let mut c = system_creation();
        c.algorithms = vec![-8];
        assert!(create_for_system(&c).is_err(), "EdDSA only");
        let mut c = system_creation();
        c.algorithms = vec![ML_DSA_65, ML_DSA_87];
        assert_eq!(c.algorithm(), None);
        assert!(matches!(create_for_system(&c), Err(Error::Unsupported(_))), "ML-DSA only");
        let mut c = system_creation();
        c.user_handle = vec![];
        assert!(create_for_system(&c).is_err());
        let mut c = system_creation();
        c.user_handle = vec![1; 65];
        assert!(create_for_system(&c).is_err());
        let mut c = system_creation();
        c.client_data_hash = vec![];
        assert!(create_for_system(&c).is_err());
        for rp in ["", "example.com/path", "user@example.com", "exa mple.com"] {
            let mut c = system_creation();
            c.rp_id = rp.into();
            assert!(create_for_system(&c).is_err(), "{rp}");
        }
    }

    #[test]
    fn authenticator_info_is_ctap_get_info() {
        // {1: ["FIDO_2_0", "FIDO_2_1"], 3: AAGUID, 4: {"rk": true, "up": true,
        // "uv": true}, 9: ["internal"], 10: [{"alg": -257, "type": "public-key"},
        // {"alg": -7, "type": "public-key"}]}
        let mut expected = vec![0xa5, 0x01, 0x82, 0x68];
        expected.extend_from_slice(b"FIDO_2_0");
        expected.push(0x68);
        expected.extend_from_slice(b"FIDO_2_1");
        expected.extend_from_slice(&[0x03, 0x50]);
        expected.extend_from_slice(&AAGUID);
        expected
            .extend_from_slice(&[0x04, 0xa3, 0x62, b'r', b'k', 0xf5, 0x62, b'u', b'p', 0xf5, 0x62, b'u', b'v', 0xf5]);
        expected.extend_from_slice(&[0x09, 0x81, 0x68]);
        expected.extend_from_slice(b"internal");
        expected.extend_from_slice(&[0x0a, 0x82]);
        for alg in [&[0x39, 0x01, 0x00][..], &[0x26]] {
            expected.extend_from_slice(&[0xa2, 0x63, b'a', b'l', b'g']);
            expected.extend_from_slice(alg);
            expected.extend_from_slice(&[0x64, b't', b'y', b'p', b'e', 0x6a]);
            expected.extend_from_slice(b"public-key");
        }
        assert_eq!(authenticator_info(), expected);
        let info = authenticator_info();
        let (info, rest) = read_cbor(&info);
        assert!(rest.is_empty());
        let Cbor::Map(info) = info else { panic!() };
        let Cbor::Array(algorithms) = get(&info, 0x0a) else { panic!() };
        assert_eq!(algorithms.len(), SYSTEM_ALGORITHMS.len());
    }

    #[test]
    fn rejects_unsupported_requests() {
        let mut options = creation();
        options.algorithms = vec![-8, -19];
        assert!(create(ORIGIN, &options).is_err(), "EdDSA only");
        let mut options = creation();
        options.challenge = b64url(b"short");
        assert!(create(ORIGIN, &options).is_err());
        let mut options = creation();
        options.user_handle = String::new();
        assert!(create(ORIGIN, &options).is_err());
    }
}
