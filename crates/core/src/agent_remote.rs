//! Agents elsewhere: an AI agent on another computer (a cloud agent, a build
//! server, an agent in a browser on a second machine) cannot reach the app's
//! local socket. It talks to the owner's app through the sync server instead,
//! which relays sealed envelopes it cannot read. This module holds the
//! cryptography and the wire formats of that relay; the server, the client
//! crate, the app and `2secret mcp --remote` build on it.
//!
//! The pieces, in the order they are used:
//!
//! 1. **Pairing code** ([`PairingCode`]): the app makes it and shows it;
//!    the person pastes it where the agent runs. It names the server and
//!    holds a random seed from which two values follow: a *token* the agent
//!    shows the server, and a *secret* the server never sees. It also holds
//!    a hash of the account's public keys, so the agent can check the keys
//!    the server gives it.
//! 2. **Agent keys** ([`RemoteKeys`]): X25519 and ML-KEM-768 to receive
//!    sealed envelopes, Ed25519 and ML-DSA-65 to sign; all four from one
//!    32-byte root the agent keeps. [`RemotePublicKeys`] is what the server
//!    sees (the first three); the agent id is the fingerprint of the Ed25519
//!    key, like a local agent's. The ML-DSA-65 key only travels inside the
//!    sealed proof and the encrypted record, so the server never needs it.
//! 3. **Proof** ([`seal_proof`], [`open_proof`]): the agent seals the secret
//!    and its public keys to the account. The app that made the code opens
//!    it, compares the secret and the keys, and only then confirms the agent
//!    by storing an encrypted [`AgentRecordData`] on the server, which every
//!    device of the account can open and check against the listed keys.
//!    [`PinnedKeys`] are the keys a record pins.
//! 4. **Requests** ([`seal_request`], [`open_request`]): a method and its
//!    parameters, signed by the agent with Ed25519 and with ML-DSA-65 and
//!    sealed to the account, with a fresh reply key inside. The app verifies
//!    both signatures against the keys pinned in the record, so not even the
//!    server can forge a request, also not by breaking one of the two
//!    signature schemes. An agent whose record pins no ML-DSA-65 key (paired
//!    before agents signed with it) is refused and has to pair again.
//! 5. **Answers** ([`seal_answer`], [`open_answer`]): encrypted with the
//!    reply key from the request, which only the agent and whoever opened
//!    the request know, so the server cannot forge an answer either.
//! 6. **HTTP signature** ([`HttpSignature`]): the server lets an agent post
//!    and fetch only with signed headers over the method, the path, the body
//!    and a fresh time and nonce: Ed25519 in [`HTTP_HEADER`], ML-DSA-65 in
//!    [`HTTP_HEADER_MLDSA`]. The server checks the second one with the
//!    ML-DSA-65 key the owner's app gave it. The headers are for the
//!    server's routing and limits; the security of the content rests on the
//!    envelopes and the two signatures inside a request.
//!
//! The server sees agent ids, public keys, sizes and times. Never a method,
//! an item, a field or a value.

use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ml_dsa::{EncodedVerifyingKey, Keypair as _, MlDsa65};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::agent::{agent_id, AgentError};
use crate::crypto::{
    constant_time_eq, decrypt, decrypt_json, encrypt, encrypt_json, fingerprint_of, hkdf32, open_hybrid, seal_hybrid,
    sha256, AccountPublicKeys, EncString, HybridSealedBox, Keyset, PqPrivateKey, PqPublicKey, PrivateKey, PublicKey,
    SymmetricKey, SK_ALPHABET,
};
use crate::util::{b64, b64url, hex, random_bytes, unb64, unb64url};
use crate::{Error, Result};

/// Version of the relay protocol.
pub const REMOTE_PROTOCOL: u32 = 1;
/// How long a pairing code, and the pending agent it makes, is valid.
pub const PAIRING_SECONDS: i64 = 10 * 60;
/// How long a request waits for an answer before it expires.
pub const REQUEST_SECONDS: i64 = 10 * 60;
/// How far an agent's clock may be off for the server to take its signature.
pub const HTTP_SKEW_SECONDS: i64 = 5 * 60;
/// Longest a long-poll (`?wait=`) holds a connection.
pub const MAX_WAIT_SECONDS: u32 = 25;
/// The header that carries an agent's [`HttpSignature`].
pub const HTTP_HEADER: &str = "x-2secret-agent";
/// The header with the ML-DSA-65 signature of the same call (from 1.22; a
/// server from before ignores it).
pub const HTTP_HEADER_MLDSA: &str = "x-2secret-agent-mldsa";
/// Largest sealed request or answer the server relays.
pub const MAX_ENVELOPE_BYTES: usize = 256 * 1024;
/// An ML-DSA-65 public key (FIPS 204).
pub const ML_DSA_PUBLIC_KEY_LEN: usize = 1952;
/// An ML-DSA-65 signature (FIPS 204).
pub const ML_DSA_SIGNATURE_LEN: usize = 3309;

const URI_SCHEME: &str = "2secret-agent:";
const URI_VERSION: &str = "v1";
const CODE_PREFIX: &str = "2A";
const CODE_SEED_LEN: usize = 16;
const CODE_HASH_LEN: usize = 16;
const CODE_BYTES: usize = CODE_SEED_LEN + CODE_HASH_LEN;
/// 32 bytes in 5-bit characters, then the check character.
const CODE_CHARS: usize = 53;
const CODE_GROUP: usize = 6;

const INFO_TOKEN: &[u8] = b"2secret/v1/agent-pair/token";
const INFO_SECRET: &[u8] = b"2secret/v1/agent-pair/secret";
const INFO_KEY_HASH: &[u8] = b"2secret/v1/agent-pair/keys";
const INFO_X25519: &[u8] = b"2secret/v1/agent/x25519";
const INFO_ML_KEM: &[u8] = b"2secret/v1/agent/ml-kem";
const INFO_ED25519: &[u8] = b"2secret/v1/agent/ed25519";
const INFO_ML_DSA: &[u8] = b"2secret/v1/agent/ml-dsa-65";
const REQUEST_CONTEXT: &[u8] = b"2secret/v1/agent-request";
/// The start of a request's plaintext that carries both signatures. A
/// request from before agents signed with ML-DSA-65 starts with its Ed25519
/// signature instead, so the two layouts cannot be taken for each other.
const REQUEST_MARKER: &[u8] = b"2secret/v1/agent-request/ed25519+ml-dsa-65\n";
const ED25519_SIGNATURE_LEN: usize = 64;
const HTTP_CONTEXT: &[u8] = b"2secret/v1/agent-http";
/// What an agent paired before agents signed with ML-DSA-65 is told.
const PAIR_AGAIN: &str = "this agent was paired before 2Secret required a post-quantum (ML-DSA-65) signature on every \
                          request of an agent elsewhere; pair it again";

fn invalid(message: &str) -> Error {
    Error::invalid(message)
}

// ---------------------------------------------------------------------------
// Pairing code
// ---------------------------------------------------------------------------

/// What the app shows and the agent is given: the server, a seed and a hash
/// of the account's public keys. As text it reads
/// `2A-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXX` (the
/// alphabet of the Secret Key, with a check character); as a URI, also for a
/// QR code, `2secret-agent:v1?server=…&code=…`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PairingCode {
    /// The sync server, without a trailing slash.
    #[zeroize(skip)]
    pub server: String,
    seed: [u8; CODE_SEED_LEN],
    #[zeroize(skip)]
    key_hash: [u8; CODE_HASH_LEN],
}

impl fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PairingCode({}, <redacted>)", self.server)
    }
}

/// The first 16 bytes of a hash over both public keys of an account; an
/// agent checks the keys the server hands it against this.
pub fn account_key_hash(keys: &AccountPublicKeys) -> Result<[u8; CODE_HASH_LEN]> {
    let pq = keys.ml_kem.as_ref().ok_or_else(|| invalid("the account has no post-quantum key yet"))?;
    let mut data = INFO_KEY_HASH.to_vec();
    data.extend_from_slice(keys.x25519.as_bytes());
    data.extend_from_slice(pq.as_bytes());
    let digest = sha256(&data);
    let mut out = [0u8; CODE_HASH_LEN];
    out.copy_from_slice(&digest[..CODE_HASH_LEN]);
    Ok(out)
}

/// What the database keeps of a pairing token (base64url of its SHA-256).
pub fn pairing_token_hash(token: &str) -> String {
    b64url(&sha256(token.as_bytes()))
}

/// A token as the server expects it: 32 bytes, base64url.
pub fn valid_token(token: &str) -> bool {
    token.len() == 43 && token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The sync server as an agent should store it: `https://host[:port]`, no
/// trailing slash. Plain `http` is taken here; the client decides whether
/// to use it (only on the same computer).
pub fn normalize_server(server: &str) -> Result<String> {
    let server = server.trim().trim_end_matches('/');
    let url = url::Url::parse(server).map_err(|_| invalid("the server address is not a URL"))?;
    if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none() {
        return Err(invalid("the server address has to start with https://"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(invalid("the server address has to be a plain address"));
    }
    Ok(server.to_string())
}

impl PairingCode {
    /// A new code for an account on `server`.
    pub fn new(server: &str, keys: &AccountPublicKeys) -> Result<Self> {
        Ok(Self { server: normalize_server(server)?, seed: random_bytes(), key_hash: account_key_hash(keys)? })
    }

    /// The value the agent shows the server (base64url, 32 bytes).
    pub fn token(&self) -> String {
        let mut data = INFO_TOKEN.to_vec();
        data.extend_from_slice(&self.seed);
        b64url(&sha256(&data))
    }

    /// What the server stores for this code (see [`pairing_token_hash`]).
    pub fn token_hash(&self) -> String {
        pairing_token_hash(&self.token())
    }

    /// The value the agent proves to the app and the server never sees.
    pub fn secret(&self) -> Zeroizing<[u8; 32]> {
        let mut data = Zeroizing::new(INFO_SECRET.to_vec());
        data.extend_from_slice(&self.seed);
        Zeroizing::new(sha256(&data))
    }

    /// Are these the account keys the code was made for?
    pub fn matches(&self, keys: &AccountPublicKeys) -> bool {
        account_key_hash(keys).is_ok_and(|h| constant_time_eq(&h, &self.key_hash))
    }

    /// The typable form, `2A-XXXXXX-…-XXXXX`.
    pub fn text(&self) -> String {
        let mut bytes = [0u8; CODE_BYTES];
        bytes[..CODE_SEED_LEN].copy_from_slice(&self.seed);
        bytes[CODE_SEED_LEN..].copy_from_slice(&self.key_hash);
        let mut body = code_encode(&bytes);
        body.push(check_char(&body));
        let groups: Vec<&str> =
            body.as_bytes().chunks(CODE_GROUP).map(|c| std::str::from_utf8(c).expect("ascii")).collect();
        format!("{CODE_PREFIX}-{}", groups.join("-"))
    }

    /// The URI form, for copying and for a QR code.
    pub fn uri(&self) -> String {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.append_pair("server", &self.server).append_pair("code", &self.text());
        format!("{URI_SCHEME}{URI_VERSION}?{}", query.finish())
    }

    /// Parse a code as pasted: the URI, or the typable text with the server
    /// from `default_server`. Case, spaces and dashes in the text are
    /// ignored; the check character catches most typos.
    pub fn parse(input: &str, default_server: Option<&str>) -> Result<Self> {
        let input = input.trim();
        if input.get(..URI_SCHEME.len()).is_some_and(|s| s.eq_ignore_ascii_case(URI_SCHEME)) {
            let rest = input[URI_SCHEME.len()..].trim_start_matches('/');
            let (version, query) = rest.split_once('?').ok_or_else(|| invalid("the pairing code is incomplete"))?;
            if version != URI_VERSION {
                return Err(Error::Unsupported(format!("pairing code version '{version}'")));
            }
            let (mut server, mut code) = (None, None);
            for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
                match &*key {
                    "server" => server = Some(value.into_owned()),
                    "code" => code = Some(value.into_owned()),
                    _ => {}
                }
            }
            let server = server.ok_or_else(|| invalid("the pairing code names no server"))?;
            let code = code.ok_or_else(|| invalid("the pairing code is incomplete"))?;
            return Self::from_parts(&server, &code);
        }
        let server = default_server.ok_or_else(|| invalid("this code names no server; pass the server address"))?;
        Self::from_parts(server, input)
    }

    fn from_parts(server: &str, code: &str) -> Result<Self> {
        let mut cleaned: String =
            code.chars().filter(|c| !c.is_whitespace() && *c != '-').flat_map(|c| c.to_uppercase()).collect();
        if cleaned.len() == CODE_CHARS + CODE_PREFIX.len() && cleaned.starts_with(CODE_PREFIX) {
            cleaned.drain(..CODE_PREFIX.len());
        }
        if cleaned.len() != CODE_CHARS {
            return Err(invalid(&format!("a pairing code has {CODE_CHARS} characters, this one {}", cleaned.len())));
        }
        if let Some(bad) = cleaned.chars().find(|c| !c.is_ascii() || !SK_ALPHABET.contains(&(*c as u8))) {
            return Err(invalid(&format!("character '{bad}' is not allowed in a pairing code")));
        }
        let (body, check) = cleaned.split_at(CODE_CHARS - 1);
        if !check.starts_with(check_char(body)) {
            return Err(invalid("the pairing code has a typo (check character mismatch)"));
        }
        let bytes = code_decode(body, CODE_BYTES).ok_or_else(|| invalid("the pairing code is malformed"))?;
        let mut seed = [0u8; CODE_SEED_LEN];
        let mut key_hash = [0u8; CODE_HASH_LEN];
        seed.copy_from_slice(&bytes[..CODE_SEED_LEN]);
        key_hash.copy_from_slice(&bytes[CODE_SEED_LEN..]);
        Ok(Self { server: normalize_server(server)?, seed, key_hash })
    }
}

fn check_char(body: &str) -> char {
    let digest = sha256(format!("2secret-agent-code-check:{body}").as_bytes());
    SK_ALPHABET[(digest[0] as usize) % 32] as char
}

/// Bytes as 5-bit characters of the Secret Key alphabet (no padding).
fn code_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(SK_ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(SK_ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// The inverse of [`code_encode`]; `None` for a wrong length, a character
/// outside the alphabet or padding bits that are not zero.
fn code_decode(chars: &str, len: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(len);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in chars.bytes() {
        let v = SK_ALPHABET.iter().position(|a| *a == c)? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (out.len() == len && acc == 0).then_some(out)
}

// ---------------------------------------------------------------------------
// Agent keys
// ---------------------------------------------------------------------------

/// The agent's public keys as the server knows them (base64): the three it
/// stores and lists. The ML-DSA-65 key is not among them (see
/// [`PinnedKeys`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemotePublicKeys {
    pub x25519: String,
    pub ml_kem: String,
    pub ed25519: String,
}

/// [`RemotePublicKeys`] after parsing: valid keys of the right kinds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedKeys {
    pub x25519: PublicKey,
    pub ml_kem: PqPublicKey,
    pub ed25519: VerifyingKey,
}

impl RemotePublicKeys {
    /// Parse and validate all three keys.
    pub fn verify(&self) -> Result<VerifiedKeys> {
        let ed: [u8; 32] =
            unb64(&self.ed25519)?.try_into().map_err(|_| invalid("the agent's signing key is not an Ed25519 key"))?;
        let ed25519 =
            VerifyingKey::from_bytes(&ed).map_err(|_| invalid("the agent's signing key is not an Ed25519 key"))?;
        Ok(VerifiedKeys {
            x25519: PublicKey::from_b64(&self.x25519)?,
            ml_kem: PqPublicKey::from_b64(&self.ml_kem)?,
            ed25519,
        })
    }

    /// The agent id: the fingerprint of the Ed25519 key.
    pub fn agent_id(&self) -> Result<String> {
        Ok(self.verify()?.agent_id())
    }
}

impl VerifiedKeys {
    pub fn agent_id(&self) -> String {
        agent_id(self.ed25519.as_bytes())
    }

    pub fn to_remote(&self) -> RemotePublicKeys {
        RemotePublicKeys {
            x25519: self.x25519.to_b64(),
            ml_kem: self.ml_kem.to_b64(),
            ed25519: b64(self.ed25519.as_bytes()),
        }
    }
}

/// An agent's ML-DSA-65 public key (FIPS 204, [`ML_DSA_PUBLIC_KEY_LEN`]
/// bytes), checked for its length.
#[derive(Clone, PartialEq, Eq)]
pub struct MlDsaPublicKey(Vec<u8>);

impl fmt::Debug for MlDsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsaPublicKey({})", fingerprint_of(&sha256(&self.0)))
    }
}

impl MlDsaPublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if EncodedVerifyingKey::<MlDsa65>::try_from(bytes).is_err() {
            return Err(invalid("the agent's ML-DSA key is not an ML-DSA-65 public key"));
        }
        Ok(Self(bytes.to_vec()))
    }

    pub fn from_b64(text: &str) -> Result<Self> {
        Self::from_bytes(&unb64(text).map_err(|_| invalid("the agent's ML-DSA key is not an ML-DSA-65 public key"))?)
    }

    pub fn to_b64(&self) -> String {
        b64(&self.0)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Whether `signature` is an ML-DSA-65 signature over `message` by this
    /// key: pure ML-DSA with an empty context, as for updates.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        let Ok(key) = EncodedVerifyingKey::<MlDsa65>::try_from(self.0.as_slice()) else { return false };
        let Ok(signature) = ml_dsa::Signature::<MlDsa65>::try_from(signature) else { return false };
        ml_dsa::VerifyingKey::<MlDsa65>::decode(&key).verify_with_context(message, b"", &signature)
    }
}

/// The keys the owner's devices pinned for a confirmed agent: its three
/// keys as the server lists them, and its ML-DSA-65 key, which only the
/// sealed proof and the encrypted record carry. A record from before agents
/// signed with ML-DSA-65 pins none: such an agent is refused every request
/// ([`open_request`]) and has to pair again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedKeys {
    pub keys: VerifiedKeys,
    pub ml_dsa: Option<MlDsaPublicKey>,
}

impl PinnedKeys {
    pub fn agent_id(&self) -> String {
        self.keys.agent_id()
    }

    /// Paired before agents signed with ML-DSA-65: every request of this
    /// agent is refused until it pairs again.
    pub fn must_pair_again(&self) -> bool {
        self.ml_dsa.is_none()
    }

    /// The fingerprint shown to the person on both sides, over all the
    /// agent's public keys: `SHA-256(x25519 ‖ ml_kem ‖ ed25519 ‖ ml_dsa)`.
    /// For an agent paired before, which has no ML-DSA key, over the first
    /// three (what was shown when it was confirmed).
    pub fn fingerprint(&self) -> String {
        let mut all = self.keys.x25519.as_bytes().to_vec();
        all.extend_from_slice(self.keys.ml_kem.as_bytes());
        all.extend_from_slice(self.keys.ed25519.as_bytes());
        if let Some(ml_dsa) = &self.ml_dsa {
            all.extend_from_slice(ml_dsa.as_bytes());
        }
        fingerprint_of(&sha256(&all))
    }
}

/// The agent's private keys, all derived from one root the agent stores.
pub struct RemoteKeys {
    root: Zeroizing<[u8; 32]>,
    x25519: PrivateKey,
    pq: PqPrivateKey,
    signing: SigningKey,
    /// ML-DSA-65, made from a 32-byte seed (FIPS 204 ξ).
    ml_dsa: ml_dsa::SigningKey<MlDsa65>,
}

impl fmt::Debug for RemoteKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RemoteKeys({})", self.agent_id())
    }
}

impl RemoteKeys {
    pub fn generate() -> Self {
        Self::from_root(random_bytes())
    }

    /// The same root always gives the same keys.
    pub fn from_root(root: [u8; 32]) -> Self {
        let root = Zeroizing::new(root);
        let x25519 = PrivateKey::from_bytes(*hkdf32(&*root, None, INFO_X25519).as_bytes());
        let pq = PqPrivateKey::derive(&hkdf32(&*root, None, INFO_ML_KEM));
        let signing = SigningKey::from_bytes(hkdf32(&*root, None, INFO_ED25519).as_bytes());
        let mut xi = ml_dsa::Seed::from(*hkdf32(&*root, None, INFO_ML_DSA).as_bytes());
        let ml_dsa = ml_dsa::SigningKey::from_seed(&xi);
        xi.zeroize();
        Self { root, x25519, pq, signing, ml_dsa }
    }

    /// What the agent stores (and nothing else).
    pub fn root(&self) -> &[u8; 32] {
        &self.root
    }

    /// The three keys the server knows.
    pub fn verified(&self) -> VerifiedKeys {
        VerifiedKeys {
            x25519: self.x25519.public_key(),
            ml_kem: self.pq.public_key(),
            ed25519: self.signing.verifying_key(),
        }
    }

    /// All four public keys, as the owner's devices pin them.
    pub fn pinned(&self) -> PinnedKeys {
        PinnedKeys { keys: self.verified(), ml_dsa: Some(self.ml_dsa_public()) }
    }

    pub fn public(&self) -> RemotePublicKeys {
        self.verified().to_remote()
    }

    pub fn ml_dsa_public(&self) -> MlDsaPublicKey {
        MlDsaPublicKey(self.ml_dsa.verifying_key().encode().to_vec())
    }

    pub fn agent_id(&self) -> String {
        agent_id(self.signing.verifying_key().as_bytes())
    }

    /// The fingerprint over all four public keys ([`PinnedKeys::fingerprint`]).
    pub fn fingerprint(&self) -> String {
        self.pinned().fingerprint()
    }

    fn sign(&self, message: &[u8]) -> Signature {
        self.signing.sign(message)
    }

    /// ML-DSA-65 over `message`, pure with an empty context; the
    /// deterministic variant of FIPS 204, as for updates.
    fn sign_ml_dsa(&self, message: &[u8]) -> ml_dsa::Signature<MlDsa65> {
        ml_dsa::Signer::sign(&self.ml_dsa, message)
    }
}

// ---------------------------------------------------------------------------
// Pairing proof and the agent record
// ---------------------------------------------------------------------------

/// What the agent seals to the account when it pairs: the secret from the
/// code, its keys, and how it wants to be known.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairProof {
    /// The code's secret (base64).
    pub secret: String,
    /// The keys the server stores and lists for the agent.
    pub keys: RemotePublicKeys,
    /// The agent's ML-DSA-65 public key (base64). Only here and in the
    /// record: the server never sees it. An agent from before sends none,
    /// and is not confirmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_dsa: Option<String>,
    pub name: String,
    #[serde(default)]
    pub version: String,
    /// The computer the agent runs on, as it sees it (a host name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
}

fn pair_aad(token_hash: &str) -> String {
    format!("2secret/v1/agent-pair/{token_hash}")
}

/// Seal the pairing proof to the account the code was made for.
pub fn seal_proof(
    code: &PairingCode,
    account: &AccountPublicKeys,
    keys: &RemoteKeys,
    name: &str,
    version: &str,
    device: Option<&str>,
) -> Result<HybridSealedBox> {
    if !code.matches(account) {
        return Err(Error::PermissionDenied("the server's keys for this account do not match the pairing code".into()));
    }
    let pq = account.ml_kem.as_ref().ok_or_else(|| invalid("the account has no post-quantum key yet"))?;
    let proof = PairProof {
        secret: b64(&*code.secret()),
        keys: keys.public(),
        ml_dsa: Some(keys.ml_dsa_public().to_b64()),
        name: name.to_string(),
        version: version.to_string(),
        device: device.map(str::to_string),
    };
    let plain = Zeroizing::new(serde_json::to_vec(&proof)?);
    seal_hybrid(&account.x25519, pq, &plain, pair_aad(&code.token_hash()).as_bytes())
}

/// Open a proof with the account's keys. [`PairProof::check`] then says
/// whether it belongs to a code this device made.
pub fn open_proof(keyset: &Keyset, token_hash: &str, sealed: &HybridSealedBox) -> Result<PairProof> {
    let plain = open_hybrid(&keyset.private_key, &keyset.pq_private_key(), sealed, pair_aad(token_hash).as_bytes())?;
    Ok(serde_json::from_slice(&plain)?)
}

impl PairProof {
    /// Does the proof hold the code's secret, are the keys the server lists
    /// for the agent the ones in the proof, and does it carry an ML-DSA-65
    /// key? An agent from before, which sends none, is refused with
    /// [`Error::Unsupported`]: it could not sign its requests as the app
    /// requires.
    pub fn check(&self, code: &PairingCode, listed: &RemotePublicKeys) -> Result<()> {
        let secret = Zeroizing::new(unb64(&self.secret).map_err(|_| Error::Decryption)?);
        if !constant_time_eq(&secret, &*code.secret()) {
            return Err(Error::PermissionDenied("the agent does not know this pairing code".into()));
        }
        if &self.keys != listed {
            return Err(Error::PermissionDenied("the server lists other keys for this agent than it proved".into()));
        }
        if self.ml_dsa.is_none() {
            return Err(Error::Unsupported(
                "the agent's 2Secret is too old: it has no ML-DSA-65 key; update it and pair again".into(),
            ));
        }
        self.pinned()?;
        Ok(())
    }

    /// The keys the record will pin. Validates them.
    pub fn pinned(&self) -> Result<PinnedKeys> {
        Ok(PinnedKeys {
            keys: self.keys.verify()?,
            ml_dsa: self.ml_dsa.as_deref().map(MlDsaPublicKey::from_b64).transpose()?,
        })
    }

    /// The agent's fingerprint over all its keys ([`PinnedKeys::fingerprint`]),
    /// the one `2secret agent pair` printed.
    pub fn fingerprint(&self) -> Result<String> {
        Ok(self.pinned()?.fingerprint())
    }
}

/// What the owner's devices know about a paired agent: stored on the
/// server, encrypted with the account key, so every device can answer its
/// requests and check the keys the server lists against the pinned ones.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRecordData {
    pub name: String,
    #[serde(default)]
    pub version: String,
    /// The keys the server lists for the agent.
    pub keys: RemotePublicKeys,
    /// The agent's ML-DSA-65 public key (base64), from its proof. A record
    /// from before agents signed with ML-DSA-65 has none: that agent is
    /// refused and has to pair again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_dsa: Option<String>,
    /// [`PinnedKeys::fingerprint`], as shown when the agent was confirmed.
    pub fingerprint: String,
    pub paired_at: i64,
    /// The computer the agent runs on, as it said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// The owner's device that confirmed the agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_on: Option<String>,
}

impl AgentRecordData {
    pub fn aad(account_id: &str, agent_id: &str) -> String {
        format!("2secret/v1/agent-record/{account_id}/{agent_id}")
    }

    pub fn seal(&self, account_key: &SymmetricKey, account_id: &str, agent_id: &str) -> Result<EncString> {
        encrypt_json(account_key, self, Self::aad(account_id, agent_id).as_bytes())
    }

    /// Open a record and check that the keys the server lists are the ones
    /// pinned in it.
    pub fn open(
        enc: &EncString,
        account_key: &SymmetricKey,
        account_id: &str,
        agent_id: &str,
        listed: &RemotePublicKeys,
    ) -> Result<Self> {
        let record: Self = decrypt_json(account_key, enc, Self::aad(account_id, agent_id).as_bytes())?;
        if &record.keys != listed {
            return Err(Error::PermissionDenied(
                "the server lists other keys for this agent than were confirmed".into(),
            ));
        }
        if record.keys.agent_id()? != agent_id {
            return Err(Error::PermissionDenied("the agent record belongs to another agent".into()));
        }
        record.pinned()?;
        Ok(record)
    }

    /// The keys this record pins, to check the agent's requests with.
    pub fn pinned(&self) -> Result<PinnedKeys> {
        Ok(PinnedKeys {
            keys: self.keys.verify()?,
            ml_dsa: self.ml_dsa.as_deref().map(MlDsaPublicKey::from_b64).transpose()?,
        })
    }
}

// ---------------------------------------------------------------------------
// Requests and answers
// ---------------------------------------------------------------------------

/// A request id: 16 random bytes, base64url (22 characters).
pub fn new_request_id() -> String {
    b64url(&random_bytes::<16>())
}

pub fn valid_request_id(id: &str) -> bool {
    id.len() == 22 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn request_aad(request_id: &str) -> String {
    format!("2secret/v1/agent-request/{request_id}")
}

fn answer_aad(request_id: &str) -> String {
    format!("2secret/v1/agent-answer/{request_id}")
}

/// What the agent signs, with both keys: the context, the request id and the
/// exact bytes of the payload that follow the signatures in the envelope.
fn request_message(request_id: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = REQUEST_CONTEXT.to_vec();
    out.push(b'\n');
    out.extend_from_slice(request_id.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(payload);
    out
}

/// A request's plaintext, taken apart. Two layouts:
///
/// - `REQUEST_MARKER ‖ Ed25519 signature (64) ‖ ML-DSA-65 signature (3309) ‖ payload`;
/// - from before agents signed with ML-DSA-65: `Ed25519 signature (64) ‖ payload`.
struct SignedRequest<'a> {
    ed25519: Signature,
    /// None in the layout from before.
    ml_dsa: Option<&'a [u8]>,
    payload: &'a [u8],
}

impl<'a> SignedRequest<'a> {
    fn split(plain: &'a [u8]) -> Result<Self> {
        let ed25519 = |bytes: &[u8]| Signature::from_bytes(bytes.try_into().expect("64 bytes"));
        match plain.strip_prefix(REQUEST_MARKER) {
            Some(rest) => {
                if rest.len() < ED25519_SIGNATURE_LEN + ML_DSA_SIGNATURE_LEN {
                    return Err(Error::Decryption);
                }
                let (ed, rest) = rest.split_at(ED25519_SIGNATURE_LEN);
                let (ml_dsa, payload) = rest.split_at(ML_DSA_SIGNATURE_LEN);
                Ok(Self { ed25519: ed25519(ed), ml_dsa: Some(ml_dsa), payload })
            }
            None => {
                if plain.len() < ED25519_SIGNATURE_LEN {
                    return Err(Error::Decryption);
                }
                let (ed, payload) = plain.split_at(ED25519_SIGNATURE_LEN);
                Ok(Self { ed25519: ed25519(ed), ml_dsa: None, payload })
            }
        }
    }
}

/// The plaintext of a request envelope (after the signatures).
#[derive(Serialize, Deserialize)]
struct RequestPayload {
    agent_id: String,
    ts: i64,
    method: String,
    #[serde(default)]
    params: Value,
    /// The key for the answer (base64url, 32 bytes).
    reply_key: String,
}

/// A request ready to post, and what the agent keeps to read the answer.
pub struct SealedRequest {
    pub id: String,
    pub request: HybridSealedBox,
    pub reply_key: SymmetricKey,
}

/// Sign a request with both of the agent's keys and seal it to the account,
/// with a fresh reply key.
pub fn seal_request(
    keys: &RemoteKeys,
    account: &AccountPublicKeys,
    method: &str,
    params: Value,
    now: i64,
) -> Result<SealedRequest> {
    let pq = account.ml_kem.as_ref().ok_or_else(|| invalid("the account has no post-quantum key yet"))?;
    let id = new_request_id();
    let reply_key = SymmetricKey::generate();
    let payload = Zeroizing::new(serde_json::to_vec(&RequestPayload {
        agent_id: keys.agent_id(),
        ts: now,
        method: method.to_string(),
        params,
        reply_key: reply_key.to_b64(),
    })?);
    let message = Zeroizing::new(request_message(&id, &payload));
    let signature = keys.sign(&message);
    let ml_dsa = keys.sign_ml_dsa(&message).encode();
    let mut plain = Zeroizing::new(Vec::with_capacity(
        REQUEST_MARKER.len() + ED25519_SIGNATURE_LEN + ML_DSA_SIGNATURE_LEN + payload.len(),
    ));
    plain.extend_from_slice(REQUEST_MARKER);
    plain.extend_from_slice(&signature.to_bytes());
    plain.extend_from_slice(ml_dsa.as_slice());
    plain.extend_from_slice(&payload);
    let request = seal_hybrid(&account.x25519, pq, &plain, request_aad(&id).as_bytes())?;
    Ok(SealedRequest { id, request, reply_key })
}

/// A request as the app reads it.
pub struct OpenedRequest {
    pub ts: i64,
    pub method: String,
    pub params: Value,
    pub reply_key: SymmetricKey,
}

fn open_plain(keyset: &Keyset, request_id: &str, sealed: &HybridSealedBox) -> Result<Zeroizing<Vec<u8>>> {
    if !valid_request_id(request_id) {
        return Err(invalid("malformed request id"));
    }
    open_hybrid(&keyset.private_key, &keyset.pq_private_key(), sealed, request_aad(request_id).as_bytes())
}

fn not_signed() -> Error {
    Error::PermissionDenied("the request is not signed by the paired agent".into())
}

/// Open a request with the account's keys and check it against the keys
/// pinned for the agent: it has to carry both signatures, and both have to
/// verify. Refused are a request in the layout from before (no ML-DSA-65
/// signature: from an agent with a pinned ML-DSA key, that is a forged
/// downgrade), a request with only one valid signature, and every request of
/// an agent that has to pair again ([`PinnedKeys::must_pair_again`]; see
/// [`reply_key_to_refuse`]). `now` bounds the request's age.
pub fn open_request(
    keyset: &Keyset,
    agent: &PinnedKeys,
    request_id: &str,
    sealed: &HybridSealedBox,
    now: i64,
) -> Result<OpenedRequest> {
    let Some(ml_dsa_key) = &agent.ml_dsa else {
        return Err(Error::PermissionDenied(PAIR_AGAIN.into()));
    };
    let plain = open_plain(keyset, request_id, sealed)?;
    let signed = SignedRequest::split(&plain)?;
    let Some(ml_dsa) = signed.ml_dsa else {
        return Err(Error::PermissionDenied("the request carries no ML-DSA-65 signature".into()));
    };
    let message = Zeroizing::new(request_message(request_id, signed.payload));
    // Both are checked, and both must hold.
    let ed25519_valid = agent.keys.ed25519.verify_strict(&message, &signed.ed25519).is_ok();
    let ml_dsa_valid = ml_dsa_key.verify(&message, ml_dsa);
    if !(ed25519_valid && ml_dsa_valid) {
        return Err(not_signed());
    }
    let request: RequestPayload = serde_json::from_slice(signed.payload)?;
    if request.agent_id != agent.agent_id() {
        return Err(Error::PermissionDenied("the request names another agent".into()));
    }
    if (now - request.ts).abs() > REQUEST_SECONDS + HTTP_SKEW_SECONDS {
        return Err(Error::PermissionDenied("the request is too old".into()));
    }
    let reply_key = SymmetricKey::from_b64(&request.reply_key)?;
    Ok(OpenedRequest { ts: request.ts, method: request.method, params: request.params, reply_key })
}

/// For an agent that has to pair again ([`PinnedKeys::must_pair_again`]),
/// whose every request is refused: open one only to tell the agent why. The
/// reply key, when the request opens and carries a valid Ed25519 signature
/// of the agent (in either layout, so an agent from before hears it too);
/// nothing else of the request is used. The answer to send is
/// [`AgentError::pair_again`].
pub fn reply_key_to_refuse(
    keyset: &Keyset,
    agent: &PinnedKeys,
    request_id: &str,
    sealed: &HybridSealedBox,
) -> Option<SymmetricKey> {
    let plain = open_plain(keyset, request_id, sealed).ok()?;
    let signed = SignedRequest::split(&plain).ok()?;
    let message = Zeroizing::new(request_message(request_id, signed.payload));
    agent.keys.ed25519.verify_strict(&message, &signed.ed25519).ok()?;
    let request: RequestPayload = serde_json::from_slice(signed.payload).ok()?;
    if request.agent_id != agent.agent_id() {
        return None;
    }
    SymmetricKey::from_b64(&request.reply_key).ok()
}

/// The plaintext of an answer: the result, or the error.
#[derive(Serialize, Deserialize)]
struct AnswerPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<AgentError>,
}

/// Encrypt an answer with the reply key from the request.
pub fn seal_answer(
    reply_key: &SymmetricKey,
    request_id: &str,
    outcome: &std::result::Result<Value, AgentError>,
) -> Result<EncString> {
    let payload = match outcome {
        Ok(v) => AnswerPayload { result: Some(v.clone()), error: None },
        Err(e) => AnswerPayload { result: None, error: Some(e.clone()) },
    };
    let plain = Zeroizing::new(serde_json::to_vec(&payload)?);
    Ok(encrypt(reply_key, &plain, answer_aad(request_id).as_bytes()))
}

/// Decrypt an answer. An answer the reply key does not open was not made by
/// whoever opened the request.
pub fn open_answer(
    reply_key: &SymmetricKey,
    request_id: &str,
    enc: &EncString,
) -> Result<std::result::Result<Value, AgentError>> {
    let plain = decrypt(reply_key, enc, answer_aad(request_id).as_bytes())?;
    let payload: AnswerPayload = serde_json::from_slice(&plain)?;
    Ok(match (payload.result, payload.error) {
        (_, Some(e)) => Err(e),
        (Some(v), None) => Ok(v),
        (None, None) => Ok(Value::Object(Default::default())),
    })
}

// ---------------------------------------------------------------------------
// HTTP signature
// ---------------------------------------------------------------------------

/// The signed header an agent sends with every call to the server:
/// `<agent id>.<time>.<nonce>.<signature>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpSignature {
    pub agent_id: String,
    /// Unix seconds when the request was made.
    pub ts: i64,
    /// 16 random bytes, base64url; the server refuses one it saw before.
    pub nonce: String,
    /// Ed25519 over [`http_message`], base64url.
    pub signature: String,
    /// ML-DSA-65 over the same bytes, base64url ([`HTTP_HEADER_MLDSA`]);
    /// `None` from an agent before 1.22.
    pub signature_mldsa: Option<String>,
}

/// An ML-DSA-65 signature in base64url without padding.
const ML_DSA_SIGNATURE_B64URL_LEN: usize = ML_DSA_SIGNATURE_LEN.div_ceil(3) * 4;

/// What the header signs: the method, the path (with query), a hash of the
/// body, the time and the nonce.
fn http_message(method: &str, path: &str, body: &[u8], ts: i64, nonce: &str) -> Vec<u8> {
    let mut out = HTTP_CONTEXT.to_vec();
    for part in [method.to_ascii_uppercase().as_str(), path, &hex(&sha256(body)), &ts.to_string(), nonce] {
        out.push(b'\n');
        out.extend_from_slice(part.as_bytes());
    }
    out
}

impl HttpSignature {
    /// Sign a call made now.
    pub fn sign(keys: &RemoteKeys, method: &str, path: &str, body: &[u8], ts: i64) -> Self {
        let nonce = b64url(&random_bytes::<16>());
        let message = http_message(method, path, body, ts, &nonce);
        Self {
            agent_id: keys.agent_id(),
            ts,
            nonce,
            signature: b64url(&keys.sign(&message).to_bytes()),
            signature_mldsa: Some(b64url(&keys.sign_ml_dsa(&message).encode())),
        }
    }

    /// The value of [`HTTP_HEADER`].
    pub fn header(&self) -> String {
        format!("{}.{}.{}.{}", self.agent_id, self.ts, self.nonce, self.signature)
    }

    /// The value of [`HTTP_HEADER_MLDSA`].
    pub fn ml_dsa_header(&self) -> Option<&str> {
        self.signature_mldsa.as_deref()
    }

    /// Add the value of [`HTTP_HEADER_MLDSA`], if the call carried one; the
    /// shape only, not the signature.
    pub fn with_ml_dsa(mut self, header: Option<&str>) -> Result<Self> {
        self.signature_mldsa = match header.map(str::trim) {
            None => None,
            Some(value)
                if value.len() == ML_DSA_SIGNATURE_B64URL_LEN
                    && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
            {
                Some(value.to_string())
            }
            Some(_) => return Err(invalid("malformed ML-DSA agent signature")),
        };
        Ok(self)
    }

    /// Parse a header value; the shape only, not the signature.
    pub fn parse(header: &str) -> Result<Self> {
        let mut parts = header.trim().split('.');
        let (Some(agent_id), Some(ts), Some(nonce), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(invalid("malformed agent signature"));
        };
        let ts: i64 = ts.parse().map_err(|_| invalid("malformed agent signature"))?;
        let ok = |s: &str, len: usize| {
            s.len() == len && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        };
        if agent_id.len() != 19 || !ok(nonce, 22) || !ok(signature, 86) {
            return Err(invalid("malformed agent signature"));
        }
        Ok(Self {
            agent_id: agent_id.to_string(),
            ts,
            nonce: nonce.to_string(),
            signature: signature.to_string(),
            signature_mldsa: None,
        })
    }

    /// Check the signature with the agent's Ed25519 key (base64) and that
    /// the time is within [`HTTP_SKEW_SECONDS`] of `now`. Whether the nonce
    /// was seen before is the server's to check.
    pub fn verify(&self, ed25519: &str, method: &str, path: &str, body: &[u8], now: i64) -> Result<()> {
        let key: [u8; 32] =
            unb64(ed25519)?.try_into().map_err(|_| invalid("the agent key is not an Ed25519 public key"))?;
        let key = VerifyingKey::from_bytes(&key).map_err(|_| invalid("the agent key is not an Ed25519 public key"))?;
        if agent_id(key.as_bytes()) != self.agent_id {
            return Err(Error::PermissionDenied("the signature names another agent".into()));
        }
        // abs_diff: the time comes from the caller, and a subtraction of
        // i64::MIN would overflow.
        if now.abs_diff(self.ts) > HTTP_SKEW_SECONDS.unsigned_abs() {
            return Err(Error::PermissionDenied("the agent's clock is off by more than five minutes".into()));
        }
        let signature: [u8; 64] =
            unb64url(&self.signature)?.try_into().map_err(|_| invalid("the signature has the wrong length"))?;
        key.verify_strict(&http_message(method, path, body, self.ts, &self.nonce), &Signature::from_bytes(&signature))
            .map_err(|_| Error::PermissionDenied("the signature does not match the agent key".into()))
    }

    /// Check the ML-DSA-65 signature ([`HTTP_HEADER_MLDSA`]) with the
    /// agent's ML-DSA-65 key, over the same bytes. Call it next to
    /// [`HttpSignature::verify`], which checks the agent id and the time.
    pub fn verify_ml_dsa(&self, ml_dsa: &MlDsaPublicKey, method: &str, path: &str, body: &[u8]) -> Result<()> {
        let signature = self
            .signature_mldsa
            .as_deref()
            .ok_or_else(|| Error::PermissionDenied("the call carries no ML-DSA-65 signature".into()))?;
        let signature = unb64url(signature)?;
        if ml_dsa.verify(&http_message(method, path, body, self.ts, &self.nonce), &signature) {
            Ok(())
        } else {
            Err(Error::PermissionDenied("the ML-DSA-65 signature does not match the agent key".into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn account() -> Keyset {
        Keyset::generate()
    }

    #[test]
    fn code_text_and_uri_roundtrip() {
        let keyset = account();
        let code = PairingCode::new("https://sync.example.com/", &keyset.public_keys()).unwrap();
        assert_eq!(code.server, "https://sync.example.com");
        let text = code.text();
        assert!(text.starts_with("2A-"), "{text}");
        assert_eq!(text.replace('-', "").len(), 2 + CODE_CHARS);
        let back =
            PairingCode::parse(&text.to_lowercase().replace('-', " "), Some("https://sync.example.com")).unwrap();
        assert_eq!(back, code);
        assert_eq!(back.token(), code.token());
        assert_eq!(*back.secret(), *code.secret());
        assert!(back.matches(&keyset.public_keys()));
        assert!(!back.matches(&account().public_keys()));

        let uri = code.uri();
        assert!(uri.starts_with("2secret-agent:v1?server=https%3A%2F%2Fsync.example.com&code=2A-"), "{uri}");
        let back = PairingCode::parse(&uri, None).unwrap();
        assert_eq!(back, code);
        assert!(valid_token(&code.token()));
        assert_eq!(code.token_hash(), pairing_token_hash(&code.token()));
        assert_ne!(code.token().as_bytes(), &code.secret()[..]);
    }

    #[test]
    fn code_rejects_typos_and_odd_input() {
        let mut code = PairingCode::new("https://s.example", &account().public_keys()).unwrap();
        // A fixed code: one in 32 typos happens to match the check character
        // (a 5-bit check), so a random code made this test fail now and then.
        code.seed = [7u8; CODE_SEED_LEN];
        code.key_hash = [9u8; CODE_HASH_LEN];
        let text = code.text();
        assert!(PairingCode::parse(&text, Some("https://s.example")).is_ok());
        let changed = |i: usize, to: char| {
            let mut chars: Vec<char> = text.chars().collect();
            chars[i] = to;
            chars.into_iter().collect::<String>()
        };
        // One character changed in the body.
        let i = 5;
        let to = if text.as_bytes()[i] == b'A' { 'B' } else { 'A' };
        assert!(PairingCode::parse(&changed(i, to), Some("https://s.example")).is_err());
        // The check character itself changed: always caught.
        let last = text.len() - 1;
        let to = if text.ends_with('A') { 'B' } else { 'A' };
        assert!(PairingCode::parse(&changed(last, to), Some("https://s.example")).is_err());
        // Too short, bad alphabet, no server.
        assert!(PairingCode::parse(&text[..20], Some("https://s.example")).is_err());
        assert!(PairingCode::parse(&text.replace('A', "0"), Some("https://s.example")).is_err());
        assert!(PairingCode::parse(&text, None).is_err());
        assert!(PairingCode::parse("2secret-agent:v2?server=https%3A%2F%2Fs.example&code=x", None).is_err());
        assert!(PairingCode::parse("2secret-agent:v1?code=x", None).is_err());
        assert!(PairingCode::parse(&text, Some("ftp://s.example")).is_err());
        assert!(PairingCode::parse(&text, Some("not a url")).is_err());
    }

    #[test]
    fn code_encoding_roundtrips_and_rejects_padding() {
        for len in [1usize, 2, 3, 4, 5, 16, 32] {
            let bytes: Vec<u8> = (0..len as u8).map(|i| i.wrapping_mul(37).wrapping_add(11)).collect();
            let text = code_encode(&bytes);
            assert_eq!(text.len(), (len * 8).div_ceil(5));
            assert_eq!(code_decode(&text, len).unwrap(), bytes);
        }
        // 32 bytes end in a character with four padding bits: they must be zero.
        let text = code_encode(&[0xffu8; 32]);
        let mut wrong = text.clone();
        wrong.pop();
        wrong.push('Z');
        assert!(code_decode(&wrong, 32).is_none());
        assert!(code_decode(&text, 31).is_none());
    }

    #[test]
    fn keys_follow_from_the_root() {
        let a = RemoteKeys::from_root([9u8; 32]);
        let b = RemoteKeys::from_root([9u8; 32]);
        assert_eq!(a.public(), b.public());
        assert_eq!(a.ml_dsa_public(), b.ml_dsa_public());
        assert_eq!(a.agent_id(), b.agent_id());
        assert_eq!(a.fingerprint(), b.fingerprint());
        assert_ne!(a.public(), RemoteKeys::generate().public());
        assert_ne!(a.ml_dsa_public(), RemoteKeys::generate().ml_dsa_public());
        let public = a.public();
        assert_eq!(public.agent_id().unwrap(), a.agent_id());
        assert_eq!(a.pinned().fingerprint(), a.fingerprint());
        assert_eq!(public.verify().unwrap().to_remote(), public);
        assert_eq!(a.agent_id().len(), 19);
        // Each key is independent of the others.
        assert_ne!(a.x25519.to_bytes().as_slice(), a.signing.to_bytes().as_slice());
        let bad = RemotePublicKeys { ed25519: "AAAA".into(), ..public.clone() };
        assert!(bad.verify().is_err());
        let bad = RemotePublicKeys { ml_kem: public.x25519.clone(), ..public.clone() };
        assert!(bad.verify().is_err());
    }

    #[test]
    fn the_ml_dsa_key_is_derived_from_the_root() {
        let root = [9u8; 32];
        let keys = RemoteKeys::from_root(root);
        // HKDF-SHA256 of the root with the label, used as the FIPS 204 seed ξ.
        let xi = hkdf32(&root, None, b"2secret/v1/agent/ml-dsa-65");
        let expected = ml_dsa::SigningKey::<MlDsa65>::from_seed(&ml_dsa::Seed::from(*xi.as_bytes()));
        assert_eq!(keys.ml_dsa_public().as_bytes(), expected.verifying_key().encode().as_slice());
        assert_eq!(keys.ml_dsa_public().as_bytes().len(), ML_DSA_PUBLIC_KEY_LEN);
        // Its own label: not the seed of any of the other keys.
        for other in [INFO_X25519, INFO_ML_KEM, INFO_ED25519] {
            let seed = ml_dsa::Seed::from(*hkdf32(&root, None, other).as_bytes());
            let key = ml_dsa::SigningKey::<MlDsa65>::from_seed(&seed).verifying_key().encode();
            assert_ne!(keys.ml_dsa_public().as_bytes(), key.as_slice());
        }
        // Fixed vectors: a change in the derivation breaks every pairing.
        assert_eq!(
            hex(&sha256(keys.ml_dsa_public().as_bytes())),
            "3343caf564677a7869cf657775b47981d79fd8603aa582d3f56f37b2a9b1dd2f",
            "the ML-DSA-65 key of the root 09…09"
        );
        assert_eq!(keys.fingerprint(), "6DB4-FADF-A36E-E5DB", "the fingerprint over all four keys");
        // The fingerprint covers the ML-DSA key: without it, it differs
        // (that is what an agent paired before shows).
        let three = PinnedKeys { keys: keys.verified(), ml_dsa: None };
        assert_ne!(three.fingerprint(), keys.fingerprint());
        assert!(three.must_pair_again() && !keys.pinned().must_pair_again());
    }

    #[test]
    fn ml_dsa_signatures_verify_with_the_agents_key_only() {
        let keys = RemoteKeys::from_root([3u8; 32]);
        let public = keys.ml_dsa_public();
        let signature = keys.sign_ml_dsa(b"message").encode();
        assert_eq!(signature.len(), ML_DSA_SIGNATURE_LEN);
        assert!(public.verify(b"message", signature.as_slice()));
        // Another message, another key, a changed or truncated signature.
        assert!(!public.verify(b"messagE", signature.as_slice()));
        assert!(!RemoteKeys::generate().ml_dsa_public().verify(b"message", signature.as_slice()));
        let mut changed = signature.to_vec();
        changed[100] ^= 1;
        assert!(!public.verify(b"message", &changed));
        assert!(!public.verify(b"message", &signature[..ML_DSA_SIGNATURE_LEN - 1]));
        assert!(!public.verify(b"message", &[]));
        // Keys of the wrong size are refused when parsed.
        assert_eq!(MlDsaPublicKey::from_b64(&public.to_b64()).unwrap(), public);
        assert!(MlDsaPublicKey::from_bytes(&public.as_bytes()[1..]).is_err());
        assert!(MlDsaPublicKey::from_b64(&keys.public().ed25519).is_err());
        assert!(MlDsaPublicKey::from_b64("not base64!").is_err());
    }

    #[test]
    fn proof_roundtrip_and_checks() {
        let keyset = account();
        let account_keys = keyset.public_keys();
        let code = PairingCode::new("https://s.example", &account_keys).unwrap();
        let agent = RemoteKeys::generate();
        let sealed = seal_proof(&code, &account_keys, &agent, "Claude Code", "2.1", Some("build-1")).unwrap();
        let proof = open_proof(&keyset, &code.token_hash(), &sealed).unwrap();
        assert_eq!(proof.name, "Claude Code");
        assert_eq!(proof.device.as_deref(), Some("build-1"));
        proof.check(&code, &agent.public()).unwrap();
        // The proof carries the ML-DSA key; the fingerprint covers it.
        assert_eq!(proof.pinned().unwrap(), agent.pinned());
        assert_eq!(proof.fingerprint().unwrap(), agent.fingerprint());
        // Another device cannot open it, nor another token's AAD.
        assert!(open_proof(&account(), &code.token_hash(), &sealed).is_err());
        assert!(open_proof(&keyset, "other", &sealed).is_err());
        // Another code's secret, or other keys listed by the server.
        let other = PairingCode::new("https://s.example", &account_keys).unwrap();
        assert!(proof.check(&other, &agent.public()).is_err());
        assert!(proof.check(&code, &RemoteKeys::generate().public()).is_err());
        // A code for another account refuses to seal to this one.
        let foreign = PairingCode::new("https://s.example", &account().public_keys()).unwrap();
        assert!(seal_proof(&foreign, &account_keys, &agent, "x", "", None).is_err());
        // An agent from before sends no ML-DSA key: refused as too old.
        let old = PairProof { ml_dsa: None, ..proof.clone() };
        assert!(matches!(old.check(&code, &agent.public()), Err(Error::Unsupported(_))));
        let json = serde_json::to_value(&old).unwrap();
        assert!(json.get("ml_dsa").is_none(), "{json}");
        // A malformed ML-DSA key is refused too.
        let bad = PairProof { ml_dsa: Some(agent.public().ed25519), ..proof.clone() };
        assert!(bad.check(&code, &agent.public()).is_err());
    }

    fn record_for(agent: &RemoteKeys) -> AgentRecordData {
        AgentRecordData {
            name: "Claude Code".into(),
            version: "2.1".into(),
            keys: agent.public(),
            ml_dsa: Some(agent.ml_dsa_public().to_b64()),
            fingerprint: agent.fingerprint(),
            paired_at: 1_700_000_000,
            device: None,
            paired_on: Some("MacBook".into()),
        }
    }

    #[test]
    fn record_roundtrip_and_pinning() {
        let keyset = account();
        let agent = RemoteKeys::generate();
        let record = record_for(&agent);
        let enc = record.seal(&keyset.account_key, "acc", &agent.agent_id()).unwrap();
        let back = AgentRecordData::open(&enc, &keyset.account_key, "acc", &agent.agent_id(), &agent.public()).unwrap();
        assert_eq!(back, record);
        assert_eq!(back.pinned().unwrap(), agent.pinned());
        assert!(AgentRecordData::open(&enc, &keyset.account_key, "other", &agent.agent_id(), &agent.public()).is_err());
        assert!(
            AgentRecordData::open(&enc, &SymmetricKey::generate(), "acc", &agent.agent_id(), &agent.public()).is_err()
        );
        let swapped = RemoteKeys::generate().public();
        assert!(AgentRecordData::open(&enc, &keyset.account_key, "acc", &agent.agent_id(), &swapped).is_err());
        // A record with a malformed ML-DSA key does not open.
        let bad = AgentRecordData { ml_dsa: Some("AAAA".into()), ..record.clone() };
        let enc = bad.seal(&keyset.account_key, "acc", &agent.agent_id()).unwrap();
        assert!(AgentRecordData::open(&enc, &keyset.account_key, "acc", &agent.agent_id(), &agent.public()).is_err());
    }

    #[test]
    fn a_record_from_before_pins_no_ml_dsa_key() {
        let keyset = account();
        let agent = RemoteKeys::generate();
        // A record as 2Secret wrote it before agents signed with ML-DSA-65.
        let old = json!({
            "name": "Claude Code", "version": "2.0", "keys": agent.public(),
            "fingerprint": "AAAA-BBBB-CCCC-DDDD", "paired_at": 1_700_000_000
        });
        let enc =
            encrypt_json(&keyset.account_key, &old, AgentRecordData::aad("acc", &agent.agent_id()).as_bytes()).unwrap();
        let record =
            AgentRecordData::open(&enc, &keyset.account_key, "acc", &agent.agent_id(), &agent.public()).unwrap();
        assert_eq!(record.ml_dsa, None);
        let pinned = record.pinned().unwrap();
        assert!(pinned.must_pair_again());

        // Every request of that agent is refused, also one with both valid
        // signatures; the app can still tell the agent why.
        let now = 1_700_000_000;
        let sealed = seal_request(&agent, &keyset.public_keys(), "ping", Value::Null, now).unwrap();
        let refused = open_request(&keyset, &pinned, &sealed.id, &sealed.request, now);
        assert!(matches!(refused, Err(Error::PermissionDenied(m)) if m.contains("pair it again")));
        let key = reply_key_to_refuse(&keyset, &pinned, &sealed.id, &sealed.request).unwrap();
        assert_eq!(key, sealed.reply_key);
        // An agent from before (the layout without ML-DSA) hears it too.
        let legacy = seal_custom(&agent, &keyset, now, before);
        let key = reply_key_to_refuse(&keyset, &pinned, &legacy.0, &legacy.1).unwrap();
        assert_eq!(key, legacy.2);
        // Not someone else's request in its name, nor another account's.
        let other = RemoteKeys::generate();
        let forged = seal_request(&other, &keyset.public_keys(), "ping", Value::Null, now).unwrap();
        assert!(reply_key_to_refuse(&keyset, &pinned, &forged.id, &forged.request).is_none());
        assert!(reply_key_to_refuse(&account(), &pinned, &sealed.id, &sealed.request).is_none());
        assert!(reply_key_to_refuse(&keyset, &pinned, &new_request_id(), &sealed.request).is_none());
    }

    /// The parts of a request made by hand.
    #[derive(Clone)]
    struct Parts {
        message: Vec<u8>,
        ed25519: Vec<u8>,
        ml_dsa: Vec<u8>,
        payload: Vec<u8>,
    }

    /// Makes a request's plaintext from its parts.
    type Layout<'a> = dyn Fn(&Parts) -> Vec<u8> + 'a;

    /// A request of `signer`'s sealed by hand: `layout` gets the request
    /// message, the signer's two signatures over it and the payload, and
    /// returns the plaintext. Returns the id, the envelope and the reply key.
    fn seal_custom(
        signer: &RemoteKeys,
        account: &Keyset,
        now: i64,
        layout: impl Fn(&Parts) -> Vec<u8>,
    ) -> (String, HybridSealedBox, SymmetricKey) {
        let id = new_request_id();
        let reply_key = SymmetricKey::generate();
        let payload = serde_json::to_vec(&RequestPayload {
            agent_id: signer.agent_id(),
            ts: now,
            method: "ping".into(),
            params: Value::Null,
            reply_key: reply_key.to_b64(),
        })
        .unwrap();
        let message = request_message(&id, &payload);
        let parts = Parts {
            ed25519: signer.sign(&message).to_bytes().to_vec(),
            ml_dsa: signer.sign_ml_dsa(&message).encode().to_vec(),
            message,
            payload,
        };
        let plain = layout(&parts);
        let keys = account.public_keys();
        let sealed =
            seal_hybrid(&keys.x25519, keys.ml_kem.as_ref().unwrap(), &plain, request_aad(&id).as_bytes()).unwrap();
        (id, sealed, reply_key)
    }

    fn both(p: &Parts) -> Vec<u8> {
        [REQUEST_MARKER, &p.ed25519, &p.ml_dsa, &p.payload].concat()
    }

    fn before(p: &Parts) -> Vec<u8> {
        [&p.ed25519[..], &p.payload].concat()
    }

    #[test]
    fn requests_need_both_signatures() {
        let keyset = account();
        let agent = RemoteKeys::generate();
        let pinned = agent.pinned();
        let now = 1_700_000_000;
        let open = |layout: &Layout<'_>| {
            let (id, sealed, _) = seal_custom(&agent, &keyset, now, layout);
            open_request(&keyset, &pinned, &id, &sealed, now)
        };

        // The layout seal_request makes, made by hand: taken.
        assert!(open(&both).is_ok());

        // The layout from before (no ML-DSA signature) with a valid Ed25519
        // signature: refused for an agent with a pinned ML-DSA key (a forged
        // downgrade).
        assert!(matches!(open(&before), Err(Error::PermissionDenied(m)) if m.contains("no ML-DSA-65")));

        // Only one valid signature: the other one by another key, over
        // another message, or zeros.
        let stranger = RemoteKeys::generate();
        let one_valid: [&Layout<'_>; 6] = [
            &|p| both(&Parts { ml_dsa: stranger.sign_ml_dsa(&p.message).encode().to_vec(), ..p.clone() }),
            &|p| both(&Parts { ed25519: stranger.sign(&p.message).to_bytes().to_vec(), ..p.clone() }),
            &|p| both(&Parts { ml_dsa: agent.sign_ml_dsa(b"other").encode().to_vec(), ..p.clone() }),
            &|p| both(&Parts { ed25519: agent.sign(b"other").to_bytes().to_vec(), ..p.clone() }),
            &|p| both(&Parts { ml_dsa: vec![0; ML_DSA_SIGNATURE_LEN], ..p.clone() }),
            &|p| both(&Parts { ed25519: vec![0; ED25519_SIGNATURE_LEN], ..p.clone() }),
        ];
        for (i, layout) in one_valid.iter().enumerate() {
            assert!(matches!(open(layout), Err(Error::PermissionDenied(_))), "case {i}: one signature is not enough");
        }

        // Malformed: signatures cut short, the marker alone, the signatures
        // without the marker (which do not pass for the layout from before).
        let cut_short = |p: &Parts| [REQUEST_MARKER, &p.ed25519, &p.ml_dsa[..100]].concat();
        let marker_only = |_: &Parts| REQUEST_MARKER.to_vec();
        let no_marker = |p: &Parts| [&p.ed25519[..], &p.ml_dsa, &p.payload].concat();
        let malformed: [&Layout<'_>; 3] = [&cut_short, &marker_only, &no_marker];
        for (i, layout) in malformed.iter().enumerate() {
            assert!(open(layout).is_err(), "malformed case {i}");
        }
    }

    #[test]
    fn request_and_answer_roundtrip() {
        let keyset = account();
        let agent = RemoteKeys::generate();
        let now = 1_700_000_000;
        let sealed =
            seal_request(&agent, &keyset.public_keys(), "read", json!({"item": "GitHub", "field": "password"}), now)
                .unwrap();
        assert!(valid_request_id(&sealed.id));
        let opened = open_request(&keyset, &agent.pinned(), &sealed.id, &sealed.request, now + 3).unwrap();
        assert_eq!(opened.method, "read");
        assert_eq!(opened.params["item"], "GitHub");
        assert_eq!(opened.ts, now);
        assert_eq!(opened.reply_key, sealed.reply_key);

        let answer = seal_answer(&opened.reply_key, &sealed.id, &Ok(json!({"value": "hunter2"}))).unwrap();
        let back = open_answer(&sealed.reply_key, &sealed.id, &answer).unwrap().unwrap();
        assert_eq!(back["value"], "hunter2");
        let denied = seal_answer(&opened.reply_key, &sealed.id, &Err(AgentError::denied())).unwrap();
        assert_eq!(open_answer(&sealed.reply_key, &sealed.id, &denied).unwrap(), Err(AgentError::denied()));
        // Another key or another request id does not open it: an answer the
        // server made up is refused.
        assert!(open_answer(&SymmetricKey::generate(), &sealed.id, &answer).is_err());
        assert!(open_answer(&sealed.reply_key, &new_request_id(), &answer).is_err());
    }

    #[test]
    fn request_refuses_forgeries() {
        let keyset = account();
        let agent = RemoteKeys::generate();
        let now = 1_700_000_000;
        let sealed = seal_request(&agent, &keyset.public_keys(), "ping", Value::Null, now).unwrap();
        // Another agent's pinned key: the signature does not verify.
        let other = RemoteKeys::generate();
        assert!(open_request(&keyset, &other.pinned(), &sealed.id, &sealed.request, now).is_err());
        // Another account cannot open it.
        assert!(open_request(&account(), &agent.pinned(), &sealed.id, &sealed.request, now).is_err());
        // The id is bound: the same envelope under another id fails.
        assert!(open_request(&keyset, &agent.pinned(), &new_request_id(), &sealed.request, now).is_err());
        assert!(open_request(&keyset, &agent.pinned(), "short", &sealed.request, now).is_err());
        // Too old.
        assert!(open_request(&keyset, &agent.pinned(), &sealed.id, &sealed.request, now + 2000).is_err());
        // A request signed by another agent but claiming this agent's id.
        let forged = seal_request(&other, &keyset.public_keys(), "ping", Value::Null, now).unwrap();
        assert!(open_request(&keyset, &agent.pinned(), &forged.id, &forged.request, now).is_err());
        // The agent's own keys with another agent's ML-DSA key pinned.
        let mixed = PinnedKeys { ml_dsa: Some(other.ml_dsa_public()), ..agent.pinned() };
        assert!(open_request(&keyset, &mixed, &sealed.id, &sealed.request, now).is_err());
    }

    #[test]
    fn http_signature_roundtrip() {
        let agent = RemoteKeys::generate();
        let public = agent.public();
        let now = 1_700_000_000;
        let body = br#"{"id":"x"}"#;
        let sig = HttpSignature::sign(&agent, "post", "/api/v1/agent/requests", body, now);
        let header = sig.header();
        let parsed = HttpSignature::parse(&header).unwrap().with_ml_dsa(sig.ml_dsa_header()).unwrap();
        assert_eq!(parsed, sig);
        assert_eq!(sig.ml_dsa_header().unwrap().len(), 4412, "3309 bytes in base64url");
        let ml_dsa = agent.ml_dsa_public();
        parsed.verify_ml_dsa(&ml_dsa, "POST", "/api/v1/agent/requests", body).unwrap();
        assert!(parsed.verify_ml_dsa(&ml_dsa, "POST", "/api/v1/agent/requests", b"{}").is_err());
        assert!(parsed.verify_ml_dsa(&ml_dsa, "GET", "/api/v1/agent/requests", body).is_err());
        assert!(parsed
            .verify_ml_dsa(&RemoteKeys::generate().ml_dsa_public(), "POST", "/api/v1/agent/requests", body)
            .is_err());
        // Another call's ML-DSA signature (another nonce) does not fit.
        let other_call = HttpSignature::sign(&agent, "post", "/api/v1/agent/requests", body, now);
        let mixed = parsed.clone().with_ml_dsa(other_call.ml_dsa_header()).unwrap();
        assert!(mixed.verify_ml_dsa(&ml_dsa, "POST", "/api/v1/agent/requests", body).is_err());
        let without = HttpSignature::parse(&header).unwrap();
        assert_eq!(without.signature_mldsa, None, "an agent before 1.22");
        assert!(without.verify_ml_dsa(&ml_dsa, "POST", "/api/v1/agent/requests", body).is_err());
        let pq = sig.ml_dsa_header().unwrap();
        for bad in ["", "abc", &pq[1..], &format!("{pq}A"), &pq.replacen('A', "+", 1)] {
            assert!(HttpSignature::parse(&header).unwrap().with_ml_dsa(Some(bad)).is_err(), "{bad}");
        }
        parsed.verify(&public.ed25519, "POST", "/api/v1/agent/requests", body, now + 10).unwrap();
        // Another method, path, body, time, or key.
        assert!(parsed.verify(&public.ed25519, "GET", "/api/v1/agent/requests", body, now).is_err());
        assert!(parsed.verify(&public.ed25519, "POST", "/api/v1/agent/requests?wait=1", body, now).is_err());
        assert!(parsed.verify(&public.ed25519, "POST", "/api/v1/agent/requests", b"{}", now).is_err());
        assert!(parsed.verify(&public.ed25519, "POST", "/api/v1/agent/requests", body, now + 400).is_err());
        assert!(parsed.verify(&public.ed25519, "POST", "/api/v1/agent/requests", body, now - 400).is_err());
        assert!(parsed
            .verify(&RemoteKeys::generate().public().ed25519, "POST", "/api/v1/agent/requests", body, now)
            .is_err());
        // Malformed headers.
        for bad in ["", "a.b.c", &header[..header.len() - 1], &format!("{header}.x"), &header.replace('.', ",")] {
            assert!(HttpSignature::parse(bad).is_err(), "{bad}");
        }
        let mut other_id = parsed.clone();
        other_id.agent_id = RemoteKeys::generate().agent_id();
        assert!(other_id.verify(&public.ed25519, "POST", "/api/v1/agent/requests", body, now).is_err());
    }
}
