//! Data transfer objects of the 2Secret sync API (`/api/v1`). Shared by the
//! server and all clients so both sides always agree on the wire format.
//!
//! The server only ever sees ciphertext ([`EncString`], [`WrappedKey`]),
//! public keys and the authentication key; never passwords, Secret Keys,
//! vault keys or item contents.

use serde::{Deserialize, Serialize};

use crate::agent_remote::RemotePublicKeys;
use crate::crypto::{EncString, EncryptedKeyset, HybridSealedBox, KdfParams, WrappedKey};
use crate::profile::Role;

pub const API_VERSION: &str = "v1";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub signups_open: bool,
    pub invite_required: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PreloginRequest {
    pub email: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PreloginResponse {
    pub salt: String,
    pub kdf: KdfParams,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RegisterRequest {
    pub account_id: String,
    pub email: String,
    pub name: String,
    pub salt: String,
    pub kdf: KdfParams,
    /// Base64 authentication key (derived from password + Secret Key).
    pub auth_key: String,
    pub keyset: EncryptedKeyset,
    #[serde(default)]
    pub invite_code: Option<String>,
    #[serde(default)]
    pub device_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub auth_key: String,
    #[serde(default)]
    pub device_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AccountInfo {
    pub account_id: String,
    pub email: String,
    pub name: String,
    pub salt: String,
    pub kdf: KdfParams,
    pub keyset: EncryptedKeyset,
    pub created_at: i64,
    /// Bytes this account's own vaults take on the server (only in
    /// `GET /account`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_used: Option<u64>,
    /// The server's storage limit per account, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_quota: Option<u64>,
    /// The profile photo, encrypted with the account key (servers from 1.5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar: Option<EncString>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SessionResponse {
    pub token: String,
    pub account: AccountInfo,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChangePasswordRequest {
    pub current_auth_key: String,
    pub new_auth_key: String,
    pub salt: String,
    pub kdf: KdfParams,
    pub keyset: EncryptedKeyset,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UpdateAccountRequest {
    pub name: String,
}

/// `PUT /account/avatar`: set (or with `None` remove) the profile photo.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SetAvatarRequest {
    pub avatar: Option<EncString>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeleteAccountRequest {
    pub auth_key: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub id: String,
    pub name: String,
    pub created_at: i64,
    pub last_used_at: i64,
    pub current: bool,
}

/// Look up someone to share with (POST, so the address is not in the URL).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LookupUserRequest {
    pub email: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PublicKeyResponse {
    pub account_id: String,
    pub email: String,
    pub name: String,
    pub public_key: String,
    /// ML-KEM-768 public key (absent for accounts that have not published one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_public_key: Option<String>,
}

/// Publish the account's ML-KEM-768 public key (`PUT /account/pq-key`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SetPqKeyRequest {
    pub pq_public_key: String,
}

/// Replace the caller's own wrapped key for a vault (`PUT /vaults/{id}/key`);
/// only wrappings with the caller's account key are accepted.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SetVaultKeyRequest {
    pub wrapped_key: WrappedKey,
    /// Generation of the vault key being stored (see [`VaultDto::key_rev`]);
    /// refused when the key was replaced meanwhile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_rev: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CreateVaultRequest {
    pub id: String,
    pub meta: EncString,
    pub wrapped_key: WrappedKey,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UpdateVaultRequest {
    pub meta: EncString,
    /// Generation of the vault key `meta` is encrypted with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_rev: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VaultDto {
    pub id: String,
    pub owner_id: String,
    pub role: Role,
    pub meta: EncString,
    pub wrapped_key: WrappedKey,
    pub revision: u64,
    pub member_count: u32,
    pub created_at: i64,
    /// Generation of the vault key: increased every time the key is replaced
    /// (after removing a member). Writes encrypted with an older generation
    /// are refused.
    #[serde(default)]
    pub key_rev: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MemberDto {
    pub account_id: String,
    pub email: String,
    pub name: String,
    pub role: Role,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_public_key: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AddMemberRequest {
    pub account_id: String,
    pub role: Role,
    pub wrapped_key: WrappedKey,
    /// Generation of the vault key in `wrapped_key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_rev: Option<u64>,
}

/// Replace a vault's key: new metadata, every item re-encrypted and the new
/// key wrapped for every member. The server applies it all or nothing, and
/// only if the vault's key generation, member list and item list still match.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RotateVaultKeyRequest {
    /// The key generation being replaced.
    pub key_rev: u64,
    pub meta: EncString,
    pub members: Vec<MemberKey>,
    pub items: Vec<RotatedItem>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MemberKey {
    pub account_id: String,
    pub wrapped_key: WrappedKey,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RotatedItem {
    pub id: String,
    pub data: EncString,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UpdateMemberRequest {
    pub role: Role,
}

/// One item as stored on the server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemDto {
    pub id: String,
    pub vault_id: String,
    pub revision: u64,
    /// `None` when the item was deleted.
    pub data: Option<EncString>,
}

/// A local change to upload.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ItemChange {
    pub id: String,
    /// Server revision the change is based on (0 = new item).
    pub base_revision: u64,
    /// `None` deletes the item.
    pub data: Option<EncString>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VaultSyncRequest {
    pub vault_id: String,
    /// Return changes with a revision greater than this.
    pub since: u64,
    #[serde(default)]
    pub changes: Vec<ItemChange>,
    /// Generation of the vault key `changes` are encrypted with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_rev: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SyncRequest {
    pub vaults: Vec<VaultSyncRequest>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Accepted {
    pub id: String,
    pub revision: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VaultSyncResult {
    pub vault_id: String,
    /// Vault revision after applying this request.
    pub revision: u64,
    pub accepted: Vec<Accepted>,
    /// Current server versions of items whose `base_revision` was stale.
    pub conflicts: Vec<ItemDto>,
    /// Items changed by others since `since`.
    pub changes: Vec<ItemDto>,
    /// Changes that were refused (e.g. read-only access).
    #[serde(default)]
    pub rejected: Vec<String>,
    /// Changes that were not stored because the vault owner's storage limit
    /// is reached. The client keeps them and tries again later.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub over_quota: Vec<String>,
    /// Changes that were not applied because they were encrypted with a
    /// vault key that has been replaced. The client re-encrypts them with the
    /// new key and sends them again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stale_key: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SyncResponse {
    /// Every vault the account can access.
    pub vaults: Vec<VaultDto>,
    pub results: Vec<VaultSyncResult>,
}

// ---------------------------------------------------------------------------
// Share links (`crate::share`)
// ---------------------------------------------------------------------------

/// A new share link. The server never sees the link key in the fragment.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CreateShareRequest {
    pub id: String,
    /// Nonce and AES-GCM ciphertext (base64url).
    pub data: String,
    /// Released only to whoever sends this (base64url).
    pub proof: String,
    /// What it is, for the sender's list; encrypted with their account key.
    pub label: EncString,
    pub expires_at: i64,
    /// How often it may be opened; `None`: until it expires.
    pub max_views: Option<u32>,
    /// Opening needs a password.
    pub password: bool,
}

/// A link in its sender's list.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ShareDto {
    pub id: String,
    pub label: EncString,
    pub created_at: i64,
    pub expires_at: i64,
    pub views_left: Option<u32>,
    pub password: bool,
}

/// What anyone with a link may know before opening it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ShareInfo {
    pub expires_at: i64,
    pub views_left: Option<u32>,
    pub password: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OpenShareRequest {
    pub proof: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OpenShareResponse {
    pub data: String,
    pub views_left: Option<u32>,
}

// ---------------------------------------------------------------------------
// Emergency access (`crate::emergency`)
// ---------------------------------------------------------------------------

/// A vault key sealed to a trusted contact's public keys, which the server
/// holds back until their emergency access is granted.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EmergencyKey {
    pub vault_id: String,
    /// Generation of the vault key (see [`VaultDto::key_rev`]).
    pub key_rev: u64,
    pub wrapped_key: WrappedKey,
}

/// Trust someone with emergency access (`POST /emergency`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AddEmergencyContactRequest {
    pub account_id: String,
    /// Days between their request and their access, unless approved sooner.
    pub wait_days: u32,
    /// The keys of the vaults the account owns, sealed to the contact.
    pub keys: Vec<EmergencyKey>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AddEmergencyContactResponse {
    pub id: String,
}

/// New or replaced vault keys for a contact (`PUT /emergency/{id}/keys`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EmergencyKeysRequest {
    pub keys: Vec<EmergencyKey>,
}

/// Which vault key generation the server holds for a contact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmergencyKeyState {
    pub vault_id: String,
    pub key_rev: u64,
}

/// One side of an emergency access arrangement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmergencyContactDto {
    pub id: String,
    /// The other person: the contact for whoever trusts them, the one who
    /// trusts for the contact.
    pub account_id: String,
    pub email: String,
    pub name: String,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_public_key: Option<String>,
    pub wait_days: u32,
    pub created_at: i64,
    /// When the contact asked for access (none: not asked).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_at: Option<i64>,
    /// When access is (or was) granted: the request plus the waiting period,
    /// or earlier when approved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants_at: Option<i64>,
    /// Access is granted now.
    pub granted: bool,
    /// The contact has opened the vaults.
    pub opened: bool,
    /// For whoever trusts: the vault keys the server holds for this contact.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<EmergencyKeyState>,
}

/// `GET /emergency`
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmergencyOverview {
    /// The people this account trusts.
    pub contacts: Vec<EmergencyContactDto>,
    /// The people who trust this account.
    pub trusted_by: Vec<EmergencyContactDto>,
}

/// Vaults someone lost access to (after a denial or removal): their owner
/// gives them a new key.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct EmergencyRevoked {
    pub vault_ids: Vec<String>,
}

// ---------------------------------------------------------------------------
// Agents elsewhere (`crate::agent_remote`)
// ---------------------------------------------------------------------------

/// The owner registers a pairing code: the server keeps only the hash of
/// its token (`agent_remote::pairing_token_hash`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CreatePairingRequest {
    pub token_hash: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CreatePairingResponse {
    pub expires_at: i64,
}

/// What an agent with a valid token learns before it pairs: the account's
/// public keys to seal its proof to (it checks them against the code).
/// `POST /agent/pairing`: the one-time code in the body, not in the URL.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PairingInfoRequest {
    pub token: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PairingInfo {
    pub x25519: String,
    pub ml_kem: String,
    pub expires_at: i64,
}

/// `POST /agents/pair`, signed with the agent's `X-2Secret-Agent` header.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PairAgentRequest {
    pub token: String,
    pub keys: RemotePublicKeys,
    /// `agent_remote::seal_proof`: the code's secret and the keys, sealed to
    /// the account.
    pub proof: HybridSealedBox,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PairAgentResponse {
    pub agent_id: String,
    /// Until when the owner can confirm the pairing.
    pub expires_at: i64,
}

/// An agent in the owner's list: pending (a `proof`, no `record` yet) or
/// confirmed (a `record` every device of the account can open).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AgentDto {
    pub id: String,
    pub keys: RemotePublicKeys,
    /// The pairing code's token hash, while the agent is pending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<HybridSealedBox>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<EncString>,
    pub created_at: i64,
    /// Until when a pending agent can be confirmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<i64>,
    /// The agent's ML-DSA-65 public key (base64) the server checks its
    /// calls with, once the owner's app gave it (from 1.22).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_dsa: Option<String>,
}

/// `PUT /agents/{id}`: the owner confirms an agent with its encrypted record.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConfirmAgentRequest {
    pub record: EncString,
    /// The agent's ML-DSA-65 public key (base64) from its proof, for the
    /// server's check of [`crate::agent_remote::HTTP_HEADER_MLDSA`] (from
    /// 1.22; a server from before ignores it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_dsa: Option<String>,
}

/// `PUT /agents/{id}/ml-dsa`: the owner's app gives the server the ML-DSA-65
/// key of an agent confirmed before 1.22, from the agent's encrypted record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentMlDsaRequest {
    pub ml_dsa: String,
}

/// `POST /agent/requests`: a sealed request from an agent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PostAgentRequest {
    /// `agent_remote::new_request_id`, chosen by the agent.
    pub id: String,
    pub request: HybridSealedBox,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PostAgentRequestResponse {
    pub expires_at: i64,
}

/// An open request as the owner's devices fetch it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AgentRequestDto {
    pub id: String,
    pub agent_id: String,
    pub request: HybridSealedBox,
    pub created_at: i64,
    pub expires_at: i64,
}

/// `POST /agents/requests/{id}/answer`: the answer, encrypted with the
/// reply key from the request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AgentAnswerRequest {
    pub answer: EncString,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRequestState {
    Open,
    Answered,
    /// The owner said no without an answer, or the agent was revoked.
    Denied,
    Expired,
}

/// `GET /agent/requests/{id}`: what became of a request. An answer is
/// handed out once and then deleted.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AgentRequestStatus {
    pub status: AgentRequestState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<EncString>,
}
