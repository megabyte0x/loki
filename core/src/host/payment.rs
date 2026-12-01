use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{atomic::Ordering, Arc},
    time::Duration,
};

use axum::{
    extract::{Query, State},
    http::StatusCode,
    Json,
};
use loki_relay_protocol::nonce::VaultRoster;
use orchard::keys::FullViewingKey;
use rand_core::{OsRng, RngCore};
use reddsa_frost::frost::redpallas as frost;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;
use zcash_client_backend::proto::service::{BlockId, Empty, RawTransaction};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkUpgrade, Parameters},
    memo::MemoBytes,
    value::Zatoshis,
};
use zeroize::Zeroizing;

use super::{
    ceremony::WireIdentity,
    routes::{blocking, err},
    state::{AppState, Shared},
    ApprovalAttempt, ApprovalEnd,
};
use crate::{
    candidate::{quote_fee, CandidateInputs},
    network::{VaultNetwork, TESTNET_NU7_BIRTH},
    payment_transport::{coordinate, participate, RoundError},
    setup_transport::{Identity, PublicIdentity},
    signer::{
        local::SignerError, CandidateRef, Network, PublicPaymentParams, Signer,
    },
    signing_session::{AttemptId, MessageKind, SessionContext},
    state::MemberDir,
    transport::{FrostdLoginKey, FrostdTransport, Outbound, Peer, SealedPeer, Transport},
    tx_finalize::{finalized_sighash, prove, verify_ironwood_authorization},
    vault,
    verify::{check_candidate, Expectations, Refusal},
    wallet_store::{lightwalletd_endpoint, Lightwalletd, VaultWallet, PROVIDER_REPORTED},
    zip2005,
};

type Reply = (StatusCode, Json<Value>);

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
struct Replaces {
    attempt: String,
    cancel: bool,
}

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
struct Payment {
    attempt: String,
    vault: String,
    proposer: u16,
    recipient: String,
    amount_zat: u64,
    memo: String,
    fee_zat: u64,
    change_zat: u64,
    note_selection: Vec<String>,
    target_height: u32,
    expiry_height: u32,
    #[serde(default)]
    signers: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signing_expiry: Option<u32>,
    phase: String,
    session_id: Option<Uuid>,
    #[serde(default)]
    control_session_id: Option<Uuid>,
    #[serde(default)]
    approvals: Vec<u16>,
    #[serde(default)]
    start_requested: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    coordinator: Option<WireIdentity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    coordinator_secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    review_token: Option<String>,
    #[serde(default)]
    approval_requested: bool,
    #[serde(default)]
    approval_started: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    broadcast_requested: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    txid: Option<String>,
    #[serde(default)]
    tx_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    broadcast_hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_pczt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    raw_tx: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created_at: Option<u64>,
    #[serde(default)]
    copies_sent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replaces: Option<Replaces>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replaced_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mined_height: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failure_reason: Option<FailureReason>,
    /// Proposer only: members that acknowledged reading a final notice, keyed by the
    /// notice class (see `final_notice`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    control_seen: BTreeMap<String, BTreeSet<u16>>,
    /// Proposer only: the control session was closed after every member read it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    control_closed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum FailureReason { ApprovalTimeout, Refused, ShareDeadline, WitnessNotEnrolled, WitnessUnreachable }

impl FailureReason {
    fn peer_end(self) -> ApprovalEnd {
        match self {
            Self::ApprovalTimeout => ApprovalEnd::PeerTimeout,
            Self::Refused => ApprovalEnd::PeerRefused,
            Self::ShareDeadline => ApprovalEnd::ShareDeadline,
            Self::WitnessNotEnrolled | Self::WitnessUnreachable => ApprovalEnd::Failed,
        }
    }

    fn peer_message(self) -> &'static str {
        match self {
            Self::ApprovalTimeout => "Another member did not answer the payment request in time.",
            Self::Refused => "Another member refused the payment.",
            Self::ShareDeadline => "The signing round timed out waiting for members.",
            Self::WitnessNotEnrolled => "A nonce witness hasn’t enrolled this vault’s signers. Ask the witness operator.",
            Self::WitnessUnreachable => "A member’s signer couldn’t reach a nonce witness.",
        }
    }

    fn from_error(error: &str) -> Option<Self> {
        use super::nonce_witness::{NOT_ENROLLED, UNREACHABLE};
        if error.contains(NOT_ENROLLED) { Some(Self::WitnessNotEnrolled) }
        else if error.contains(UNREACHABLE) { Some(Self::WitnessUnreachable) }
        else { None }
    }
}

fn record_peer_failure(p: &mut Payment, peer: u16, native: bool, body: &Value) {
    p.phase = "failed".into();
    p.failure_reason = serde_json::from_value(body["failure_reason"].clone()).ok();
    let reason = if native {
        p.failure_reason.map_or("The signing attempt could not be completed.", FailureReason::peer_message).to_owned()
    } else {
        format!("Member {peer} refused or failed to complete this signing attempt.")
    };
    p.error = Some(format!("{reason} Any member can replace it with a request that spends the same notes."));
}

pub(super) struct Vault<Fvk = FullViewingKey> {
    name: String,
    native: bool,
    network: VaultNetwork,
    fvk: Fvk,
    public: frost::keys::PublicKeyPackage,
    identity: Identity,
    threshold: u16,
    slot: u16,
    peers: BTreeMap<u16, PublicIdentity>,
    birth_height: u32,
}

fn hex32(s: &str) -> Result<[u8; 32], String> {
    hex::decode(s)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "expected 32 bytes of hex".into())
}
fn required<'a>(v: &'a Value, field: &str) -> Result<&'a str, String> {
    v[field]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing {field}"))
}
fn pair(body: &Value) -> Result<(String, String), String> {
    let vault = required(body, "vault")?.to_owned();
    hex32(&vault)?;
    let attempt = required(body, "attempt")?.to_owned();
    hex32(&attempt)?;
    Ok((vault, attempt))
}
fn member_dir(data: &Path, vault: &str) -> Result<MemberDir, String> {
    super::ceremony::dir(data, vault)
}
fn payment_dir(data: &Path, vault: &str) -> Result<MemberDir, String> {
    MemberDir::create(member_dir(data, vault)?.path(), "payments").map_err(|e| e.to_string())
}
fn read_payment(data: &Path, pass: &str, vault: &str, attempt: &str) -> Result<Payment, String> {
    hex32(attempt)?;
    let raw = payment_dir(data, vault)?
        .read_sealed(&format!("{attempt}.json"), pass)
        .map_err(|e| e.to_string())?;
    let p: Payment = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    if p.vault != vault || p.attempt != attempt {
        return Err("payment identity mismatch".into());
    }
    Ok(p)
}
fn save_payment(data: &Path, pass: &str, p: &Payment) -> Result<(), String> {
    hex32(&p.vault)?;
    hex32(&p.attempt)?;
    let dir = payment_dir(data, &p.vault)?;
    let file = format!("{}.json", p.attempt);
    let temp = format!("{}.{}.tmp", p.attempt, Uuid::new_v4());
    dir.write_sealed(
        &temp,
        &serde_json::to_vec(p).map_err(|e| e.to_string())?,
        pass,
    )
    .map_err(|e| e.to_string())?;
    std::fs::rename(dir.path().join(temp), dir.path().join(file)).map_err(|e| e.to_string())?;
    std::fs::File::open(dir.path())
        .and_then(|f| f.sync_all())
        .map_err(|e| e.to_string())?;
    eprintln!("payment {}: phase={} started={} error={}", p.attempt, p.phase, p.approval_started, p.error.is_some());
    Ok(())
}
pub(super) fn load_vault(st: &AppState, data: &Path, pass: &str, vault: &str) -> Result<Vault, String> {
    load_vault_for_view(st, data, pass, vault, super::custody::VaultOpen::Read)
}

fn load_vault_for_view(st: &AppState, data: &Path, pass: &str, vault: &str, mode: super::custody::VaultOpen) -> Result<Vault, String> {
    if st.is_stopping() { return Err("profile is locked".into()); }
    load_vault_with(st, data, pass, vault, |slot, _, sealed, name| {
        super::custody::viewing_key(st, data, pass, vault, slot, sealed, mode, || {
            let reason = super::custody::vault_touch_id_reason(st, "open", vault, name);
            super::custody::SignerViewingKey::open(st, data, pass, vault, slot, reason.as_deref()).map(|(key, _)| key)
        })
    })
}

fn load_vault_with<Fvk>(
    st: &AppState, data: &Path, pass: &str, vault: &str,
    viewing_key: impl FnOnce(u16, VaultNetwork, &Value, Option<&str>) -> Result<Fvk, String>,
) -> Result<Vault<Fvk>, String> {
    let configured = st.config.network.as_str();
    let dir = member_dir(data, vault)?;
    let sealed = Zeroizing::new(
        dir.read_sealed("vault.sealed", pass)
            .map_err(|e| e.to_string())?,
    );
    let v: Value = serde_json::from_slice(&sealed).map_err(|e| e.to_string())?;
    if hex32(required(&v, "vault")?)? != hex32(vault)? || v["key_derivation"] != zip2005::VERSION {
        return Err("sealed vault identity or derivation mismatch".into());
    }
    let network = VaultNetwork::parse(required(&v, "network")?)?;
    if network.label() != configured {
        return Err("vault and coordinator networks differ".into());
    }
    let slot: u16 = v["my_frost_id"]
        .as_u64()
        .ok_or("missing member slot")?
        .try_into()
        .map_err(|_| "invalid member slot")?;
    let threshold: u16 = v["threshold"]
        .as_u64()
        .ok_or("missing threshold")?
        .try_into()
        .map_err(|_| "invalid threshold")?;
    let identity = super::ceremony::identity(data, pass, slot)?;
    let ak = hex32(required(&v, "group_ak")?)?;
    let public = frost::keys::PublicKeyPackage::deserialize(
        &hex::decode(required(&v, "public_package")?).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let id = frost::Identifier::try_from(slot).map_err(|e| e.to_string())?;
    if public.min_signers() != Some(threshold)
        || !public.verifying_shares().contains_key(&id)
        || public
            .verifying_key()
            .serialize()
            .map_err(|e| e.to_string())?
            != ak
    {
        return Err("member key differs from sealed vault".into());
    }
    let c: Value = serde_json::from_slice(
        &member_dir(data, vault)?
            .read_sealed("ceremony.sealed", pass)
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    if hex32(required(&c, "vault")?)? != hex32(vault)? || c["my_slot"] != slot || c["threshold"] != threshold {
        return Err("ceremony and vault differ".into());
    }
    let mut peers = BTreeMap::new();
    for n in 1..=v["members"].as_u64().ok_or("missing members")? {
        let slot: u16 = n.try_into().map_err(|_| "invalid member id")?;
        let wire: WireIdentity =
            serde_json::from_value(c["slots"][slot.to_string()]["identity"].clone())
                .map_err(|e| e.to_string())?;
        peers.insert(slot, wire.public(slot)?);
    }
    if peers.get(&slot) != Some(&identity.public()) {
        return Err("member relay identity mismatch".into());
    }
    let birth_height = v["birth_height"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(match network {
            VaultNetwork::Regtest => 2,
            VaultNetwork::Testnet => TESTNET_NU7_BIRTH,
        });
    Ok(Vault {
        name: c["name"].as_str().unwrap_or("Unnamed vault").to_owned(),
        native: st.config.native,
        network,
        fvk: viewing_key(slot, network, &v, c["name"].as_str())?,
        public,
        identity,
        threshold,
        slot,
        peers,
        birth_height,
    })
}
fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Runtime::new().map_err(|e| e.to_string())
}
fn wallet(
    st: &Shared,
    data: &Path,
    pass: &str,
    vault: &str,
    v: &Vault,
) -> Result<(VaultWallet, Lightwalletd, tokio::runtime::Runtime), String> {
    let rt = runtime()?;
    let started = std::time::Instant::now();
    let (mut w, client) = rt.block_on(async {
        tokio::select! {
            biased;
            _ = st.wait_for_stop() => Err("profile is locked".into()),
            result = scan_wallet(data, pass, vault, v, url(st)?) => result,
        }
    }).inspect_err(|error| {
        eprintln!("[verbose] vault {}: lightwalletd scan failed after {} ms: {error}", &vault[..8.min(vault.len())], started.elapsed().as_millis());
        if !st.is_stopping() { native_event!(st, Event::WalletSyncFailed) }
    })?;
    eprintln!("[verbose] vault {}: lightwalletd scan done in {} ms", &vault[..8.min(vault.len())], started.elapsed().as_millis());
    match w.received() {
        Ok(received) => { if let Ok(mut all) = st.received.lock() { all.insert(vault.to_owned(), received); } }
        Err(error) => eprintln!("[verbose] vault {}: {error}", &vault[..8.min(vault.len())]),
    }
    native_event!(st, Event::WalletSynced);
    Ok((w, client, rt))
}

async fn scan_wallet(data: &Path, pass: &str, vault: &str, v: &Vault, url: &str) -> Result<(VaultWallet, Lightwalletd), String> {
    let channel = lightwalletd_endpoint(url)?
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .connect().await
        .map_err(|e| format!("connect to lightwalletd: {e}"))?;
    let mut client = Lightwalletd::new(channel);
    let info = client.get_lightd_info(Empty {}).await
        .map_err(|e| format!("lightwalletd info: {e}"))?
        .into_inner();
    if info.chain_name != "test"
        || Some(info.sapling_activation_height)
            != v.network
                .activation_height(NetworkUpgrade::Sapling)
                .map(u64::from)
    {
        return Err("lightwalletd serves another chain".into());
    }
    if info.block_height < u64::from(v.birth_height) {
        return Err("lightwalletd is below vault birth".into());
    }
    let prior = client.get_tree_state(BlockId {
        height: u64::from(v.birth_height - 1),
        hash: vec![],
    }).await
        .map_err(|e| format!("birth tree state: {e}"))?
        .into_inner();
    if prior.height != u64::from(v.birth_height - 1) || prior.network != info.chain_name {
        return Err("lightwalletd returned a different birth checkpoint".into());
    }
    let birthday = zcash_client_backend::data_api::AccountBirthday::from_treestate(prior, None)
        .map_err(|e| format!("parse birth tree state: {e}"))?;
    let w = VaultWallet::open_and_sync(
        member_dir(data, vault)?.path(),
        v.network,
        &v.fvk,
        &birthday,
        pass,
        &mut client,
        url,
    ).await?;
    Ok((w, client))
}
fn relay_login(identity: &Identity) -> Result<FrostdLoginKey, String> {
    let raw = Zeroizing::new(identity.to_secret_bytes());
    let secret: [u8; 32] = raw[34..].try_into().map_err(|_| "identity secret length")?;
    Ok(FrostdLoginKey::from_secret_bytes(secret))
}

pub(super) fn relay(identity: &Identity, url: &str) -> Result<FrostdTransport, String> {
    FrostdTransport::new(url, relay_login(identity)?).map_err(|e| e.to_string())
}

pub(super) fn payment_relay(st: &AppState, identity: &Identity, failure_notice: bool) -> Result<FrostdTransport, String> {
    let (stop, deadline) = if st.config.native && failure_notice {
        (None, Some(tokio::time::Instant::now() + Duration::from_secs(3)))
    } else {
        (Some(st.stopping.subscribe()), None)
    };
    FrostdTransport::with_limits(&st.config.frostd_url, relay_login(identity)?, stop, deadline)
        .map_err(|e| e.to_string())
}

pub(super) struct CachedRelay {
    transport: Option<FrostdTransport>,
    logged_in: std::time::Instant,
}

impl Drop for CachedRelay {
    fn drop(&mut self) {
        if let Some(transport) = self.transport.take() { transport.close_in_background(); }
    }
}

const RELAY_LOGIN_FOR: Duration = Duration::from_secs(45 * 60);

struct RelayLease<'a> {
    st: &'a AppState,
    key: [u8; 32],
    relay: CachedRelay,
}

impl<'a> RelayLease<'a> {
    fn take(st: &'a AppState, identity: &Identity) -> Result<Self, String> {
        let key = relay_login(identity)?.peer().0;
        let cached = st.relays.lock().map_err(|e| e.to_string())?.remove(&key)
            .filter(|relay| relay.logged_in.elapsed() < RELAY_LOGIN_FOR);
        let relay = match cached {
            Some(relay) => relay,
            None => {
                let transport = payment_relay(st, identity, false)?;
                debug_assert_eq!(transport.login_peer(), key);
                CachedRelay { transport: Some(transport), logged_in: std::time::Instant::now() }
            }
        };
        Ok(Self { st, key, relay })
    }

    fn transport(&self) -> &FrostdTransport {
        self.relay.transport.as_ref().expect("a leased relay holds its transport")
    }

    fn transport_mut(&mut self) -> &mut FrostdTransport {
        self.relay.transport.as_mut().expect("a leased relay holds its transport")
    }

    fn keep(self) {
        if self.st.is_stopping() { return; }
        if let Ok(mut relays) = self.st.relays.lock() { relays.insert(self.key, self.relay); }
    }
}

fn review_candidate(bytes: &[u8], payment: &Payment, vault: &Vault) -> Result<[u8; 32], SignerError> {
    let parsed = pczt::Pczt::parse(bytes).map_err(|e| format!("candidate: {e:?}"))?;
    if *parsed.global().tx_version() != zcash_protocol::constants::V6_TX_VERSION
        || !parsed.transparent().inputs().is_empty() || !parsed.transparent().outputs().is_empty()
        || !parsed.sapling().spends().is_empty() || !parsed.sapling().outputs().is_empty()
        || !parsed.orchard().actions().is_empty()
        || *parsed.global().consensus_branch_id()
        != u32::from(BranchId::for_height(
            &vault.network,
            BlockHeight::from_u32(payment.target_height),
        ))
        || *parsed.global().expiry_height() != tx_expiry(payment)
    {
        return Err(SignerError::Other("candidate network or expiry differs from reviewed intent".into()));
    }
    let recipient =
        vault::orchard_receiver_from_ua(&payment.recipient, vault.network.network_type())?;
    let expected = Expectations {
        input_nullifiers: payment
            .note_selection
            .iter()
            .map(|s| hex32(s))
            .collect::<Result<_, _>>()?,
        recipient: recipient.to_raw_address_bytes(),
        amount_zat: payment.amount_zat,
        memo: payment.memo.as_bytes().to_vec(),
        change_zat: payment.change_zat,
        fee_zat: payment.fee_zat,
        expiry_height: tx_expiry(payment),
    };
    pczt::roles::verifier::Verifier::new(parsed)
        .with_ironwood::<Refusal, _>(|bundle| {
            check_candidate(bundle, &vault.fvk, &expected)
                .map_err(pczt::roles::verifier::OrchardError::Custom)
        })
        .map_err(|e| format!("candidate differs from reviewed intent: {e:?}"))?;
    crate::signer::wysiwys::checked_sighash_of_pczt(bytes, &vault.fvk)
}

fn check_signed_copy(
    p: &Payment,
    v: &Vault,
    pczt: &[u8],
    raw: &[u8],
    txid: &str,
    pinned: Option<[u8; 32]>,
) -> Result<(), String> {
    let sighash = review_candidate(pczt, p, v).map_err(|e| e.to_string())?;
    if pinned.is_some_and(|hash| hash != sighash) {
        return Err("signed transaction differs from the locally reviewed candidate".into());
    }
    check_final_transaction(p, raw, txid, sighash)
}

fn check_final_transaction(p: &Payment, mut raw: &[u8], txid: &str, sighash: [u8; 32]) -> Result<(), String> {
    let tx = zcash_primitives::transaction::Transaction::read(
        &mut raw,
        BranchId::Nu7,
    )
    .map_err(|e| format!("signed transaction: {e}"))?;
    if !raw.is_empty() || tx.version() != zcash_primitives::transaction::TxVersion::V6
        || tx.txid().to_string() != txid
        || u32::from(tx.expiry_height()) != tx_expiry(p)
        || finalized_sighash(&tx)? != sighash
    {
        return Err("signed transaction differs from the reviewed payment".into());
    }
    verify_ironwood_authorization(&tx, sighash)
}

fn accept_signed_copy(p: &mut Payment, v: &Vault, body: &Value, expiry: Option<u32>, pinned: Option<[u8; 32]>) -> Result<(), String> {
    let txid = body["txid"].as_str().ok_or("missing txid")?;
    let raw = body["raw_tx"].as_str().ok_or("missing transaction")?;
    if p.tx_verified && p.txid.as_deref() != Some(txid) {
        return Err("txid differs from the verified transaction".into());
    }
    let pczt = hex::decode(body["pczt"].as_str().ok_or("missing PCZT")?).map_err(|e| e.to_string())?;
    if p.signing_expiry.is_some() && p.signing_expiry != expiry {
        return Err("expiry differs from the one fixed at start".into());
    }
    let mut fixed = p.clone();
    fixed.signing_expiry = expiry;
    check_signed_copy(&fixed, v, &pczt, &hex::decode(raw).map_err(|e| e.to_string())?, txid, pinned)?;
    p.signing_expiry = expiry;
    if !p.tx_verified && matches!(p.phase.as_str(), "confirmed" | "replaced") {
        p.phase = "awaiting_verification".into();
    } else if !settled(p) || p.phase == "cancelled" {
        p.phase = if p.broadcast_hint.as_deref() == Some(txid) { "broadcast" } else { "signed" }.into();
    }
    p.txid = Some(txid.to_owned());
    p.tx_verified = true;
    p.raw_tx = Some(raw.to_owned());
    p.error = None;
    Ok(())
}

fn check_intent(p: &Payment, v: &Vault) -> Result<(), String> {
    hex32(&p.vault)?;
    hex32(&p.attempt)?;
    if !v.peers.contains_key(&p.proposer)
        || p.note_selection.is_empty()
        || p.note_selection.len() > MAX_INPUTS
        || p.amount_zat == 0
        || p.expiry_height <= p.target_height
        || p.expiry_height > draft_expiry(p.target_height.saturating_add(2), v.network)?
        || p.signing_expiry.is_some_and(|e| e <= p.target_height || e > p.expiry_height)
    {
        return Err("invalid payment intent".into());
    }
    vault::orchard_receiver_from_ua(&p.recipient, v.network.network_type())?;
    MemoBytes::from_bytes(p.memo.as_bytes()).map_err(|e| format!("memo: {e:?}"))?;
    Zatoshis::from_u64(p.amount_zat).map_err(|e| format!("amount: {e:?}"))?;
    Zatoshis::from_u64(p.change_zat).map_err(|e| format!("change: {e:?}"))?;
    let inputs = input_nullifiers(p)?;
    if inputs.iter().enumerate().any(|(i, n)| inputs[..i].contains(n)) {
        return Err("payment spends one note twice".into());
    }
    if let Some(r) = &p.replaces {
        hex32(&r.attempt)?;
    }
    if let Some(coordinator) = &p.coordinator {
        let pin = coordinator.public(0)?;
        if v.peers.values().any(|peer| peer.encryption == pin.encryption || peer.signing == pin.signing) {
            return Err("payment coordinator must have its own identity".into());
        }
    }
    Ok(())
}
fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn created_at(data: &Path, p: &Payment) -> Option<u64> {
    p.created_at.or_else(|| {
        let file = payment_dir(data, &p.vault).ok()?.path().join(format!("{}.json", p.attempt));
        let created = std::fs::metadata(file).ok()?.created().ok()?;
        created.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs())
    })
}

fn input_nullifiers(p: &Payment) -> Result<Vec<[u8; 32]>, String> {
    p.note_selection.iter().map(|n| hex32(n)).collect()
}

fn spend_refs(p: &Payment) -> Result<Vec<CandidateRef>, String> {
    let (vault_id, attempt) = (hex32(&p.vault)?, hex32(&p.attempt)?);
    Ok((0..p.note_selection.len()).map(|spend| crate::signer::hosted_spend_ref(vault_id, attempt, spend)).collect())
}

fn check_replacement(data: &Path, pass: &str, v: &Vault, p: &Payment) -> Result<(), String> {
    let Some(r) = &p.replaces else { return Ok(()) };
    let Ok(old) = read_payment(data, pass, &p.vault, &r.attempt) else { return Ok(()) };
    let own = vault::unified_address(&v.fvk, v.network.network_type());
    if r.attempt == p.attempt
        || old.note_selection != p.note_selection
        || r.cancel && (p.recipient != own || p.change_zat != 0)
        || !r.cancel
            && (p.recipient != old.recipient || p.amount_zat != old.amount_zat || p.memo != old.memo)
    {
        return Err("replacement differs from the payment it replaces".into());
    }
    Ok(())
}
fn check_signers(p: &Payment, v: &Vault) -> Result<(), String> {
    let distinct: BTreeSet<_> = p.signers.iter().collect();
    if p.signers.len() != usize::from(v.threshold)
        || distinct.len() != p.signers.len()
        || p.signers.first() != Some(&p.proposer)
        || p.signers.iter().any(|s| !v.peers.contains_key(s))
    {
        return Err("invalid signing group".into());
    }
    Ok(())
}
fn signing_group(p: &Payment, v: &Vault) -> Option<Vec<u16>> {
    if !p.approvals.contains(&p.proposer) {
        return None;
    }
    let mut group = vec![p.proposer];
    group.extend(
        p.approvals
            .iter()
            .copied()
            .filter(|id| *id != p.proposer && v.peers.contains_key(id))
            .take(usize::from(v.threshold) - 1),
    );
    (group.len() == usize::from(v.threshold)).then_some(group)
}
fn record_approval(p: &mut Payment, id: u16) {
    if !p.approvals.contains(&id) {
        p.approvals.push(id);
    }
}
fn members(v: &Vault<impl Sized>) -> Vec<u16> {
    v.peers.keys().copied().collect()
}
fn public_intent(p: &Payment) -> Value {
    let mut intent = json!({"attempt":p.attempt,"vault":p.vault,"proposer":p.proposer,"recipient":p.recipient,"amount_zat":p.amount_zat,"memo":p.memo,"fee_zat":p.fee_zat,"change_zat":p.change_zat,"note_selection":p.note_selection,"target_height":p.target_height,"expiry_height":p.expiry_height,"signers":p.signers,"phase":p.phase,"session_id":p.session_id,"control_session_id":p.control_session_id});
    if let Some(r) = &p.replaces {
        intent["replaces"] = json!(r);
    }
    if let Some(expiry) = p.signing_expiry {
        intent["signing_expiry"] = json!(expiry);
    }
    if let Some(coordinator) = &p.coordinator {
        intent["coordinator"] = json!(coordinator);
    }
    intent
}
const UNAVAILABLE: &str = "payment session unavailable";
pub(super) const ENOUGH_APPROVED: &str = "enough members already approved this payment";
pub(super) const REPEATED_APPROVAL: &str = "invalid or repeated payment approval; replace a failed attempt instead";
const APPROVAL_TIMED_OUT: &str = "Payment approval timed out: the member did not answer in time.";

fn tx_expiry(p: &Payment) -> u32 {
    p.signing_expiry.unwrap_or(p.expiry_height)
}
fn signing_expiry(tip: u32, bound: u32) -> Result<u32, String> {
    Ok(tip
        .checked_add(8_064)
        .ok_or("expiry overflow")?
        .div_ceil(1_152)
        .checked_mul(1_152)
        .ok_or("expiry overflow")?
        .min(bound))
}

fn approved_before(data: &Path, pass: &str, v: &Vault, p: &Payment) -> bool {
    let Some(r) = p.replaces.as_ref().filter(|r| !r.cancel) else { return false };
    payment_dir(data, &p.vault).is_ok_and(|dir| !dir.exists(&refused_file(&r.attempt)))
        && read_payment(data, pass, &p.vault, &r.attempt).is_ok_and(|earlier| repeats(&earlier, p, v.slot))
}
fn refused_file(attempt: &str) -> String {
    format!("{attempt}.refused")
}
fn repeats(earlier: &Payment, p: &Payment, slot: u16) -> bool {
    earlier.attempt != p.attempt
        && earlier.approval_requested
        && signing_went_ahead(earlier, slot)
        && earlier.recipient == p.recipient
        && earlier.amount_zat == p.amount_zat
        && earlier.memo == p.memo
        && earlier.fee_zat == p.fee_zat
        && earlier.change_zat == p.change_zat
        && earlier.note_selection == p.note_selection
        && p.expiry_height <= earlier.expiry_height
}
fn signing_went_ahead(earlier: &Payment, slot: u16) -> bool {
    let started = earlier.approval_started || earlier.proposer != slot && !earlier.signers.is_empty();
    started
        && matches!(
            earlier.phase.as_str(),
            "signing" | "approved" | "not_selected" | "failed" | "ready" | "signed" | "broadcast"
        )
}

fn settled(p: &Payment) -> bool {
    matches!(p.phase.as_str(), "confirmed" | "replaced" | "spent_unverified" | "cancelled" | "expired" | "dismissed")
}

fn can_send(p: &Payment) -> bool {
    matches!(p.phase.as_str(), "signed" | "broadcast") && p.tx_verified && p.raw_tx.is_some()
}

fn reported_phase(p: &Payment) -> &str {
    if !p.tx_verified && matches!(p.phase.as_str(), "signed" | "broadcast" | "confirmed" | "replaced") {
        "awaiting_verification"
    } else {
        &p.phase
    }
}

const STUCK_AFTER: Duration = Duration::from_secs(10 * 60);

fn stuck(data: &Path, v: &Vault, p: &Payment, all: &[Payment]) -> Result<bool, String> {
    if settled(p)
        || matches!(p.phase.as_str(), "draft" | "discarding")
        || p.control_session_id.is_none()
        || p.proposer == v.slot && discardable(data, p).is_ok()
        || all.iter().any(|other| {
            !settled(other) && other.replaces.as_ref().is_some_and(|r| r.attempt == p.attempt)
        })
    {
        return Ok(false);
    }
    let changed = std::fs::metadata(
        payment_dir(data, &p.vault)?
            .path()
            .join(format!("{}.json", p.attempt)),
    )
    .and_then(|m| m.modified())
    .map_err(|e| e.to_string())?;
    Ok(p.phase == "failed" || changed.elapsed().is_ok_and(|age| age >= STUCK_AFTER))
}

fn control_context(vault: &str, session: Uuid, a: u16, b: u16) -> Result<SessionContext, String> {
    Ok(SessionContext::control(hex32(vault)?, session, a, b))
}

fn intent_hash(p: &Payment) -> String {
    let mut intent = public_intent(p);
    intent.as_object_mut().unwrap().remove("phase");
    intent.as_object_mut().unwrap().remove("signers");
    intent.as_object_mut().unwrap().remove("signing_expiry");
    blake3::hash(&serde_json::to_vec(&intent).unwrap())
        .to_hex()
        .to_string()
}

fn send_control(
    st: &AppState,
    v: &Vault<impl Sized>,
    p: &Payment,
    kind: &str,
    slots: &[u16],
) -> Result<(), String> {
    send_control_inner(st, v, p, kind, slots).inspect_err(|_| {
        eprintln!("payment {}: frostd send {kind} error", p.attempt);
    })
}

fn send_control_inner(st: &AppState, v: &Vault<impl Sized>, p: &Payment, kind: &str, slots: &[u16]) -> Result<(), String> {
    let session = p
        .control_session_id
        .ok_or("missing payment control session; create a fresh payment")?;
    if kind == "failed" {
        return send_control_on(&mut payment_relay(st, &v.identity, true)?, v, p, kind, slots, session);
    }
    let mut lease = RelayLease::take(st, &v.identity)?;
    send_control_on(lease.transport_mut(), v, p, kind, slots, session)?;
    lease.keep();
    Ok(())
}

fn send_control_on(tx: &mut FrostdTransport, v: &Vault<impl Sized>, p: &Payment, kind: &str, slots: &[u16],
    session: Uuid,
) -> Result<(), String> {
    let ch = tx.join(session).map_err(|e| e.to_string())?;
    for slot in slots.iter().copied().filter(|s| *s != v.slot) {
        let peer = v.peers.get(&slot).ok_or("unknown control recipient")?;
        let context = control_context(&p.vault, session, v.slot, slot)?;
        let mut body =
            json!({"kind":kind,"hash":intent_hash(p),"intent":public_intent(p),"txid":p.txid});
        if kind == "failed" {
            if let Some(reason) = p.failure_reason { body["failure_reason"] = json!(reason); }
        }
        if kind == "signed" {
            body["pczt"] = json!(p.signed_pczt.as_deref().ok_or("missing signed PCZT")?);
            body["raw_tx"] = json!(p.raw_tx.as_deref().ok_or("missing raw transaction")?);
        }
        let body = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
        let sealed = SealedPeer::seal(&v.identity, peer, &context, MessageKind::PeerReply, &body)?;
        tx.send(&ch, &[Peer(peer.encryption)], &Outbound::Peer(sealed))
            .map_err(|e| e.to_string())?;
        eprintln!("payment {}: frostd sent {kind} to member {slot} (control session {session})", p.attempt);
    }
    Ok(())
}

/// Groups the proposer's final notices by what they settle; `broadcast` and `confirmed`
/// both report the sent transaction.
fn final_notice(kind: &str) -> Option<&'static str> {
    match kind {
        "cancelled" => Some("cancelled"),
        "failed" => Some("failed"),
        "broadcast" | "confirmed" => Some("sent"),
        _ => None,
    }
}

/// The final notice class the proposer has sent for good, if it will send nothing else on
/// the control session. A failed payment that can still be discarded may yet send
/// `cancelled`, so it stays open.
fn proposer_final(data: &Path, p: &Payment) -> Option<&'static str> {
    match p.phase.as_str() {
        "cancelled" => Some("cancelled"),
        "failed" if discardable(data, p).is_err() => Some("failed"),
        "broadcast" | "confirmed" | "replaced" | "expired" if p.tx_verified && p.copies_sent => Some("sent"),
        _ => None,
    }
}

/// Own control sessions every other member has acknowledged reading to the end.
fn read_control_sessions(data: &Path, v: &Vault, payments: &[Payment]) -> Vec<(String, Uuid)> {
    payments.iter()
        .filter(|p| p.proposer == v.slot && !p.control_closed)
        .filter_map(|p| {
            let session = p.control_session_id?;
            let seen = p.control_seen.get(proposer_final(data, p)?)?;
            v.peers.keys().all(|id| *id == v.slot || seen.contains(id)).then(|| (p.attempt.clone(), session))
        })
        .collect()
}

fn close_read_sessions(st: &AppState, data: &Path, pass: &str, v: &Vault, vault: &str, due: Vec<(String, Uuid)>,
) -> Result<(), String> {
    if due.is_empty() { return Ok(()); }
    let mut lease = RelayLease::take(st, &v.identity)?;
    for (attempt, session) in due {
        if st.is_stopping() { return Err("profile is locked".into()); }
        // One session that keeps failing to close must not block the others in this round.
        if let Err(e) = close_if_present(lease.transport_mut(), session) {
            eprintln!("payment {attempt}: frostd close of control session {session} failed: {e}");
            continue;
        }
        let _guard = st.payment.lock().map_err(|e| e.to_string())?;
        let mut p = read_payment(data, pass, vault, &attempt)?;
        if p.control_session_id == Some(session) && !p.control_closed {
            p.control_closed = true;
            save_payment(data, pass, &p)?;
        }
        eprintln!("payment {attempt}: frostd closed control session {session} after every member read it");
    }
    lease.keep();
    Ok(())
}

/// Tells the proposer this member has applied its final `notice`, so the proposer can close
/// the control session once everyone has. Sealed like any other control notice.
fn send_seen(st: &AppState, v: &Vault, p: &Payment, notice: &str) -> Result<(), String> {
    let session = p.control_session_id.ok_or("missing payment control session")?;
    let owner = v.peers.get(&p.proposer).ok_or("unknown control recipient")?;
    let body = json!({"kind":"seen","notice":notice,"hash":intent_hash(p),"intent":public_intent(p)});
    let body = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
    let context = control_context(&p.vault, session, v.slot, p.proposer)?;
    let sealed = SealedPeer::seal(&v.identity, owner, &context, MessageKind::PeerReply, &body)?;
    let mut lease = RelayLease::take(st, &v.identity)?;
    let tx = lease.transport_mut();
    let ch = tx.join(session).map_err(|e| e.to_string())?;
    tx.send(&ch, &[Peer(owner.encryption)], &Outbound::Peer(sealed)).map_err(|e| e.to_string())?;
    lease.keep();
    eprintln!("payment {}: frostd sent seen {notice} to member {} (control session {session})", p.attempt, p.proposer);
    Ok(())
}

/// Matches a member's acknowledgement to the proposer's payment. Discarding clears the
/// proposer's signing session id after its `cancelled` notice went out, possibly before the
/// phase is saved as `cancelled` (e.g. the discard's wallet scan failed). Acks are kept per
/// notice kind, so matching without the cleared id cannot count toward another outcome.
fn seen_matches(p: &Payment, incoming: &Payment) -> bool {
    if p.session_id.is_none() {
        return intent_hash(&Payment { session_id: incoming.session_id, ..p.clone() }) == intent_hash(incoming);
    }
    intent_hash(p) == intent_hash(incoming)
}

fn sync_control(st: &AppState, data: &Path, pass: &str, vault: &str, v: &Vault) -> Result<(), String> {
    sync_control_inner(st, data, pass, vault, v, None).inspect_err(|_| {
        eprintln!("vault {vault}: frostd control receive error");
    })
}

fn sync_control_inner(st: &AppState, data: &Path, pass: &str, vault: &str, v: &Vault,
    target: Option<(&FrostdTransport, &Payment)>,
) -> Result<(), String> {
    let lock = control_receiver(st, vault)?;
    let Ok(_receiving) = lock.try_lock() else { return Ok(()) };
    let (batches, fetch_error) = fetch_control(st, vault, v, target, &BTreeSet::new());
    apply_received(st, data, pass, vault, v, batches)?;
    fetch_error.map_or(Ok(()), Err)
}

/// Sessions this member no longer needs to read. The proposer keeps reading its own until it
/// closes them, to collect the members' acknowledgements.
fn final_control_sessions(payments: &[Payment], slot: u16) -> BTreeSet<Uuid> {
    let live: BTreeSet<Uuid> = payments.iter()
        .filter(|p| {
            !(matches!(p.phase.as_str(), "confirmed" | "replaced") && p.tx_verified)
                || p.proposer == slot && !p.control_closed
        })
        .filter_map(|p| p.control_session_id)
        .collect();
    payments.iter()
        .filter_map(|p| p.control_session_id)
        .filter(|session| !live.contains(session))
        .collect()
}

fn control_owner(v: &Vault, participants: &[[u8; 32]], owner: [u8; 32]) -> Option<u16> {
    let proposer = v.peers.values().find(|p| p.encryption == owner)?;
    (participants.len() == v.peers.len()
        && participants.contains(&v.identity.public().encryption)
        && participants.contains(&owner)
        && participants.iter().all(|k| v.peers.values().any(|p| &p.encryption == k)))
        .then_some(proposer.id)
}

fn control_receiver(st: &AppState, vault: &str) -> Result<Arc<std::sync::Mutex<()>>, String> {
    Ok(st.control_receivers.lock().map_err(|e| e.to_string())?.entry(vault.to_owned()).or_default().clone())
}

struct ControlBatch {
    session: Uuid,
    proposer: u16,
    messages: Vec<Pending>,
}

pub(super) struct Pending {
    message: crate::transport::Incoming,
    tried: BTreeSet<String>,
    at: std::time::Instant,
}

impl Pending {
    fn new(message: crate::transport::Incoming) -> Self {
        Self { message, tried: BTreeSet::new(), at: std::time::Instant::now() }
    }
}

pub(super) struct Stashed {
    session: Uuid,
    pending: Pending,
}

const STASH_TTL: Duration = Duration::from_secs(600);
const STASH_MAX: usize = 1024;

fn stash(st: &AppState, vault: &str, session: Uuid, unopened: Vec<Pending>) {
    let Ok(mut stash) = st.control_stash.lock() else { return };
    for mut pending in unopened {
        pending.tried.insert(vault.to_owned());
        if stash.len() >= STASH_MAX { stash.remove(0); }
        stash.push(Stashed { session, pending });
    }
}

fn take_stashed(st: &AppState, vault: &str) -> Vec<ControlBatch> {
    let Ok(mut stash) = st.control_stash.lock() else { return Vec::new() };
    stash.retain(|s| s.pending.at.elapsed() < STASH_TTL);
    let owners: Vec<Option<u16>> = {
        let Ok(known) = st.control_sessions.lock() else { return Vec::new() };
        stash.iter().map(|s| known.get(&(vault.to_owned(), s.session)).copied().flatten()).collect()
    };
    let mut batches: Vec<ControlBatch> = Vec::new();
    let mut keep = Vec::new();
    for (s, owner) in stash.drain(..).zip(owners) {
        match owner {
            Some(proposer) if !s.pending.tried.contains(vault) => {
                match batches.iter_mut().find(|b| b.session == s.session) {
                    Some(batch) => batch.messages.push(s.pending),
                    None => batches.push(ControlBatch { session: s.session, proposer, messages: vec![s.pending] }),
                }
            }
            _ => keep.push(s),
        }
    }
    *stash = keep;
    batches
}

fn apply_received(st: &AppState, data: &Path, pass: &str, vault: &str, v: &Vault, batches: Vec<ControlBatch>) -> Result<(), String> {
    let mut all = take_stashed(st, vault);
    all.extend(batches);
    let mut unopened = Vec::new();
    let result = apply_control(st, data, pass, vault, v, all, &mut unopened);
    for (session, pending) in unopened { stash(st, vault, session, vec![pending]); }
    result
}

fn fetch_control(st: &AppState, vault: &str, v: &Vault, target: Option<(&FrostdTransport, &Payment)>,
    skip: &BTreeSet<Uuid>,
) -> (Vec<ControlBatch>, Option<String>) {
    let mut batches = Vec::new();
    let mut lease = None;
    let (tx, sessions) = if let Some((tx, p)) = target {
        let Some(session) = p.control_session_id else { return (batches, Some("missing payment control session".into())) };
        (tx, vec![session])
    } else {
        let tx = match RelayLease::take(st, &v.identity) {
            Ok(relay) => lease.insert(relay).transport(),
            Err(e) => return (batches, Some(e)),
        };
        match tx.list_sessions() {
            Ok(sessions) => {
                if let Ok(mut known) = st.control_sessions.lock() {
                    known.retain(|(id, session), _| id != vault || sessions.contains(session));
                }
                (tx, sessions)
            }
            Err(e) => return (batches, Some(e.to_string())),
        }
    };
    for session in sessions {
        if st.is_stopping() { return (batches, Some("profile is locked".into())); }
        let (proposer, timeout) = if let Some((_, p)) = target {
            (p.proposer, Duration::from_secs(2))
        } else {
            if skip.contains(&session) { continue; }
            let key = (vault.to_owned(), session);
            let known = st.control_sessions.lock().ok().and_then(|known| known.get(&key).copied());
            let owner = match known {
                Some(owner) => owner,
                None => {
                    let Ok((participants, owner)) = tx.session_details(session) else { continue };
                    let owner = owner.and_then(|owner| control_owner(v, &participants, owner));
                    if let Ok(mut known) = st.control_sessions.lock() { known.insert(key, owner); }
                    owner
                }
            };
            let Some(proposer) = owner else { continue };
            (proposer, Duration::from_secs(30))
        };
        match tx.recv_control_bounded(session, timeout) {
            Ok(messages) => batches.push(ControlBatch { session, proposer, messages: messages.into_iter().map(Pending::new).collect() }),
            Err(e) => return (batches, Some(e.to_string())),
        }
    }
    if let Some(lease) = lease { lease.keep(); }
    (batches, None)
}

fn apply_control(st: &AppState, data: &Path, pass: &str, vault: &str, v: &Vault, batches: Vec<ControlBatch>,
    unopened: &mut Vec<(Uuid, Pending)>,
) -> Result<(), String> {
    // Acknowledged only after every notice in this pass is durably applied.
    let mut acks = BTreeMap::new();
    // A proposer re-sends its notice while it waits, so a member back from a lock can drain
    // hundreds of copies at once; log each (attempt, kind, member) once per pass.
    let mut logged = std::collections::HashSet::new();
    for ControlBatch { session, proposer, messages } in batches {
        if st.is_stopping() { return Err("profile is locked".into()); }
        for pending in messages {
            let msg = &pending.message;
            let Some(peer) = v
                .peers
                .values()
                .find(|p| p.encryption == msg.from.0 && p.id != v.slot)
            else {
                continue;
            };
            let context = control_context(vault, session, v.slot, peer.id)?;
            let Ok(opened) = v.identity.open_session(peer, &context, &msg.message) else {
                unopened.push((session, pending));
                continue;
            };
            if opened.kind() != MessageKind::PeerReply {
                continue;
            }
            let Ok(body) = serde_json::from_slice::<Value>(opened.body()) else {
                continue;
            };
            let Ok(mut incoming) = serde_json::from_value::<Payment>(body["intent"].clone()) else {
                continue;
            };
            if incoming.vault != vault
                || incoming.proposer != proposer
                || incoming.control_session_id != Some(session)
                || incoming.session_id.is_none()
                || incoming.session_id == Some(session)
                || body["hash"].as_str() != Some(intent_hash(&incoming).as_str())
                || check_intent(&incoming, v).is_err()
                || !incoming.signers.is_empty() && check_signers(&incoming, v).is_err()
            {
                continue;
            }
            if let Some(kind @ ("intent" | "approval" | "start" | "failed" | "cancelled" | "signed" | "broadcast" | "confirmed" | "seen")) = body["kind"].as_str() {
                if logged.insert((incoming.attempt.clone(), kind.to_owned(), peer.id)) {
                    eprintln!("payment {}: frostd received {kind} from member {}", incoming.attempt, peer.id);
                }
            }
            if let Some(notice) = body["kind"].as_str().filter(|kind| final_notice(kind).is_some()) {
                if peer.id == proposer && v.slot != proposer {
                    acks.entry((incoming.attempt.clone(), final_notice(notice)))
                        .or_insert_with(|| (incoming.clone(), notice.to_owned()));
                }
            }
            match read_payment(data, pass, vault, &incoming.attempt) {
                Ok(mut p) => {
                    if body["kind"] == "seen" {
                        let notice = body["notice"].as_str().and_then(final_notice);
                        if let Some(notice) = notice.filter(|_| v.slot == p.proposer && seen_matches(&p, &incoming)) {
                            if p.control_seen.entry(notice.to_owned()).or_default().insert(peer.id) {
                                save_payment(data, pass, &p)?;
                            }
                        }
                        continue;
                    }
                    if intent_hash(&p) != intent_hash(&incoming) {
                        continue;
                    }
                    if peer.id == p.proposer
                        && body["kind"] == "signed"
                        && (!p.tx_verified || p.raw_tx.is_none())
                        && !matches!(p.phase.as_str(), "draft" | "discarding" | "dismissed")
                    {
                        let pinned = pinned_sighash(data, pass, &p)?;
                        match accept_signed_copy(&mut p, v, &body, incoming.signing_expiry, pinned) {
                            Ok(()) => save_payment(data, pass, &p)?,
                            Err(_) => eprintln!("payment {}: error checking signed copy", p.attempt),
                        }
                        continue;
                    }
                    if settled(&p) {
                        continue;
                    }
                    if peer.id == p.proposer && body["kind"] == "cancelled"
                        && p.phase == "failed" && !p.approval_started
                    {
                        p.phase = "cancelled".into();
                        save_payment(data, pass, &p)?;
                        continue;
                    }
                    if p.error.is_some() {
                        continue;
                    }
                    if body["kind"] == "failed"
                        && (peer.id == p.proposer || p.signers.contains(&peer.id))
                        && matches!(p.phase.as_str(), "signing" | "approved" | "not_selected")
                    {
                        record_peer_failure(&mut p, peer.id, v.native, &body);
                        save_payment(data, pass, &p)?;
                        eprintln!("payment {}: member {} persisted failure from member {} (control session {session})", p.attempt, v.slot, peer.id);
                        if v.slot == p.proposer {
                            let _ = send_control(st, v, &p, "failed", &members(v));
                        }
                        continue;
                    }
                    if peer.id == p.proposer
                        && body["kind"] == "cancelled"
                        && matches!(p.phase.as_str(), "signing" | "not_selected")
                        && !p.approval_started
                    {
                        p.phase = "cancelled".into();
                        save_payment(data, pass, &p)?;
                        continue;
                    }
                    if peer.id == p.proposer
                        && matches!(body["kind"].as_str(), Some("broadcast" | "confirmed"))
                    {
                        let Some(txid) = body["txid"].as_str().filter(|s| hex32(s).is_ok()) else {
                            continue;
                        };
                        p.broadcast_hint = Some(txid.to_owned());
                        if p.tx_verified && p.phase == "signed" && p.txid.as_deref() == Some(txid) {
                            p.phase = "broadcast".into();
                        }
                        save_payment(data, pass, &p)?;
                        continue;
                    }
                    if p.phase != "signing" {
                        continue;
                    }
                    match body["kind"].as_str() {
                        Some("approval") if v.slot == p.proposer => {
                            record_approval(&mut p, peer.id);
                        }
                        Some("start")
                            if peer.id == p.proposer
                                && !incoming.signers.is_empty()
                                && incoming.signing_expiry.is_some()
                                && (p.signers.is_empty() || p.signers == incoming.signers)
                                && (p.signing_expiry.is_none() || p.signing_expiry == incoming.signing_expiry) =>
                        {
                            p.signers = incoming.signers;
                            p.signing_expiry = incoming.signing_expiry;
                            for id in p.signers.clone() {
                                record_approval(&mut p, id);
                            }
                            if !p.signers.contains(&v.slot) {
                                p.phase = "not_selected".into();
                            } else if p.approval_requested {
                                p.start_requested = true;
                            }
                        }
                        _ => continue,
                    }
                    save_payment(data, pass, &p)?;
                }
                Err(_)
                    if matches!(body["kind"].as_str(), Some("intent" | "signed"))
                        && peer.id == proposer
                        && !payment_dir(data, vault)?
                            .path()
                            .join(format!("{}.json", incoming.attempt))
                            .try_exists()
                            .map_err(|e| e.to_string())? =>
                {
                    let expiry = incoming.signing_expiry;
                    incoming.phase = "signing".into();
                    incoming.created_at = Some(unix_now());
                    incoming.signers.clear();
                    incoming.signing_expiry = None;
                    incoming.coordinator_secret = None;
                    incoming.review_token = None;
                    incoming.approval_requested = false;
                    incoming.approval_started = false;
                    incoming.broadcast_requested = false;
                    incoming.approvals.clear();
                    incoming.start_requested = false;
                    incoming.txid = None;
                    incoming.tx_verified = false;
                    incoming.broadcast_hint = None;
                    incoming.signed_pczt = None;
                    incoming.raw_tx = None;
                    incoming.copies_sent = false;
                    incoming.replaced_by = None;
                    incoming.mined_height = None;
                    incoming.error = None;
                    incoming.failure_reason = None;
                    incoming.control_seen.clear();
                    incoming.control_closed = false;
                    if check_replacement(data, pass, v, &incoming).is_err() {
                        eprintln!("payment {}: error checking replacement request", incoming.attempt);
                        continue;
                    }
                    if body["kind"] == "signed" {
                        let pinned = pinned_sighash(data, pass, &incoming)?;
                        if accept_signed_copy(&mut incoming, v, &body, expiry, pinned).is_err() {
                            eprintln!("payment {}: error checking signed copy", incoming.attempt);
                            continue;
                        }
                    } else if approved_before(data, pass, v, &incoming) {
                        record_consent(data, pass, &incoming)?;
                        incoming.approval_requested = true;
                        record_approval(&mut incoming, v.slot);
                    }
                    save_payment(data, pass, &incoming)?;
                }
                _ => {}
            }
        }
    }
    for (p, notice) in acks.into_values() {
        if st.is_stopping() { break; }
        if send_seen(st, v, &p, &notice).is_err() {
            eprintln!("payment {}: frostd send seen error", p.attempt);
        }
    }
    Ok(())
}

fn discover(
    st: &AppState,
    data: &Path,
    pass: &str,
    vault: &str,
    attempt: &str,
    v: &Vault,
) -> Result<Payment, String> {
    if let Ok(p) = read_payment(data, pass, vault, attempt) {
        return Ok(p);
    }
    sync_control(st, data, pass, vault, v)?;
    read_payment(data, pass, vault, attempt).map_err(|_| UNAVAILABLE.into())
}
async fn unlocked(st: &Shared) -> Result<(PathBuf, Zeroizing<String>), Reply> {
    let guard = st.session.read().await;
    let s = guard
        .as_ref()
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "profile is locked"))?;
    Ok((s.data.clone(), s.passphrase.clone()))
}
async fn with_body(
    st: Shared,
    body: Value,
    f: impl FnOnce(Shared, PathBuf, Zeroizing<String>, Value) -> Result<Value, String> + Send + 'static,
) -> Reply {
    let (data, pass) = match unlocked(&st).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    blocking(move || {
        let locked_st = st.clone();
        let _guard = locked_st.payment.lock().map_err(|e| e.to_string())?;
        f(st, data, pass, body)
    })
    .await
}

async fn with_body_unlocked(
    st: Shared,
    body: Value,
    f: impl FnOnce(Shared, PathBuf, Zeroizing<String>, Value) -> Result<Value, String> + Send + 'static,
) -> Reply {
    let (data, pass) = match unlocked(&st).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    blocking(move || f(st, data, pass, body)).await
}
fn url(st: &Shared) -> Result<&str, String> {
    st.config
        .lightwalletd
        .as_deref()
        .ok_or("lightwalletd URL is required".into())
}

fn heights(w: &VaultWallet, v: &Vault) -> Result<(u32, u32), String> {
    let tip = w.scanned_height()?.ok_or("wallet has no scanned blocks")?;
    let anchor = tip.checked_sub(2).ok_or("wallet has too few scanned blocks")?;
    Ok((anchor, draft_expiry(tip, v.network)?))
}

fn draft_expiry(tip: u32, network: VaultNetwork) -> Result<u32, String> {
    tip.checked_add(match network {
        VaultNetwork::Regtest => 8_064,
        VaultNetwork::Testnet => 24_192,
    })
    .ok_or("expiry overflow")?
    .div_ceil(1_152)
    .checked_mul(1_152)
    .ok_or_else(|| "expiry overflow".into())
}

fn reconcile(data: &Path, pass: &str, vault: &str, slot: u16, w: &mut VaultWallet) -> Result<(), String> {
    let tip = w.scanned_height()?.ok_or("wallet has no scanned blocks")?;
    let mut live = BTreeMap::new();
    for attempt in local_attempts(data, vault)? {
        let Ok(before) = read_payment(data, pass, vault, &attempt) else { continue };
        if matches!(before.phase.as_str(), "cancelled" | "dismissed") { continue; }
        let notes = input_nullifiers(&before)?;
        if notes.is_empty() { return Err("payment has no input note".into()); }
        let mut p = before.clone();
        let mut spend_id = None;
        for note in &notes {
            if let Some(txid) = w.mined_spend(note)? { spend_id = Some(txid); break; }
        }
        let mined = spend_id.map(|txid| txid.to_string());
        if !p.tx_verified && (p.raw_tx.is_some() || mined.is_some()) {
            if let Some(hash) = pinned_sighash(data, pass, &p)? {
                let expected = zcash_primitives::transaction::TxId::from_bytes(hash).to_string();
                let checked_raw = p.raw_tx.as_ref().and_then(|raw| hex::decode(raw).ok())
                    .is_some_and(|raw| check_final_transaction(&p, &raw, &expected, hash).is_ok());
                if checked_raw || mined.as_ref() == Some(&expected) {
                    p.txid = Some(expected);
                    p.tx_verified = true;
                    if !checked_raw {
                        p.raw_tx = None;
                    }
                }
            }
        }
        p.replaced_by = None;
        p.mined_height = spend_id.map(|txid| w.mined_height(txid)).transpose()?.flatten().map(u32::from);
        if let Some(spend) = mined {
            if p.tx_verified && p.txid.as_ref() == Some(&spend) {
                p.phase = "confirmed".into();
            } else {
                p.phase = if p.tx_verified { "replaced" } else { "spent_unverified" }.into();
                p.replaced_by = Some(spend);
            }
        } else if tip > tx_expiry(&p) {
            p.phase = "expired".into();
        } else if settled(&p) || matches!(reported_phase(&p), "awaiting_verification") {
            p.phase = if p.tx_verified { "broadcast" } else if p.signed_pczt.is_some() { "ready" }
                else if p.txid.is_some() || p.raw_tx.is_some() { "awaiting_verification" } else { "failed" }.into();
        }
        if p != before {
            save_payment(data, pass, &p)?;
        }
        let expiry = tx_expiry(&p);
        if !settled(&p)
            && (p.proposer == slot || p.approval_requested || p.broadcast_requested)
            && (p.target_height <= tip || p.approval_started || p.broadcast_requested)
            && expiry > tip
        {
            for note in notes {
                if live.get(&note).is_none_or(|&(_, held_expiry)| expiry > held_expiry) {
                    live.insert(note, (zcash_client_backend::wallet::LockOwner::new(hex32(&p.attempt)?), expiry));
                }
            }
        }
    }
    w.set_reservations(&live)
}

pub(super) async fn balance(State(st): State<Shared>, Json(body): Json<Value>) -> Reply {
    with_body_unlocked(st, body, |st, data, pass, body| {
        use super::custody::VaultOpen;
        let vault = required(&body, "vault")?;
        let mode = if body["retry_touch_id"].as_bool() == Some(true) { VaultOpen::Retry } else { VaultOpen::Read };
        let v = load_vault_for_view(&st, &data, &pass, vault, mode)?;
        watch_enrollment(&st, &data, &pass, vault)?;
        let (w, _, _) = wallet(&st, &data, &pass, vault, &v)?;
        let s = w.spendability()?;
        let largest = s.spendable_notes.first().copied();
        let top = &s.spendable_notes[..s.spendable_notes.len().min(MAX_INPUTS)];
        let fee = (!top.is_empty()).then(|| payment_fee(&v, &w, top)).transpose()?;
        let max_payment = fee.map_or(0, |fee| notes_value(top).saturating_sub(fee));
        Ok(json!({
            "balance_zat": s.total_zat, "spendable_zat": s.spendable_zat,
            "pending_zat": s.pending_zat, "reserved_zat": s.reserved_zat,
            "largest_note_zat": largest.map_or(0, |note| note.value().inner()),
            "max_inputs": MAX_INPUTS, "max_payment_zat": max_payment, "max_payment_fee_zat": fee,
            "confirmations_required": s.confirmations_required, "scanned_height": s.scanned_height,
            "chain_trust": PROVIDER_REPORTED,
            "witness_error": enrollment_error(&st, vault),
        }))
    })
    .await
}

pub(super) async fn draft(State(st): State<Shared>, Json(body): Json<Value>) -> Reply {
    with_body_unlocked(st, body, |st, data, pass, body| {
        let result = draft_scanned(&st, &data, &pass, &body);
        if let Err(error) = &result { native_event!(&st, Event::DraftRefused(draft_refusal(error))); }
        result
    }).await
}

fn draft_refusal(error: &str) -> super::diagnostics::DraftRefusal {
    use super::diagnostics::DraftRefusal;
    match super::routes::error_code(error) {
        Some("funds_pending_confirmation") => DraftRefusal::WaitingForConfirmations,
        Some("too_many_notes") => DraftRefusal::NoSingleNote,
        Some("insufficient_funds") => DraftRefusal::InsufficientFunds,
        _ => DraftRefusal::Other,
    }
}

pub(super) const MAX_INPUTS: usize = crate::signing_session::MAX_SPENDS;

fn payment_fee(v: &Vault, w: &VaultWallet, notes: &[orchard::note::Note]) -> Result<u64, String> {
    let (anchor, expiry) = heights(w, v)?;
    let own = v.fvk.address_at(0u64, orchard::keys::Scope::External);
    let inputs = CandidateInputs { vault_fvk: &v.fvk, notes: notes.to_vec(), recipient: own, amount: Zatoshis::ZERO,
        memo: MemoBytes::empty(), change: Zatoshis::ZERO, target_height: anchor, expiry_height: expiry };
    Ok(quote_fee(&v.network, &inputs)?.into())
}

fn notes_value(notes: &[orchard::note::Note]) -> u64 {
    notes.iter().map(|note| note.value().inner()).fold(0u64, u64::saturating_add)
}

fn select_notes(
    spendable: &[orchard::note::Note],
    amount_zat: u64,
    fee_of: impl Fn(&[orchard::note::Note]) -> Result<u64, String>,
) -> Result<Option<(Vec<orchard::note::Note>, u64)>, String> {
    let Some(first) = spendable.first() else { return Ok(None) };
    let single_fee = fee_of(&[*first])?;
    if let Some(note) = spendable.iter().rev().find(|n| n.value().inner() >= amount_zat.saturating_add(single_fee)) {
        return Ok(Some((vec![*note], single_fee)));
    }
    for count in 2..=spendable.len().min(MAX_INPUTS) {
        let notes = &spendable[..count];
        let fee = fee_of(notes)?;
        if notes_value(notes) >= amount_zat.saturating_add(fee) {
            return Ok(Some((notes.to_vec(), fee)));
        }
    }
    Ok(None)
}

pub(super) const TOO_MANY_NOTES: &str = "payment needs more Ironwood notes than one payment can spend";

fn draft_scanned(st: &Shared, data: &Path, pass: &str, body: &Value) -> Result<Value, String> {
    let vault = required(body, "vault")?;
    let v = load_vault(st, data, pass, vault)?;
    require_enrolled(st, data, pass, vault, &v)?;
    let (w, _, _) = wallet(st, data, pass, vault, &v)?;
    let _guard = st.payment.lock().map_err(|e| e.to_string())?;
    draft_locked(st, data, pass, body, v, w)
}

fn draft_locked(st: &Shared, data: &Path, pass: &str, body: &Value, v: Vault, mut w: VaultWallet) -> Result<Value, String> {
    let vault = required(body, "vault")?;
    let recipient = required(body, "recipient")?;
    let address = vault::orchard_receiver_from_ua(recipient, v.network.network_type())?;
    let amount_zat: u64 = required(body, "amount_zat")?.parse().map_err(|_| "invalid amount_zat")?;
    if amount_zat == 0 { return Err("amount must exceed zero".into()); }
    let amount = Zatoshis::from_u64(amount_zat).map_err(|e| format!("amount: {e:?}"))?;
    let memo = body["memo"].as_str().unwrap_or("");
    let memo_bytes = MemoBytes::from_bytes(memo.as_bytes()).map_err(|e| format!("memo: {e:?}"))?;
    let _ = sync_control(st, data, pass, vault, &v);
    reconcile(data, pass, vault, v.slot, &mut w)?;
    let (anchor, expiry) = heights(&w, &v)?;
    let spendable = w.spendability()?.spendable_notes;
    let fee_of = |notes: &[orchard::note::Note]| -> Result<u64, String> {
        let inputs = CandidateInputs { vault_fvk: &v.fvk, notes: notes.to_vec(), recipient: address, amount, memo: memo_bytes.clone(), change: Zatoshis::ZERO, target_height: anchor, expiry_height: expiry };
        Ok(quote_fee(&v.network, &inputs)?.into())
    };
    let Some((notes, fee_zat)) = select_notes(&spendable, amount_zat, fee_of)? else {
        w.propose_with_confirmation_wait(address, Some(amount), memo_bytes, st.config.native)?;
        return Err(TOO_MANY_NOTES.into());
    };
    let change_zat = notes_value(&notes).checked_sub(amount_zat).and_then(|n| n.checked_sub(fee_zat)).ok_or("notes cannot cover amount and fee")?;
    let mut random = [0u8; 32]; OsRng.fill_bytes(&mut random);
    let attempt = hex::encode(random);
    let note_selection = notes.iter().map(|note| hex::encode(note.nullifier(&v.fvk).to_bytes())).collect();
    let p = Payment { attempt: attempt.clone(), vault: vault.to_owned(), proposer: v.slot, recipient: recipient.to_owned(), amount_zat, memo: memo.to_owned(), fee_zat, change_zat, note_selection, target_height: anchor, expiry_height: expiry, phase: "draft".into(), created_at: Some(unix_now()), ..Default::default() };
    check_intent(&p, &v)?;
    let nullifiers = input_nullifiers(&p)?;
    w.reserve_inputs(zcash_client_backend::wallet::LockOwner::new(random), &nullifiers, expiry)?;
    if let Err(e) = save_payment(data, pass, &p) { let _ = w.release_inputs(zcash_client_backend::wallet::LockOwner::new(random), &nullifiers); return Err(e); }
    Ok(json!({"attempt":attempt,"fee_zat":fee_zat.to_string(),"change_zat":change_zat.to_string()}))
}

pub(super) async fn publish(State(st): State<Shared>, Json(body): Json<Value>) -> Reply {
    let (data, pass) = match unlocked(&st).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    blocking(move || {
        let (vault, attempt) = pair(&body)?;
        let v = load_vault(&st, &data, &pass, &vault)?;
        require_enrolled(&st, &data, &pass, &vault, &v)?;
        let guard = st.payment.lock().map_err(|e| e.to_string())?;
        let mut p = read_payment(&data, &pass, &vault, &attempt)?;
        if p.proposer != v.slot || p.phase != "draft" {
            return Err("only the proposer can publish a draft".into());
        }
        check_intent(&p, &v)?;
        let coord = Identity::new(0);
        let mut tx = payment_relay(&st, &coord, false)?;
        let peers = v
            .peers
            .values()
            .map(|peer| Peer(peer.encryption))
            .collect::<Vec<_>>();
        let ch = tx.open(&peers, 4).map_err(|e| e.to_string())?;
        p.session_id = Some(ch.session_id());
        p.coordinator = Some(WireIdentity::from_public(coord.public()));
        p.coordinator_secret = Some(hex::encode(&*Zeroizing::new(coord.to_secret_bytes())));
        p.phase = "signing".into();
        let mut control = payment_relay(&st, &v.identity, false)?;
        let control_ch = control.open(&peers, 4).map_err(|e| e.to_string())?;
        p.control_session_id = Some(control_ch.session_id());
        let approved = approved_before(&data, &pass, &v, &p);
        if approved {
            record_consent(&data, &pass, &p)?;
            p.approval_requested = true;
            record_approval(&mut p, v.slot);
        }
        save_payment(&data, &pass, &p)?;
        send_control(&st, &v, &p, "intent", &members(&v))?;
        drop(guard);
        if approved {
            ensure_worker(&st, &data, &pass, &vault, &attempt, v.slot)?;
        }
        Ok(json!({"phase":p.phase,"session_id":p.session_id,"control_session_id":p.control_session_id,"approved":approved}))
    })
    .await
}

pub(super) async fn review(State(st): State<Shared>, Json(body): Json<Value>) -> Reply {
    with_body(st, body, |st, data, pass, body| {
        let (vault, attempt) = pair(&body)?;
        review_payment(&st, &data, &pass, &vault, &attempt)
    }).await
}

/// Called with `st.payment` held.
fn review_payment(st: &Shared, data: &Path, pass: &str, vault: &str, attempt: &str) -> Result<Value, String> {
    let v = load_vault(st, data, pass, vault)?;
    let mut p = discover(st, data, pass, vault, attempt, &v)?;
    if p.phase != "signing" || p.session_id.is_none() || p.control_session_id.is_none() || p.error.is_some() { return Err("payment is not signing".into()); }
    check_intent(&p, &v)?;
    if p.approval_requested { return Err("payment approval already requested".into()); }
    if !p.signers.is_empty() && !p.signers.contains(&v.slot) { return Err(ENOUGH_APPROVED.into()); }
    if p.review_token.is_none() {
        let mut token = [0u8; 32]; OsRng.fill_bytes(&mut token);
        p.review_token = Some(hex::encode(token));
        save_payment(data, pass, &p)?;
    }
    let replaces = p.replaces.as_ref().map(|r| {
        let old = read_payment(data, pass, vault, &r.attempt).ok();
        json!({"attempt":r.attempt,"cancel":r.cancel,"phase":old.as_ref().map(|o| o.phase.clone()),"recipient":old.as_ref().map(|o| o.recipient.clone()),"amount_zat":old.as_ref().map(|o| o.amount_zat.to_string())})
    });
    Ok(json!({"review_token":p.review_token,"intent_hash":intent_hash(&p),"recipient":p.recipient,"amount_zat":p.amount_zat.to_string(),"fee_zat":p.fee_zat.to_string(),"change_zat":p.change_zat.to_string(),"memo":p.memo,"replaces":replaces}))
}

pub(super) async fn approve(State(st): State<Shared>, Json(body): Json<Value>) -> Reply {
    let (data, pass) = match unlocked(&st).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    blocking(move || approve_payment(&st, &data, &pass, &body)).await
}

fn approve_payment(st: &Shared, data: &Path, pass: &str, body: &Value) -> Result<Value, String> {
    let guard = st.payment.lock().map_err(|e| e.to_string())?;
    let (vault, attempt) = pair(body)?;
    let mut p = read_payment(data, pass, &vault, &attempt)?;
    if p.phase != "signing"
        || p.error.is_some()
        || p.control_session_id.is_none()
        || p.approval_requested
        || p.review_token.is_none()
        || p.review_token.as_deref() != body["review_token"].as_str()
        || body["intent_hash"].as_str() != Some(intent_hash(&p).as_str())
    {
        return Err(REPEATED_APPROVAL.into());
    }
    let (v, opened) = load_vault_for_approval(st, data, pass, &p)?;
    check_intent(&p, &v)?;
    if !p.signers.is_empty() && !p.signers.contains(&v.slot) {
        return Err(ENOUGH_APPROVED.into());
    }
    record_consent(data, pass, &p)?;
    p.approval_requested = true;
    record_approval(&mut p, v.slot);
    p.review_token = None;
    save_payment(data, pass, &p)?;
    ensure_worker_with_signer(st, data, pass, &vault, &attempt, v.slot, opened, guard)?;
    Ok(json!({"phase":"signing"}))
}

fn load_vault_for_approval(
    st: &Shared, data: &Path, pass: &str, p: &Payment,
) -> Result<(Vault, Option<super::custody::HostedSigner>), String> {
    let vault = &p.vault;
    if !st.config.native || st.config.secure_element != "apple" {
        return load_vault(st, data, pass, vault).map(|v| (v, None));
    }
    let mut opened = None;
    let mut authenticating = false;
    let v = load_vault_with(st, data, pass, vault, |slot, network, sealed, _| {
        if !p.signers.is_empty() && !p.signers.contains(&slot) {
            return Err(ENOUGH_APPROVED.into());
        }
        super::custody::viewing_key(st, data, pass, vault, slot, sealed, super::custody::VaultOpen::Payment, || {
            super::nonce_witness::RelayWitness::for_member(st, &p.attempt)?;
            authenticating = true;
            let signer = open_payment_signer(st, data, pass, p, network, slot, Box::new(|_| false))?;
            let (key, _) = super::custody::SignerViewingKey::from_signer(&signer)?;
            opened = Some(signer);
            Ok(key)
        })
    }).inspect_err(|error| {
        if authenticating {
            record_failure(st, data, pass, vault, &p.attempt, error.clone(), None);
        }
    })?;
    Ok((v, opened))
}

fn ensure_worker(
    st: &Shared,
    data: &Path,
    pass: &str,
    vault: &str,
    attempt: &str,
    slot: u16,
) -> Result<(), String> {
    let guard = st.payment.lock().map_err(|e| e.to_string())?;
    ensure_worker_with_signer(st, data, pass, vault, attempt, slot, None, guard)
}

fn ensure_worker_with_signer(
    st: &Shared,
    data: &Path,
    pass: &str,
    vault: &str,
    attempt: &str,
    slot: u16,
    opened: Option<super::custody::HostedSigner>,
    guard: std::sync::MutexGuard<'_, ()>,
) -> Result<(), String> {
    if st.is_stopping() { return Ok(()); }
    let mut p = read_payment(data, pass, vault, attempt)?;
    if p.phase == "signing" && p.error.is_some() {
        p.phase = "failed".into();
        save_payment(data, pass, &p)?;
    }
    let finish =
        p.proposer == slot && matches!(p.phase.as_str(), "ready" | "signed") && p.error.is_none();
    if !finish && (p.phase != "signing" || !p.approval_requested) {
        return Ok(());
    }
    let key = format!("{vault}/{attempt}");
    let mut active = st.active_payments.lock().map_err(|e| e.to_string())?;
    if active.contains(&key) {
        return Ok(());
    }
    if !finish && p.approval_started {
        p.phase = "failed".into();
        p.error = Some("Signing was interrupted. Discard it if no share was released; otherwise replace it with a request that spends the same notes.".into());
        save_payment(data, pass, &p)?;
        if let Ok(v) = load_vault(&st, data, pass, vault) {
            let _ = send_control(st, &v, &p, "failed", &members(&v));
        }
        return Ok(());
    }
    active.insert(key.clone());
    drop(active);
    drop(guard);
    let st = st.clone();
    let data = data.to_owned();
    let pass = Zeroizing::new(pass.to_owned());
    let (vault, attempt) = (vault.to_owned(), attempt.to_owned());
    tokio::task::spawn_blocking(move || {
        let result = if finish {
            deliver(&st, &data, &pass, &vault, &attempt).map(|_| ())
        } else {
            payment_worker(&st, &data, &pass, &vault, &attempt, opened)
        };
        let _guard = st.payment.lock().unwrap();
        if let Err(error) = result {
            record_failure(&st, &data, &pass, &vault, &attempt, error, None);
        }
        st.active_payments.lock().unwrap().remove(&key);
    });
    Ok(())
}

fn record_failure(st: &Shared, data: &Path, pass: &str, vault: &str, attempt: &str, error: String,
    reason: Option<FailureReason>,
) {
    let (error, reason) = match FailureReason::from_error(&error) {
        Some(witness) if reason.is_none() => (witness.peer_message().to_owned(), Some(witness)),
        _ => (error, reason),
    };
    let Ok(mut p) = read_payment(data, pass, vault, attempt) else { return };
    if matches!(p.phase.as_str(), "signing" | "ready" | "signed")
        && !payment_dir(data, vault).is_ok_and(|dir| dir.exists(&refused_file(attempt))) {
        native_event!(st, Event::PaymentFailed(match reason {
            Some(FailureReason::ApprovalTimeout) => PaymentFailure::ApprovalTimeout,
            Some(FailureReason::Refused) => PaymentFailure::Refused,
            Some(FailureReason::ShareDeadline) => PaymentFailure::ShareDeadline,
            Some(FailureReason::WitnessNotEnrolled) => PaymentFailure::WitnessNotEnrolled,
            Some(FailureReason::WitnessUnreachable) => PaymentFailure::WitnessUnreachable,
            None => PaymentFailure::Other,
        }));
    }
    match p.phase.as_str() {
        "signing" => {
            eprintln!("payment {attempt}: error in signing worker");
            p.phase = "failed".into();
            p.error = Some(error);
            p.failure_reason = reason;
            if save_payment(data, pass, &p).is_err() {
                eprintln!("payment {attempt}: error saving signing failure");
            }
            let sent = load_vault_with(st, data, pass, vault, |_, _, _, _| Ok(()))
                .map(|v| send_control(st, &v, &p, "failed", &members(&v)));
            if sent.is_err() {
                eprintln!("payment {attempt}: error opening vault to report signing failure");
            }
        }
        "ready" | "signed" => {
            eprintln!("payment {attempt}: error finishing payment");
            p.error = Some(error);
            if save_payment(data, pass, &p).is_err() {
                eprintln!("payment {attempt}: error saving finish failure");
            }
        }
        _ => {}
    }
}

fn approval_still_running(st: &Shared, data: &Path, pass: &str, p: &Payment,
    approval: &ApprovalAttempt,
) -> Result<(), String> {
    if approval.ended().is_some() {
        return Err("payment attempt ended".into());
    }
    if st.session.blocking_read().is_none() {
        approval.end(ApprovalEnd::Failed);
        return Err("LokiSigner locked before signing finished".into());
    }
    let local = read_payment(data, pass, &p.vault, &p.attempt)?;
    if local.phase != "signing" || local.error.is_some() {
        approval.end(local.failure_reason.map_or(ApprovalEnd::Failed, FailureReason::peer_end));
        return Err(local.error.unwrap_or_else(|| "payment no longer signing".into()));
    }
    Ok(())
}

fn refresh_approval(st: &Shared, data: &Path, pass: &str, p: &Payment, v: &Vault,
    tx: &FrostdTransport, approval: &ApprovalAttempt,
) -> Result<(), String> {
    let _guard = st.payment.lock().map_err(|e| e.to_string())?;
    approval_still_running(st, data, pass, p, approval)?;
    if sync_control_inner(st, data, pass, &p.vault, v, Some((tx, p))).is_err() {
        eprintln!("payment: fresh approval status unavailable; continuing after member approval");
    }
    approval_still_running(st, data, pass, p, approval)
}

fn round_approval_end(error: &RoundError, waiting: bool) -> ApprovalEnd {
    match error {
        RoundError::ReceiveDeadline { shares: true, .. } if waiting => ApprovalEnd::LocalTimeout,
        RoundError::ReceiveDeadline { shares: true, .. } => ApprovalEnd::ShareDeadline,
        _ => ApprovalEnd::Failed,
    }
}

fn payment_worker(
    st: &Shared,
    data: &Path,
    pass: &str,
    vault: &str,
    attempt: &str,
    opened: Option<super::custody::HostedSigner>,
) -> Result<(), String> {
    if st.is_stopping() { return Ok(()); }
    let v = Arc::new(load_vault(st, data, pass, vault)?);
    let mut last_notice = std::time::Instant::now() - Duration::from_secs(5);
    let mut p = loop {
        if st.is_stopping() || st.session.blocking_read().is_none() {
            return Ok(());
        }
        let guard = st.payment.lock().map_err(|e| e.to_string())?;
        let _ = sync_control(st, data, pass, vault, &v);
        if st.is_stopping() { return Ok(()); }
        let mut p = read_payment(data, pass, vault, attempt)?;
        if p.phase != "signing" || p.error.is_some() {
            return Ok(());
        }
        if p.proposer == v.slot && p.signers.is_empty() {
            if let Some(group) = signing_group(&p, &v) {
                p.signers = group;
                save_payment(data, pass, &p)?;
            }
        }
        if p.proposer == v.slot && !p.signers.is_empty() || p.proposer != v.slot && p.start_requested {
            break p;
        }
        drop(guard);
        if last_notice.elapsed() >= Duration::from_secs(3) {
            if v.slot == p.proposer {
                let _ = send_control(st, &v, &p, "intent", &members(&v));
            } else {
                let _ = send_control(st, &v, &p, "approval", &[p.proposer]);
            }
            last_notice = std::time::Instant::now();
        }
        std::thread::sleep(Duration::from_millis(300));
    };
    let owned = {
        let _guard = st.payment.lock().map_err(|e| e.to_string())?;
        if st.is_stopping() { return Ok(()); }
        let prepared = prepare_sign(st, data, pass, &mut p, &v);
        if st.is_stopping() { return Ok(()); }
        prepared?
    };
    {
        let _guard = st.payment.lock().map_err(|e| e.to_string())?;
        if st.is_stopping() { return Ok(()); }
        let mut local = read_payment(data, pass, vault, attempt)?;
        if local.phase != "signing" || local.approval_started {
            return Err("payment cannot start again".into());
        }
        local.approval_started = true;
        local.signing_expiry = p.signing_expiry;
        save_payment(data, pass, &local)?;
    }
    let approval = st.config.native.then(|| Arc::new(ApprovalAttempt::named(v.name.clone())));
    let poll = std::sync::Mutex::new((std::time::Instant::now() - Duration::from_millis(500), Ok(())));
    let poll_control = || {
        if approval.is_some() && st.session.blocking_read().is_none() {
            return Err("LokiSigner locked before signing finished".into());
        }
        if approval.as_ref().is_some_and(|approval| approval.ended().is_some()) {
            return Err("payment attempt ended".into());
        }
        let mut poll = poll.lock().map_err(|e| e.to_string())?;
        if poll.1.is_ok() && poll.0.elapsed() >= Duration::from_millis(500) {
            let _guard = st.payment.lock().map_err(|e| e.to_string())?;
            let _ = sync_control(st, data, pass, vault, &v);
            poll.1 = if let Some(approval) = &approval {
                approval_still_running(st, data, pass, &p, approval)
            } else {
                let local = read_payment(data, pass, vault, attempt)?;
                if local.phase == "signing" { Ok(()) }
                else { Err(local.error.unwrap_or_else(|| "payment no longer signing".into())) }
            };
            poll.0 = std::time::Instant::now();
        }
        if st.is_stopping() { return Err("profile is locked".into()); }
        poll.1.clone()
    };
    let check_running = || {
        #[cfg(any(test, all(target_os = "macos", feature = "apple-enclave", feature = "relay-communication")))]
        let result = if st.config.native { super::native_member::check_signing(st, poll_control) } else { poll_control() };
        #[cfg(not(any(test, all(target_os = "macos", feature = "apple-enclave", feature = "relay-communication"))))]
        let result = poll_control();
        if let Some(approval) = &approval {
            if result.is_err() { approval.end(ApprovalEnd::Failed); }
            if result.is_ok() && approval.ended().is_some() { return Err("payment attempt ended".into()); }
        }
        result
    };
    let sign_member = || -> Result<(), RoundError> {
        if st.config.native { check_running()?; }
        sign_with_opened(st, data, pass, &p, &v, owned, &check_running, opened, approval.clone())?;
        native_event!(st, Event::PaymentSigned);
        Ok(())
    };
    let report = |error: &RoundError| {
        let _guard = st.payment.lock().unwrap();
        let mut message = String::from(error.clone());
        let mut reason = None;
        if let Some(approval) = &approval {
            approval.end(round_approval_end(error, approval.waiting.load(Ordering::Acquire)));
            match approval.ended() {
                Some(ApprovalEnd::LocalTimeout) => {
                    message = APPROVAL_TIMED_OUT.into();
                    reason = Some(FailureReason::ApprovalTimeout);
                }
                Some(ApprovalEnd::LocalRefused) => reason = Some(FailureReason::Refused),
                Some(ApprovalEnd::ShareDeadline) => {
                    message = FailureReason::ShareDeadline.peer_message().into();
                    reason = Some(FailureReason::ShareDeadline);
                }
                _ => {}
            }
        }
        record_failure(st, data, pass, vault, attempt, message, reason);
    };
    if p.proposer == v.slot {
        send_control(st, &v, &p, "start", &members(&v))?;
        let signed = std::thread::scope(|scope| {
            let coordinator = scope.spawn(|| aggregate(st, data, pass, &p, &v, &check_running).inspect_err(&report));
            let signer_result = sign_member().inspect_err(&report);
            let signed = coordinator
                .join()
                .map_err(|_| "payment coordinator panicked".to_owned())??;
            signer_result?;
            Ok::<_, String>(signed)
        })?;
        {
            let _guard = st.payment.lock().map_err(|e| e.to_string())?;
            let mut local = read_payment(data, pass, vault, attempt)?;
            local.signed_pczt = Some(hex::encode(signed));
            if local.phase == "signing" && local.error.is_none() {
                local.phase = "ready".into();
            }
            save_payment(data, pass, &local)?;
        }
        deliver(st, data, pass, vault, attempt)?;
    } else {
        if let Some(approval) = &approval {
            std::thread::scope(|scope| {
                let signer = scope.spawn(sign_member);
                while !signer.is_finished() {
                    if approval.waiting.load(Ordering::Acquire) && check_running().is_err() { break; }
                    std::thread::sleep(Duration::from_millis(100));
                }
                signer.join().map_err(|_| RoundError::from("payment signer panicked"))?
            }).inspect_err(&report)?;
        } else {
            sign_member()?;
        }
        let _guard = st.payment.lock().map_err(|e| e.to_string())?;
        let mut local = read_payment(data, pass, vault, attempt)?;
        if local.phase == "signing" && local.error.is_none() {
            local.phase = "approved".into();
        }
        save_payment(data, pass, &local)?;
    }
    Ok(())
}

fn prepare_sign<'a>(
    st: &Shared,
    data: &Path,
    pass: &str,
    p: &mut Payment,
    v: &'a Vault,
) -> Result<Option<CandidateInputs<'a>>, String> {
    let (w, mut client, rt) = wallet(st, data, pass, &p.vault, v)?;
    let tip = w.scanned_height()?.ok_or("wallet has no scanned blocks")?;
    if p.target_height > tip || tx_expiry(p) <= tip {
        return Err("payment anchor or expiry is outside the scanned chain's signing window".into());
    }
    let mut owned = None;
    if p.proposer == v.slot {
        if p.signing_expiry.is_none() {
            p.signing_expiry = Some(signing_expiry(tip, p.expiry_height)?);
            check_intent(p, v).map_err(|_| "the approved expiry bound has passed; replace the payment")?;
        }
        let height = p.target_height;
        let (frontier, _) = frontier(&w, &mut client, &rt, height)?;
        let selected = input_nullifiers(p)?;
        let notes = w
            .ironwood_inputs_at(BlockHeight::from_u32(height), frontier, &selected)?
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        let recipient = vault::orchard_receiver_from_ua(&p.recipient, v.network.network_type())?;
        owned = Some(CandidateInputs {
            vault_fvk: &v.fvk,
            notes,
            recipient,
            amount: Zatoshis::from_u64(p.amount_zat).map_err(|e| format!("amount: {e:?}"))?,
            memo: MemoBytes::from_bytes(p.memo.as_bytes()).map_err(|e| format!("memo: {e:?}"))?,
            change: Zatoshis::from_u64(p.change_zat).map_err(|e| format!("change: {e:?}"))?,
            target_height: p.target_height,
            expiry_height: tx_expiry(p),
        });
        if u64::from(quote_fee(&v.network, owned.as_ref().unwrap())?) != p.fee_zat {
            return Err("candidate fee differs from reviewed intent".into());
        }
    }
    Ok(owned)
}

#[cfg(test)]
fn sign(
    st: &Shared,
    data: &Path,
    pass: &str,
    p: &Payment,
    v: &Arc<Vault>,
    owned: Option<CandidateInputs<'_>>,
    check_running: &dyn Fn() -> Result<(), String>,
) -> Result<(), String> {
    Ok(sign_with_opened(st, data, pass, p, v, owned, check_running, None, None)?)
}

fn notice_signing_refusal(notice: Option<&super::LocalNotice>, error: &SignerError) {
    if let (Some(notice), SignerError::FeeUnverified(_)) = (notice, error) {
        notice("payment-fee-unverified", "");
    }
}

fn sign_with_opened(
    st: &Shared,
    data: &Path,
    pass: &str,
    p: &Payment,
    v: &Arc<Vault>,
    owned: Option<CandidateInputs<'_>>,
    check_running: &dyn Fn() -> Result<(), String>,
    opened: Option<super::custody::HostedSigner>,
    attempt: Option<Arc<ApprovalAttempt>>,
) -> Result<(), RoundError> {
    let witness = super::nonce_witness::RelayWitness::for_member(st, &p.attempt)?
        .authorize(witness_roster(&p.vault, v)?.id(), &v.identity)?;
    let coordinator = p.coordinator.as_ref().ok_or("missing sealed signing coordinator; create a fresh payment")?.public(0)?;
    let mut tx = payment_relay(st, &v.identity, false)?;
    let ch = tx
        .join(p.session_id.ok_or("missing signing session")?)
        .map_err(|e| e.to_string())?;
    let tx = Arc::new(tx);
    let fresh_approval = attempt.clone().filter(|_| p.proposer != v.slot).map(|attempt| {
        let (st, p, v, tx) = (st.clone(), p.clone(), v.clone(), tx.clone());
        let (data, pass) = (data.to_owned(), Zeroizing::new(pass.to_owned()));
        move || {
            let refresh = || refresh_approval(&st, &data, &pass, &p, &v, &tx, &attempt);
            #[cfg(any(test, all(target_os = "macos", feature = "apple-enclave", feature = "relay-communication")))]
            if st.config.native { return super::native_member::check_signing(&st, refresh); }
            refresh()
        }
    });
    let signer_network = match v.network {
        VaultNetwork::Regtest => Network::Regtest,
        VaultNetwork::Testnet => Network::Testnet,
    };
    eprintln!("payment {}: opening signer for member {}", p.attempt, v.slot);
    let approval = payment_approval(data, pass, p, &v.network,
        super::approval_policy(st.approval.clone(), signer_network, v.slot, attempt.clone()),
        attempt.as_ref().map(|_| st),
        fresh_approval.clone().map(|refresh| Box::new(move || refresh().is_ok()) as _))?;
    let mut signer = payment_signer_for_round(st, data, pass, p, v, approval, opened)?;
    signer.set_nonce_witness(Box::new(witness));
    if let Some(inputs) = &owned {
        signer.set_candidate_notes(inputs.notes.clone());
    }
    let session = signer
        .connect("hosted payment", signer_network, p.attempt.as_bytes())
        .map_err(|e| e.to_string())?
        .session;
    let candidates = spend_refs(p)?;
    let params = PublicPaymentParams {
        recipient: vault::orchard_receiver_from_ua(&p.recipient, v.network.network_type())?,
        amount: Zatoshis::from_u64(p.amount_zat).map_err(|e| format!("amount: {e:?}"))?,
        memo: MemoBytes::from_bytes(p.memo.as_bytes()).map_err(|e| format!("memo: {e:?}"))?,
        target_height: p.target_height,
        expiry_height: tx_expiry(p),
    };
    let other_signers = p
        .signers
        .iter()
        .filter(|id| **id != v.slot)
        .map(|id| v.peers[id].clone())
        .collect::<Vec<_>>();
    let context = signing_context(p)?;
    let dir = member_dir(data, &p.vault)?;
    let proposer = p.proposer == v.slot;
    if proposer {
        match std::fs::remove_file(dir.path().join(candidate_file(&p.attempt))) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("clear stale candidate: {e}").into())
            }
            _ => {}
        }
    }
    let on_refusal = |error: &SignerError| notice_signing_refusal(st.notice.as_ref(), error);
    participate(
        &*tx,
        &ch,
        &mut signer,
        &session,
        &candidates,
        &v.public,
        frost::Identifier::try_from(v.slot).map_err(|e| e.to_string())?,
        &params,
        &v.identity,
        &context,
        &v.peers[&p.proposer],
        &coordinator,
        &other_signers,
        check_running,
        &|| match &fresh_approval {
            Some(refresh) => refresh(),
            None => check_running(),
        },
        &mut |bytes| {
            let sighash = review_candidate(bytes, p, v)
                .inspect_err(&on_refusal)
                .map_err(|e| e.to_string())?;
            require_consent(data, pass, p)?;
            pin_sighash(data, pass, p, sighash)?;
            if proposer {
                dir.write_sealed(&candidate_file(&p.attempt), bytes, pass)
                    .map_err(|e| format!("save candidate: {e}"))?;
            }
            Ok(())
        },
        &on_refusal,
    )
}

fn payment_signer_for_round(
    st: &AppState, data: &Path, pass: &str, p: &Payment, v: &Vault,
    approval: crate::signer::local::ApprovalPolicy, opened: Option<super::custody::HostedSigner>,
) -> Result<super::custody::HostedSigner, String> {
    if let Some(mut signer) = opened {
        signer.set_approval_policy(approval);
        return Ok(signer);
    }
    if st.config.native && st.config.secure_element == "apple" {
        require_consent(data, pass, p)?;
    }
    open_payment_signer(st, data, pass, p, v.network, v.slot, approval)
}

fn open_payment_signer(
    st: &AppState, data: &Path, pass: &str, p: &Payment, network: VaultNetwork,
    slot: u16, approval: crate::signer::local::ApprovalPolicy,
) -> Result<super::custody::HostedSigner, String> {
    if st.is_stopping() { return Err("profile is locked".into()); }
    let reason = if st.config.native && st.config.secure_element == "apple" {
        Some(payment_touch_id_reason(p, network)?)
    } else {
        None
    };
    super::custody::open_signer_with_reason(st, data, pass, &p.vault, slot, approval, reason.as_deref())
}

fn payment_touch_id_reason(p: &Payment, network: VaultNetwork) -> Result<String, String> {
    let kind = network.network_type();
    let to = vault::orchard_receiver_from_ua(&p.recipient, kind)?;
    let address = vault::unified_receiver(to.to_raw_address_bytes(), kind);
    let amount = u64::from(Zatoshis::from_u64(p.amount_zat).map_err(|e| format!("amount: {e:?}"))?);
    Ok(format!("unlock signing for {}.{:08} ZEC to {}…{}",
        amount / 100_000_000, amount % 100_000_000, &address[..14], &address[address.len() - 10..]))
}

fn record_consent(data: &Path, pass: &str, p: &Payment) -> Result<(), String> {
    let dir = payment_dir(data, &p.vault)?;
    let file = format!("{}.consent", p.attempt);
    if !dir.exists(&file) {
        dir.write_sealed(&file, intent_hash(p).as_bytes(), pass).map_err(|e| e.to_string())?;
    }
    require_consent(data, pass, p)
}
fn require_consent(data: &Path, pass: &str, p: &Payment) -> Result<(), String> {
    let raw = payment_dir(data, &p.vault)?
        .read_sealed(&format!("{}.consent", p.attempt), pass)
        .map_err(|_| "no recorded member consent for this attempt")?;
    if raw != intent_hash(p).as_bytes() {
        return Err("payment differs from recorded member consent".into());
    }
    Ok(())
}

fn pinned_sighash(data: &Path, pass: &str, p: &Payment) -> Result<Option<[u8; 32]>, String> {
    let dir = payment_dir(data, &p.vault)?;
    let file = format!("{}.consent-sighash", p.attempt);
    match dir.read_sealed(&file, pass) {
        Ok(hash) => Ok(Some(hash.as_slice().try_into().map_err(|_| "invalid stored sighash")?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}
fn pin_sighash(data: &Path, pass: &str, p: &Payment, sighash: [u8; 32]) -> Result<(), String> {
    let dir = payment_dir(data, &p.vault)?;
    let file = format!("{}.consent-sighash", p.attempt);
    if !dir.exists(&file) {
        dir.write_sealed(&file, &sighash, pass).map_err(|e| e.to_string())?;
    }
    if dir.read_sealed(&file, pass).map_err(|e| e.to_string())? != sighash {
        return Err("candidate differs from the approved sighash; start a new attempt".into());
    }
    Ok(())
}
fn payment_approval(
    data: &Path,
    pass: &str,
    p: &Payment,
    network: &VaultNetwork,
    mut native: crate::signer::local::ApprovalPolicy,
    live: Option<&Shared>,
    fresh: Option<Box<dyn Fn() -> bool + Send>>,
) -> Result<crate::signer::local::ApprovalPolicy, String> {
    let (data, pass, p) = (data.to_owned(), Zeroizing::new(pass.to_owned()), p.clone());
    let live = live.cloned();
    let to = vault::orchard_receiver_from_ua(&p.recipient, network.network_type())?
        .to_raw_address_bytes();
    let memo = MemoBytes::from_bytes(p.memo.as_bytes()).map_err(|e| format!("memo: {e:?}"))?;
    Ok(Box::new(move |request| {
        let approved = || -> Result<bool, String> {
            require_consent(&data, &pass, &p)?;
            let candidates = spend_refs(&p)?;
            let pinned = payment_dir(&data, &p.vault)?
                .read_sealed(&format!("{}.consent-sighash", p.attempt), &pass)
                .map_err(|e| e.to_string())?;
            let view = request.view;
            Ok(candidates.contains(request.candidate)
                && pinned == request.sighash
                && view.to == to
                && view.amount_zat == p.amount_zat
                && view.fee_zat == p.fee_zat
                && view.change_zat == p.change_zat
                && view.memo == memo.as_array()
                && view.expiry_height == tx_expiry(&p))
        };
        let approves = approved().unwrap_or(false) && native(request) && fresh.as_ref().is_none_or(|refresh| refresh()) && live.as_ref().is_none_or(|st| {
            st.session.blocking_read().is_some() && read_payment(&data, &pass, &p.vault, &p.attempt)
                .is_ok_and(|local| local.phase == "signing" && local.error.is_none())
        });
        if !approves {
            let _ = payment_dir(&data, &p.vault).map(|dir| dir.write_text(&refused_file(&p.attempt), ""));
        }
        approves
    }))
}

fn candidate_file(attempt: &str) -> String {
    format!("candidate-{attempt}.sealed")
}

fn signing_context(p: &Payment) -> Result<SessionContext, String> {
    let mut signers = p.signers.clone();
    signers.sort_unstable();
    Ok(SessionContext {
        vault: hex32(&p.vault)?,
        payment: hex32(&p.attempt)?,
        attempt: AttemptId(hex32(&p.attempt)?),
        signers,
    })
}

fn frontier(
    w: &VaultWallet,
    client: &mut Lightwalletd,
    rt: &tokio::runtime::Runtime,
    height: u32,
) -> Result<
    (
        incrementalmerkletree::frontier::NonEmptyFrontier<orchard::tree::MerkleHashOrchard>,
        [u8; 32],
    ),
    String,
> {
    let info = rt
        .block_on(client.get_lightd_info(Empty {}))
        .map_err(|e| format!("lightwalletd info: {e}"))?
        .into_inner();
    if info.block_height < u64::from(height) {
        return Err("lightwalletd is behind the payment anchor height".into());
    }
    let state = rt
        .block_on(client.get_tree_state(BlockId {
            height: u64::from(height),
            hash: vec![],
        }))
        .map_err(|e| format!("lightwalletd tree state: {e}"))?
        .into_inner();
    if state.network != info.chain_name
        || state.height != u64::from(height)
        || state.hash != w.scanned_hash(BlockHeight::from_u32(height))?
    {
        return Err("wallet scan is on a different chain".into());
    }
    let tree = state
        .ironwood_tree()
        .map_err(|e| format!("Ironwood tree state: {e}"))?;
    let anchor = tree.root().to_bytes();
    let frontier = tree
        .to_frontier()
        .value()
        .cloned()
        .ok_or("scanned Ironwood tree is empty")?;
    Ok((frontier, anchor))
}

fn aggregate(
    st: &Shared,
    data: &Path,
    pass: &str,
    p: &Payment,
    v: &Vault,
    check_running: &dyn Fn() -> Result<(), String>,
) -> Result<Vec<u8>, RoundError> {
    let coord = Identity::from_secret_bytes(
        &hex::decode(
            p.coordinator_secret
                .as_deref()
                .ok_or("missing coordinator identity")?,
        )
        .map_err(|e| e.to_string())?,
    )?;
    if p.coordinator.as_ref().ok_or("missing sealed signing coordinator; create a fresh payment")?.public(0)? != coord.public() {
        return Err("signing coordinator key differs from the published payment".into());
    }
    let mut tx = payment_relay(st, &coord, false)?;
    let ch = tx
        .join(p.session_id.ok_or("missing signing session")?)
        .map_err(|e| e.to_string())?;
    let ids = p
        .signers
        .iter()
        .map(|id| frost::Identifier::try_from(*id).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    let peer_of = p
        .signers
        .iter()
        .zip(&ids)
        .map(|(slot, id)| (*id, v.peers[slot].clone()))
        .collect();
    let dir = member_dir(data, &p.vault)?;
    let file = candidate_file(&p.attempt);
    let signed = coordinate(
        &tx,
        &ch,
        &v.public,
        &ids,
        &peer_of,
        v.threshold,
        p.note_selection.len(),
        OsRng,
        &coord,
        &signing_context(p)?,
        check_running,
        || match dir.read_sealed(&file, pass) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("read candidate: {e}")),
        },
    )?;
    if tx.close(ch).is_err() {
        eprintln!("payment {}: frostd close signing session error", p.attempt);
    }
    Ok(signed)
}

struct ActivePayment<'a> {
    st: &'a Shared,
    key: String,
}
impl Drop for ActivePayment<'_> {
    fn drop(&mut self) {
        self.st.active_payments.lock().unwrap().remove(&self.key);
    }
}

fn build_transaction(
    p: &Payment,
    w: &VaultWallet,
    client: &mut Lightwalletd,
    rt: &tokio::runtime::Runtime,
) -> Result<(Vec<u8>, String), String> {
    let signed = hex::decode(p.signed_pczt.as_deref().ok_or("missing signed PCZT")?)
        .map_err(|e| e.to_string())?;
    let pczt = pczt::Pczt::parse(&signed).map_err(|e| format!("signed PCZT: {e:?}"))?;
    let sighash = pczt::roles::signer::Signer::new(pczt.clone())
        .map_err(|e| format!("sighash: {e:?}"))?
        .shielded_sighash();
    let height = p.target_height;
    let (tree, anchor) = frontier(w, client, rt, height)?;
    let selected = input_nullifiers(p)?;
    let inputs = w.ironwood_inputs_at(BlockHeight::from_u32(height), tree, &selected)?;
    if inputs.len() != selected.len() {
        return Err("missing payment note".into());
    }
    let witnesses = selected
        .iter()
        .zip(inputs)
        .map(|(nullifier, (_, witness))| {
            pczt.ironwood()
                .actions()
                .iter()
                .position(|a| a.spend().nullifier() == nullifier)
                .map(|index| (index, witness))
                .ok_or("signed candidate spends a different note")
        })
        .collect::<Result<Vec<_>, _>>()?;
    let (raw, txid) = prove(pczt, sighash, witnesses, anchor)?;
    Ok((raw, txid.to_string()))
}

fn broadcast(
    client: &mut Lightwalletd,
    rt: &tokio::runtime::Runtime,
    p: &Payment,
) -> Result<(), String> {
    let raw = hex::decode(p.raw_tx.as_deref().ok_or("missing raw transaction")?)
        .map_err(|e| e.to_string())?;
    let sent = rt
        .block_on(client.send_transaction(RawTransaction {
            data: raw,
            height: 0,
        }))
        .map_err(|e| format!("lightwalletd send transaction: {e}"))?
        .into_inner();
    if sent.error_code != 0 {
        return Err(format!(
            "lightwalletd rejected transaction ({}): {}",
            sent.error_code, sent.error_message
        ));
    }
    Ok(())
}

fn deliver(
    st: &Shared,
    data: &Path,
    pass: &str,
    vault: &str,
    attempt: &str,
) -> Result<Payment, String> {
    let v = load_vault(&st, data, pass, vault)?;
    let reread = |change: &dyn Fn(&mut Payment)| -> Result<Payment, String> {
        let _guard = st.payment.lock().map_err(|e| e.to_string())?;
        let mut p = read_payment(data, pass, vault, attempt)?;
        change(&mut p);
        save_payment(data, pass, &p)?;
        Ok(p)
    };
    let (mut p, mut client, rt) = {
        let _guard = st.payment.lock().map_err(|e| e.to_string())?;
        let (mut w, mut client, rt) = wallet(st, data, pass, vault, &v)?;
        reconcile(data, pass, vault, v.slot, &mut w)?;
        let mut p = read_payment(data, pass, vault, attempt)?;
        if p.proposer != v.slot || !matches!(p.phase.as_str(), "ready" | "signed") {
            return Ok(p);
        }
        if !p.tx_verified || p.raw_tx.is_none() {
            let (raw, txid) = build_transaction(&p, &w, &mut client, &rt)?;
            if p.tx_verified && p.txid.as_deref() != Some(&txid) {
                return Err("finalized transaction differs from the verified transaction".into());
            }
            let pczt = hex::decode(p.signed_pczt.as_deref().ok_or("missing signed PCZT")?)
                .map_err(|e| e.to_string())?;
            check_signed_copy(&p, &v, &pczt, &raw, &txid, pinned_sighash(data, pass, &p)?)?;
            p.raw_tx = Some(hex::encode(&raw));
            p.txid = Some(txid);
            p.tx_verified = true;
            p.phase = "signed".into();
            save_payment(data, pass, &p)?;
        }
        (p, client, rt)
    };
    if !p.copies_sent {
        send_control(st, &v, &p, "signed", &members(&v))?;
        p = reread(&|p| p.copies_sent = true)?;
    }
    broadcast(&mut client, &rt, &p)?;
    p = reread(&|p| {
        if p.phase == "signed" {
            p.phase = "broadcast".into();
        }
        p.error = None;
    })?;
    let _ = send_control(st, &v, &p, "broadcast", &members(&v));
    let _ = std::fs::remove_file(member_dir(data, vault)?.path().join(candidate_file(attempt)));
    Ok(p)
}

pub(super) async fn send(State(st): State<Shared>, Json(body): Json<Value>) -> Reply {
    let (data, pass) = match unlocked(&st).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    blocking(move || {
        let (vault, attempt) = pair(&body)?;
        let v = load_vault(&st, &data, &pass, &vault)?;
        let key = format!("{vault}/{attempt}");
        if !st
            .active_payments
            .lock()
            .map_err(|e| e.to_string())?
            .insert(key.clone())
        {
            return Err("payment work is already running".into());
        }
        let _active = ActivePayment { st: &st, key };
        let p = read_payment(&data, &pass, &vault, &attempt)?;
        if p.proposer == v.slot && matches!(p.phase.as_str(), "ready" | "signed") {
            let p = match deliver(&st, &data, &pass, &vault, &attempt) {
                Ok(p) => p,
                Err(e) => {
                    let _guard = st.payment.lock().map_err(|e| e.to_string())?;
                    record_failure(&st, &data, &pass, &vault, &attempt, e.clone(), None);
                    return Err(e);
                }
            };
            return Ok(json!({"phase":reported_phase(&p),"txid":p.txid.filter(|_| p.tx_verified)}));
        }
        let (p, mut client, rt) = {
            let _guard = st.payment.lock().map_err(|e| e.to_string())?;
            let (mut w, client, rt) = wallet(&st, &data, &pass, &vault, &v)?;
            let mut local = read_payment(&data, &pass, &vault, &attempt)?;
            if can_send(&local) && !local.broadcast_requested && local.proposer != v.slot {
                local.broadcast_requested = true;
                save_payment(&data, &pass, &local)?;
            }
            reconcile(&data, &pass, &vault, v.slot, &mut w)?;
            (read_payment(&data, &pass, &vault, &attempt)?, client, rt)
        };
        if !can_send(&p) {
            if settled(&p) {
                return Ok(json!({"phase":reported_phase(&p),"txid":p.txid.filter(|_| p.tx_verified)}));
            }
            return Err("this member holds no verified signed transaction for this payment".into());
        }
        broadcast(&mut client, &rt, &p)?;
        let _guard = st.payment.lock().map_err(|e| e.to_string())?;
        let mut p = read_payment(&data, &pass, &vault, &attempt)?;
        if p.phase == "signed" {
            p.phase = "broadcast".into();
        }
        p.error = None;
        save_payment(&data, &pass, &p)?;
        Ok(json!({"phase":p.phase,"txid":p.txid}))
    })
    .await
}

pub(super) async fn verify(State(st): State<Shared>, Json(body): Json<Value>) -> Reply {
    with_body(st, body, |st, data, pass, body| {
        let (vault, attempt) = pair(&body)?;
        let v = load_vault(&st, &data, &pass, &vault)?;
        let txid = required(&body, "txid")?;
        let (mut w, _, _) = wallet(&st, &data, &pass, &vault, &v)?;
        reconcile(&data, &pass, &vault, v.slot, &mut w)?;
        let p = read_payment(&data, &pass, &vault, &attempt)?;
        if !p.tx_verified || p.txid.as_deref() != Some(txid) {
            return Err("txid differs from this payment's verified transaction".into());
        }
        if p.proposer == v.slot && matches!(p.phase.as_str(), "broadcast" | "confirmed") {
            let _ = send_control(&st, &v, &p, &p.phase, &members(&v));
        }
        Ok(json!({"phase":p.phase,"mined_height":if p.phase == "confirmed" { p.mined_height } else { None }}))
    })
    .await
}

pub(super) async fn replace(State(st): State<Shared>, Json(body): Json<Value>) -> Reply {
    with_body(st, body, |st, data, pass, body| {
        let (vault, replaced) = pair(&body)?;
        let cancel = match body["mode"].as_str() {
            Some("retry") => false,
            Some("cancel") => true,
            _ => return Err("mode must be retry or cancel".into()),
        };
        let v = load_vault(&st, &data, &pass, &vault)?;
        let (mut w, _, _) = wallet(&st, &data, &pass, &vault, &v)?;
        let _ = sync_control(&st, &data, &pass, &vault, &v);
        reconcile(&data, &pass, &vault, v.slot, &mut w)?;
        let old = read_payment(&data, &pass, &vault, &replaced)?;
        if !stuck(&data, &v, &old, &all_payments(&data, &pass, &vault)?)? {
            return Err("only a stuck payment can be replaced".into());
        }
        let notes = input_nullifiers(&old)?
            .iter()
            .map(|nullifier| w.unspent_note(nullifier))
            .collect::<Result<Vec<_>, _>>()?;
        let (recipient, memo) = if cancel {
            (vault::unified_address(&v.fvk, v.network.network_type()), String::new())
        } else {
            (old.recipient.clone(), old.memo.clone())
        };
        let address = vault::orchard_receiver_from_ua(&recipient, v.network.network_type())?;
        let memo_bytes = MemoBytes::from_bytes(memo.as_bytes()).map_err(|e| format!("memo: {e:?}"))?;
        let (anchor, fresh) = heights(&w, &v)?;
        let expiry = if !cancel && old.expiry_height > anchor { old.expiry_height } else { fresh };
        let value = notes_value(&notes);
        let inputs = CandidateInputs { vault_fvk: &v.fvk, notes, recipient: address, amount: Zatoshis::from_u64(old.amount_zat).map_err(|e| format!("amount: {e:?}"))?, memo: memo_bytes, change: Zatoshis::ZERO, target_height: anchor, expiry_height: expiry };
        let fee_zat: u64 = quote_fee(&v.network, &inputs)?.into();
        let (amount_zat, change_zat) = if cancel {
            (value.checked_sub(fee_zat).filter(|n| *n > 0).ok_or("notes cannot cover the fee")?, 0)
        } else {
            (old.amount_zat, value.checked_sub(old.amount_zat).and_then(|n| n.checked_sub(fee_zat)).ok_or("notes cannot cover amount and fee")?)
        };
        let mut random = [0u8; 32];
        OsRng.fill_bytes(&mut random);
        let p = Payment { attempt: hex::encode(random), vault: vault.clone(), proposer: v.slot, recipient, amount_zat, memo, fee_zat, change_zat, note_selection: old.note_selection.clone(), target_height: anchor, expiry_height: expiry, phase: "draft".into(), replaces: Some(Replaces { attempt: old.attempt.clone(), cancel }), created_at: Some(unix_now()), ..Default::default() };
        check_intent(&p, &v)?;
        check_replacement(&data, &pass, &v, &p)?;
        save_payment(&data, &pass, &p)?;
        Ok(json!({"attempt":p.attempt,"recipient":p.recipient,"amount_zat":amount_zat.to_string(),"fee_zat":fee_zat.to_string(),"change_zat":change_zat.to_string()}))
    })
    .await
}

fn all_payments(data: &Path, pass: &str, vault: &str) -> Result<Vec<Payment>, String> {
    local_attempts(data, vault)?
        .iter()
        .map(|attempt| read_payment(data, pass, vault, attempt))
        .collect()
}

fn watch_chain(st: &Shared, data: &Path, pass: &str, vault: &str) -> Result<(), String> {
    let key = format!("chain/{vault}");
    if !st.active_payments.lock().map_err(|e| e.to_string())?.insert(key.clone()) {
        return Ok(());
    }
    let st = st.clone();
    let data = data.to_owned();
    let pass = Zeroizing::new(pass.to_owned());
    let vault = vault.to_owned();
    tokio::spawn(async move {
        let _active = ActivePayment { st: &st, key };
        while !st.is_stopping() && st.session.read().await.is_some() {
            let (state, data, pass, id) = (st.clone(), data.clone(), pass.clone(), vault.clone());
            match tokio::task::spawn_blocking(move || chain_watch_round(&state, &data, &pass, &id)).await {
                Ok(Ok(false)) | Err(_) => break,
                Ok(Ok(true)) => {}
                Ok(Err(_)) if st.is_stopping() => break,
                Ok(Err(_)) => eprintln!("chain watch {vault}: error scanning or settling payments"),
            }
            tokio::select! {
                _ = st.wait_for_stop() => break,
                _ = tokio::time::sleep(WATCH_EVERY) => {},
            }
        }
    });
    Ok(())
}

#[derive(Clone, Default)]
pub(super) struct ControlStatus {
    in_progress: bool,
    last_ok_at: Option<u64>,
    last_error: Option<&'static str>,
}

fn control_status(st: &AppState, vault: &str) -> Value {
    let status = st.control_status.lock().ok().and_then(|all| all.get(vault).cloned()).unwrap_or_default();
    json!({"in_progress": status.in_progress, "last_ok_at": status.last_ok_at, "last_error": status.last_error,
        "witness_error": enrollment_error(st, vault)})
}

fn set_control_status(st: &AppState, vault: &str, change: impl FnOnce(&mut ControlStatus)) {
    if let Ok(mut all) = st.control_status.lock() { change(all.entry(vault.to_owned()).or_default()); }
}

const CONTROL_EVERY: Duration = Duration::from_secs(3);

fn witness_roster(vault: &str, v: &Vault<impl Sized>) -> Result<VaultRoster, String> {
    Ok(VaultRoster {
        vault: hex32(vault)?,
        threshold: v.threshold,
        keys: v.peers.values().map(|peer| peer.signing).collect(),
    })
}

/// The record that a witness pair accepted this roster. Each pair keeps its own, so moving to a new
/// pair and back still knows the first one accepted.
fn enrolled_file(name: &[u8; 64]) -> String {
    format!("witness-enrolled-{}.sealed", blake3::hash(name).to_hex())
}

/// Enrolls the vault's signers at both witnesses unless that already succeeded for this pair. It
/// does not repeat a recorded success: a witness that has lost its record must refuse claims, not
/// start over. The record's name says all it needs to, so one that can't be opened still counts.
fn require_enrolled(st: &AppState, data: &Path, pass: &str, vault: &str, v: &Vault<impl Sized>) -> Result<(), String> {
    let roster = witness_roster(vault, v)?;
    let witness = super::nonce_witness::RelayWitness::for_member(st, &format!("vault {}", &vault[..8.min(vault.len())]))?;
    let name = witness.enrolled_as(&roster);
    let dir = member_dir(data, vault)?;
    let file = enrolled_file(&name);
    let known = dir.exists(&file)
        || st.witness_enrollment.lock().is_ok_and(|all| all.get(vault) == Some(&Ok(name)));
    let result = if known { Ok(name) } else {
        witness.enroll(&roster, &v.identity).map(|()| name).map_err(|failure| failure.message())
    };
    if let Ok(mut all) = st.witness_enrollment.lock() { all.insert(vault.to_owned(), result); }
    if result.is_ok() && !known {
        // Both witnesses accepted, so the vault can pay whether or not this device can record it.
        match dir.write_sealed(&file, &name, pass) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => eprintln!(
                "vault {}: both witnesses enrolled this vault, but LokiSigner couldn't save that ({}); it will ask them again after a restart",
                &vault[..8.min(vault.len())], e.kind()),
            _ => {}
        }
    }
    result.map(|_| ()).map_err(str::to_owned)
}

fn enrollment_error(st: &AppState, vault: &str) -> Option<&'static str> {
    st.witness_enrollment.lock().ok()?.get(vault).copied()?.err()
}

const ENROLL_EVERY: Duration = Duration::from_secs(15);
const ENROLL_EVERY_MAX: Duration = Duration::from_secs(300);

/// Retries enrollment in the background until both witnesses accept it.
pub(super) fn watch_enrollment(st: &Shared, data: &Path, pass: &str, vault: &str) -> Result<(), String> {
    if st.witness_enrollment.lock().map_err(|e| e.to_string())?.get(vault).is_some_and(Result::is_ok) {
        return Ok(());
    }
    let key = format!("enroll/{vault}");
    if !st.active_payments.lock().map_err(|e| e.to_string())?.insert(key.clone()) {
        return Ok(());
    }
    let st = st.clone();
    let data = data.to_owned();
    let pass = Zeroizing::new(pass.to_owned());
    let vault = vault.to_owned();
    tokio::spawn(async move {
        let _active = ActivePayment { st: &st, key };
        let mut wait = ENROLL_EVERY;
        while !st.is_stopping() && st.session.read().await.is_some() {
            let (state, data, pass, id) = (st.clone(), data.clone(), pass.clone(), vault.clone());
            let round = tokio::task::spawn_blocking(move || {
                let v = load_vault_with(&state, &data, &pass, &id, |_, _, _, _| Ok(()))?;
                require_enrolled(&state, &data, &pass, &id, &v)
            }).await;
            match round {
                Ok(Ok(())) => { native_event!(&st, Event::WitnessesEnrolled); break; }
                Ok(Err(_)) => native_event!(&st, Event::WitnessEnrollmentFailed),
                Err(_) => break,
            }
            tokio::select! {
                _ = st.wait_for_stop() => break,
                _ = tokio::time::sleep(wait) => {},
            }
            wait = (wait * 2).min(ENROLL_EVERY_MAX);
        }
    });
    Ok(())
}

fn watch_control(st: &Shared, data: &Path, pass: &str, vault: &str) -> Result<(), String> {
    watch_enrollment(st, data, pass, vault)?;
    let key = format!("control/{vault}");
    if !st.active_payments.lock().map_err(|e| e.to_string())?.insert(key.clone()) {
        return Ok(());
    }
    let st = st.clone();
    let data = data.to_owned();
    let pass = Zeroizing::new(pass.to_owned());
    let vault = vault.to_owned();
    tokio::spawn(async move {
        let _active = ActivePayment { st: &st, key };
        while !st.is_stopping() && st.session.read().await.is_some() {
            let (state, data, pass, id) = (st.clone(), data.clone(), pass.clone(), vault.clone());
            if tokio::task::spawn_blocking(move || control_round(&state, &data, &pass, &id)).await.is_err() { break; }
            tokio::select! {
                _ = st.wait_for_stop() => break,
                _ = tokio::time::sleep(CONTROL_EVERY) => {},
            }
        }
    });
    Ok(())
}

/// A headless member has no UI polling `/api/pending`, so while it is unlocked this starts
/// [`watch_control`] for every active vault, including vaults joined after unlock.
pub(super) fn spawn_control_watch(st: &Shared) {
    if st.config.native || st.control_watch.swap(true, Ordering::SeqCst) { return; }
    let weak = Arc::downgrade(st);
    tokio::spawn(async move {
        while let Some(st) = weak.upgrade() {
            let session = st.session.read().await.as_ref().map(|s| (s.data.clone(), s.passphrase.clone()));
            let Some((data, pass)) = session.filter(|_| !st.is_stopping()) else {
                st.control_watch.store(false, Ordering::SeqCst);
                // An unlock that raced this exit saw the flag still set and spawned nothing.
                if st.is_stopping() || st.session.read().await.is_none() || st.control_watch.swap(true, Ordering::SeqCst) { return; }
                continue;
            };
            let vaults: Vec<String> = std::fs::read_dir(data.join("vaults")).into_iter().flatten().flatten()
                .filter_map(|entry| entry.file_name().to_str().map(str::to_owned))
                .filter(|vault| super::ceremony::dir(&data, vault).is_ok_and(|dir| dir.exists("vault.sealed")))
                .collect();
            for vault in &vaults {
                let _ = watch_control(&st, &data, &pass, vault);
            }
            if st.proposals.is_some() && st.active_payments.lock().is_ok_and(|mut active| active.insert("proposals".into())) {
                let st = st.clone();
                tokio::task::spawn_blocking(move || {
                    let _active = ActivePayment { st: &st, key: "proposals".into() };
                    for vault in vaults {
                        if ask_proposals(&st, &data, &pass, &vault).is_err() {
                            eprintln!("vault {vault}: error asking about payment requests");
                        }
                    }
                });
            }
            drop(st);
            tokio::time::sleep(CONTROL_EVERY).await;
        }
    });
}

/// Asks [`AppState::proposals`] about each request this member has not answered, then does
/// what `/api/payment-review` + `/api/payment-approve` (or `/api/payment-discard`) would.
fn ask_proposals(st: &Shared, data: &Path, pass: &str, vault: &str) -> Result<(), String> {
    let Some(ask) = &st.proposals else { return Ok(()) };
    let (v, pending) = {
        let _guard = st.payment.lock().map_err(|e| e.to_string())?;
        let v = load_vault(st, data, pass, vault)?;
        let pending = pending_for(data, pass, vault, v.slot)?;
        (v, pending)
    };
    for row in pending {
        if st.is_stopping() || st.session.blocking_read().is_none() { break; }
        let Some(attempt) = row["attempt"].as_str() else { continue };
        let reviewed = {
            let _guard = st.payment.lock().map_err(|e| e.to_string())?;
            review_payment(st, data, pass, vault, attempt).and_then(|review| Ok((review, read_payment(data, pass, vault, attempt)?)))
        };
        let Ok((review, p)) = reviewed else { continue };
        let summary = json!({
            "vault_name": super::vault_label(&v.name), "proposer": p.proposer, "recipient": p.recipient,
            "amount_zat": p.amount_zat, "fee_zat": p.fee_zat, "change_zat": p.change_zat, "memo": p.memo,
            "approvals": p.approvals.len(), "threshold": v.threshold, "replaces": p.replaces.as_ref().map(|r| &r.attempt),
        });
        match ask(&summary.to_string()) {
            super::ApprovalAnswer::Approve => {
                let body = json!({"vault": vault, "attempt": attempt, "review_token": review["review_token"], "intent_hash": review["intent_hash"]});
                match approve_payment(st, data, pass, &body) {
                    Ok(_) => eprintln!("payment {attempt}: member {} approved the request on the terminal", v.slot),
                    Err(error) => eprintln!("payment {attempt}: approval not recorded: {error}"),
                }
            }
            super::ApprovalAnswer::Refuse => {
                let _guard = st.payment.lock().map_err(|e| e.to_string())?;
                let mut p = read_payment(data, pass, vault, attempt)?;
                if dismiss(data, pass, &v, &mut p)? {
                    eprintln!("payment {attempt}: member {} declined the request on the terminal", v.slot);
                }
            }
            super::ApprovalAnswer::Timeout => {}
        }
    }
    Ok(())
}

fn control_round(st: &Shared, data: &Path, pass: &str, vault: &str) {
    set_control_status(st, vault, |s| s.in_progress = true);
    let started = std::time::Instant::now();
    let result = (|| {
        let v = load_vault(st, data, pass, vault)?;
        let fetch_error = {
            let lock = control_receiver(st, vault)?;
            let _receiving = lock.lock().map_err(|e| e.to_string())?;
            let (skip, read) = {
                let _guard = st.payment.lock().map_err(|e| e.to_string())?;
                let payments = all_payments(data, pass, vault)?;
                (final_control_sessions(&payments, v.slot), read_control_sessions(data, &v, &payments))
            };
            let (batches, fetch_error) = fetch_control(st, vault, &v, None, &skip);
            {
                let _guard = st.payment.lock().map_err(|e| e.to_string())?;
                apply_received(st, data, pass, vault, &v, batches)?;
            }
            if let Err(error) = close_read_sessions(st, data, pass, &v, vault, read) {
                eprintln!("vault {vault}: frostd close read control session error");
                eprintln!("[verbose] vault {}: close read control session: {error}", &vault[..8.min(vault.len())]);
            }
            fetch_error
        };
        restore_workers(st, data, pass, vault, v.slot)?;
        fetch_error.map_or(Ok(()), Err)
    })();
    let stopping = st.is_stopping();
    match &result {
        Ok(()) => {
            eprintln!("[verbose] vault {}: control sync ok in {} ms", &vault[..8.min(vault.len())], started.elapsed().as_millis());
            native_event!(st, Event::RelayReachable)
        }
        Err(_) if stopping => {}
        Err(error) => {
            eprintln!("vault {vault}: frostd control receive error");
            eprintln!("[verbose] vault {}: control sync failed after {} ms: {error}", &vault[..8.min(vault.len())], started.elapsed().as_millis());
            native_event!(st, Event::RelayUnavailable);
        }
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    set_control_status(st, vault, |s| {
        s.in_progress = false;
        match result {
            Ok(()) => { s.last_ok_at = Some(now); s.last_error = None; }
            Err(_) if stopping => {}
            Err(_) => s.last_error = Some("relay_unavailable"),
        }
    });
}

fn chain_watch_round(st: &Shared, data: &Path, pass: &str, vault: &str) -> Result<bool, String> {
    let in_flight = {
        let _guard = st.payment.lock().map_err(|e| e.to_string())?;
        all_payments(data, pass, vault)?.iter()
            .any(|p| !matches!(p.phase.as_str(), "cancelled" | "dismissed") && p.control_session_id.is_some())
    };
    if in_flight {
        let v = load_vault(st, data, pass, vault)?;
        let _guard = st.payment.lock().map_err(|e| e.to_string())?;
        let _ = sync_control(st, data, pass, vault, &v);
        let (mut w, _, _) = wallet(st, data, pass, vault, &v)?;
        reconcile(data, pass, vault, v.slot, &mut w)?;
    }
    Ok(in_flight)
}
const WATCH_EVERY: Duration = Duration::from_secs(30);

fn local_attempts(data: &Path, vault: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(payment_dir(data, vault)?.path()).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(attempt) = name.strip_suffix(".json").filter(|s| hex32(s).is_ok()) {
            let changed = entry.metadata().and_then(|m| m.modified()).map_err(|e| e.to_string())?;
            out.push((changed, attempt.to_owned()));
        }
    }
    out.sort_by(|a, b| b.cmp(a));
    Ok(out.into_iter().map(|(_, attempt)| attempt).collect())
}

fn restore_workers(st: &Shared, data: &Path, pass: &str, vault: &str, slot: u16) -> Result<(), String> {
    for attempt in local_attempts(data, vault)? {
        ensure_worker(st, data, pass, vault, &attempt, slot)?;
    }
    watch_chain(st, data, pass, vault)
}

/// Called with `st.payment` held.
fn dismiss(data: &Path, pass: &str, v: &Vault, p: &mut Payment) -> Result<bool, String> {
    if !can_dismiss(p, v.slot) { return Ok(false); }
    p.phase = "dismissed".into();
    save_payment(data, pass, p)?;
    Ok(true)
}

fn can_dismiss(p: &Payment, slot: u16) -> bool {
    p.proposer != slot
        && !p.approval_requested
        && !p.approval_started
        && !p.broadcast_requested
        && matches!(p.phase.as_str(), "signing" | "not_selected" | "failed")
        && p.raw_tx.is_none()
}

fn discardable(data: &Path, p: &Payment) -> Result<(), String> {
    if p.phase == "signing" && p.approval_started {
        return Err("signing already started; this payment can no longer be cancelled".into());
    }
    let open = p.phase == "signing" && p.error.is_none();
    if !open && !matches!(p.phase.as_str(), "failed" | "discarding" | "draft")
        || p.signed_pczt.is_some()
        || p.raw_tx.is_some()
        || p.txid.is_some()
    {
        return Err("only an open request, a failed unsigned payment or a draft can be discarded".into());
    }
    let dir = member_dir(data, &p.vault)?;
    for spend in spend_refs(p)? {
        let burn = format!("{}{}.burn", hex::encode(spend.payment_id), hex::encode(spend.attempt_id));
        for nonces in ["signer/nonces", "signer-nonces"] {
            if dir.path().join(nonces).join(&burn).try_exists().map_err(|e| e.to_string())? {
                return Err("a signature share was released; keep the inputs reserved for recovery".into());
            }
        }
    }
    Ok(())
}

fn close_if_present(tx: &mut FrostdTransport, session: Uuid) -> Result<(), String> {
    if tx
        .list_sessions()
        .map_err(|e| e.to_string())?
        .contains(&session)
    {
        let ch = tx.join(session).map_err(|e| e.to_string())?;
        tx.close(ch).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn stop_payment(
    st: &Shared,
    data: &Path,
    pass: &str,
    v: &Vault,
    p: &mut Payment,
) -> Result<(), String> {
    if p.proposer != v.slot {
        return Err("only the proposer can discard a payment".into());
    }
    if p.phase == "signing" && p.error.is_some() {
        p.phase = "failed".into();
    }
    discardable(data, p)?;
    let cancel = !p.approval_started && p.error.is_none() && p.control_session_id.is_some();
    if !cancel
        && st
            .active_payments
            .lock()
            .map_err(|e| e.to_string())?
            .contains(&format!("{}/{}", p.vault, p.attempt))
    {
        return Err("payment worker is still running".into());
    }
    p.phase = "discarding".into();
    save_payment(data, pass, p)?;
    if let Some(session) = p.session_id {
        if p.control_session_id.is_some() {
            let _ = send_control(st, v, p, "cancelled", &members(v));
        }
        let coord = Identity::from_secret_bytes(
            &hex::decode(
                p.coordinator_secret
                    .as_deref()
                    .ok_or("missing coordinator identity")?,
            )
            .map_err(|e| e.to_string())?,
        )?;
        if payment_relay(st, &coord, false).and_then(|mut tx| close_if_present(&mut tx, session)).is_err() {
            eprintln!("payment {}: frostd close discarded signing session error", p.attempt);
        }
        p.session_id = None;
        save_payment(data, pass, p)?;
    }
    Ok(())
}

pub(super) async fn discard(State(st): State<Shared>, Json(body): Json<Value>) -> Reply {
    with_body(st, body, |st, data, pass, body| {
        let (vault, attempt) = pair(&body)?;
        let v = load_vault(&st, &data, &pass, &vault)?;
        let mut p = read_payment(&data, &pass, &vault, &attempt)?;
        if dismiss(&data, &pass, &v, &mut p)? {
            return Ok(json!({"phase":"dismissed"}));
        }
        stop_payment(&st, &data, &pass, &v, &mut p)?;
        let (mut w, _, _) = wallet(&st, &data, &pass, &vault, &v)?;
        w.release_inputs(
            zcash_client_backend::wallet::LockOwner::new(hex32(&attempt)?),
            &input_nullifiers(&p)?,
        )?;
        p.phase = "cancelled".into();
        save_payment(&data, &pass, &p)?;
        Ok(json!({"phase":"cancelled"}))
    })
    .await
}

pub(super) async fn payments(
    State(st): State<Shared>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Reply {
    let Some(vault) = query.get("vault") else {
        return err(StatusCode::BAD_REQUEST, "missing vault");
    };
    let vault = vault.clone();
    let (data, pass) = match unlocked(&st).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    blocking(move || {
        let v = load_vault(&st, &data, &pass, &vault)?;
        watch_control(&st, &data, &pass, &vault)?;
        let _guard = st.payment.lock().map_err(|e| e.to_string())?;
        let all = all_payments(&data, &pass, &vault)?;
        let active = st.active_payments.lock().map_err(|e| e.to_string())?.clone();
        let mut out = Vec::new();
        for p in all.iter().filter(|p| p.phase != "dismissed") {
            let busy = active.contains(&format!("{}/{}", p.vault, p.attempt));
            let finishing = p.proposer == v.slot && matches!(p.phase.as_str(), "ready" | "signed");
            out.push(json!({
                "attempt": p.attempt, "phase": reported_phase(p), "proposer": p.proposer,
                "recipient": p.recipient, "amount_zat": p.amount_zat.to_string(), "fee_zat": p.fee_zat.to_string(),
                "txid": if p.tx_verified && matches!(p.phase.as_str(), "signed" | "broadcast" | "confirmed") { p.txid.clone() } else { None },
                "signers": p.signers, "approvals": p.approvals, "approval_requested": p.approval_requested,
                "can_discard": p.proposer == v.slot && discardable(&data, p).is_ok(),
                "can_dismiss": can_dismiss(p, v.slot),
                "can_send": !busy && (can_send(p) || finishing),
                "sending": busy && finishing,
                "can_replace": stuck(&data, &v, p, &all)?,
                "replaces": p.replaces, "spent_by": p.replaced_by,
                "replaced_by": if p.phase == "replaced" && p.tx_verified { p.replaced_by.as_deref() } else { None },
                "mined_height": p.mined_height,
                "target_height": p.target_height, "expiry_height": p.expiry_height,
                "signing_expiry": p.signing_expiry, "tx_expiry": held_tx_expiry(&v, p),
                "error": p.error, "failure_reason": p.failure_reason,
                "created_at": created_at(&data, p),
            }));
        }
        let received = st.received.lock().ok().and_then(|all| all.get(&vault).cloned()).unwrap_or_default();
        for r in received {
            out.push(json!({
                "attempt": r.txid, "txid": r.txid, "direction": "received", "phase": "confirmed",
                "recipient": "", "amount_zat": r.value_zat.to_string(), "mined_height": r.mined_height,
                "created_at": r.block_time, "tx_verified": true,
            }));
        }
        out.sort_by_key(|row| std::cmp::Reverse(row["created_at"].as_u64().unwrap_or(0)));
        Ok(json!({"payments":out, "chain_trust": PROVIDER_REPORTED, "sync": control_status(&st, &vault)}))
    }).await
}

fn held_tx_expiry(v: &Vault, p: &Payment) -> Option<u32> {
    let raw = hex::decode(p.raw_tx.as_deref()?).ok()?;
    let tx = zcash_primitives::transaction::Transaction::read(
        &raw[..],
        BranchId::for_height(&v.network, BlockHeight::from_u32(p.target_height)),
    )
    .ok()?;
    Some(tx.expiry_height().into())
}

fn pending_for(data: &Path, pass: &str, vault: &str, slot: u16) -> Result<Vec<Value>, String> {
    let dir = payment_dir(data, vault)?;
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir.path()).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(attempt) = name.strip_suffix(".json") else {
            continue;
        };
        if hex32(attempt).is_err() {
            continue;
        }
        let p = read_payment(data, pass, vault, attempt)?;
        if p.phase == "signing"
            && p.proposer != slot
            && (p.signers.is_empty() || p.signers.contains(&slot))
            && !p.approval_requested
            && p.error.is_none()
        {
            out.push(json!({"attempt":p.attempt,"amount_zat":p.amount_zat.to_string(),"recipient":p.recipient,"proposer":p.proposer,"replaces":p.replaces}));
        }
    }
    Ok(out)
}

pub(super) async fn pending(
    State(st): State<Shared>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Reply {
    let Some(vault) = query.get("vault") else {
        return err(StatusCode::BAD_REQUEST, "missing vault");
    };
    let vault = vault.clone();
    let (data, pass) = match unlocked(&st).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    blocking(move || {
        let v = load_vault(&st, &data, &pass, &vault)?;
        watch_control(&st, &data, &pass, &vault)?;
        let _guard = st.payment.lock().map_err(|e| e.to_string())?;
        Ok(json!({"pending": pending_for(&data, &pass, &vault, v.slot)?, "sync": control_status(&st, &vault)}))
    })
    .await
}

pub(super) async fn status(
    State(st): State<Shared>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Reply {
    let (Some(vault), Some(attempt)) = (query.get("vault"), query.get("attempt")) else {
        return err(StatusCode::BAD_REQUEST, "missing vault or attempt");
    };
    let (vault, attempt) = (vault.clone(), attempt.clone());
    let (data, pass) = match unlocked(&st).await {
        Ok(x) => x,
        Err(e) => return e,
    };
    blocking(move || {
        let v = load_vault(&st, &data, &pass, &vault)?;
        ensure_worker(&st, &data, &pass, &vault, &attempt, v.slot)?;
        watch_control(&st, &data, &pass, &vault)?;
        let _guard = st.payment.lock().map_err(|e| e.to_string())?;
        let p = read_payment(&data, &pass, &vault, &attempt)?;
        Ok(json!({
            "sync": control_status(&st, &vault),
            "phase": reported_phase(&p),
            "chain_trust": PROVIDER_REPORTED,
            "approvals":p.approvals,"error":p.error,"failure_reason":p.failure_reason,"approval_requested":p.approval_requested,
            "signatures_received": p.signed_pczt.is_some() || p.tx_verified,
            "txid": p.txid.filter(|_| p.tx_verified), "replaces": p.replaces, "spent_by": p.replaced_by,
            "replaced_by": if p.phase == "replaced" && p.tx_verified { p.replaced_by.as_deref() } else { None },
            "intent": {
                "proposer": p.proposer,
                "signers": p.signers,
                "recipient": p.recipient,
                "amount_zat": p.amount_zat,
                "fee_zat": p.fee_zat,
                "open_approval": p.signers.is_empty(),
            },
        }))
    })
    .await
}

#[cfg(test)]
mod tests {
    #[test]
    fn draft_errors_map_to_fixed_log_reasons() {
        use crate::host::diagnostics::DraftRefusal;
        assert_eq!(draft_refusal(&format!("{} Incoming deposits need 3 confirmations before they can be spent.", crate::wallet_store::FUNDS_WAITING)),
            DraftRefusal::WaitingForConfirmations);
        assert_eq!(draft_refusal(TOO_MANY_NOTES), DraftRefusal::NoSingleNote);
        assert_eq!(draft_refusal("fund payment: insufficient balance"), DraftRefusal::InsufficientFunds);
        assert_eq!(draft_refusal("invalid amount_zat"), DraftRefusal::Other);
    }

    use super::*;
    use orchard::{
        keys::Scope,
        note::{RandomSeed, Rho},
        value::NoteValue,
        NoteVersion,
    };
    use pasta_curves::pallas;

    fn send_control(url: &str, v: &Vault, p: &Payment, kind: &str, slots: &[u16]) -> Result<(), String> {
        super::send_control(&state(Path::new("unused"), url), v, p, kind, slots)
    }

    fn sync_control(url: &str, data: &Path, pass: &str, vault: &str, v: &Vault) -> Result<(), String> {
        super::sync_control(&state(data, url), data, pass, vault, v)
    }

    #[test]
    fn touch_id_reason_names_only_amount_and_short_canonical_recipient() {
        let v = member(&Identity::new(1), &BTreeMap::new());
        let recipient = vault::unified_address(&v.fvk, v.network.network_type());
        let mut p = open_payment(&hex::encode([2; 32]), 1);
        p.recipient = recipient;
        p.amount_zat = 312_345_678;
        p.memo = "not for the system prompt".into();
        let to = v.fvk.address_at(0u64, Scope::External).to_raw_address_bytes();
        let canonical = vault::unified_receiver(to, v.network.network_type());
        assert_eq!(payment_touch_id_reason(&p, v.network).unwrap(), format!(
            "unlock signing for 3.12345678 ZEC to {}…{}", &canonical[..14], &canonical[canonical.len() - 10..],
        ));
        assert!(payment_touch_id_reason(&p, VaultNetwork::Regtest).is_err());
    }

    #[test]
    fn vault_and_payment_opens_use_separate_authentication_scopes() {
        use crate::host::{ceremony, state::scope_test::{Fixture, Scope}};
        use crate::signer::{local::{LocalSigner, RosterDecision}, secure_element::SoftwareSecureElement, DkgInput};

        let data = std::env::temp_dir().join(format!("loki-vault-open-{}", Uuid::new_v4()));
        let vault = hex::encode([73; 32]);
        let pass = "vault open fixture";
        let dir = ceremony::dir(&data, &vault).unwrap();
        let sdir = ceremony::signer_dir(&data, &vault).unwrap();

        let mut members = Vec::new();
        let mut roster = Vec::new();
        for id in 1..=3 {
            let path = if id == 1 { sdir.clone() } else { data.join(id.to_string()) };
            let mut prompts = ceremony::hosted_prompts(&path, pass, Box::new(|_| false));
            prompts.roster = Box::new(|_| RosterDecision::Match);
            let se = SoftwareSecureElement::persistent(&path, pass).unwrap();
            let mut signer = LocalSigner::create(&path, se, Network::Regtest, [73; 32], id, vault.clone(), prompts).unwrap();
            let conn = signer.connect("hosted payment", Network::Regtest, b"fixture").unwrap();
            roster.push(json!({"id": id, "signing": hex::encode(conn.member.signing), "encryption": hex::encode(conn.member.encryption)}));
            members.push((id, signer, conn.session));
        }
        let doc = serde_json::to_vec(&json!({"vault":vault,"threshold":2,"setup_version":2,"members":roster})).unwrap();
        let mut vref = None;
        for (_, signer, session) in &mut members {
            vref = Some(signer.dkg_begin(session, &doc).unwrap());
        }
        let vref = vref.unwrap();
        let mut inbox = BTreeMap::<u16, Vec<DkgInput>>::new();
        let route = |sender, wires: Vec<crate::setup_transport::DkgWire>, inbox: &mut BTreeMap<u16, Vec<DkgInput>>| {
            for wire in wires {
                for id in (1..=3).filter(|id| *id != sender && wire.recipient().is_none_or(|r| r == *id)) {
                    inbox.entry(id).or_default().push(DkgInput { sender, bytes: wire.as_bytes().to_vec() });
                }
            }
        };
        for _ in 0..6 {
            for (id, signer, session) in &mut members {
                let inputs = inbox.remove(id).unwrap_or_default();
                route(*id, signer.dkg_step(session, &vref, &inputs).unwrap(), &mut inbox);
            }
        }
        for (id, signer, session) in &mut members {
            route(*id, signer.backup(session).unwrap(), &mut inbox);
        }
        for (id, signer, session) in &mut members {
            let inputs = inbox.remove(id).unwrap_or_default();
            route(*id, signer.dkg_step(session, &vref, &inputs).unwrap(), &mut inbox);
        }
        let (public, fvk) = members[0].1.hosted_metadata().unwrap();
        drop(members);
        let se = SoftwareSecureElement::persistent(&sdir, pass).unwrap();
        let store = crate::signer::store::SignerStore::open(&sdir).unwrap();
        let (_, identity) = store.read(&se, crate::signer::store::FileKind::Identity).unwrap().unwrap();
        MemberDir::open(&data, "").write_sealed("identity.sealed", &identity, pass).unwrap();
        let network = VaultNetwork::Regtest;
        let sealed = ceremony::vault_sealed_bytes(&vault, 1, 2, 3, "fixture", &public, &fvk, 2, network).unwrap();
        dir.write_sealed("vault.sealed", &sealed, pass).unwrap();
        let slots: serde_json::Map<_, _> = roster.iter().enumerate().map(|(i, id)| ((i + 1).to_string(), json!({"identity":id}))).collect();

        let mut p = open_payment(&vault, 1);
        p.recipient = vault::unified_address(&fvk, network.network_type());
        record_consent(&data, pass, &p).unwrap();
        let payment_reason = payment_touch_id_reason(&p, network).unwrap();
        let witnesses = data.join("witnesses.json");
        let witness_config = [1, 5].map(|i| json!({
            "endpoint":"https://example.invalid", "key":vec![i; 32],
            "run":vec![i+1; 32], "mailbox":vec![i+2; 32], "read":vec![i+3; 32],
        }));
        std::fs::write(&witnesses, serde_json::to_vec(&witness_config).unwrap()).unwrap();

        for (unwraps, name, expected_reason) in [(4, "Shared reserve", "open vault “Shared reserve”"),
            (1, "Hidden\nname", "open vault 49494949")]
        {
            if unwraps == 1 {
                for file in ["identity.sealed", "roster.sealed", "setup.sealed"] {
                    std::fs::remove_file(sdir.join(file)).unwrap();
                }
                std::fs::remove_file(dir.path().join("ceremony.sealed")).unwrap();
            }
            dir.write_sealed("ceremony.sealed", &serde_json::to_vec(&json!({
                "vault":vault,"name":name,"my_slot":1,"threshold":2,"slots":slots,
            })).unwrap(), pass).unwrap();
            let mut config = crate::host::config_from_args(&["--data".into(), data.to_str().unwrap().into(), "--port".into(), "0".into()]).unwrap();
            config.native = true;
            config.secure_element = "apple".into();
            config.nonce_witnesses = Some(witnesses.clone());
            let st = std::sync::Arc::new(AppState::new(config));
            let fixture = Fixture::install(&data);
            let view_scope = Scope { reason: Some(expected_reason.into()), unwraps, closed: true };
            let v = load_vault(&st, &data, pass, &vault).unwrap();
            assert_eq!(v.fvk.to_bytes(), fvk.to_bytes());
            load_vault(&st, &data, pass, &vault).unwrap();
            assert_eq!(fixture.scopes(), [view_scope.clone()], "a warm vault cache must not reopen the key");

            let (v, opened) = load_vault_for_approval(&st, &data, pass, &p).unwrap();
            let signer = payment_signer_for_round(&st, &data, pass, &p, &v, Box::new(|_| false), opened).unwrap();
            let mut payment_scope = Scope { reason: Some(payment_reason.clone()), unwraps, closed: false };
            assert_eq!(fixture.scopes(), [view_scope.clone(), payment_scope.clone()]);
            drop(signer);
            payment_scope.closed = true;

            st.viewing_keys.lock().unwrap().clear();
            let (v, opened) = load_vault_for_approval(&st, &data, pass, &p).unwrap();
            let signer = payment_signer_for_round(&st, &data, pass, &p, &v, Box::new(|_| false), opened).unwrap();
            drop(signer);
            assert_eq!(fixture.scopes(), [view_scope, payment_scope.clone(), payment_scope]);
        }
        std::fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn signer_reviews_candidate_effects_before_signing() {
        let (shares, public) = frost::keys::generate_with_dealer(
            3,
            2,
            frost::keys::IdentifierList::Default,
            &mut OsRng,
        )
        .unwrap();
        let key = frost::keys::KeyPackage::try_from(
            shares[&frost::Identifier::try_from(1u16).unwrap()].clone(),
        )
        .unwrap();
        let ak: [u8; 32] = public
            .verifying_key()
            .serialize()
            .unwrap()
            .try_into()
            .unwrap();
        let fvk = zip2005::frost_viewing_key(&ak, &[42u8; 32]).unwrap();
        let rho = Rho::from_bytes(&[1u8; 32]).unwrap();
        let rseed = RandomSeed::from_bytes([2u8; 32], &rho).unwrap();
        let note = orchard::Note::from_parts(
            fvk.address_at(0u64, Scope::External),
            NoteValue::from_raw(625_000_000),
            rho,
            rseed,
            NoteVersion::V3,
        )
        .unwrap();
        let to = fvk.address_at(7u64, Scope::External);
        let recipient = vault::unified_receiver(
            to.to_raw_address_bytes(),
            VaultNetwork::Testnet.network_type(),
        );
        let mut inputs = CandidateInputs {
            vault_fvk: &fvk,
            notes: vec![note],
            recipient: to,
            amount: Zatoshis::const_from_u64(40_000_000),
            memo: MemoBytes::from_bytes(b"reviewed memo").unwrap(),
            change: Zatoshis::ZERO,
            target_height: TESTNET_NU7_BIRTH + 1,
            expiry_height: TESTNET_NU7_BIRTH + 1_152,
        };
        let fee_zat: u64 = quote_fee(&VaultNetwork::Testnet, &inputs).unwrap().into();
        let change_zat = 625_000_000 - 40_000_000 - fee_zat;
        inputs.change = Zatoshis::from_u64(change_zat).unwrap();
        let built = crate::candidate::build_candidate(
            &VaultNetwork::Testnet,
            &inputs,
            &[pallas::Scalar::from(3)],
            rand_zp::rand_core::UnwrapErr(rand_zp::rngs::SysRng),
        )
        .unwrap();
        let pczt = pczt::roles::creator::Creator::build_from_parts(built.pczt_parts)
            .unwrap()
            .serialize()
            .unwrap();
        let identity = Identity::new(1);
        let v = Vault {
            name: "Test vault".into(),
            native: false,
            network: VaultNetwork::Testnet,
            fvk,
            public,
            identity,
            threshold: 2,
            slot: 1,
            peers: BTreeMap::new(),
            birth_height: TESTNET_NU7_BIRTH,
        };
        let mut p = Payment {
            attempt: hex::encode([1u8; 32]),
            vault: hex::encode([2u8; 32]),
            proposer: 1,
            recipient,
            amount_zat: 40_000_000,
            memo: "reviewed memo".into(),
            fee_zat,
            change_zat,
            note_selection: vec![hex::encode(note.nullifier(&v.fvk).to_bytes())],
            target_height: TESTNET_NU7_BIRTH + 1,
            expiry_height: TESTNET_NU7_BIRTH + 1_152,
            signers: vec![1, 2],
            phase: "signing".into(),
            session_id: None,
            control_session_id: None,
            approvals: Vec::new(),
            start_requested: false,
            coordinator_secret: None,
            review_token: None,
            approval_requested: false,
            approval_started: false,
            txid: None,
            signed_pczt: None,
            raw_tx: None,
            error: None,
            ..Default::default()
        };
        review_candidate(&pczt, &p, &v).unwrap();

        let unverified = pczt::roles::redactor::Redactor::new(pczt::Pczt::parse(&pczt).unwrap())
            .redact_ironwood_with(|mut bundle| bundle.redact_actions(|mut action| action.clear_rcv()))
            .finish()
            .serialize()
            .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let notice: super::super::LocalNotice = std::sync::Arc::new(move |kind, message| {
            tx.send((kind.to_owned(), message.to_owned())).unwrap();
            false
        });
        let on_refusal = |error: &SignerError| notice_signing_refusal(Some(&notice), error);
        let error = review_candidate(&unverified, &p, &v).inspect_err(&on_refusal).unwrap_err();
        assert!(matches!(&error, SignerError::FeeUnverified(_)));
        assert_eq!(error.to_string(), "action 0 value commitment: MissingValueCommitTrapdoor");
        assert_eq!(rx.try_recv().unwrap(), ("payment-fee-unverified".into(), String::new()));
        on_refusal(&SignerError::Other(error.to_string()));
        assert!(rx.try_recv().is_err());

        p.signing_expiry = Some(p.expiry_height - 1);
        assert!(review_candidate(&pczt, &p, &v).is_err());
        p.signing_expiry = Some(p.expiry_height);
        review_candidate(&pczt, &p, &v).unwrap();
        p.amount_zat += 1;
        assert!(review_candidate(&pczt, &p, &v).is_err());
    }

    fn member(identity: &Identity, peers: &BTreeMap<u16, PublicIdentity>) -> Vault {
        let (shares, public) = frost::keys::generate_with_dealer(
            3,
            2,
            frost::keys::IdentifierList::Default,
            &mut OsRng,
        )
        .unwrap();
        let key = frost::keys::KeyPackage::try_from(shares.into_values().next().unwrap()).unwrap();
        let ak: [u8; 32] = public
            .verifying_key()
            .serialize()
            .unwrap()
            .try_into()
            .unwrap();
        Vault {
            name: "Test vault".into(),
            native: false,
            network: VaultNetwork::Testnet,
            fvk: zip2005::frost_viewing_key(&ak, &[42u8; 32]).unwrap(),
            public,
            identity: Identity::from_secret_bytes(&identity.to_secret_bytes()).unwrap(),
            threshold: 2,
            slot: identity.public().id,
            peers: peers.clone(),
            birth_height: TESTNET_NU7_BIRTH,
        }
    }

    #[test]
    fn hosted_signing_refuses_without_nonce_witnesses() {
        let data = std::env::temp_dir().join(format!("loki-no-witness-{}", Uuid::new_v4()));
        let identity = Identity::new(1);
        let peers = BTreeMap::from([(1, identity.public())]);
        let v = Arc::new(member(&identity, &peers));
        let p = open_payment(&hex::encode([2; 32]), 1);
        let config = crate::host::config_from_args(&[
            "--data".into(), data.to_str().unwrap().into(), "--port".into(), "0".into(),
            "--frostd-url".into(), "http://127.0.0.1:9".into(),
        ]).unwrap();
        let approval: crate::host::LocalApproval = Arc::new(|_, _| super::super::ApprovalAnswer::Approve);
        let st = std::sync::Arc::new(AppState { approval: Some(approval), ..AppState::new(config) });
        let refused = sign(&st, &data, "pass", &p, &v, None, &|| Ok(())).unwrap_err();
        assert!(refused.contains("--nonce-witnesses"), "{refused}");
        assert!(!data.exists(), "nothing was written");
    }

    fn open_payment(vault: &str, proposer: u16) -> Payment {
        Payment {
            attempt: hex::encode([1; 32]),
            vault: vault.to_owned(),
            proposer,
            recipient: "uregtest1recipient".into(),
            amount_zat: 100_000,
            memo: "private control notice".into(),
            fee_zat: 10_000,
            change_zat: 1,
            note_selection: vec![hex::encode([5; 32])],
            target_height: TESTNET_NU7_BIRTH + 1,
            expiry_height: TESTNET_NU7_BIRTH + 1152,
            signers: Vec::new(),
            phase: "signing".into(),
            session_id: None,
            control_session_id: None,
            approvals: Vec::new(),
            start_requested: false,
            coordinator_secret: None,
            review_token: None,
            approval_requested: false,
            approval_started: false,
            txid: None,
            signed_pczt: None,
            raw_tx: None,
            error: None,
            ..Default::default()
        }
    }

    fn state(data: &Path, frostd_url: &str) -> Shared {
        use crate::host::state::{AppState, Config};
        let approval: crate::host::LocalApproval = Arc::new(|_, _| super::super::ApprovalAnswer::Approve);
        std::sync::Arc::new(AppState { approval: Some(approval), ..AppState::new(Config {
            registration: None, native: false,
            data: data.to_owned(),
            port: 0,
            bind: "127.0.0.1".parse().unwrap(),
            peer_port: None,
            advertise_url: None,
            network: "testnet".into(),
            lightwalletd: None,
            transport: "frostd".into(),
            secure_element: "software".into(),
            operator_bundle: None,
            nonce_witnesses: std::env::var_os("LOKI_NONCE_WITNESSES").map(Into::into),
            operator_key: None,
            enrollment_issuer: None,
            development_http: true,
            token: "disposable".into(),
            frostd_url: frostd_url.into(),
            peers: BTreeMap::new(),
            loopback_peers: true,
        }) })
    }

    fn payment_fixture(st: &AppState, vault: &str, slot: u16, roster: &[Identity]) -> FullViewingKey {
        use crate::signer::{local::encode_share, store::{FileKind, SignerStore}};
        let data = &st.config.data;
        let identity = &roster[usize::from(slot - 1)];
        std::fs::create_dir_all(data.join("vaults")).unwrap();
        MemberDir::create(data, ".").unwrap().write_sealed("identity.sealed", &identity.to_secret_bytes(), "pass").unwrap();
        let dir = MemberDir::create(&data.join("vaults"), vault).unwrap();
        let slots = roster.iter().map(|identity| {
            let peer = identity.public();
            (peer.id, json!({ "identity": { "id": peer.id, "signing": hex::encode(peer.signing), "encryption": hex::encode(peer.encryption) } }))
        }).collect::<BTreeMap<_, _>>();
        dir.write_sealed("ceremony.sealed", &serde_json::to_vec(&json!({
            "vault": vault, "my_slot": slot, "threshold": 2, "slots": slots,
        })).unwrap(), "pass").unwrap();
        let (shares, public) = frost::keys::generate_with_dealer(3, 2, frost::keys::IdentifierList::Default, OsRng).unwrap();
        let share = frost::keys::KeyPackage::try_from(shares[&frost::Identifier::try_from(slot).unwrap()].clone()).unwrap();
        let vs = [42u8; 32];
        let ak = public.verifying_key().serialize().unwrap().try_into().unwrap();
        let fvk = zip2005::frost_viewing_key(&ak, &vs).unwrap();
        let sealed = super::super::ceremony::vault_sealed_bytes(vault, slot, 2, 3, "fixture", &public, &fvk, TESTNET_NU7_BIRTH, VaultNetwork::Testnet).unwrap();
        dir.write_sealed("vault.sealed", &sealed, "pass").unwrap();
        let signer_dir = super::super::ceremony::signer_dir(data, vault).unwrap();
        let store = SignerStore::create(&signer_dir, Network::Testnet, hex32(vault).unwrap(), slot).unwrap();
        let se = st.config.open_secure_element(&signer_dir, "pass").unwrap();
        let share = encode_share(&share.serialize().unwrap(), &public.serialize().unwrap(), &vs);
        store.write(&se, FileKind::Share, 0, &share).unwrap();
        fvk
    }

    #[test]
    fn native_lock_drains_an_unsettled_payment_and_reopens_offline() {
        use crate::host::native_member::{request_stop, run_native, wallet_request, TEST_MEMBER};
        let _member = TEST_MEMBER.lock().unwrap();
        let data = std::env::temp_dir().join(format!("loki-lock-watch-{}", Uuid::new_v4()));
        let vault = hex::encode([2; 32]);
        let mut st = std::sync::Arc::into_inner(state(&data, "http://127.0.0.1:1")).unwrap();
        st.config.native = true;
        let roster: Vec<_> = (1..=3).map(Identity::new).collect();
        let fvk = payment_fixture(&st, &vault, 1, &roster);
        let mut failed = open_payment(&vault, 1);
        failed.recipient = vault::unified_address(&fvk, VaultNetwork::Testnet.network_type());
        failed.phase = "failed".into();
        failed.error = Some("review refused".into());
        failed.approval_started = true;
        failed.session_id = Some(Uuid::new_v4());
        failed.control_session_id = Some(Uuid::new_v4());
        save_payment(&data, "pass", &failed).unwrap();
        let mut waiting = failed.clone();
        waiting.attempt = hex::encode([3; 32]);
        waiting.phase = "signing".into();
        waiting.error = None;
        waiting.approval_started = false;
        waiting.approval_requested = true;
        waiting.approvals = vec![1];
        save_payment(&data, "pass", &waiting).unwrap();

        crate::profile::create(&data, "pass", "Test member").unwrap();
        super::super::registration::save_coordinator(&data, "https://127.0.0.1:1", 7).unwrap();
        for watch in [true, false] {
            let mut st = std::sync::Arc::into_inner(state(&data, "http://127.0.0.1:1")).unwrap();
            st.config.native = true;
            st.config.registration = Some(crate::host::RegistrationConfig::resume(&data, false).unwrap());
            let (ready, started) = std::sync::mpsc::channel();
            let (done, stopped) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                let notice: crate::host::LocalNotice = std::sync::Arc::new(move |kind, _| {
                    if kind == "ready" { ready.send(()).unwrap(); }
                    true
                });
                done.send(run_native(st.config, Zeroizing::new("pass".into()), notice,
                    std::sync::Arc::new(|_, _| crate::host::ApprovalAnswer::Refuse), std::sync::Arc::new(|_| crate::host::RosterAnswer::NoAnswer), None, None)).unwrap();
            });
            started.recv_timeout(Duration::from_secs(10)).unwrap();
            assert_eq!(wallet_request("status", None, false)["status"], 200);
            if watch {
                let payments = wallet_request(&format!("payments?vault={vault}"), None, false);
                assert_eq!(payments["status"], 200, "{payments}");
                std::thread::sleep(Duration::from_millis(500));
            }
            let lock = std::time::Instant::now();
            assert!(request_stop());
            assert_eq!(wallet_request("status", None, false)["status"], 401);
            stopped.recv_timeout(Duration::from_secs(5)).expect("native stop must drain before the next 30s scan").unwrap();
            eprintln!("native lock with watch={watch}: {:?}", lock.elapsed());
            worker.join().unwrap();
        }
        assert_eq!(read_payment(&data, "pass", &vault, &failed.attempt).unwrap().phase, "failed");
        assert_eq!(read_payment(&data, "pass", &vault, &waiting.attempt).unwrap().phase, "signing");
        std::fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn testnet_cosigner_persists_refusal_while_its_chain_is_unavailable() {
        let Ok(url) = std::env::var("FROSTD_URL") else { return; };
        let root = std::env::temp_dir().join(format!("loki-peer-refusal-{}", Uuid::new_v4()));
        let (a, b) = (root.join("proposer"), root.join("cosigner"));
        let mut sender = std::sync::Arc::into_inner(state(&a, &url)).unwrap();
        sender.config.native = true;
        let receiver = state(&b, &url);
        let vault = hex::encode([2; 32]);
        let roster: Vec<_> = (1..=3).map(Identity::new).collect();
        let fvk = payment_fixture(&sender, &vault, 1, &roster);
        payment_fixture(&receiver, &vault, 2, &roster);
        let peers: Vec<_> = roster.iter().map(|identity| Peer(identity.public().encryption)).collect();
        let mut control = relay(&roster[0], &url).unwrap();
        let channel = control.open(&peers, 4).unwrap();
        let mut attempt = open_payment(&vault, 1);
        attempt.recipient = vault::unified_address(&fvk, VaultNetwork::Testnet.network_type());
        attempt.session_id = Some(Uuid::new_v4());
        attempt.control_session_id = Some(channel.session_id());
        attempt.signers = vec![1, 2];
        attempt.approval_started = true;
        attempt.approval_requested = true;
        save_payment(&a, "pass", &attempt).unwrap();
        let mut copy = attempt.clone();
        copy.phase = "approved".into();
        save_payment(&b, "pass", &copy).unwrap();
        let sender = std::sync::Arc::new(sender);
        sender.stopping.send_replace(true);
        let error = "native reviewer refused";
        record_failure(&sender, &a, "pass", &vault, &attempt.attempt, error.into(), Some(FailureReason::Refused));
        assert_eq!(read_payment(&a, "pass", &vault, &attempt.attempt).unwrap().error.as_deref(), Some(error));
        assert_eq!(read_payment(&b, "pass", &vault, &attempt.attempt).unwrap().phase, "approved");
        *receiver.session.blocking_write() = Some(super::super::state::Session { data: b.clone(), passphrase: Zeroizing::new("pass".into()) });
        let rt = runtime().unwrap();
        {
            let _entered = rt.enter();
            watch_chain(&receiver, &b, "pass", &vault).unwrap();
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let persisted = loop {
            let saved = read_payment(&b, "pass", &vault, &attempt.attempt).unwrap();
            if saved.phase == "failed" || std::time::Instant::now() >= deadline { break saved; }
            std::thread::sleep(Duration::from_millis(50));
        };
        receiver.stopping.send_replace(true);
        drop(rt);
        assert_eq!(persisted.phase, "failed");
        assert_eq!(persisted.attempt, attempt.attempt);
        assert_eq!(persisted.control_session_id, attempt.control_session_id);
        assert_eq!(persisted.failure_reason, Some(FailureReason::Refused));
        assert!(persisted.error.unwrap().contains("Member 1 refused or failed"));
        assert!(persisted.txid.is_none() && persisted.raw_tx.is_none() && persisted.signed_pczt.is_none());
        control.close(channel).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cancel_is_refused_once_signing_started_or_a_share_was_released() {
        let data = std::env::temp_dir().join(format!("loki-cancel-refused-{}", Uuid::new_v4()));
        let identities: Vec<_> = (1..=3).map(Identity::new).collect();
        let peers: BTreeMap<_, _> = identities
            .iter()
            .map(|i| (i.public().id, i.public()))
            .collect();
        let a = member(&identities[0], &peers);
        let b = member(&identities[1], &peers);
        let st = state(&data, "http://127.0.0.1:9");
        let vault = hex::encode([2; 32]);
        let mut p = open_payment(&vault, 1);
        p.session_id = Some(Uuid::new_v4());
        p.control_session_id = Some(Uuid::new_v4());
        p.approval_requested = true;
        p.approvals = vec![1, 2];
        p.signers = vec![1, 2];
        st.active_payments
            .lock()
            .unwrap()
            .insert(format!("{vault}/{}", p.attempt));
        assert!(discardable(&data, &p).is_ok());
        let refused = |p: &Payment, v: &Vault, reason: &str| {
            save_payment(&data, "pass", p).unwrap();
            let error = stop_payment(&st, &data, "pass", v, &mut p.clone()).unwrap_err();
            assert!(error.contains(reason), "{error}");
            let saved = read_payment(&data, "pass", &vault, &p.attempt).unwrap();
            assert_eq!(saved.phase, "signing");
            assert_eq!(saved.session_id, p.session_id);
        };
        refused(&p, &b, "only the proposer");
        p.approval_started = true;
        assert!(discardable(&data, &p).is_err());
        refused(&p, &a, "signing already started");
        p.approval_started = false;
        let nonce_dir = member_dir(&data, &vault)
            .unwrap()
            .path()
            .join("signer-nonces");
        std::fs::create_dir_all(&nonce_dir).unwrap();
        std::fs::write(
            nonce_dir.join(format!("{}{}.burn", p.attempt, p.attempt)),
            b"burned",
        )
        .unwrap();
        assert!(discardable(&data, &p).is_err());
        refused(&p, &a, "signature share was released");
        std::fs::remove_dir_all(data).unwrap();
    }

    #[tokio::test]
    async fn approve_needs_the_reviewed_intent_hash_and_records_nothing_without_it() {
        let data = std::env::temp_dir().join(format!("loki-consent-approve-{}", Uuid::new_v4()));
        let st = state(&data, "http://127.0.0.1:9");
        *st.session.write().await = Some(crate::host::state::Session {
            data: data.clone(),
            passphrase: Zeroizing::new("pass".into()),
        });
        let vault = hex::encode([2; 32]);
        let mut p = open_payment(&vault, 1);
        p.session_id = Some(Uuid::new_v4());
        p.control_session_id = Some(Uuid::new_v4());
        p.review_token = Some("token".into());
        save_payment(&data, "pass", &p).unwrap();
        let mut other = p.clone();
        other.amount_zat += 1;
        for hash in [None, Some(intent_hash(&other))] {
            let mut body = json!({"vault":vault,"attempt":p.attempt,"review_token":"token"});
            if let Some(hash) = hash {
                body["intent_hash"] = json!(hash);
            }
            let reply = approve(State(st.clone()), Json(body)).await;
            assert_eq!(reply.0, StatusCode::BAD_REQUEST);
            let saved = read_payment(&data, "pass", &vault, &p.attempt).unwrap();
            assert!(!saved.approval_requested && saved.approvals.is_empty());
            assert_eq!(saved.review_token, p.review_token);
            assert!(!payment_dir(&data, &vault)
                .unwrap()
                .exists(&format!("{}.consent", p.attempt)));
        }
        std::fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn signer_approval_binds_consent_candidate_sighash_and_terms() {
        let data = std::env::temp_dir().join(format!("loki-consent-policy-{}", Uuid::new_v4()));
        let identity = Identity::new(1);
        let v = member(&identity, &BTreeMap::new());
        let vault = hex::encode([2; 32]);
        let mut p = open_payment(&vault, 1);
        p.recipient = vault::unified_address(&v.fvk, v.network.network_type());
        let attempt = hex32(&p.attempt).unwrap();
        let candidate = CandidateRef { vault_id: [2; 32], payment_id: attempt, attempt_id: attempt };
        let sighash = [9u8; 32];
        let view = crate::signer::wysiwys::PaymentView {
            to: vault::orchard_receiver_from_ua(&p.recipient, v.network.network_type())
                .unwrap()
                .to_raw_address_bytes(),
            amount_zat: p.amount_zat,
            fee_zat: p.fee_zat,
            change_zat: p.change_zat,
            memo: MemoBytes::from_bytes(p.memo.as_bytes()).unwrap().as_array().to_vec(),
            expiry_height: tx_expiry(&p),
            network_branch_id: 0,
            fee_verified: true,
        };
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let member_says = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let dialog: super::super::LocalApproval = {
            let (asked, member_says) = (asked.clone(), member_says.clone());
            std::sync::Arc::new(move |_, _| {
                asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if member_says.load(Ordering::SeqCst) { super::super::ApprovalAnswer::Approve }
                else { super::super::ApprovalAnswer::Refuse }
            })
        };
        let native = || super::super::approval_policy(Some(dialog.clone()), Network::Testnet, 1, None);
        let mut policy = payment_approval(&data, "pass", &p, &v.network, native(), None, None).unwrap();
        let mut approves = |candidate: &CandidateRef, sighash: [u8; 32], view: &crate::signer::wysiwys::PaymentView| {
            policy(&crate::signer::local::ApprovalRequest { candidate, sighash, view })
        };
        assert!(!approves(&candidate, sighash, &view));
        record_consent(&data, "pass", &p).unwrap();
        assert!(!approves(&candidate, sighash, &view));
        pin_sighash(&data, "pass", &p, sighash).unwrap();
        assert!(pin_sighash(&data, "pass", &p, [8; 32]).is_err());
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(approves(&candidate, sighash, &view));
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
        member_says.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(!approves(&candidate, sighash, &view));
        member_says.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(!approves(&candidate, [8; 32], &view));
        let mut other = candidate;
        other.attempt_id = [3; 32];
        assert!(!approves(&other, sighash, &view));
        let mut changed = view.clone();
        changed.amount_zat += 1;
        assert!(!approves(&candidate, sighash, &changed));
        let mut changed = view.clone();
        changed.to = v.fvk.address_at(7u64, Scope::External).to_raw_address_bytes();
        assert!(!approves(&candidate, sighash, &changed));
        let mut changed = view.clone();
        changed.expiry_height += 1;
        assert!(!approves(&candidate, sighash, &changed));
        let mut terms = p.clone();
        terms.amount_zat += 1;
        assert!(record_consent(&data, "pass", &terms).is_err());
        let mut policy = payment_approval(&data, "pass", &terms, &v.network, native(), None, None).unwrap();
        changed = view.clone();
        changed.amount_zat = terms.amount_zat;
        let request = crate::signer::local::ApprovalRequest { candidate: &candidate, sighash, view: &changed };
        assert!(!policy(&request));
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 2);
        let mut headless = payment_approval(&data, "pass", &p, &v.network,
            super::super::approval_policy(None, Network::Testnet, 1, None), None, None).unwrap();
        assert!(!headless(&crate::signer::local::ApprovalRequest { candidate: &candidate, sighash, view: &view }));

        let st = state(&data, "http://127.0.0.1:9");
        *st.session.blocking_write() = Some(crate::host::state::Session {
            data: data.clone(), passphrase: Zeroizing::new("pass".into()),
        });
        save_payment(&data, "pass", &p).unwrap();
        let mut cancelled = p.clone();
        cancelled.phase = "cancelled".into();
        let root = data.clone();
        let answer = Box::new(move |_: &crate::signer::local::ApprovalRequest<'_>| {
            save_payment(&root, "pass", &cancelled).unwrap();
            true
        });
        let mut late = payment_approval(&data, "pass", &p, &v.network, answer, Some(&st), None).unwrap();
        assert!(!late(&crate::signer::local::ApprovalRequest { candidate: &candidate, sighash, view: &view }));
        save_payment(&data, "pass", &p).unwrap();
        let mut remotely_closed = payment_approval(&data, "pass", &p, &v.network, native(), Some(&st),
            Some(Box::new(|| false))).unwrap();
        assert!(!remotely_closed(&crate::signer::local::ApprovalRequest { candidate: &candidate, sighash, view: &view }));
        std::fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn payment_approval_failure_reason_is_fixed_and_optional() {
        let deadline = RoundError::ReceiveDeadline { received: 1, expected: 2, shares: true };
        assert_eq!(round_approval_end(&deadline, true), ApprovalEnd::LocalTimeout);
        assert_eq!(round_approval_end(&deadline, false), ApprovalEnd::ShareDeadline);
        assert_eq!(round_approval_end(&RoundError::Other(deadline.into()), true), ApprovalEnd::Failed);
        for (wire, expected, copy) in [
            (json!("approval_timeout"), Some(FailureReason::ApprovalTimeout), "Another member did not answer"),
            (json!("refused"), Some(FailureReason::Refused), "Another member refused"),
            (json!("share_deadline"), Some(FailureReason::ShareDeadline), "The signing round timed out"),
            (json!("private error"), None, "The signing attempt could not be completed"),
            (Value::Null, None, "The signing attempt could not be completed"),
        ] {
            let mut p = Payment::default();
            let body = json!({"failure_reason":wire,"error":"private error"});
            record_peer_failure(&mut p, 3, true, &body);
            assert_eq!(p.phase, "failed");
            assert_eq!(p.failure_reason, expected);
            let error = p.error.as_deref().unwrap();
            assert!(error.starts_with(copy));
            assert!(!error.contains("private error"));
            record_peer_failure(&mut p, 3, false, &body);
            assert!(p.error.unwrap().starts_with("Member 3 refused or failed"));
        }
    }

    #[test]
    fn payment_approval_refresh_allows_relay_error_but_stops_on_authenticated_failure() {
        use axum::{http::HeaderMap, routing::post, Router};
        use std::sync::atomic::AtomicUsize;

        let a = Identity::new(1);
        let b = Identity::new(2);
        let mut v = member(&b, &BTreeMap::from([(1, a.public()), (2, b.public())]));
        v.native = true;
        let mut p = open_payment(&hex::encode([2; 32]), 1);
        p.recipient = vault::unified_address(&v.fvk, v.network.network_type());
        p.session_id = Some(Uuid::new_v4());
        let control = Uuid::new_v4();
        p.control_session_id = Some(control);
        p.signers = vec![1, 2];
        let body = json!({"kind":"failed", "hash":intent_hash(&p), "intent":public_intent(&p),
            "failure_reason":"approval_timeout"});
        let context = control_context(&p.vault, control, 1, 2).unwrap();
        let sealed = SealedPeer::seal(&a, &b.public(), &context, MessageKind::PeerReply, &serde_json::to_vec(&body).unwrap()).unwrap();
        let message = json!({"sender":hex::encode(a.public().encryption),"msg":hex::encode(Outbound::Peer(sealed).to_bytes().unwrap())});
        let requests = Arc::new(AtomicUsize::new(0));
        let token = Uuid::new_v4();
        let app = Router::new()
            .route("/challenge", post(|| async { Json(json!({"challenge":Uuid::new_v4()})) }))
            .route("/login", post(move || async move { Json(json!({"access_token":token})) }))
            .route("/receive", post({
                let requests = requests.clone();
                move |headers: HeaderMap, Json(body): Json<Value>| {
                    let (requests, message) = (requests.clone(), message.clone());
                    async move {
                        assert_eq!(headers["authorization"].to_str().unwrap(), format!("Bearer {token}"));
                        assert_eq!(body, json!({"session_id":control,"as_coordinator":false}));
                        if requests.fetch_add(1, Ordering::SeqCst) == 0 {
                            (StatusCode::BAD_GATEWAY, Json(Value::Null))
                        } else {
                            (StatusCode::OK, Json(json!({"msgs":[message]})))
                        }
                    }
                }
            }));
        let rt = tokio::runtime::Runtime::new().unwrap();
        let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = rt.spawn(async move { axum::serve(listener, app).await.unwrap() });

        let data = std::env::temp_dir().join(format!("loki-fresh-status-{}", Uuid::new_v4()));
        std::fs::create_dir_all(data.join("vaults").join(&p.vault)).unwrap();
        save_payment(&data, "pass", &p).unwrap();
        let st = state(&data, &url);
        *st.session.blocking_write() = Some(super::super::state::Session {
            data: data.clone(), passphrase: Zeroizing::new("pass".into()),
        });
        let approval = ApprovalAttempt::named(v.name.clone());
        let tx = relay(&b, &url).unwrap();
        refresh_approval(&st, &data, "pass", &p, &v, &tx, &approval).unwrap();
        assert_eq!(approval.ended(), None);
        assert!(refresh_approval(&st, &data, "pass", &p, &v, &tx, &approval).is_err());
        assert_eq!(requests.load(Ordering::SeqCst), 2);
        assert_eq!(approval.ended(), Some(ApprovalEnd::PeerTimeout));
        let failed = read_payment(&data, "pass", &p.vault, &p.attempt).unwrap();
        assert!(failed.error.unwrap().starts_with("Another member did not answer"));
        server.abort();
        std::fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn testnet_discard_can_resume_when_frostd_lost_the_sessions() {
        let Ok(url) = std::env::var("FROSTD_URL") else { return };
        let data = std::env::temp_dir().join(format!("loki-discard-lost-{}", Uuid::new_v4()));
        let a = Identity::new(1);
        let b = Identity::new(2);
        let peers = BTreeMap::from([(1, a.public()), (2, b.public())]);
        let everyone = peers.values().map(|m| Peer(m.encryption)).collect::<Vec<_>>();
        let v = member(&a, &peers);
        let coord = Identity::new(0);
        let mut signing = relay(&coord, &url).unwrap();
        let mut control = relay(&a, &url).unwrap();
        let st = state(&data, &url);
        let vault = hex::encode([2; 32]);
        for (i, phase) in ["signing", "discarding"].into_iter().enumerate() {
            let mut p = open_payment(&vault, 1);
            p.attempt = hex::encode([i as u8 + 1; 32]);
            p.phase = phase.into();
            p.coordinator_secret = Some(hex::encode(coord.to_secret_bytes()));
            let signing_ch = signing.open(&everyone, 4).unwrap();
            let control_ch = control.open(&everyone, 4).unwrap();
            p.session_id = Some(signing_ch.session_id());
            p.control_session_id = Some(control_ch.session_id());
            save_payment(&data, "pass", &p).unwrap();
            signing.close(signing_ch).unwrap();
            control.close(control_ch).unwrap();
            let error = send_control(&url, &v, &p, "cancelled", &[2]).unwrap_err();
            assert!(error.contains("session was not found"), "{error}");

            let mut p = read_payment(&data, "pass", &vault, &p.attempt).unwrap();
            stop_payment(&st, &data, "pass", &v, &mut p).unwrap();
            let saved = read_payment(&data, "pass", &vault, &p.attempt).unwrap();
            assert_eq!(saved.phase, "discarding");
            assert!(saved.session_id.is_none(), "safe to proceed with the local release");
        }
        std::fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn testnet_proposer_cancels_an_open_request_and_every_member_drops_it() {
        let Ok(url) = std::env::var("FROSTD_URL") else {
            return;
        };
        let identities: Vec<_> = (1..=4).map(Identity::new).collect();
        let peers: BTreeMap<_, _> = identities
            .iter()
            .map(|i| (i.public().id, i.public()))
            .collect();
        let m: Vec<_> = identities.iter().map(|i| member(i, &peers)).collect();
        let dirs: Vec<_> = (0..4)
            .map(|_| std::env::temp_dir().join(format!("loki-cancel-{}", Uuid::new_v4())))
            .collect();
        let vault = hex::encode([2; 32]);
        let mut p = open_payment(&vault, 1);
        p.recipient = vault::unified_address(&m[0].fvk, m[0].network.network_type());
        let everyone: Vec<_> = peers.values().map(|m| Peer(m.encryption)).collect();
        let coord = Identity::new(0);
        let mut signing = relay(&coord, &url).unwrap();
        let signing_ch = signing.open(&everyone, 4).unwrap();
        p.session_id = Some(signing_ch.session_id());
        p.coordinator_secret = Some(hex::encode(coord.to_secret_bytes()));
        let mut control = relay(&m[0].identity, &url).unwrap();
        let control_ch = control.open(&everyone, 4).unwrap();
        p.control_session_id = Some(control_ch.session_id());
        p.approval_requested = true;
        record_approval(&mut p, 1);
        save_payment(&dirs[0], "pass", &p).unwrap();
        let st = state(&dirs[0], &url);
        st.active_payments
            .lock()
            .unwrap()
            .insert(format!("{vault}/{}", p.attempt));
        send_control(&url, &m[0], &p, "intent", &members(&m[0])).unwrap();
        for i in 1..4 {
            sync_control(&url, &dirs[i], "pass", &vault, &m[i]).unwrap();
            assert_eq!(pending_for(&dirs[i], "pass", &vault, m[i].slot).unwrap().len(), 1);
        }
        let mut local = read_payment(&dirs[1], "pass", &vault, &p.attempt).unwrap();
        local.approval_requested = true;
        record_approval(&mut local, 2);
        save_payment(&dirs[1], "pass", &local).unwrap();
        local = read_payment(&dirs[3], "pass", &vault, &p.attempt).unwrap();
        local.phase = "not_selected".into();
        save_payment(&dirs[3], "pass", &local).unwrap();

        send_control(&url, &m[1], &p, "cancelled", &members(&m[1])).unwrap();
        for i in 2..4 {
            sync_control(&url, &dirs[i], "pass", &vault, &m[i]).unwrap();
        }
        assert_eq!(pending_for(&dirs[2], "pass", &vault, 3).unwrap().len(), 1);
        assert_eq!(
            read_payment(&dirs[3], "pass", &vault, &p.attempt)
                .unwrap()
                .phase,
            "not_selected"
        );

        stop_payment(&st, &dirs[0], "pass", &m[0], &mut p).unwrap();
        let proposer = read_payment(&dirs[0], "pass", &vault, &p.attempt).unwrap();
        assert_eq!(proposer.phase, "discarding");
        assert!(proposer.session_id.is_none());
        assert!(!signing
            .list_sessions()
            .unwrap()
            .contains(&signing_ch.session_id()));
        for i in 1..4 {
            sync_control(&url, &dirs[i], "pass", &vault, &m[i]).unwrap();
            let copy = read_payment(&dirs[i], "pass", &vault, &p.attempt).unwrap();
            assert_eq!(copy.phase, "cancelled", "member {}", m[i].slot);
            assert!(pending_for(&dirs[i], "pass", &vault, m[i].slot)
                .unwrap()
                .is_empty());
        }
        for (n, replaces) in [(4u8, None), (5, Some(Replaces { attempt: p.attempt.clone(), cancel: false }))] {
            let mut again = open_payment(&vault, 1);
            again.recipient = p.recipient.clone();
            again.attempt = hex::encode([n; 32]);
            again.replaces = replaces;
            again.session_id = Some(Uuid::new_v4());
            let again_ch = control.open(&everyone, 4).unwrap();
            again.control_session_id = Some(again_ch.session_id());
            send_control(&url, &m[0], &again, "intent", &members(&m[0])).unwrap();
            sync_control(&url, &dirs[1], "pass", &vault, &m[1]).unwrap();
            let copy = read_payment(&dirs[1], "pass", &vault, &again.attempt).unwrap();
            assert!(!copy.approval_requested && copy.approvals.is_empty(), "{n}");
            assert!(pending_for(&dirs[1], "pass", &vault, 2)
                .unwrap()
                .iter()
                .any(|q| q["attempt"] == again.attempt));
            close_if_present(&mut control, again_ch.session_id()).unwrap();
        }
        close_if_present(&mut control, control_ch.session_id()).unwrap();
        for data in dirs {
            let _ = std::fs::remove_dir_all(data);
        }
    }

    #[test]
    fn signing_group_is_the_proposer_and_the_first_other_approvers() {
        let identities: Vec<_> = (1..=5).map(Identity::new).collect();
        let peers: BTreeMap<_, _> = identities
            .iter()
            .map(|i| (i.public().id, i.public()))
            .collect();
        let mut v = member(&identities[1], &peers);
        let mut p = open_payment(&hex::encode([2; 32]), 2);
        for (threshold, approvals, group) in [
            (2, vec![], None),
            (2, vec![3, 1], None),
            (2, vec![3, 2, 1], Some(vec![2, 3])),
            (2, vec![9, 2, 4], Some(vec![2, 4])),
            (3, vec![5, 2], None),
            (3, vec![5, 2, 1, 3], Some(vec![2, 5, 1])),
        ] {
            v.threshold = threshold;
            p.approvals = approvals;
            assert_eq!(signing_group(&p, &v), group, "{:?}", p.approvals);
            if let Some(group) = group {
                p.signers = group;
                check_signers(&p, &v).unwrap();
            }
        }
        for invalid in [vec![5, 2, 1], vec![2, 5, 5], vec![2, 5], vec![2, 5, 9]] {
            p.signers = invalid;
            assert!(check_signers(&p, &v).is_err(), "{:?}", p.signers);
        }
    }

    #[test]
    fn testnet_control_opens_requests_to_every_member_and_signs_with_the_first_approvers() {
        let (Ok(url), Some(_)) = (std::env::var("FROSTD_URL"), std::env::var_os("LOKI_NONCE_WITNESSES")) else {
            return;
        };
        let identities: Vec<_> = (1..=3).map(Identity::new).collect();
        let peers: BTreeMap<_, _> = identities
            .iter()
            .map(|i| (i.public().id, i.public()))
            .collect();
        let a = member(&identities[0], &peers);
        let b = member(&identities[1], &peers);
        let c = member(&identities[2], &peers);
        let stranger = member(&Identity::new(4), &peers);
        let dirs: Vec<_> = (0..4)
            .map(|_| std::env::temp_dir().join(format!("loki-control-{}", Uuid::new_v4())))
            .collect();
        let (data_a, data_b, data_c) = (&dirs[0], &dirs[1], &dirs[2]);
        let vault = hex::encode([2; 32]);
        let mut p = open_payment(&vault, 1);
        p.recipient = vault::unified_address(&a.fvk, a.network.network_type());
        let everyone: Vec<_> = peers.values().map(|m| Peer(m.encryption)).collect();
        let coord = Identity::new(0);
        let mut signing = relay(&coord, &url).unwrap();
        let signing_ch = signing.open(&everyone, 4).unwrap();
        p.session_id = Some(signing_ch.session_id());
        p.coordinator = Some(WireIdentity::from_public(coord.public()));
        let mut control = relay(&a.identity, &url).unwrap();
        let control_ch = control.open(&everyone, 4).unwrap();
        p.control_session_id = Some(control_ch.session_id());
        save_payment(data_a, "pass", &p).unwrap();
        send_control(&url, &a, &p, "intent", &members(&a)).unwrap();
        let mut second = p.clone();
        second.attempt = hex::encode([8; 32]);
        let control_ch2 = control.open(&everyone, 4).unwrap();
        second.control_session_id = Some(control_ch2.session_id());
        send_control(&url, &a, &second, "intent", &members(&a)).unwrap();
        signing
            .send(
                &signing_ch,
                &[Peer(peers[&2].encryption)],
                &Outbound::RandomizerSeed([7; 32]),
            )
            .unwrap();
        for (data, m) in [(data_b, &b), (data_c, &c)] {
            sync_control(&url, data, "pass", &vault, m).unwrap();
            assert_eq!(pending_for(data, "pass", &vault, m.slot).unwrap().len(), 2);
        }
        let mut receiver = relay(&b.identity, &url).unwrap();
        let ch = receiver.join(p.session_id.unwrap()).unwrap();
        assert_eq!(receiver.recv(&ch, false).unwrap()[0].message, vec![7; 32]);
        let mut invalid = p.clone();
        invalid.attempt = "../outside".into();
        assert!(save_payment(data_a, "pass", &invalid).is_err());
        send_control(&url, &a, &invalid, "intent", &members(&a)).unwrap();
        let corrupt_path = payment_dir(data_b, &vault)
            .unwrap()
            .path()
            .join(format!("{}.json", second.attempt));
        std::fs::write(&corrupt_path, b"unreadable sealed record").unwrap();
        send_control(&url, &a, &second, "intent", &members(&a)).unwrap();
        sync_control(&url, data_b, "pass", &vault, &b).unwrap();
        assert_eq!(
            std::fs::read(&corrupt_path).unwrap(),
            b"unreadable sealed record"
        );

        let approve = |data: &Path, m: &Vault| {
            let mut local = read_payment(data, "pass", &vault, &p.attempt).unwrap();
            assert!(!local.approval_requested);
            local.approval_requested = true;
            record_approval(&mut local, m.slot);
            save_payment(data, "pass", &local).unwrap();
            send_control(&url, m, &local, "approval", &[1]).unwrap();
        };
        approve(data_c, &c);
        sync_control(&url, data_a, "pass", &vault, &a).unwrap();
        approve(data_b, &b);
        sync_control(&url, data_a, "pass", &vault, &a).unwrap();
        let mut proposer = read_payment(data_a, "pass", &vault, &p.attempt).unwrap();
        assert_eq!(proposer.approvals, vec![3, 2]);
        assert!(signing_group(&proposer, &a).is_none(), "the proposer approves too");
        send_control(&url, &a, &p, "intent", &members(&a)).unwrap();
        let mut changed = p.clone();
        changed.amount_zat += 1;
        send_control(&url, &a, &changed, "intent", &members(&a)).unwrap();
        sync_control(&url, data_b, "pass", &vault, &b).unwrap();
        let local = read_payment(data_b, "pass", &vault, &p.attempt).unwrap();
        assert!(local.approval_requested);
        assert_eq!(local.amount_zat, p.amount_zat);
        let mut forged = p.clone();
        forged.signers = vec![1, 2];
        send_control(&url, &b, &forged, "start", &[3]).unwrap();
        sync_control(&url, data_c, "pass", &vault, &c).unwrap();
        let local = read_payment(data_c, "pass", &vault, &p.attempt).unwrap();
        assert!(local.signers.is_empty() && !local.start_requested);
        record_approval(&mut proposer, 1);
        proposer.signers = signing_group(&proposer, &a).unwrap();
        proposer.signing_expiry = Some(proposer.expiry_height - 1);
        assert_eq!(proposer.signers, vec![1, 3]);
        save_payment(data_a, "pass", &proposer).unwrap();
        std::thread::sleep(Duration::from_secs(12));
        sync_control(&url, data_c, "pass", &vault, &c).unwrap();
        assert!(
            !read_payment(data_c, "pass", &vault, &p.attempt)
                .unwrap()
                .approval_started
        );
        send_control(&url, &a, &proposer, "start", &members(&a)).unwrap();
        let mut regroup = proposer.clone();
        regroup.signers = vec![1, 2];
        send_control(&url, &a, &regroup, "start", &members(&a)).unwrap();
        let mut reexpire = proposer.clone();
        reexpire.signing_expiry = Some(proposer.expiry_height);
        send_control(&url, &a, &reexpire, "start", &members(&a)).unwrap();
        sync_control(&url, data_b, "pass", &vault, &b).unwrap();
        sync_control(&url, data_c, "pass", &vault, &c).unwrap();
        let signer = read_payment(data_c, "pass", &vault, &p.attempt).unwrap();
        assert_eq!(signer.signers, vec![1, 3]);
        assert_eq!(signer.approvals, vec![3, 1]);
        assert_eq!(signer.signing_expiry, proposer.signing_expiry);
        assert!(signer.start_requested);
        assert_eq!(signer.phase, "signing");
        let outside = read_payment(data_b, "pass", &vault, &p.attempt).unwrap();
        assert_eq!(outside.signers, vec![1, 3]);
        assert_eq!(outside.approvals, vec![2, 1, 3]);
        assert!(!outside.start_requested);
        assert_eq!(outside.phase, "not_selected");
        send_control(&url, &b, &outside, "failed", &[1, 3]).unwrap();
        sync_control(&url, data_a, "pass", &vault, &a).unwrap();
        sync_control(&url, data_c, "pass", &vault, &c).unwrap();
        for data in [data_a, data_c] {
            let local = read_payment(data, "pass", &vault, &p.attempt).unwrap();
            assert_eq!(local.phase, "signing", "a member outside the group cannot stop it");
        }

        let mut reported = signer;
        reported.phase = "approved".into();
        save_payment(data_c, "pass", &reported).unwrap();
        proposer.txid = Some(hex::encode([6; 32]));
        send_control(&url, &a, &proposer, "confirmed", &members(&a)).unwrap();
        for (data, m, phase) in [(data_b, &b, "not_selected"), (data_c, &c, "approved")] {
            sync_control(&url, data, "pass", &vault, m).unwrap();
            let local = read_payment(data, "pass", &vault, &p.attempt).unwrap();
            assert_eq!(local.phase, phase);
            assert_eq!(local.broadcast_hint, proposer.txid);
            assert!(local.txid.is_none());
        }
        reported.phase = "signing".into();
        reported.txid = None;
        save_payment(data_c, "pass", &reported).unwrap();
        send_control(&url, &a, &proposer, "failed", &members(&a)).unwrap();
        send_control(&url, &a, &proposer, "start", &members(&a)).unwrap();
        sync_control(&url, data_c, "pass", &vault, &c).unwrap();
        assert_eq!(
            read_payment(data_c, "pass", &vault, &p.attempt)
                .unwrap()
                .phase,
            "failed"
        );
        send_control(&url, &c, &reported, "failed", &[1]).unwrap();
        sync_control(&url, data_a, "pass", &vault, &a).unwrap();
        let failed = read_payment(data_a, "pass", &vault, &p.attempt).unwrap();
        assert_eq!(failed.phase, "failed");
        assert!(failed.error.unwrap().contains("Member 3 refused or failed"));
        assert_eq!(failed.signers, proposer.signers);
        assert_eq!(failed.approvals, proposer.approvals);
        assert_eq!(failed.approval_started, proposer.approval_started);
        assert!(failed.signed_pczt.is_none());
        let data_stranger = &dirs[3];
        sync_control(&url, data_stranger, "pass", &vault, &stranger).unwrap();
        assert!(local_attempts(data_stranger, &vault).unwrap().is_empty());
        signing.close(signing_ch).unwrap();
        close_if_present(&mut control, control_ch.session_id()).unwrap();
        close_if_present(&mut control, control_ch.session_id()).unwrap();
        control.close(control_ch2).unwrap();
        for data in dirs {
            let _ = std::fs::remove_dir_all(data);
        }
    }

    #[test]
    fn testnet_signed_artifact_survives_a_delayed_final_send() {
        let (Ok(url), Some(_)) = (std::env::var("FROSTD_URL"), std::env::var_os("LOKI_NONCE_WITNESSES")) else {
            return;
        };
        let data = std::env::temp_dir().join(format!("loki-testnet-round-{}", Uuid::new_v4()));
        let identities: Vec<_> = (1..=3).map(Identity::new).collect();
        let peers: BTreeMap<_, _> = identities
            .iter()
            .map(|i| (i.public().id, i.public()))
            .collect();
        let (shares, public) = frost::keys::generate_with_dealer(
            3,
            2,
            frost::keys::IdentifierList::Default,
            &mut OsRng,
        )
        .unwrap();
        let ak = public
            .verifying_key()
            .serialize()
            .unwrap()
            .try_into()
            .unwrap();
        let fvk = zip2005::frost_viewing_key(&ak, &[42; 32]).unwrap();
        let make = |slot: u16| Vault {
            name: "Test vault".into(),
            native: false,
            network: VaultNetwork::Testnet,
            fvk: fvk.clone(),
            public: public.clone(),
            identity: Identity::from_secret_bytes(
                &identities[usize::from(slot - 1)].to_secret_bytes(),
            )
            .unwrap(),
            threshold: 2,
            slot,
            peers: peers.clone(),
            birth_height: TESTNET_NU7_BIRTH,
        };
        let a = Arc::new(make(1));
        let b = Arc::new(make(3));
        let rho = Rho::from_bytes(&[1; 32]).unwrap();
        let note = orchard::Note::from_parts(
            fvk.address_at(0u64, Scope::External),
            NoteValue::from_raw(5_000_000),
            rho,
            RandomSeed::from_bytes([2; 32], &rho).unwrap(),
            NoteVersion::V3,
        )
        .unwrap();
        let vault = hex::encode([2; 32]);
        member_dir(&data, &vault).unwrap();
        std::fs::create_dir_all(data.join("vaults").join(&vault)).unwrap();
        let mut inputs = CandidateInputs {
            vault_fvk: &fvk,
            notes: vec![note],
            recipient: fvk.address_at(0u64, Scope::External),
            amount: Zatoshis::const_from_u64(100_000),
            memo: MemoBytes::from_bytes(b"").unwrap(),
            change: Zatoshis::ZERO,
            target_height: TESTNET_NU7_BIRTH + 1,
            expiry_height: TESTNET_NU7_BIRTH + 1152,
        };
        let fee: u64 = quote_fee(&VaultNetwork::Testnet, &inputs).unwrap().into();
        inputs.change = Zatoshis::from_u64(4_900_000 - fee).unwrap();
        let coord = Identity::new(0);
        let mut tx = relay(&coord, &url).unwrap();
        let ch = tx
            .open(&peers.values().map(|m| Peer(m.encryption)).collect::<Vec<_>>(), 4)
            .unwrap();
        let mut p = Payment {
            attempt: hex::encode([3; 32]),
            vault: vault.clone(),
            proposer: 1,
            recipient: vault::unified_address(&fvk, VaultNetwork::Testnet.network_type()),
            amount_zat: 100_000,
            memo: String::new(),
            fee_zat: fee,
            change_zat: 4_900_000 - fee,
            note_selection: vec![hex::encode(note.nullifier(&fvk).to_bytes())],
            target_height: inputs.target_height,
            expiry_height: inputs.expiry_height,
            signers: vec![1, 3],
            phase: "signing".into(),
            session_id: Some(ch.session_id()),
            control_session_id: None,
            approvals: vec![1, 3],
            start_requested: true,
            coordinator: Some(WireIdentity::from_public(coord.public())),
            coordinator_secret: Some(hex::encode(coord.to_secret_bytes())),
            review_token: None,
            approval_requested: true,
            approval_started: true,
            txid: None,
            signed_pczt: None,
            raw_tx: None,
            error: None,
            ..Default::default()
        };
        let st = state(&data, &url);
        let b_data = data.join("b");
        std::fs::create_dir_all(b_data.join("vaults").join(&vault)).unwrap();
        for (root, slot) in [(&data, 1u16), (&b_data, 3)] {
            use crate::signer::{secure_element::SoftwareSecureElement, store::{FileKind, SignerStore}};
            let sdir = super::super::ceremony::signer_dir(root, &vault).unwrap();
            let store = SignerStore::create(&sdir, Network::Testnet, [2; 32], slot).unwrap();
            let key = frost::keys::KeyPackage::try_from(shares[&frost::Identifier::try_from(slot).unwrap()].clone()).unwrap();
            let share = crate::signer::local::encode_share(&key.serialize().unwrap(), &public.serialize().unwrap(), &[42; 32]);
            store.write(&SoftwareSecureElement::persistent(&sdir, "pass").unwrap(), FileKind::Share, 0, &share).unwrap();
        }
        let signed = std::thread::scope(|scope| {
            let aggregate = scope.spawn(|| aggregate(&st, &data, "pass", &p, &a, &|| Ok(())));
            let other = scope.spawn(|| sign(&st, &b_data, "pass", &p, &b, None, &|| Ok(())));
            let result = sign(&st, &data, "pass", &p, &a, Some(inputs), &|| Ok(()));
            result.unwrap();
            other.join().unwrap().unwrap();
            aggregate.join().unwrap().unwrap()
        });
        let mut failed = p.clone();
        failed.phase = "failed".into();
        assert!(discardable(&data, &failed).unwrap_err().contains("signature share was released"));
        p.phase = "ready".into();
        p.signed_pczt = Some(hex::encode(&signed));
        save_payment(&data, "pass", &p).unwrap();
        std::thread::sleep(Duration::from_secs(12));
        let reloaded = read_payment(&data, "pass", &vault, &p.attempt).unwrap();
        assert_eq!(reloaded.signed_pczt, p.signed_pczt);
        assert!(reloaded.txid.is_none());
        assert!(discardable(&data, &reloaded).is_err());

        let pczt = pczt::Pczt::parse(&signed).unwrap();
        let sighash = pczt::roles::signer::Signer::new(pczt.clone())
            .unwrap()
            .shielded_sighash();
        let path = orchard::tree::MerklePath::from_parts(
            0,
            std::array::from_fn(|level| {
                <orchard::tree::MerkleHashOrchard as incrementalmerkletree::Hashable>::empty_root(
                    (level as u8).into(),
                )
            }),
        );
        let anchor = path.root(orchard::note::ExtractedNoteCommitment::from(note.commitment()));
        let index = pczt
            .ironwood()
            .actions()
            .iter()
            .position(|a| a.spend().nullifier() == &note.nullifier(&fvk).to_bytes())
            .unwrap();
        let (raw, txid) = prove(pczt, sighash, vec![(index, path)], anchor.to_bytes()).unwrap();
        assert_eq!(txid, zcash_primitives::transaction::TxId::from_bytes(sighash), "Ironwood-only v6 review commits to the effects txid");
        p.raw_tx = Some(hex::encode(&raw));
        p.txid = Some(txid.to_string());
        p.phase = "signed".into();

        let c = make(2);
        let c_data = data.join("c");
        std::fs::create_dir_all(c_data.join("vaults").join(&vault)).unwrap();
        let everyone: Vec<_> = peers.values().map(|m| Peer(m.encryption)).collect();
        let mut control = relay(&a.identity, &url).unwrap();
        let control_ch = control.open(&everyone, 4).unwrap();
        p.control_session_id = Some(control_ch.session_id());
        send_control(&url, &a, &p, "intent", &members(&a)).unwrap();
        for (m, member_data) in [(&*b, &b_data), (&c, &c_data)] {
            sync_control(&url, member_data, "pass", &vault, m).unwrap();
            let copy = read_payment(member_data, "pass", &vault, &p.attempt).unwrap();
            assert!(copy.raw_tx.is_none() && !can_send(&copy));
        }
        let mut forged = p.clone();
        forged.txid = Some(hex::encode([6; 32]));
        send_control(&url, &a, &forged, "signed", &[3]).unwrap();
        forged.txid = p.txid.clone();
        let mut other = raw.clone();
        other[16] ^= 1;
        forged.raw_tx = Some(hex::encode(other));
        send_control(&url, &a, &forged, "signed", &[3]).unwrap();
        send_control(&url, &c, &p, "signed", &[3]).unwrap();
        sync_control(&url, &b_data, "pass", &vault, &b).unwrap();
        let copy = read_payment(&b_data, "pass", &vault, &p.attempt).unwrap();
        assert!(copy.raw_tx.is_none() && copy.phase == "signing");

        send_control(&url, &a, &p, "signed", &members(&a)).unwrap();
        for (m, member_data) in [(&*b, &b_data), (&c, &c_data)] {
            sync_control(&url, member_data, "pass", &vault, m).unwrap();
            let copy = read_payment(member_data, "pass", &vault, &p.attempt).unwrap();
            assert_eq!(copy.phase, "signed", "member {}", m.slot);
            assert_eq!(copy.raw_tx.as_deref(), Some(hex::encode(&raw).as_str()));
            assert_eq!(copy.txid, p.txid);
            assert!(can_send(&copy));
        }
        send_control(&url, &a, &p, "broadcast", &members(&a)).unwrap();
        sync_control(&url, &c_data, "pass", &vault, &c).unwrap();
        let copy = read_payment(&c_data, "pass", &vault, &p.attempt).unwrap();
        assert_eq!(copy.phase, "broadcast");
        assert!(can_send(&copy));
        close_if_present(&mut control, control_ch.session_id()).unwrap();

        let mut interrupted = reloaded.clone();
        interrupted.attempt = hex::encode([4; 32]);
        interrupted.phase = "signing".into();
        interrupted.signed_pczt = None;
        save_payment(&data, "pass", &interrupted).unwrap();
        ensure_worker(&st, &data, "pass", &vault, &interrupted.attempt, 1).unwrap();
        let interrupted = read_payment(&data, "pass", &vault, &interrupted.attempt).unwrap();
        assert_eq!(interrupted.phase, "failed");
        assert!(!can_send(&interrupted));
        assert!(st.active_payments.lock().unwrap().is_empty());
        std::fs::remove_dir_all(data).unwrap();
    }

    fn wallet_with_spend(
        path: &Path,
        fvk: &FullViewingKey,
        notes: &[orchard::Note],
        spender: Option<zcash_primitives::transaction::TxId>,
    ) -> VaultWallet {
        use orchard::note_encryption::{IronwoodDomain, IronwoodNoteEncryption};
        use zcash_client_backend::proto::compact_formats::{
            ChainMetadata, CompactBlock, CompactOrchardAction, CompactTx,
        };
        use zcash_note_encryption::Domain;
        let height = TESTNET_NU7_BIRTH;
        let prior = zcash_client_backend::data_api::chain::ChainState::empty(
            BlockHeight::from_u32(height - 1),
            zcash_primitives::block::BlockHash([7; 32]),
        );
        let received = notes
            .iter()
            .enumerate()
            .map(|(i, note)| {
                let enc = IronwoodNoteEncryption::new(None, *note, [0; 512]);
                CompactOrchardAction {
                    nullifier: vec![20 + i as u8; 32],
                    cmx: orchard::note::ExtractedNoteCommitment::from(note.commitment())
                        .to_bytes()
                        .to_vec(),
                    ephemeral_key: IronwoodDomain::epk_bytes(enc.epk()).0.to_vec(),
                    ciphertext: enc.encrypt_note_plaintext()[..52].to_vec(),
                }
            })
            .collect();
        let block = |at: u32, actions: Vec<CompactOrchardAction>, txid: Vec<u8>, size: u32| {
            CompactBlock {
                height: u64::from(at),
                hash: vec![(at - height + 8) as u8; 32],
                prev_hash: vec![(at - height + 7) as u8; 32],
                vtx: vec![CompactTx { txid, index: 1, ironwood_actions: actions, ..Default::default() }],
                chain_metadata: Some(ChainMetadata {
                    ironwood_commitment_tree_size: size,
                    ..Default::default()
                }),
                ..Default::default()
            }
        };
        let n = notes.len() as u32;
        let mut wallet = VaultWallet::open(
            path,
            VaultNetwork::Testnet,
            fvk,
            &zcash_client_backend::data_api::AccountBirthday::from_parts(prior.clone(), None),
            "pass",
        )
        .unwrap();
        wallet
            .sync_blocks(
                &prior,
                &[
                    block(height, received, vec![6; 32], n),
                    match spender {
                        Some(txid) => block(height + 1, vec![CompactOrchardAction {
                            nullifier: notes[0].nullifier(fvk).to_bytes().to_vec(),
                            cmx: vec![0; 32],
                            ephemeral_key: vec![0; 32],
                            ciphertext: vec![0; 52],
                        }], txid.as_ref().to_vec(), n + 1),
                        None => block(height + 1, vec![], vec![12; 32], n),
                    },
                ],
            )
            .unwrap();
        wallet
    }

    #[test]
    fn draft_funding_error_distinguishes_waiting_from_a_shortfall() {
        use orchard::keys::SpendingKey;
        let fvk = FullViewingKey::from(&SpendingKey::from_bytes([3; 32]).unwrap());
        let rho = Rho::from_bytes(&[20; 32]).unwrap();
        let note = orchard::Note::from_parts(
            fvk.address_at(0u64, Scope::External),
            NoteValue::from_raw(1_000_000),
            rho,
            RandomSeed::from_bytes([30; 32], &rho).unwrap(),
            NoteVersion::V3,
        ).unwrap();
        let recipient = FullViewingKey::from(&SpendingKey::from_bytes([9; 32]).unwrap()).address_at(0u64, Scope::External);
        let draft_error = |wallet: &mut VaultWallet, amount, native| {
            wallet.propose_with_confirmation_wait(recipient, Some(Zatoshis::const_from_u64(amount)), MemoBytes::empty(), native)
                .err().expect("this draft should not be fundable yet")
        };
        let empty_error = "fund payment: Insufficient balance (have 0, need 60000 including fee)";
        let path = std::env::temp_dir().join(format!("loki-fresh-deposit-{}.sqlite", Uuid::new_v4()));
        let mut wallet = wallet_with_spend(&path, &fvk, &[note], None);
        assert_eq!(wallet.ironwood_balance_zat().unwrap(), 1_000_000);
        assert_eq!(draft_error(&mut wallet, 50_000, true),
            "Funds for this payment are waiting for confirmations. Incoming deposits need 10 confirmations before they can be spent.");
        assert_eq!(draft_error(&mut wallet, 50_000, false), empty_error);
        assert_eq!(draft_error(&mut wallet, 995_000, true),
            "fund payment: Insufficient balance (have 0, need 1005000 including fee)");
        let owner = zcash_client_backend::wallet::LockOwner::new([1; 32]);
        wallet.reserve_inputs(owner, &[note.nullifier(&fvk).to_bytes()], TESTNET_NU7_BIRTH + 50).unwrap();
        assert_eq!(draft_error(&mut wallet, 50_000, true), empty_error);
        drop(wallet);
        std::fs::remove_file(&path).unwrap();

        let mut empty = wallet_with_spend(&path, &fvk, &[], None);
        assert_eq!(draft_error(&mut empty, 50_000, true), empty_error);
        drop(empty);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn reconcile_settles_payments_from_mined_spends_and_reserves_the_rest() {
        use orchard::keys::SpendingKey;
        let fvk = FullViewingKey::from(&SpendingKey::from_bytes([3; 32]).unwrap());
        let notes: Vec<_> = (0..3u8)
            .map(|i| {
                let rho = Rho::from_bytes(&[20 + i; 32]).unwrap();
                orchard::Note::from_parts(
                    fvk.address_at(0u64, Scope::External),
                    NoteValue::from_raw(1_000_000),
                    rho,
                    RandomSeed::from_bytes([30 + i; 32], &rho).unwrap(),
                    NoteVersion::V3,
                )
                .unwrap()
            })
            .collect();
        let nf = |i: usize| hex::encode(notes[i].nullifier(&fvk).to_bytes());
        let mined = zcash_primitives::transaction::TxId::from_bytes([11; 32]);
        let height = TESTNET_NU7_BIRTH;
        let vault = hex::encode([2; 32]);
        let payment = |attempt: u8, note: usize, phase: &str, txid: Option<[u8; 32]>| Payment {
            attempt: hex::encode([attempt; 32]),
            vault: vault.clone(),
            proposer: 1,
            note_selection: vec![nf(note)],
            phase: phase.into(),
            control_session_id: Some(Uuid::new_v4()),
            txid: txid.map(|t| zcash_primitives::transaction::TxId::from_bytes(t).to_string()),
            tx_verified: txid.is_some(),
            raw_tx: txid.map(|_| "raw".into()),
            expiry_height: height + 100,
            ..Default::default()
        };
        let mined_id = Some(*mined.as_ref());
        for (stuck_txid, replacement_txid, stuck_ends, replacement_ends) in [
            (Some([12; 32]), mined_id, "replaced", "confirmed"),
            (None, Some([13; 32]), "spent_unverified", "replaced"),
        ] {
            let data = std::env::temp_dir().join(format!("loki-reconcile-{}", Uuid::new_v4()));
            let stuck = payment(1, 0, "failed", stuck_txid);
            let mut replacement = payment(2, 0, "signed", replacement_txid);
            replacement.replaces = Some(Replaces { attempt: stuck.attempt.clone(), cancel: false });
            let open = payment(3, 1, "signing", None);
            let mut late = payment(4, 2, "signing", None);
            late.expiry_height = height;
            for p in [&stuck, &replacement, &open, &late] {
                save_payment(&data, "pass", p).unwrap();
            }
            let mut w = wallet_with_spend(
                &member_dir(&data, &vault).unwrap().path().join("wallet.sqlite"),
                &fvk,
                &notes,
                Some(mined),
            );
            reconcile(&data, "pass", &vault, 1, &mut w).unwrap();
            let read = |p: &Payment| read_payment(&data, "pass", &vault, &p.attempt).unwrap();
            let (s, r) = (read(&stuck), read(&replacement));
            assert_eq!((s.phase.as_str(), r.phase.as_str()), (stuck_ends, replacement_ends));
            for p in [&s, &r] {
                assert!(!can_send(p), "a settled payment has no send action");
                let ends = p.phase.as_str();
                assert_eq!(
                    p.replaced_by.as_deref(),
                    (ends != "confirmed").then(|| mined.to_string()).as_deref()
                );
            }
            assert_eq!(
                [s.txid, r.txid].iter().filter(|t| t.as_deref() == Some(mined.to_string().as_str())).count(),
                usize::from(replacement_ends == "confirmed"),
                "only a verified match identifies the mined payment"
            );
            let other = zcash_client_backend::wallet::LockOwner::new([99; 32]);
            assert!(w.reserve_inputs(other, &[notes[1].nullifier(&fvk).to_bytes()], height + 50).is_err());
            assert_eq!(read(&late).phase, "expired");
            w.reserve_inputs(other, &[notes[2].nullifier(&fvk).to_bytes()], height + 50).unwrap();
            let mut cancelled = read(&open);
            cancelled.phase = "cancelled".into();
            save_payment(&data, "pass", &cancelled).unwrap();
            reconcile(&data, "pass", &vault, 1, &mut w).unwrap();
            w.reserve_inputs(other, &[notes[1].nullifier(&fvk).to_bytes()], height + 50).unwrap();
            drop(w);
            std::fs::remove_dir_all(data).unwrap();
        }
    }

    #[test]
    fn reconcile_reopens_a_confirmed_payment_whose_spend_a_reorg_dropped() {
        use orchard::keys::SpendingKey;
        use zcash_primitives::transaction::TxId;
        let fvk = FullViewingKey::from(&SpendingKey::from_bytes([3; 32]).unwrap());
        let notes: Vec<_> = (0..2u8)
            .map(|i| {
                let rho = Rho::from_bytes(&[20 + i; 32]).unwrap();
                orchard::Note::from_parts(
                    fvk.address_at(0u64, Scope::External),
                    NoteValue::from_raw(1_000_000),
                    rho,
                    RandomSeed::from_bytes([30 + i; 32], &rho).unwrap(),
                    NoteVersion::V3,
                )
                .unwrap()
            })
            .collect();
        let height = TESTNET_NU7_BIRTH;
        let vault = hex::encode([2; 32]);
        let data = std::env::temp_dir().join(format!("loki-reconcile-reorg-{}", Uuid::new_v4()));
        let mined = TxId::from_bytes([11; 32]);
        let p = Payment {
            attempt: hex::encode([1; 32]),
            vault: vault.clone(),
            proposer: 1,
            note_selection: vec![hex::encode(notes[0].nullifier(&fvk).to_bytes())],
            phase: "broadcast".into(),
            txid: Some(mined.to_string()),
            tx_verified: true,
            raw_tx: Some("raw".into()),
            expiry_height: height + 100,
            ..Default::default()
        };
        save_payment(&data, "pass", &p).unwrap();
        let branch = |name: &str, spender| {
            let path = member_dir(&data, &vault).unwrap().path().join(format!("wallet-{name}.sqlite"));
            wallet_with_spend(&path, &fvk, &notes, spender)
        };
        let read = || read_payment(&data, "pass", &vault, &p.attempt).unwrap();

        reconcile(&data, "pass", &vault, 1, &mut branch("mined", Some(mined))).unwrap();
        assert_eq!(read().phase, "confirmed");
        assert_eq!(read().mined_height, Some(height + 1), "the block that mined it");

        let mut w = branch("reorged", None);
        reconcile(&data, "pass", &vault, 1, &mut w).unwrap();
        let reopened = read();
        assert_eq!(reopened.phase, "broadcast", "a payment whose spend a reorg dropped is not confirmed");
        assert_eq!(reopened.txid, Some(mined.to_string()));
        assert!(can_send(&reopened));
        assert_eq!(reopened.raw_tx, p.raw_tx);
        assert_eq!(reopened.mined_height, None);
        let other = zcash_client_backend::wallet::LockOwner::new([99; 32]);
        assert!(
            w.reserve_inputs(other, &[notes[0].nullifier(&fvk).to_bytes()], height + 50).is_err(),
            "its note stays reserved while it may still be mined"
        );

        let rival = TxId::from_bytes([13; 32]);
        reconcile(&data, "pass", &vault, 1, &mut branch("rival", Some(rival))).unwrap();
        let replaced = read();
        assert_eq!(replaced.phase, "replaced");
        assert_eq!(replaced.replaced_by, Some(rival.to_string()));
        std::fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn a_replacement_spends_the_stuck_note_and_keeps_its_terms() {
        let data = std::env::temp_dir().join(format!("loki-replace-{}", Uuid::new_v4()));
        let identities: Vec<_> = (1..=3).map(Identity::new).collect();
        let peers: BTreeMap<_, _> = identities
            .iter()
            .map(|i| (i.public().id, i.public()))
            .collect();
        let v = member(&identities[1], &peers);
        let vault = hex::encode([2; 32]);
        let mut old = open_payment(&vault, 1);
        old.control_session_id = Some(Uuid::new_v4());
        old.approval_started = true;
        old.phase = "approved".into();
        save_payment(&data, "pass", &old).unwrap();
        assert!(!stuck(&data, &v, &old, &[old.clone()]).unwrap());
        old.phase = "failed".into();
        save_payment(&data, "pass", &old).unwrap();
        assert!(stuck(&data, &v, &old, &[old.clone()]).unwrap());

        let mut retry = old.clone();
        retry.attempt = hex::encode([7; 32]);
        retry.proposer = 2;
        retry.phase = "signing".into();
        retry.replaces = Some(Replaces { attempt: old.attempt.clone(), cancel: false });
        retry.fee_zat = 10_000;
        check_replacement(&data, "pass", &v, &retry).unwrap();
        for change in [
            |p: &mut Payment| p.note_selection = vec![hex::encode([6; 32])],
            |p: &mut Payment| p.amount_zat += 1,
            |p: &mut Payment| p.memo = "other".into(),
            |p: &mut Payment| p.replaces.as_mut().unwrap().cancel = true,
        ] {
            let mut changed = retry.clone();
            change(&mut changed);
            assert!(check_replacement(&data, "pass", &v, &changed).is_err());
        }
        let mut cancel = retry.clone();
        cancel.replaces = Some(Replaces { attempt: old.attempt.clone(), cancel: true });
        cancel.recipient = vault::unified_address(&v.fvk, v.network.network_type());
        cancel.change_zat = 0;
        check_replacement(&data, "pass", &v, &cancel).unwrap();
        assert!(!stuck(&data, &v, &old, &[old.clone(), cancel.clone()]).unwrap());
        cancel.phase = "cancelled".into();
        assert!(stuck(&data, &v, &old, &[old.clone(), cancel]).unwrap());
        std::fs::remove_dir_all(data).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_headless_member_watches_its_vaults_only_while_unlocked() {
        use crate::host::state::Session;
        let data = std::env::temp_dir().join(format!("loki-control-watch-{}", Uuid::new_v4()));
        let vault = hex::encode([7u8; 32]);
        std::fs::create_dir_all(data.join("vaults").join(&vault)).unwrap();
        std::fs::write(data.join("vaults").join(&vault).join("vault.sealed"), b"").unwrap();
        let st = state(&data, "http://127.0.0.1:9");
        let running = |st: &Shared| st.control_watch.load(Ordering::SeqCst);
        let watching = |st: &Shared| st.active_payments.lock().unwrap().contains(&format!("control/{vault}"));
        async fn until(what: impl Fn() -> bool) -> bool {
            for _ in 0..100 {
                if what() { return true; }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            false
        }
        for _ in 0..2 {
            let session = Session { passphrase: Zeroizing::new("pass".into()), data: data.clone() };
            assert!(st.activate_session(st.session_generation(), session).await);
            assert!(running(&st));
            assert!(until(|| watching(&st)).await, "unlock syncs the vault's control sessions without an HTTP client");
            st.lock_session().await;
            assert!(until(|| !running(&st) && !watching(&st)).await, "locking stops both loops");
        }

        let mut native = state(&data, "http://127.0.0.1:9");
        Arc::get_mut(&mut native).unwrap().config.native = true;
        spawn_control_watch(&native);
        assert!(!running(&native), "the native app polls from its UI");
        std::fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn pending_lists_only_this_members_unapproved_signing_payments() {
        let data = std::env::temp_dir().join(format!("loki-pending-{}", Uuid::new_v4()));
        let vault = hex::encode([2u8; 32]);
        let mk =
            |attempt: [u8; 32], signers: Vec<u16>, proposer: u16, phase: &str, started: bool| {
                Payment {
                    attempt: hex::encode(attempt),
                    vault: vault.clone(),
                    proposer,
                    recipient: "uregtest1recipient".into(),
                    amount_zat: 40_000_000,
                    memo: "rent".into(),
                    fee_zat: 10_000,
                    change_zat: 1,
                    note_selection: vec![hex::encode([5u8; 32])],
                    target_height: TESTNET_NU7_BIRTH + 1,
                    expiry_height: TESTNET_NU7_BIRTH + 1_152,
                    signers,
                    phase: phase.into(),
                    session_id: Some(Uuid::new_v4()),
                    control_session_id: None,
                    approvals: Vec::new(),
                    start_requested: false,
                    coordinator_secret: None,
                    review_token: None,
                    approval_requested: started,
                    approval_started: started,
                    txid: None,
                    signed_pczt: None,
                    raw_tx: None,
                    error: None,
                    ..Default::default()
                }
            };
        let mut readiness = mk([9u8; 32], vec![1, 2], 1, "signing", false);
        assert!(!can_send(&readiness), "publishing is not signature readiness");
        readiness.phase = "signed".into();
        assert!(!can_send(&readiness), "a member sends only a transaction it holds");
        readiness.raw_tx = Some("checked transaction".into());
        readiness.tx_verified = true;
        assert!(can_send(&readiness));
        readiness.phase = "replaced".into();
        assert!(!can_send(&readiness), "a replaced payment is never sent");
        let mut failed = mk([9; 32], vec![1, 2], 1, "failed", true);
        assert!(discardable(&data, &failed).is_ok());
        let nonce_dir = member_dir(&data, &vault)
            .unwrap()
            .path()
            .join("signer-nonces");
        std::fs::create_dir_all(&nonce_dir).unwrap();
        std::fs::write(
            nonce_dir.join(format!("{}{}.burn", failed.attempt, failed.attempt)),
            b"burned",
        )
        .unwrap();
        assert!(discardable(&data, &failed).is_err());
        failed.attempt = hex::encode([10; 32]);
        failed.raw_tx = Some("raw".into());
        assert!(discardable(&data, &failed).is_err());
        failed.raw_tx = None;
        failed.signed_pczt = Some("signed".into());
        assert!(discardable(&data, &failed).is_err());
        save_payment(
            &data,
            "pass",
            &mk([1u8; 32], vec![1, 2], 1, "signing", false),
        )
        .unwrap();
        save_payment(
            &data,
            "pass",
            &mk([2u8; 32], vec![1, 3], 1, "signing", false),
        )
        .unwrap();
        save_payment(
            &data,
            "pass",
            &mk([3u8; 32], vec![1, 2], 1, "signing", true),
        )
        .unwrap();
        save_payment(
            &data,
            "pass",
            &mk([4u8; 32], vec![2, 1], 2, "signing", false),
        )
        .unwrap();
        save_payment(
            &data,
            "pass",
            &mk([5u8; 32], vec![1, 2], 1, "broadcast", false),
        )
        .unwrap();
        save_payment(&data, "pass", &mk([6u8; 32], vec![], 3, "signing", false))
            .unwrap();

        let mut seen: Vec<String> = pending_for(&data, "pass", &vault, 2)
            .unwrap()
            .iter()
            .map(|p| p["attempt"].as_str().unwrap().to_owned())
            .collect();
        seen.sort();
        assert_eq!(seen, vec![hex::encode([1u8; 32]), hex::encode([6u8; 32])]);
        std::fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn a_member_approves_an_identical_retry_by_itself_only() {
        let identities: Vec<_> = (1..=3).map(Identity::new).collect();
        let peers: BTreeMap<_, _> = identities.iter().map(|i| (i.public().id, i.public())).collect();
        let v = member(&identities[1], &peers);
        let vault = hex::encode([2; 32]);
        let mut earlier = open_payment(&vault, 1);
        earlier.approval_requested = true;
        earlier.signers = vec![1, 2];
        earlier.phase = "failed".into();
        let mut retry = earlier.clone();
        retry.attempt = hex::encode([7; 32]);
        retry.proposer = 3;
        retry.target_height += 100;
        retry.signers.clear();
        retry.phase = "signing".into();
        retry.approval_requested = false;
        retry.replaces = Some(Replaces { attempt: earlier.attempt.clone(), cancel: false });
        assert!(repeats(&earlier, &retry, 2));
        retry.expiry_height -= 1152;
        assert!(repeats(&earlier, &retry, 2), "an earlier bound is no later");
        let changes: [(&str, fn(&mut Payment)); 9] = [
            ("not approved on this device", |p| p.approval_requested = false),
            ("same attempt", |p| p.attempt = hex::encode([7; 32])),
            ("another recipient", |p| p.recipient = "uregtest1other".into()),
            ("another amount", |p| p.amount_zat += 1),
            ("another memo", |p| p.memo.push('!')),
            ("another fee", |p| p.fee_zat += 1),
            ("another change", |p| p.change_zat += 1),
            ("another note", |p| p.note_selection = vec![hex::encode([6; 32])]),
            ("a later expiry bound", |p| p.expiry_height -= 2 * 1152),
        ];
        for (what, change) in changes {
            let mut e = earlier.clone();
            change(&mut e);
            assert!(!repeats(&e, &retry, 2), "{what}");
        }
        for (phase, started, signers, slot, counts) in [
            ("signing", false, false, 2, false),
            ("signing", false, true, 2, true),
            ("signing", true, true, 2, true),
            ("signing", false, true, 1, false),
            ("signing", true, true, 1, true),
            ("approved", true, true, 2, true),
            ("not_selected", false, true, 2, true),
            ("failed", false, false, 2, false),
            ("failed", false, true, 2, true),
            ("failed", true, true, 1, true),
            ("ready", true, true, 1, true),
            ("signed", true, true, 2, true),
            ("broadcast", true, true, 2, true),
            ("cancelled", false, false, 2, false),
            ("cancelled", false, true, 2, false),
            ("discarding", false, false, 1, false),
            ("draft", false, false, 1, false),
            ("confirmed", true, true, 2, false),
            ("replaced", true, true, 2, false),
            ("expired", true, true, 2, false),
        ] {
            let mut e = earlier.clone();
            e.phase = phase.into();
            e.approval_started = started;
            e.signers = if signers { vec![1, 2] } else { Vec::new() };
            assert_eq!(repeats(&e, &retry, slot), counts, "{phase} started={started} signers={signers} slot={slot}");
        }
        let data = std::env::temp_dir().join(format!("loki-auto-approve-{}", Uuid::new_v4()));
        save_payment(&data, "pass", &earlier).unwrap();
        assert!(approved_before(&data, "pass", &v, &retry));
        let mut fresh = retry.clone();
        fresh.replaces = None;
        assert!(!approved_before(&data, "pass", &v, &fresh));
        let mut cancel = retry.clone();
        cancel.replaces.as_mut().unwrap().cancel = true;
        assert!(!approved_before(&data, "pass", &v, &cancel));
        let mut unapproved = earlier.clone();
        unapproved.approval_requested = false;
        save_payment(&data, "pass", &unapproved).unwrap();
        assert!(!approved_before(&data, "pass", &v, &retry));
        std::fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn a_member_whose_signer_refused_approves_the_retry_again() {
        let identities: Vec<_> = (1..=3).map(Identity::new).collect();
        let peers: BTreeMap<_, _> = identities.iter().map(|i| (i.public().id, i.public())).collect();
        let v = member(&identities[1], &peers);
        let vault = hex::encode([2; 32]);
        let data = std::env::temp_dir().join(format!("loki-refused-retry-{}", Uuid::new_v4()));
        let mut earlier = open_payment(&vault, 1);
        earlier.recipient = vault::unified_address(&v.fvk, v.network.network_type());
        earlier.approval_requested = true;
        earlier.signers = vec![1, 2];
        earlier.phase = "failed".into();
        save_payment(&data, "pass", &earlier).unwrap();
        let mut retry = earlier.clone();
        retry.attempt = hex::encode([7; 32]);
        retry.signers.clear();
        retry.phase = "signing".into();
        retry.approval_requested = false;
        retry.replaces = Some(Replaces { attempt: earlier.attempt.clone(), cancel: false });
        assert!(approved_before(&data, "pass", &v, &retry));
        record_consent(&data, "pass", &earlier).unwrap();
        let sighash = [9u8; 32];
        pin_sighash(&data, "pass", &earlier, sighash).unwrap();
        let attempt = hex32(&earlier.attempt).unwrap();
        let candidate = CandidateRef { vault_id: [2; 32], payment_id: attempt, attempt_id: attempt };
        let view = crate::signer::wysiwys::PaymentView {
            to: vault::orchard_receiver_from_ua(&earlier.recipient, v.network.network_type())
                .unwrap()
                .to_raw_address_bytes(),
            amount_zat: earlier.amount_zat,
            fee_zat: earlier.fee_zat,
            change_zat: earlier.change_zat,
            memo: MemoBytes::from_bytes(earlier.memo.as_bytes()).unwrap().as_array().to_vec(),
            expiry_height: tx_expiry(&earlier),
            network_branch_id: 0,
            fee_verified: true,
        };
        let declines: super::super::LocalApproval = Arc::new(|_, _| super::super::ApprovalAnswer::Refuse);
        let native = super::super::approval_policy(Some(declines), Network::Testnet, 2, None);
        let mut policy = payment_approval(&data, "pass", &earlier, &v.network, native, None, None).unwrap();
        assert!(!policy(&crate::signer::local::ApprovalRequest { candidate: &candidate, sighash, view: &view }));
        assert!(!approved_before(&data, "pass", &v, &retry));
        std::fs::remove_dir_all(data).unwrap();
    }

    #[test]
    fn the_signing_expiry_is_seven_days_out_bounded_and_outside_the_terms() {
        assert_eq!(signing_expiry(4_633_700, 4_700_000).unwrap(), 4_642_560);
        assert_eq!(signing_expiry(4_633_700, 4_640_000).unwrap(), 4_640_000);
        assert_eq!(signing_expiry(1_152, 100_000).unwrap(), 9_216);
        assert_eq!(signing_expiry(1_153, 100_000).unwrap(), 10_368);
        let identities: Vec<_> = (1..=3).map(Identity::new).collect();
        let peers: BTreeMap<_, _> = identities.iter().map(|i| (i.public().id, i.public())).collect();
        let v = member(&identities[1], &peers);
        let mut p = open_payment(&hex::encode([2; 32]), 1);
        p.recipient = vault::unified_address(&v.fvk, v.network.network_type());
        check_intent(&p, &v).unwrap();
        let hash = intent_hash(&p);
        assert_eq!(tx_expiry(&p), p.expiry_height);
        p.signing_expiry = Some(p.target_height + 1);
        check_intent(&p, &v).unwrap();
        assert_eq!(tx_expiry(&p), p.target_height + 1);
        assert_eq!(intent_hash(&p), hash);
        for bad in [p.target_height, p.expiry_height + 1] {
            p.signing_expiry = Some(bad);
            assert!(check_intent(&p, &v).is_err(), "{bad}");
        }
    }
}
