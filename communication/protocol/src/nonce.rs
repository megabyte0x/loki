use crate::{
    canonical::{self, Value},
    types::{Id32, RelayPin, MAX_MEMBERS},
    WireError, WireResult,
};
use sha2::{Digest, Sha256};

pub const SIGNATURE_DOMAIN: &[u8] = b"Loki_Relay_Nonce_v1\0";
pub const MAX_RECORD: usize = 65_536;
pub const CLAIM_SCHEME: &str = "LokiNonce ";
pub const RECORD_HASH_HEADER: &str = "x-loki-record-sha256";
pub const CLAIM_PROOF_LEN: usize = 130;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Claimant {
    /// `VaultRoster::id`, not the raw vault ID: it commits to every slot's key.
    pub vault: Id32,
    pub slot: u16,
    pub key: Id32,
}

pub struct ClaimProof {
    pub claimant: Claimant,
    pub signature: [u8; 64],
}

impl ClaimProof {
    pub fn to_bytes(&self) -> [u8; CLAIM_PROOF_LEN] {
        let mut raw = [0; CLAIM_PROOF_LEN];
        raw[..32].copy_from_slice(&self.claimant.vault);
        raw[32..34].copy_from_slice(&self.claimant.slot.to_be_bytes());
        raw[34..66].copy_from_slice(&self.claimant.key);
        raw[66..].copy_from_slice(&self.signature);
        raw
    }

    pub fn from_bytes(raw: [u8; CLAIM_PROOF_LEN]) -> Self {
        Self {
            claimant: Claimant {
                vault: raw[..32].try_into().unwrap(),
                slot: u16::from_be_bytes(raw[32..34].try_into().unwrap()),
                key: raw[34..66].try_into().unwrap(),
            },
            signature: raw[66..].try_into().unwrap(),
        }
    }
}

pub fn claim_input(
    who: Claimant,
    pin: &RelayPin,
    mailbox: Id32,
    cid: Id32,
    challenge: Id32,
    record: &[u8],
) -> Vec<u8> {
    claim_input_for_hash(
        who,
        pin,
        mailbox,
        cid,
        challenge,
        Sha256::digest(record).into(),
    )
}

pub fn claim_input_for_hash(
    who: Claimant,
    pin: &RelayPin,
    mailbox: Id32,
    cid: Id32,
    challenge: Id32,
    record_hash: Id32,
) -> Vec<u8> {
    let mut input = b"Loki_Relay_NonceClaim_v1\0".to_vec();
    input.extend_from_slice(&who.slot.to_be_bytes());
    for field in [
        who.vault,
        who.key,
        pin.key,
        pin.run,
        mailbox,
        cid,
        challenge,
        record_hash,
    ] {
        input.extend_from_slice(&field);
    }
    input
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NonceReceipt {
    pub pin: RelayPin,
    pub mailbox: Id32,
    pub vault: Id32,
    pub slot: u16,
    pub cid: Id32,
    pub record_hash: Id32,
    pub challenge: Id32,
    pub created: bool,
}

pub fn encode_body(receipt: &NonceReceipt) -> WireResult<Vec<u8>> {
    canonical::encode(&Value::Array(vec![
        Value::Integer(2.into()),
        Value::Bytes(receipt.pin.key.to_vec()),
        Value::Bytes(receipt.pin.run.to_vec()),
        Value::Bytes(receipt.mailbox.to_vec()),
        Value::Bytes(receipt.cid.to_vec()),
        Value::Bytes(receipt.record_hash.to_vec()),
        Value::Bytes(receipt.challenge.to_vec()),
        Value::Integer(u64::from(receipt.created).into()),
        Value::Bytes(receipt.vault.to_vec()),
        Value::Integer(receipt.slot.into()),
    ]))
}

pub fn decode_body(raw: &[u8]) -> WireResult<NonceReceipt> {
    let value = canonical::decode(raw, 256)?;
    let Value::Array(fields) = value else {
        return Err(WireError::Schema);
    };
    if fields.len() != 10 || fields[0] != Value::Integer(2.into()) {
        return Err(WireError::Schema);
    }
    let id = |index: usize| -> WireResult<Id32> {
        let Value::Bytes(bytes) = &fields[index] else {
            return Err(WireError::Schema);
        };
        bytes.as_slice().try_into().map_err(|_| WireError::Schema)
    };
    let created = match fields[7] {
        Value::Integer(n) if n == 0.into() => false,
        Value::Integer(n) if n == 1.into() => true,
        _ => return Err(WireError::Schema),
    };
    let Value::Integer(slot) = fields[9] else {
        return Err(WireError::Schema);
    };
    Ok(NonceReceipt {
        pin: RelayPin {
            key: id(1)?,
            run: id(2)?,
        },
        mailbox: id(3)?,
        vault: id(8)?,
        slot: u16::try_from(i128::from(slot)).map_err(|_| WireError::Schema)?,
        cid: id(4)?,
        record_hash: id(5)?,
        challenge: id(6)?,
        created,
    })
}

pub fn signature_input(body: &[u8]) -> WireResult<Vec<u8>> {
    let length = u32::try_from(body.len()).map_err(|_| WireError::Bounds)?;
    let mut input = Vec::with_capacity(SIGNATURE_DOMAIN.len() + 4 + body.len());
    input.extend_from_slice(SIGNATURE_DOMAIN);
    input.extend_from_slice(&length.to_be_bytes());
    input.extend_from_slice(body);
    Ok(input)
}

/// The member-confirmed signers of one vault, keyed by slot 1..=n.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultRoster {
    pub vault: Id32,
    pub threshold: u16,
    pub keys: Vec<Id32>,
}

pub const MAX_ENROLLMENT: usize = 2 + 64 + 36 + 32 * MAX_MEMBERS as usize;

impl VaultRoster {
    pub fn validate(&self) -> WireResult<()> {
        let count = self.keys.len();
        if self.vault == [0; 32]
            || self.threshold < 2
            || usize::from(self.threshold) >= count
            || count > usize::from(MAX_MEMBERS)
            || (1..count).any(|i| self.keys[..i].contains(&self.keys[i]))
        {
            return Err(WireError::Schema);
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut raw = self.vault.to_vec();
        raw.extend_from_slice(&self.threshold.to_be_bytes());
        raw.extend_from_slice(&(self.keys.len() as u16).to_be_bytes());
        for key in &self.keys {
            raw.extend_from_slice(key);
        }
        raw
    }

    fn decode(raw: &[u8]) -> WireResult<Self> {
        if raw.len() < 36 || (raw.len() - 36) % 32 != 0 {
            return Err(WireError::Bounds);
        }
        let count = u16::from_be_bytes([raw[34], raw[35]]);
        if usize::from(count) != (raw.len() - 36) / 32 {
            return Err(WireError::Schema);
        }
        let roster = Self {
            vault: raw[..32].try_into().unwrap(),
            threshold: u16::from_be_bytes([raw[32], raw[33]]),
            keys: raw[36..].chunks_exact(32).map(|key| key.try_into().unwrap()).collect(),
        };
        roster.validate()?;
        Ok(roster)
    }

    /// The name a witness files this vault under. It commits to the vault, threshold and every
    /// slot's key, so no other roster can occupy it.
    pub fn id(&self) -> Id32 {
        let mut hash = Sha256::new();
        hash.update(b"Loki_Relay_NonceVault_v1\0");
        hash.update(self.encode());
        hash.finalize().into()
    }
}

/// One roster member's signed request to enroll every signer of its vault at one witness mailbox.
pub struct Enrollment {
    pub roster: VaultRoster,
    pub slot: u16,
    pub signature: [u8; 64],
}

impl Enrollment {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut raw = self.slot.to_be_bytes().to_vec();
        raw.extend_from_slice(&self.signature);
        raw.extend_from_slice(&self.roster.encode());
        raw
    }

    pub fn from_bytes(raw: &[u8]) -> WireResult<Self> {
        if raw.len() < 66 || raw.len() > MAX_ENROLLMENT {
            return Err(WireError::Bounds);
        }
        let enrollment = Self {
            slot: u16::from_be_bytes([raw[0], raw[1]]),
            signature: raw[2..66].try_into().unwrap(),
            roster: VaultRoster::decode(&raw[66..])?,
        };
        enrollment.signer()?;
        Ok(enrollment)
    }

    pub fn signer(&self) -> WireResult<Id32> {
        usize::from(self.slot)
            .checked_sub(1)
            .and_then(|index| self.roster.keys.get(index))
            .copied()
            .ok_or(WireError::Schema)
    }
}

pub fn enrollment_input(
    roster: &VaultRoster,
    slot: u16,
    pin: &RelayPin,
    mailbox: Id32,
    challenge: Id32,
) -> Vec<u8> {
    let mut input = b"Loki_Relay_NonceEnroll_v1\0".to_vec();
    input.extend_from_slice(&slot.to_be_bytes());
    for field in [roster.id(), pin.key, pin.run, mailbox, challenge] {
        input.extend_from_slice(&field);
    }
    input
}

const ENROLLED_DOMAIN: &[u8] = b"Loki_Relay_NonceEnrolled_v1\0";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnrollmentReceipt {
    pub pin: RelayPin,
    pub mailbox: Id32,
    pub vault: Id32,
    pub challenge: Id32,
    pub created: bool,
}

impl EnrollmentReceipt {
    pub fn encode(&self) -> WireResult<Vec<u8>> {
        canonical::encode(&Value::Array(vec![
            Value::Integer(1.into()),
            Value::Bytes(self.pin.key.to_vec()),
            Value::Bytes(self.pin.run.to_vec()),
            Value::Bytes(self.mailbox.to_vec()),
            Value::Bytes(self.vault.to_vec()),
            Value::Bytes(self.challenge.to_vec()),
            Value::Integer(u64::from(self.created).into()),
        ]))
    }

    pub fn signature_input(body: &[u8]) -> WireResult<Vec<u8>> {
        let length = u32::try_from(body.len()).map_err(|_| WireError::Bounds)?;
        let mut input = ENROLLED_DOMAIN.to_vec();
        input.extend_from_slice(&length.to_be_bytes());
        input.extend_from_slice(body);
        Ok(input)
    }

    /// Returns the witness's signature over exactly the expected receipt body.
    pub fn expect(&self, raw: &[u8]) -> WireResult<(Vec<u8>, [u8; 64])> {
        let Value::Array(parts) = canonical::decode(raw, 512)? else {
            return Err(WireError::Schema);
        };
        let [Value::Bytes(body), Value::Bytes(signature)] = parts.as_slice() else {
            return Err(WireError::Schema);
        };
        if *body != self.encode()? {
            return Err(WireError::Schema);
        }
        let signature = signature.as_slice().try_into().map_err(|_| WireError::Schema)?;
        Ok((Self::signature_input(body)?, signature))
    }
}
