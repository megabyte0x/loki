use std::{io::Read, path::Path};
use loki_relay_client::{ClientError, RelayHttp};
use loki_relay_protocol::{nonce::VaultRoster, types::{RelayPin, RelayRoute}};
use crate::setup_transport::Identity;
use crate::signing_session::{NonceWitness, WitnessPins};
use zeroize::Zeroizing;

#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct WitnessConfig {
    pub endpoint: String,
    pub key: [u8; 32],
    pub run: [u8; 32],
    pub mailbox: [u8; 32],
}

pub(super) const NOT_ENROLLED: &str = "a nonce witness has not enrolled this vault's signers";
pub(super) const UNREACHABLE: &str = "a nonce witness could not be reached";

/// Why a vault's signers are not enrolled at both witnesses yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EnrollFailure { Closed, Full, Unreachable, Refused }

impl EnrollFailure {
    fn of(error: &ClientError) -> Self {
        match error {
            ClientError::Identity | ClientError::Config => Self::Closed,
            ClientError::Capacity => Self::Full,
            ClientError::Transport | ClientError::Storage => Self::Unreachable,
            _ => Self::Refused,
        }
    }

    pub(super) fn message(self) -> &'static str {
        match self {
            Self::Closed => "This vault can’t pay yet: a nonce witness doesn’t accept automatic enrollment. Ask its operator to enroll this vault’s signers.",
            Self::Full => "This vault can’t pay yet: a nonce witness is at its enrollment limit. LokiSigner keeps trying; ask its operator if this lasts.",
            Self::Unreachable => "This vault can’t pay yet: LokiSigner couldn’t reach a nonce witness to enroll its signers. It keeps trying.",
            Self::Refused => "This vault can’t pay yet: a nonce witness refused to enroll its signers. Ask its operator.",
        }
    }
}

pub(super) struct RelayWitness {
    attempt: String,
    routes: [RelayRoute; 2],
    claimant: Option<([u8; 32], Identity)>,
    http: RelayHttp,
    runtime: tokio::runtime::Runtime,
}

pub(super) fn read(path: &Path) -> Result<[WitnessConfig; 2], String> {
    let mut raw = Zeroizing::new(Vec::new());
    std::fs::File::open(path).map_err(|e| format!("nonce witnesses: {e}"))?
        .take(16_385).read_to_end(&mut raw).map_err(|e| format!("nonce witnesses: {e}"))?;
    if raw.len() > 16_384 { return Err("nonce witness configuration too large".into()); }
    serde_json::from_slice(&raw).map_err(|_| "invalid nonce witness configuration".into())
}

pub(super) fn check(config: &[WitnessConfig; 2], development: bool) -> Result<(), String> {
    if !crate::signing_session::valid_witness_pins(std::array::from_fn(|i| (config[i].key, config[i].run, config[i].mailbox))) {
        return Err("two distinct nonzero nonce witnesses required".into());
    }
    for witness in config {
        loki_relay_client::validate_endpoint(&witness.endpoint, development)
            .map_err(|_| "a nonce witness endpoint is not a plain HTTPS origin; loopback HTTP requires --development-http")?;
    }
    Ok(())
}

pub(super) fn fingerprint(config: &[WitnessConfig; 2]) -> String {
    hex::encode(crate::signing_session::witness_fingerprint(
        config.each_ref().map(|w| (w.key, w.run, w.mailbox)),
    ))
}

impl RelayWitness {
    pub(super) fn for_member(st: &super::state::AppState, attempt: &str) -> Result<Self, String> {
        let development = st.config.development_http;
        match (&st.config.nonce_witnesses, &st.fetched_config) {
            (None, Some(fetched)) => Self::from_config(fetched.witnesses(), development, attempt),
            (path, _) => Self::open(path.as_deref(), development, attempt),
        }
    }

    pub(super) fn open(path: Option<&Path>, development: bool, attempt: &str) -> Result<Self, String> {
        Self::from_config(read(path.ok_or("hosted signing requires --nonce-witnesses <file>")?)?, development, attempt)
    }

    fn from_config(config: [WitnessConfig; 2], development: bool, attempt: &str) -> Result<Self, String> {
        check(&config, development)?;
        let routes = config.map(|c| RelayRoute {
            pin: RelayPin { key: c.key, run: c.run }, endpoint: c.endpoint,
            mailbox: c.mailbox, append_revision: 1,
        });
        Ok(Self {
            attempt: attempt.to_owned(),
            routes,
            claimant: None,
            http: if development { RelayHttp::new() } else { RelayHttp::hosted() }
                .map_err(|e| e.to_string())?,
            runtime: tokio::runtime::Builder::new_current_thread().enable_all().build()
                .map_err(|e| e.to_string())?,
        })
    }

    /// Enrolls every signer of the confirmed roster at both witnesses. Repeating it is harmless.
    pub(super) fn enroll(&self, roster: &VaultRoster, identity: &Identity) -> Result<(), EnrollFailure> {
        let mut failed = None;
        for (index, route) in self.routes.iter().enumerate() {
            let (attempt, witness) = (&self.attempt, index + 1);
            match self.runtime.block_on(self.http.enroll_nonce_vault(route, |challenge| {
                identity.nonce_enrollment(roster.clone(), &route.pin, route.mailbox, challenge)
            })) {
                Ok(created) => eprintln!("{attempt}: witness {witness} enrollment {}", if created { "accepted" } else { "already in place" }),
                Err(error) => {
                    eprintln!("{attempt}: witness {witness} enrollment error: {}", error.code());
                    failed = failed.or(Some(EnrollFailure::of(&error)));
                }
            }
        }
        failed.map_or(Ok(()), Err)
    }

    /// Names the witness pair and vault an enrollment was accepted for.
    pub(super) fn enrolled_as(&self, roster: &VaultRoster) -> [u8; 64] {
        let mut name = [0; 64];
        name[..32].copy_from_slice(&crate::signing_session::witness_fingerprint(self.pins()));
        name[32..].copy_from_slice(&roster.id());
        name
    }

    /// `vault` is the confirmed roster's witness ID.
    pub(super) fn authorize(mut self, vault: [u8; 32], identity: &Identity) -> Result<Self, String> {
        let secret = Zeroizing::new(identity.to_secret_bytes());
        self.claimant = Some((vault, Identity::from_secret_bytes(&secret[..])?));
        Ok(self)
    }
}

impl NonceWitness for RelayWitness {
    fn pins(&self) -> WitnessPins {
        std::array::from_fn(|i| {
            let route = &self.routes[i];
            (route.pin.key, route.pin.run, route.mailbox)
        })
    }

    fn claim(&mut self, cid: [u8; 32], record: &[u8]) -> Result<(), String> {
        let (vault, identity) = self.claimant.as_ref().ok_or("nonce witness has no vault identity")?;
        for (index, route) in self.routes.iter().enumerate() {
            let (attempt, witness) = (&self.attempt, index + 1);
            eprintln!("payment {attempt}: relay sending nonce claim to witness {witness}");
            let created = self.runtime.block_on(self.http.claim_nonce(route, cid, record, |challenge| {
                identity.nonce_claim_proof(*vault, &route.pin, route.mailbox, cid, challenge, record)
            }))
                .map_err(|e| {
                    let reason = match e {
                        ClientError::NotEnrolled => "not enrolled",
                        ClientError::Transport => "unreachable",
                        _ => e.code(),
                    };
                    eprintln!("payment {attempt}: relay nonce claim error from witness {witness}: {reason}");
                    match e {
                        ClientError::NotEnrolled => format!("nonce witness claim: {NOT_ENROLLED}"),
                        ClientError::Transport => format!("nonce witness claim: {UNREACHABLE}"),
                        _ => format!("nonce witness claim: {e}"),
                    }
                })?;
            eprintln!("payment {attempt}: relay received nonce claim response from witness {witness}: {}", if created { "accepted" } else { "duplicate" });
            if !created { return Err("nonce already claimed; start a new signing attempt".into()); }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosted_signing_requires_external_witness_configuration() {
        assert!(RelayWitness::open(None, false, "test").err().unwrap().contains("--nonce-witnesses"));
    }

    #[test]
    fn provisioned_witness_json_round_trips_into_hosted_signing() {
        let config = [1, 5].map(|n| WitnessConfig {
            endpoint: "http://127.0.0.1:39101".into(), key: [n; 32],
            run: [n + 1; 32], mailbox: [n + 2; 32],
        });
        let raw = Zeroizing::new(serde_json::to_vec_pretty(&config).unwrap());
        let json: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(json.as_array().unwrap().len(), 2);
        for (entry, n) in json.as_array().unwrap().iter().zip([1, 5]) {
            assert_eq!(entry.as_object().unwrap().len(), 4);
            for (field, value) in [("key", n), ("run", n + 1), ("mailbox", n + 2)] {
                assert_eq!(entry[field], serde_json::json!(vec![value; 32]));
            }
        }
        let decoded: [WitnessConfig; 2] = serde_json::from_slice(&raw).unwrap();
        assert!(decoded == config);
        let path = std::env::temp_dir().join(format!("loki-witness-{}.json", uuid::Uuid::new_v4()));
        std::fs::write(&path, &*raw).unwrap();
        let witness = RelayWitness::open(Some(&path), true, "test").unwrap();
        assert_eq!(witness.pins(), [([1; 32], [2; 32], [3; 32]), ([5; 32], [6; 32], [7; 32])]);
        assert!(RelayWitness::open(Some(&path), false, "test").is_err());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn provisioned_relays_accept_a_claim_once_and_refuse_a_duplicate() {
        let Some(path) = std::env::var_os("LOKI_NONCE_TEST_WITNESSES") else { return };
        let mut secret = [7; 66];
        secret[..2].copy_from_slice(&1u16.to_be_bytes());
        let identity = Identity::from_secret_bytes(&secret).unwrap();
        let mut witness = RelayWitness::open(Some(Path::new(&path)), true, "test").unwrap()
            .authorize([8; 32], &identity).unwrap();
        let mut cid = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut cid);
        witness.claim(cid, b"first use").unwrap();
        let again = witness.claim(cid, b"first use").unwrap_err();
        assert!(again.contains("already claimed"), "{again}");
        let other = witness.claim(cid, b"another use").unwrap_err();
        assert!(other.contains("already claimed") || other.contains("nonce witness claim"), "{other}");
    }

    #[test]
    fn witness_configuration_requires_two_distinct_identities() {
        let path = std::env::temp_dir().join(format!("loki-witness-{}.json", uuid::Uuid::new_v4()));
        let entry = |n: u8| serde_json::json!({
            "endpoint": "https://example.invalid", "key": ([n; 32].to_vec()),
            "run": ([n + 1; 32].to_vec()), "mailbox": ([n + 2; 32].to_vec()), "read": ([n + 3; 32].to_vec())
        });
        std::fs::write(&path, serde_json::to_vec(&[entry(1), entry(1)]).unwrap()).unwrap();
        assert!(RelayWitness::open(Some(&path), false, "test").is_err());
        std::fs::write(&path, serde_json::to_vec(&[entry(1), entry(5)]).unwrap()).unwrap();
        let witness = RelayWitness::open(Some(&path), false, "test").unwrap();
        assert_eq!(witness.pins(), [([1; 32], [2; 32], [3; 32]), ([5; 32], [6; 32], [7; 32])]);
        std::fs::remove_file(path).unwrap();
    }
}
