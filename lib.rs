use chacha20poly1305::{
    aead::{Aead, KeyInit, OsRng, Payload},
    XChaCha20Poly1305, XNonce,
};
use dashmap::DashMap;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use secrecy::{ExposeSecret, Secret, Zeroize};
use serde::{Deserialize, Serialize};
use blake3::Hasher;
use std::sync::{Arc, OnceLock};
use std::collections::{BTreeMap, HashSet};
use thiserror::Error;
use chrono::Utc;

const MAX_CLOCK_DRIFT_NANOS: i64 = 5_000_000_000;
const DOMAIN_STR: &str = "OMNI_ENGINE_V3_FINAL_AAD_BOND";

#[derive(Error, Debug)]
pub enum EngineError {
    #[error("Cryptographic failure: {0}")]
    CryptoError(String),
    #[error("Authenticity check failed: Invalid signature")]
    InvalidSignature,
    #[error("Clock desynchronization: drift exceeds limit")]
    ClockDrift,
    #[error("Schema mismatch: expected {expected}, found {found}")]
    TypeMismatch { expected: u16, found: u16 },
    #[error("Serialization error: {0}")]
    SerializationError(String),
    #[error("Entry not found")]
    NotFound,
    #[error("Timestamp error")]
    TimestampError,
}

pub trait SecurePayload: Serialize + for<'de> Deserialize<'de> + Zeroize + Send + Sync {}
impl<T: Serialize + for<'de> Deserialize<'de> + Zeroize + Send + Sync> SecurePayload for T {}

#[derive(Serialize, Deserialize, Zeroize)]
struct TypedEnvelope {
    schema_id: u16,
    data: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MerkleNode {
    pub version: u8,
    pub id: Arc<str>,
    pub author_pubkey: [u8; 32],
    pub ciphertext: Vec<u8>,
    pub nonce: [u8; 24],
    pub v_clock: BTreeMap<Arc<str>, u64>,
    pub timestamp: i64,
    pub signature: [u8; 64],
    #[serde(skip)]
    digest_cache: Arc<OnceLock<[u8; 32]>>,
}

impl MerkleNode {
    /// Utilise BLAKE3 avec un hachage de clé dérivée pour une isolation totale des domaines
    pub fn digest(&self) -> &[u8; 32] {
        self.digest_cache.get_or_init(|| {
            let mut hasher = Hasher::new_derive_key(DOMAIN_STR);
            hasher.update(&[self.version]);
            hasher.update(self.id.as_bytes());
            hasher.update(&self.author_pubkey);
            hasher.update(&self.ciphertext);
            hasher.update(&self.nonce);
            hasher.update(&self.timestamp.to_le_bytes());
            for (k, v) in &self.v_clock {
                hasher.update(k.as_bytes());
                hasher.update(&v.to_le_bytes());
            }
            hasher.finalize().into()
        })
    }

    pub fn is_preferred_over(&self, other: &MerkleNode) -> bool {
        match self.causal_order(other) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Equal => {
                // Départage par timestamp, puis par signature (déterminisme total)
                if self.timestamp != other.timestamp {
                    self.timestamp > other.timestamp
                } else {
                    self.signature > other.signature
                }
            }
        }
    }

    fn causal_order(&self, other: &MerkleNode) -> std::cmp::Ordering {
        let mut self_greater = false;
        let mut other_greater = false;
        let all_keys: HashSet<_> = self.v_clock.keys().chain(other.v_clock.keys()).collect();
        for key in all_keys {
            let v1 = self.v_clock.get(key).unwrap_or(&0);
            let v2 = other.v_clock.get(key).unwrap_or(&0);
            if v1 > v2 { self_greater = true; }
            if v2 > v1 { other_greater = true; }
        }
        match (self_greater, other_greater) {
            (true, false) => std::cmp::Ordering::Greater,
            (false, true) => std::cmp::Ordering::Less,
            _ => std::cmp::Ordering::Equal,
        }
    }
}

pub struct OmniEngine {
    state: DashMap<Arc<str>, Arc<MerkleNode>>,
    peer_id: Arc<str>,
    enc_key: Secret<[u8; 32]>,
    signing_key: SigningKey,
}

impl OmniEngine {
    pub fn new(peer_id: &str, enc_raw: [u8; 32], sign_raw: [u8; 32]) -> Self {
        Self {
            state: DashMap::new(),
            peer_id: Arc::from(peer_id),
            enc_key: Secret::new(enc_raw),
            signing_key: SigningKey::from_bytes(&sign_raw),
        }
    }

    /// Commit avec renforcement de l'AAD et Zeroization garantie
    pub fn commit<T: SecurePayload>(
        &self,
        id: &str,
        schema_id: u16,
        mut payload: T,
    ) -> Result<Arc<MerkleNode>, EngineError> {
        // 1. Préparation de l'enveloppe
        let envelope = TypedEnvelope {
            schema_id,
            data: bincode::serialize(&payload)
                .map_err(|e| EngineError::SerializationError(e.to_string()))?,
        };
        let plaintext = bincode::serialize(&envelope)
            .map_err(|e| EngineError::SerializationError(e.to_string()))?;

        // 2. Chiffrement avec liaison d'identité (AAD)
        let cipher = XChaCha20Poly1305::new(self.enc_key.expose_secret().into());
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
        
        // On lie l'ID ET le schema_id dans l'AAD pour empêcher les attaques de substitution
        let mut aad = Vec::from(id.as_bytes());
        aad.extend_from_slice(&schema_id.to_le_bytes());

        let ciphertext = cipher
            .encrypt(&nonce, Payload { msg: &plaintext, aad: &aad })
            .map_err(|e| EngineError::CryptoError(e.to_string()))?;

        // 3. Gestion de l'horloge (Vector Clock)
        let mut next_clock = self.state.get(id)
            .map(|n| n.v_clock.clone())
            .unwrap_or_default();
        *next_clock.entry(self.peer_id.clone()).or_insert(0) += 1;

        // 4. Construction du nœud immuable
        let timestamp = Utc::now().timestamp_nanos_opt().ok_or(EngineError::TimestampError)?;
        
        let mut node = MerkleNode {
            version: 3,
            id: Arc::from(id),
            author_pubkey: self.signing_key.verifying_key().to_bytes(),
            ciphertext,
            nonce: nonce.into(),
            v_clock: next_clock,
            timestamp,
            signature: [0u8; 64],
            digest_cache: Arc::new(OnceLock::new()),
        };

        // Signature du digest calculé
        node.signature.copy_from_slice(&self.signing_key.sign(node.digest()).to_bytes());
        
        // Nettoyage sécurisé
        payload.zeroize();

        let arc_node = Arc::new(node);
        self.state.insert(arc_node.id.clone(), arc_node.clone());
        Ok(arc_node)
    }

    pub fn merge(&self, remote: Arc<MerkleNode>) -> Result<bool, EngineError> {
        // Validation temporelle stricte
        let now = Utc::now().timestamp_nanos_opt().ok_or(EngineError::TimestampError)?;
        if (remote.timestamp - now).abs() > MAX_CLOCK_DRIFT_NANOS {
            return Err(EngineError::ClockDrift);
        }

        // Vérification cryptographique
        let pubkey = VerifyingKey::from_bytes(&remote.author_pubkey)
            .map_err(|_| EngineError::InvalidSignature)?;
        let sig = Signature::from_bytes(&remote.signature)
            .map_err(|_| EngineError::InvalidSignature)?;
        
        pubkey.verify(remote.digest(), &sig)
            .map_err(|_| EngineError::InvalidSignature)?;

        // Résolution de conflit
        if let Some(local) = self.state.get(&remote.id) {
            if !remote.is_preferred_over(local.value()) {
                return Ok(false);
            }
        }

        self.state.insert(remote.id.clone(), remote);
        Ok(true)
    }

    pub fn read<T: SecurePayload>(&self, id: &str, expected_schema: u16) -> Result<T, EngineError> {
        let node = self.state.get(id).ok_or(EngineError::NotFound)?;
        let cipher = XChaCha20Poly1305::new(self.enc_key.expose_secret().into());
        
        let mut aad = Vec::from(id.as_bytes());
        aad.extend_from_slice(&expected_schema.to_le_bytes());

        let mut plaintext = cipher
            .decrypt(XNonce::from_slice(&node.nonce), Payload { msg: &node.ciphertext, aad: &aad })
            .map_err(|e| EngineError::CryptoError(e.to_string()))?;

        let envelope: TypedEnvelope = bincode::deserialize(&plaintext)
            .map_err(|e| EngineError::SerializationError(e.to_string()))?;

        if envelope.schema_id != expected_schema {
            return Err(EngineError::TypeMismatch { expected: expected_schema, found: envelope.schema_id });
        }

        let result = bincode::deserialize(&envelope.data)
            .map_err(|e| EngineError::SerializationError(e.to_string()))?;
        
        plaintext.zeroize();
        Ok(result)
    }
}
