use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, Tag};
use agent_net_core::{Crypto, HASH_LEN, PUBLIC_KEY_LEN, TAG_LEN};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

type HmacSha256 = Hmac<Sha256>;

/// Native Rust `agent_net_core::Crypto` implementation matching `wasm/node.mts` bit-for-bit:
/// Noise_IK_25519_AESGCM_SHA256 with 12-byte AES-GCM nonce `[0,0,0,0, u64_be(nonce)]`.
#[derive(Clone)]
pub struct RaxCrypto {
    secret: StaticSecret,
    public: [u8; PUBLIC_KEY_LEN],
}

impl RaxCrypto {
    pub fn from_secret_bytes(secret_bytes: [u8; 32]) -> Self {
        let secret = StaticSecret::from(secret_bytes);
        let public = PublicKey::from(&secret).to_bytes();
        Self { secret, public }
    }
}

fn aesgcm_nonce(nonce: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[4..12].copy_from_slice(&nonce.to_be_bytes());
    out
}

fn is_all_zero(bytes: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}

impl Crypto for RaxCrypto {
    type Ephemeral = StaticSecret;
    type Key = Aes256Gcm;

    const CIPHER: &'static str = "AESGCM";
    const HASH: &'static str = "SHA256";

    fn static_public(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.public
    }

    fn generate_ephemeral(&self) -> (Self::Ephemeral, [u8; PUBLIC_KEY_LEN]) {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret).to_bytes();
        (secret, public)
    }

    fn dh_static(&self, peer: &[u8; PUBLIC_KEY_LEN]) -> Option<[u8; PUBLIC_KEY_LEN]> {
        let shared = self.secret.diffie_hellman(&PublicKey::from(*peer)).to_bytes();
        (!is_all_zero(&shared)).then_some(shared)
    }

    fn dh_ephemeral(
        &self,
        secret: &Self::Ephemeral,
        peer: &[u8; PUBLIC_KEY_LEN],
    ) -> Option<[u8; PUBLIC_KEY_LEN]> {
        let shared = secret.diffie_hellman(&PublicKey::from(*peer)).to_bytes();
        (!is_all_zero(&shared)).then_some(shared)
    }

    fn hash(&self, parts: &[&[u8]]) -> [u8; HASH_LEN] {
        let mut hasher = Sha256::new();
        for part in parts {
            hasher.update(part);
        }
        hasher.finalize().into()
    }

    fn hmac(&self, key: &[u8; HASH_LEN], parts: &[&[u8]]) -> [u8; HASH_LEN] {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts 32-byte key");
        for part in parts {
            mac.update(part);
        }
        mac.finalize().into_bytes().into()
    }

    fn key(&self, bytes: &[u8; HASH_LEN]) -> Self::Key {
        Aes256Gcm::new_from_slice(bytes).expect("AES-256-GCM accepts 32-byte key")
    }

    fn seal(&self, key: &Self::Key, nonce: u64, ad: &[u8], buffer: &mut [u8]) -> [u8; TAG_LEN] {
        let n = aesgcm_nonce(nonce);
        let tag = key
            .encrypt_in_place_detached(Nonce::from_slice(&n), ad, buffer)
            .expect("AES-GCM encryption failure");
        let mut out = [0u8; TAG_LEN];
        out.copy_from_slice(tag.as_slice());
        out
    }

    fn open(
        &self,
        key: &Self::Key,
        nonce: u64,
        ad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> bool {
        let n = aesgcm_nonce(nonce);
        key.decrypt_in_place_detached(Nonce::from_slice(&n), ad, buffer, Tag::from_slice(tag))
            .is_ok()
    }
}
