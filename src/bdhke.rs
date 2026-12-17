use rand::thread_rng;
use secp256k1::{Parity, PublicKey, SECP256K1, Scalar, SecretKey, XOnlyPublicKey};
use sha2::{Digest, Sha256};
use std::hash::{Hash, Hasher};

use Denomination::*;

static DENOMINATIONS: [Denomination; 64] = [
    Pow0, Pow1, Pow2, Pow3, Pow4, Pow5, Pow6, Pow7, Pow8, Pow9, Pow10, Pow11, Pow12, Pow13, Pow14,
    Pow15, Pow16, Pow17, Pow18, Pow19, Pow20, Pow21, Pow22, Pow23, Pow24, Pow25, Pow26, Pow27,
    Pow28, Pow29, Pow30, Pow31, Pow32, Pow33, Pow34, Pow35, Pow36, Pow37, Pow38, Pow39, Pow40,
    Pow41, Pow42, Pow43, Pow44, Pow45, Pow46, Pow47, Pow48, Pow49, Pow50, Pow51, Pow52, Pow53,
    Pow54, Pow55, Pow56, Pow57, Pow58, Pow59, Pow60, Pow61, Pow62, Pow63,
];

//note amounts, power of two from 2^0 to 2^63
#[rustfmt::skip]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum Denomination {
    Pow0, Pow1, Pow2, Pow3, Pow4, Pow5, Pow6, Pow7,
    Pow8, Pow9, Pow10, Pow11, Pow12, Pow13, Pow14, Pow15,
    Pow16, Pow17, Pow18, Pow19, Pow20, Pow21, Pow22, Pow23,
    Pow24, Pow25, Pow26, Pow27, Pow28, Pow29, Pow30, Pow31,
    Pow32, Pow33, Pow34, Pow35, Pow36, Pow37, Pow38, Pow39,
    Pow40, Pow41, Pow42, Pow43, Pow44, Pow45, Pow46, Pow47,
    Pow48, Pow49, Pow50, Pow51, Pow52, Pow53, Pow54, Pow55,
    Pow56, Pow57, Pow58, Pow59, Pow60, Pow61, Pow62, Pow63,
}

impl Denomination {
    //used to return a notes denomination as an amount of units
    pub fn units(self) -> u64 {
        1 << self as u8
    }
    //called by the wallet when building a claimrequest, returns the fewest number of notes to satisfy a claim total
    pub fn split(units: u64) -> Vec<Self> {
        (0..64).rev().filter(|bit| units >> bit & 1 == 1).map(|bit| DENOMINATIONS[bit]).collect()
    }
}

//DLEQ proof, travels in every NoteResponse, shows a mint signed with its published keyset
//wallet checks the proof with noteresponse::verify before unblinding (prevents a mint fingerprint attack)
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Proof {
    pub e: SecretKey,
    pub s: SecretKey,
}

impl Hash for Proof {
    fn hash<H: Hasher>(&self, state: &mut H) {
        (self.e.secret_bytes(), self.s.secret_bytes()).hash(state);
    }
}

impl Proof {
    pub fn new(secret: &SecretKey, blinded_message: &PublicKey, signature: &PublicKey) -> Self {
        let nonce = SecretKey::new(&mut thread_rng());
        let r2 = blinded_message
            .mul_tweak(SECP256K1, &Scalar::from(nonce))
            .expect("scalar multiplication stays on the curve");
        let challenge = Proof::challenge(
            &nonce.public_key(SECP256K1),
            &r2,
            &secret.public_key(SECP256K1),
            signature,
        );
        let e = SecretKey::from_slice(&challenge)
            .expect("a hash is a valid scalar except with negligible probability");
        let s = secret
            .mul_tweak(&Scalar::from(e))
            .and_then(|ek| ek.add_tweak(&Scalar::from(nonce)))
            .expect("r + ek is nonzero except with negligible probability");
        Self { e, s }
    }
    //used after receiving a note to verify the DLEQ proof that comes with a blinded signature
    pub fn verify(
        &self, pubkey: &PublicKey, blinded_message: &PublicKey, signature: &PublicKey,
    ) -> bool {
        let e = Scalar::from(self.e);
        let e_key =
            pubkey.mul_tweak(SECP256K1, &e).expect("scalar multiplication stays on the curve");
        let e_signature =
            signature.mul_tweak(SECP256K1, &e).expect("scalar multiplication stays on the curve");
        let s_blinded = blinded_message
            .mul_tweak(SECP256K1, &Scalar::from(self.s))
            .expect("scalar multiplication stays on the curve");
        let r1 = self.s.public_key(SECP256K1).combine(&e_key.negate(SECP256K1));
        let r2 = s_blinded.combine(&e_signature.negate(SECP256K1));
        r1.and_then(|r1| r2.map(|r2| Proof::challenge(&r1, &r2, pubkey, signature)))
            .is_ok_and(|challenge| challenge == self.e.secret_bytes())
    }
    //called by the mint with proof::new and proof::verify before it signs a note and by the wallet before it unblinds a note
    //provides the proof that the mint signed with its published key
    fn challenge(
        r1: &PublicKey, r2: &PublicKey, key: &PublicKey, signature: &PublicKey,
    ) -> [u8; 32] {
        [r1, r2, key, signature]
            .iter()
            .fold(Sha256::new(), |hash, point| hash.chain_update(point.serialize()))
            .finalize()
            .into()
    }
}

//created by the mint and sent to the wallet, travels inside every noteresponse
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct BlindedSignature {
    pub signature: PublicKey,
    pub proof: Proof,
}

impl BlindedSignature {
    pub fn new(secret: &SecretKey, blinded_message: &PublicKey) -> Self {
        let signature = blinded_message
            .mul_tweak(SECP256K1, &Scalar::from(*secret))
            .expect("scalar multiplication stays on the curve");
        Self { signature, proof: Proof::new(secret, blinded_message, &signature) }
    }
    //called by the wallet to check the DLEQ proof when a mint's response arrives
    pub fn verify(&self, pubkey: &PublicKey, blinded_message: &PublicKey) -> bool {
        self.proof.verify(pubkey, blinded_message, &self.signature)
    }
}

//one public key for each note denomination
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MintKeyset {
    keys: [PublicKey; 64],
}

impl MintKeyset {
    pub fn new(keys: [PublicKey; 64]) -> Self {
        Self { keys }
    }
    pub fn key(&self, amount: Denomination) -> PublicKey {
        self.keys[amount as usize]
    }
    //provides a mint keyset with a short, fixed id
    pub fn id(&self) -> [u8; 32] {
        self.keys
            .iter()
            .enumerate()
            .fold(Sha256::new().chain_update(b"mint/keyset/v1"), |hash, (bit, key)| {
                hash.chain_update((1u64 << bit).to_be_bytes()).chain_update(key.serialize())
            })
            .finalize()
            .into()
    }
}

//one secret key for each note denomination
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretKeyset {
    secrets: [SecretKey; 64],
}

impl SecretKeyset {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self { secrets: std::array::from_fn(|_| SecretKey::new(&mut thread_rng())) }
    }
    //used by the ESP mint to derive signing keys for a particular service and issue month
    pub fn derive(master: &SecretKey, label: &[u8]) -> Self {
        Self {
            secrets: std::array::from_fn(|index| {
                let hash = Sha256::new()
                    .chain_update(b"mint/year-keyset/v1")
                    .chain_update(master.secret_bytes())
                    .chain_update(label)
                    .chain_update([index as u8])
                    .finalize();
                SecretKey::from_slice(&hash)
                    .expect("a hash is a valid scalar except with negligible probability")
            }),
        }
    }
    //returns the mint's public keyset, used for publishing
    pub fn keyset(&self) -> MintKeyset {
        MintKeyset::new(self.secrets.map(|secret| secret.public_key(SECP256K1)))
    }
    //called by a mint to complete a noterequest, signs a blind point and a proof to send to the user wallet
    pub fn sign(&self, amount: Denomination, blinded_message: &PublicKey) -> BlindedSignature {
        BlindedSignature::new(&self.secrets[amount as usize], blinded_message)
    }
    //used by a mint to verify a note that it has previously issued
    pub fn verify(
        &self, amount: Denomination, signature: PublicKey, note_pubkey: &PublicKey,
    ) -> bool {
        signature
            == BlindedMessage::hash_to_curve(note_pubkey)
                .mul_tweak(SECP256K1, &Scalar::from(self.secrets[amount as usize]))
                .expect("scalar multiplication stays on the curve")
    }
}

//held by the wallet, point goes over the wire inside of noterequest, unblind removes the blinding from the mint's signature
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlindedMessage {
    pub point: PublicKey,
    blinding_factor: SecretKey,
}

impl BlindedMessage {
    pub fn new(note_pubkey: &PublicKey) -> Self {
        let blinding_factor = SecretKey::new(&mut thread_rng());
        let point = Self::hash_to_curve(note_pubkey)
            .combine(&blinding_factor.public_key(SECP256K1))
            .expect("sum of two curve points is not infinity");
        Self { point, blinding_factor }
    }
    //called by the wallet on a pendingnote after a mint response has been verified
    pub fn unblind(&self, blinded_signature: &PublicKey, mint_pubkey: &PublicKey) -> PublicKey {
        let r_times_k = mint_pubkey
            .mul_tweak(SECP256K1, &Scalar::from(self.blinding_factor))
            .expect("scalar multiplication stays on the curve");
        blinded_signature
            .combine(&r_times_k.negate(SECP256K1))
            .expect("sum of two curve points is not infinity")
    }
    //called by the wallet when it blinds a new note or by the mint when a note comes back to be checked
    fn hash_to_curve(note_pubkey: &PublicKey) -> PublicKey {
        let message_hash = Sha256::digest(
            [&b"Secp256k1_HashToCurve_Cashu_"[..], &note_pubkey.serialize()].concat(),
        );
        (0u32..1 << 16)
            .find_map(|counter| {
                let hash = Sha256::digest([&message_hash[..], &counter.to_le_bytes()].concat());
                XOnlyPublicKey::from_slice(&hash).ok()
            })
            .map(|x_only| PublicKey::from_x_only_public_key(x_only, Parity::Even))
            .expect("a valid curve point within 2^16 attempts")
    }
}
