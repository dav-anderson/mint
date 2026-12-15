use air::Name;
use secp256k1::ellswift::ElligatorSwift;
use secp256k1::schnorr::Signature;
use secp256k1::{PublicKey, SECP256K1, SecretKey};

use crate::bdhke::{Denomination, SecretKeyset};
use crate::mint::{Mint, SpendRequest};
use crate::note::{Error, Note, NoteRequest, NoteResponse, PspNote, ReplaceRequest};

const MAX_AGE_SECS: u64 = 120;
const MAX_SPREAD_BPS: u64 = 200;
const CLAIM_WINDOW_SECS: u64 = 90 * 24 * 60 * 60;
const MIN_PURCHASE_CENTS: u64 = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtcPrice {
    pub cents: u64,
    pub timestamp: u64,
}
//PSP mints BTC price feed, 2 or 3 BtcPrice entries are required; Psp::set_rate reconciles them into the rate it stores
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtcPrices {
    pub first: BtcPrice,
    pub second: BtcPrice,
    pub third: Option<BtcPrice>,
}

impl BtcPrices {
    //drops prices that are 0, older than 120 secs. With 3 prices it takes median, with 2 it takes the average unless > 2% spread
    pub fn reconcile(&self, now: u64) -> Result<u64, Error> {
        let mut usable: Vec<u64> = [Some(self.first), Some(self.second), self.third]
            .into_iter()
            .flatten()
            .filter(|price| price.cents > 0 && price.timestamp.abs_diff(now) <= MAX_AGE_SECS)
            .map(|price| price.cents)
            .collect();
        usable.sort_unstable();
        match usable[..] {
            [_, median, _] => Ok(median),
            [low, high]
                if u128::from(high - low) * 10_000
                    > u128::from(low) * u128::from(MAX_SPREAD_BPS) =>
            {
                Err(Error::PricesDisagree)
            }
            [low, high] => Ok(low + (high - low) / 2),
            _ => Err(Error::TooFewPrices),
        }
    }
}

//wallet's claim public key is encrypted to the mint's key. Payload rides in a Bitcoin OP_RETURN
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PspPurchaseRequest(pub Vec<u8>);

impl PspPurchaseRequest {
    pub fn new(psp_mint: &PublicKey, purchase_key: Name) -> Self {
        let psp_mint =
            air::PublicKey::from_array(ElligatorSwift::from_pubkey(*psp_mint).to_array());
        let purchase_key: PublicKey = purchase_key.to_string().parse().unwrap();
        Self(psp_mint.encrypt(purchase_key.serialize().to_vec()))
    }
    //mint opens the payload and decrypts to learn the claim identity
    pub fn open(&self, psp_secret: &SecretKey) -> Result<Name, Error> {
        let psp_secret = air::names::secp256k1::SecretKey::from_array(psp_secret.secret_bytes())
            .expect("a secp256k1 secret key is a valid AIR secret key");
        let purchase_key = psp_secret.decrypt(self.0.clone()).map_err(|_| Error::InvalidPayload)?;
        let purchase_key =
            PublicKey::from_slice(&purchase_key).map_err(|_| Error::InvalidPayload)?;
        Ok(purchase_key.to_string().parse().unwrap())
    }
}

//for spending a psp note (paying for services with SPI or exchanging PSP -> ESP)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct PspBurn {
    pub amount: Denomination,
    pub issuer: PublicKey,
    pub public_key: PublicKey,
    pub signature: PublicKey,
    pub spend_signature: Signature,
}

impl PspBurn {
    pub fn new(note: &PspNote, digest: &[u8; 32]) -> Self {
        let base = note.base();
        Self {
            amount: base.amount(),
            issuer: base.issuer(),
            public_key: base.public_key(),
            signature: base.signature(),
            spend_signature: base.sign(digest),
        }
    }
    //called by psp::check_burns and psp::burn, getter for the public keys of a list of psp burns, checked against and then added to the spent list
    fn public_keys(burns: &[Self]) -> impl Iterator<Item = PublicKey> + '_ {
        burns.iter().map(|burn| burn.public_key)
    }
}

//psp mint, claims are what is owed, processed tracks txids already credited, rate, and spent list
#[derive(Debug)]
pub struct Psp {
    secret: SecretKey,
    claims: Vec<Claim>,
    processed: Vec<[u8; 32]>,
    rate: Option<u64>,
    mint: Mint,
}

impl Psp {
    pub fn new(secret: SecretKey) -> Self {
        Self {
            secret,
            claims: Vec::new(),
            processed: Vec::new(),
            rate: None,
            mint: Mint::new(secret.public_key(SECP256K1)),
        }
    }
    //SPI uses to set the psp price rate based on btc price feed
    pub fn set_rate(&mut self, prices: &BtcPrices, now: u64) -> Result<(), Error> {
        self.rate = Some(prices.reconcile(now)?);
        Ok(())
    }
    //called by the psp mint after esp mint has signed an exchangerequest when swapping PSP->ESP
    pub fn burn(
        &mut self, burns: &[PspBurn], digest: &[u8; 32], keys: &SecretKeyset,
    ) -> Result<(), Error> {
        self.check_burns(burns, digest, keys)?;
        self.mint.spent.record(PspBurn::public_keys(burns));
        Ok(())
    }
    //called by psp mint when handling a replacerequest from a wallet that just received psp from someone else and is replacing it
    pub fn replace(
        &mut self, replace: &ReplaceRequest<PspNote>, keys: &SecretKeyset,
    ) -> Result<NoteResponse<PspNote>, Error> {
        self.mint
            .replace(std::slice::from_ref(replace), std::slice::from_ref(keys))?
            .pop()
            .ok_or(Error::InvalidProof)
    }
    //handles an incoming spendrequest, checks a user's payment and signs their change
    pub fn process_spend(
        &mut self, request: &SpendRequest<PspNote>, keys: &SecretKeyset,
    ) -> Result<Vec<NoteResponse<PspNote>>, Error> {
        self.mint.process_spend(request, keys, ())
    }
    //called by the SPI's psp mint after receiving a Bitcoin payment, creates a psppurchaseresponse
    pub fn receive(
        &mut self, payload: &PspPurchaseRequest, txid: [u8; 32], sats: u64, now: u64,
    ) -> Result<([u8; 32], Name, Vec<Denomination>), Error> {
        if self.processed.contains(&txid) {
            return Err(Error::WrongTxid);
        }
        let cents = self.cents(sats)?;
        self.processed.push(txid);
        let purchase_key = payload.open(&self.secret);
        let owed = purchase_key.is_ok() && cents >= MIN_PURCHASE_CENTS;
        self.claims.push(Claim {
            txid,
            amount: cents / 10,
            status: if owed { ClaimStatus::Unclaimed } else { ClaimStatus::Kept(now) },
            last_chance: false,
            open_until: now.saturating_add(CLAIM_WINDOW_SECS),
            kept_cents: cents % 10,
        });
        let purchase_key = purchase_key?;
        if !owed {
            return Err(Error::BelowMinimum);
        }
        Ok((txid, purchase_key, Denomination::split(cents / 10)))
    }
    //called by the psp mint, handling a pspclaimrequest built by the users wallet, this is where psp notes are issued
    pub fn sign_claim(
        &mut self, txid: [u8; 32], requests: &[NoteRequest<PspNote>], keys: &SecretKeyset, now: u64,
    ) -> Result<Vec<NoteResponse<PspNote>>, Error> {
        let index =
            self.claims.iter().position(|claim| claim.txid == txid).ok_or(Error::WrongTxid)?;
        let entry = &self.claims[index];
        if entry.status != ClaimStatus::Unclaimed {
            return Err(Error::WrongTxid);
        }
        if now > entry.open_until {
            return Err(Error::ClaimExpired);
        }
        let signed = NoteRequest::check_total(requests, u128::from(entry.amount))
            .and_then(|()| self.mint.sign(requests, keys, ()));
        let entry = &mut self.claims[index];
        match (&signed, entry.last_chance) {
            (Ok(_), _) => entry.status = ClaimStatus::Claimed(now),
            (Err(_), false) => entry.last_chance = true,
            (Err(_), true) => entry.status = ClaimStatus::Kept(now),
        }
        signed
    }
    //called by the SPI's psp mint, on some schedule as housekeeping, marks any unclaimed pspclaims that have expired as expired
    pub fn expire(&mut self, now: u64) {
        for claim in &mut self.claims {
            if claim.status == ClaimStatus::Unclaimed && claim.open_until < now {
                claim.status = ClaimStatus::Expired(now);
            }
        }
    }
    //called by the psp mint during a psp->esp exchange, checks notes against the spent note list
    fn check_burns(
        &self, burns: &[PspBurn], digest: &[u8; 32], keys: &SecretKeyset,
    ) -> Result<(), Error> {
        self.mint.spent.check(&PspBurn::public_keys(burns).collect::<Vec<_>>())?;
        burns.iter().try_for_each(|burn| self.check_burn(burn, digest, keys))
    }
    //called by check_burns once per burn during a psp-esp exchange after the batch spent check,
    //proves the mint issued the note, the mint's signature on the note's public key is valid, and the spend signature is valid
    fn check_burn(
        &self, burn: &PspBurn, digest: &[u8; 32], keys: &SecretKeyset,
    ) -> Result<(), Error> {
        if burn.issuer != self.mint.issuer {
            return Err(Error::WrongRequest);
        }
        if !keys.verify(burn.amount, burn.signature, &burn.public_key) {
            return Err(Error::InvalidSignature);
        }
        SECP256K1
            .verify_schnorr(&burn.spend_signature, digest, &burn.public_key.x_only_public_key().0)
            .map_err(|_| Error::InvalidSignature)
    }
    //called by psp mint within receive, turns sats into a dollar value
    fn cents(&self, sats: u64) -> Result<u64, Error> {
        let rate = self.rate.ok_or(Error::NoRate)?;
        let cents = u128::from(sats) * u128::from(rate) / 100_000_000;
        Ok(u64::try_from(cents).unwrap_or(u64::MAX))
    }
}
//an entry on psp mint's claim list , receive creates a claim, .sign_claim and .expire() update it, and find looks it up
#[derive(Debug)]
pub struct Claim {
    txid: [u8; 32],
    amount: u64,
    status: ClaimStatus,
    last_chance: bool,
    open_until: u64,
    kept_cents: u64,
}

//mint's tracking status for each PSP purchase
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimStatus {
    Unclaimed,
    Claimed(u64),
    Expired(u64),
    Kept(u64),
}
