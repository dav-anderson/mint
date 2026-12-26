use air::Name;
use secp256k1::ellswift::ElligatorSwift;
use secp256k1::schnorr::Signature;
use secp256k1::{PublicKey, SECP256K1, SecretKey};

use crate::bdhke::{Denomination, MintKeyset};
use crate::mint::{Mint, YearTotals};
use crate::note::{
    Error, Note, NoteRequest, NoteResponse, PspNote, Purse, ReplaceRequest, SpendRequest, Year,
};

const MAX_AGE_SECS: u64 = 120;
const MAX_SPREAD_BPS: u64 = 200;
const CLAIM_WINDOW_SECS: u64 = 90 * 24 * 60 * 60;
const MIN_PURCHASE_CENTS: u64 = 100;
//confirmations a bitcoin payment needs: LOCK to lock its price, then BASE before it can be claimed, or more for larger payments by TIERS (usd cents, confirmations)
const LOCK_CONFIRMATIONS: u32 = 1;
const BASE_CONFIRMATIONS: u32 = 3;
const TIERS: [(u64, u32); 3] = [(1_000_000, 4), (5_000_000, 5), (10_000_000, 6)];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtcPrice {
    pub cents: u64,
    pub timestamp: u64,
}
//PSP mint's BTC price feed, built by BtcPrices::new from 2 or 3 non-zero BtcPrice entries; Psp::set_rate reconciles them into the rate it stores
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtcPrices {
    first: BtcPrice,
    second: BtcPrice,
    third: Option<BtcPrice>,
}

impl BtcPrices {
    pub fn new(prices: &[BtcPrice]) -> Option<Self> {
        if !(2..=3).contains(&prices.len()) || prices.iter().any(|price| price.cents == 0) {
            return None;
        }
        Some(Self { first: prices[0], second: prices[1], third: prices.get(2).copied() })
    }
    //called by Psp::set_rate; drops prices more than 120 secs from now. With 3 prices it takes the median, with 2 it takes the average unless > 2% spread (PriceRangeTooLarge), with fewer than 2 it returns ExpiredPrices
    fn reconcile(&self, now: u64) -> Result<u64, SetRateError> {
        let mut usable: Vec<u64> = [Some(self.first), Some(self.second), self.third]
            .into_iter()
            .flatten()
            .filter(|price| price.timestamp.abs_diff(now) <= MAX_AGE_SECS)
            .map(|price| price.cents)
            .collect();
        usable.sort_unstable();
        match usable[..] {
            [_, median, _] => Ok(median),
            [low, high]
                if u128::from(high - low) * 10_000
                    > u128::from(low) * u128::from(MAX_SPREAD_BPS) =>
            {
                Err(SetRateError::PriceRangeTooLarge)
            }
            [low, high] => Ok(low + (high - low) / 2),
            _ => Err(SetRateError::ExpiredPrices),
        }
    }
}

//returned by Psp::set_rate to the SPI when the rate can't be set: PriceRangeTooLarge when the two remaining quotes differ by more than 2%, ExpiredPrices when fewer than two quotes are within 120 secs; the SPI keeps the current rate and tries again
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetRateError {
    PriceRangeTooLarge,
    ExpiredPrices,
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

//one PSP note to be burned, built by the wallet for a PSP->ESP exchange or by Spi::burn_revenue for a burn by hand, the owner signs a digest with the note's key, Psp::burn checks it and marks the note spent
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct PspBurn {
    pub amount: Denomination,
    pub issuer: PublicKey,
    pub year: Year,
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
            year: base.year(),
            public_key: base.public_key(),
            signature: base.signature(),
            spend_signature: base.sign(digest),
        }
    }
}

//adds up the payments in one ClaimStatus for PspAudit: how many there are, their sats, their value in whole PSP at the locked price, and the leftover cents too small to make a PSP
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    pub payments: u64,
    pub sats: u128,
    pub psp: u128,
    pub kept_cents: u128,
}

impl Tally {
    //called by PspAudit::new, adds one claim to its status's tally
    fn add(&mut self, claim: &Claim) {
        self.payments += 1;
        self.sats += u128::from(claim.sats);
        self.psp += u128::from(claim.amount);
        self.kept_cents += u128::from(claim.kept_cents);
    }
}

//snapshot of the PSP mint for the SPI's audit view, built by Psp::audit, holds the mint's note totals and a Tally of payments for each ClaimStatus
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PspAudit {
    pub totals: YearTotals,
    pub locked: Tally,
    pub conflicted: Tally,
    pub unclaimed: Tally,
    pub claimed: Tally,
    pub expired: Tally,
    pub kept: Tally,
}

impl PspAudit {
    fn new(claims: &[Claim], totals: YearTotals) -> Self {
        let mut audit = Self { totals, ..Self::default() };
        for claim in claims {
            match claim.status {
                ClaimStatus::Locked(_) => audit.locked.add(claim),
                ClaimStatus::Conflicted(_) => audit.conflicted.add(claim),
                ClaimStatus::Unclaimed => audit.unclaimed.add(claim),
                ClaimStatus::Claimed(_) => audit.claimed.add(claim),
                ClaimStatus::Expired(_) => audit.expired.add(claim),
                ClaimStatus::Kept(_) => audit.kept.add(claim),
            }
        }
        audit
    }
}

//psp mint, claims are what is locked or owed, processed tracks txids already credited or kept, rate with the time it was set, and spent list
#[derive(Debug)]
pub struct Psp {
    secret: SecretKey,
    claims: Vec<Claim>,
    processed: Vec<[u8; 32]>,
    rate: Option<BtcPrice>,
    mint: Mint,
}

impl Psp {
    pub fn new(secret: SecretKey, master: SecretKey, year: Year) -> Self {
        Self {
            secret,
            claims: Vec::new(),
            processed: Vec::new(),
            rate: None,
            mint: Mint::new(secret.public_key(SECP256K1), master, year),
        }
    }
    //called by the SPI to serve or publish the PSP mint's public keyset for an active year
    pub fn keyset(&self, year: Year) -> Result<MintKeyset, Error> {
        self.mint.keyset(year, b"psp")
    }
    //called by the SPI audit code, returns the PSP mint's current, previous, and retired issued and redeemed totals
    pub fn totals(&self) -> YearTotals {
        self.mint.totals()
    }
    //for the SPI's audit view, returns the PSP mint's note totals and its payments tallied by status
    pub fn audit(&self) -> PspAudit {
        PspAudit::new(&self.claims, self.totals())
    }
    //called by the SPI on UTC year rollover to advance the PSP mint's active year and roll over its spent note lists
    pub fn rotate_keysets(&mut self, year: Year) {
        self.mint.rotate_keysets(year);
    }
    //SPI uses to set the psp price rate based on btc price feed, stored with the time it was set; returns SetRateError if the quotes are too far apart or too many have expired
    pub fn set_rate(&mut self, prices: &BtcPrices, now: u64) -> Result<(), SetRateError> {
        self.rate = Some(BtcPrice { cents: prices.reconcile(now)?, timestamp: now });
        Ok(())
    }
    //called by Spi::response after the ESP mint has signed a PSP->ESP exchange, and by Spi::burn_revenue for each note burned by hand, checks each owner's signature over the digest, then marks the notes spent all or nothing
    pub fn burn(&mut self, burns: &[PspBurn], digest: &[u8; 32]) -> Result<(), Error> {
        for burn in burns {
            if burn.issuer != self.mint.issuer {
                return Err(Error::WrongRequest);
            }
            SECP256K1
                .verify_schnorr(
                    &burn.spend_signature,
                    digest,
                    &burn.public_key.x_only_public_key().0,
                )
                .map_err(|_| Error::InvalidSignature)?;
        }
        let notes: Vec<_> = burns
            .iter()
            .map(|burn| (burn.year, burn.amount, burn.signature, burn.public_key))
            .collect();
        self.mint.consume_notes(&notes, b"psp")
    }
    //called by the PSP mint through Spi::response, swaps a batch of PSP notes all or nothing
    pub fn replace(
        &mut self, replaces: &[ReplaceRequest<PspNote>],
    ) -> Result<Vec<NoteResponse<PspNote>>, Error> {
        self.mint.replace(replaces, |_| b"psp".to_vec())
    }
    //called by the PSP mint through Spi::response, returns whether each listed note is spent
    pub fn check_state(&self, keys: &[PublicKey]) -> Vec<bool> {
        self.mint.check_state(keys)
    }
    //called by Spi::response, checks a user's payment and signs their change, then reissues the paid amount as new notes in the SPI's own purse
    pub fn process_spend(
        &mut self, request: &SpendRequest<PspNote>, purse: &mut Purse<PspNote>,
    ) -> Result<Vec<NoteResponse<PspNote>>, Error> {
        let change = self.mint.process_spend(request, b"psp", ())?;
        let requests = purse.request(&Denomination::split(request.amount), self.mint.issuer, ());
        let signed = self.mint.sign(&requests, b"psp", ()).unwrap();
        let points: Vec<_> = requests.iter().map(|request| request.point).collect();
        purse.complete_all(&points, signed, |year, ()| self.keyset(year)).unwrap();
        self.mint.record_issued(&requests);
        Ok(change)
    }
    //called by the SPI on each scan of a bitcoin payment, locks its price and tier at the first confirmation, returns None while it waits, and once it reaches its tier returns the purchase key and denominations the SPI needs for the claim contract
    pub fn receive(
        &mut self, payload: &PspPurchaseRequest, txid: [u8; 32], sats: u64, confirmations: u32,
        now: u64,
    ) -> Result<Option<(Name, Vec<Denomination>)>, Error> {
        if self.processed.contains(&txid) {
            return Err(Error::AlreadyProcessed);
        }
        if confirmations < LOCK_CONFIRMATIONS {
            return Ok(None);
        }
        let index = match self.claims.iter().position(|claim| claim.txid == txid) {
            Some(index) => index,
            None => {
                let rate = self.rate(now)?;
                let cents = Self::cents(sats, rate);
                let (purchase_key, error) = match payload.open(&self.secret) {
                    Ok(key) if cents >= MIN_PURCHASE_CENTS => (Some(key), None),
                    Ok(_) => (None, Some(Error::BelowMinimum)),
                    Err(error) => (None, Some(error)),
                };
                self.claims.push(Claim::new(txid, sats, rate, cents, purchase_key, now));
                if let Some(error) = error {
                    self.processed.push(txid);
                    return Err(error);
                }
                self.claims.len() - 1
            }
        };
        let result = self.claims[index].unlock(confirmations, now);
        if result.is_some() {
            self.processed.push(txid);
        }
        Ok(result)
    }
    //for the SPI to call when its bitcoin scan finds a locked payment was double spent, marks a Locked claim Conflicted and does nothing for any other status or an unknown txid
    pub fn conflict(&mut self, txid: [u8; 32]) {
        let Some(claim) = self.claims.iter_mut().find(|claim| claim.txid == txid) else {
            return;
        };
        if let ClaimStatus::Locked(name) = claim.status {
            claim.status = ClaimStatus::Conflicted(name);
        }
    }
    //called by Spi::response with the wallet's note requests for an unclaimed txid, this is where psp notes are issued
    pub fn sign_claim(
        &mut self, txid: [u8; 32], requests: &[NoteRequest<PspNote>], now: u64,
    ) -> Result<Vec<NoteResponse<PspNote>>, Error> {
        let index =
            self.claims.iter().position(|claim| claim.txid == txid).ok_or(Error::UnknownClaim)?;
        let entry = &self.claims[index];
        match entry.status {
            ClaimStatus::Unclaimed => {}
            ClaimStatus::Claimed(_) => return Err(Error::AlreadyProcessed),
            ClaimStatus::Expired(_) => return Err(Error::ClaimExpired),
            ClaimStatus::Locked(_) | ClaimStatus::Conflicted(_) | ClaimStatus::Kept(_) => {
                return Err(Error::WrongRequest);
            }
        }
        if entry.open_until.is_some_and(|open_until| now > open_until) {
            return Err(Error::ClaimExpired);
        }
        let signed = NoteRequest::check_total(requests, u128::from(entry.amount))
            .and_then(|()| self.mint.sign(requests, b"psp", ()));
        let entry = &mut self.claims[index];
        match (&signed, entry.last_chance) {
            (Ok(_), _) => entry.status = ClaimStatus::Claimed(now),
            (Err(_), false) => entry.last_chance = true,
            (Err(_), true) => entry.status = ClaimStatus::Kept(now),
        }
        signed.inspect(|_| self.mint.record_issued(requests))
    }
    //called by the SPI's psp mint, on some schedule as housekeeping, marks any unclaimed pspclaims that have expired as expired
    pub fn expire(&mut self, now: u64) {
        for claim in &mut self.claims {
            if claim.status == ClaimStatus::Unclaimed
                && claim.open_until.is_some_and(|open_until| open_until < now)
            {
                claim.status = ClaimStatus::Expired(now);
            }
        }
    }
    //called by receive when it locks a new payment's price, returns NoRate if no rate is set or it was set too long ago
    fn rate(&self, now: u64) -> Result<BtcPrice, Error> {
        self.rate.filter(|rate| rate.timestamp.abs_diff(now) <= MAX_AGE_SECS).ok_or(Error::NoRate)
    }
    //called by psp mint within receive, turns sats into a dollar value
    fn cents(sats: u64, rate: BtcPrice) -> u64 {
        let cents = u128::from(sats) * u128::from(rate.cents) / 100_000_000;
        u64::try_from(cents).unwrap_or(u64::MAX)
    }
}

//mint's tracking status for each PSP purchase, Locked holds the purchase key until the payment reaches its tier, Conflicted keeps it in case a double spent payment comes back
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClaimStatus {
    Locked(Name),
    Conflicted(Name),
    Unclaimed,
    Claimed(u64),
    Expired(u64),
    Kept(u64),
}

//an entry on psp mint's claim list, receive creates it with its sats, locked price and tier and unlocks it once it reaches that tier, .conflict, .sign_claim and .expire() update it
#[derive(Debug)]
struct Claim {
    txid: [u8; 32],
    sats: u64,
    rate: BtcPrice,
    amount: u64,
    tier_confirmations: u32,
    status: ClaimStatus,
    last_chance: bool,
    open_until: Option<u64>,
    kept_cents: u64,
}

impl Claim {
    //called by Psp::receive for a new payment, starts Locked with its purchase key, or Kept if receive passes no key because the payload was bad or the payment was below the minimum
    fn new(
        txid: [u8; 32], sats: u64, rate: BtcPrice, cents: u64, purchase_key: Option<Name>, now: u64,
    ) -> Self {
        let status = match purchase_key {
            Some(purchase_key) => ClaimStatus::Locked(purchase_key),
            None => ClaimStatus::Kept(now),
        };
        Self {
            txid,
            sats,
            rate,
            amount: cents / 10,
            tier_confirmations: Self::tier(cents),
            status,
            last_chance: false,
            open_until: None,
            kept_cents: cents % 10,
        }
    }
    //called by Claim::new, returns the confirmations a payment of this value needs before it can be claimed
    fn tier(cents: u64) -> u32 {
        TIERS
            .iter()
            .rev()
            .find(|&&(threshold, _)| threshold <= cents)
            .map_or(BASE_CONFIRMATIONS, |&(_, confirmations)| confirmations)
    }
    //called by Psp::receive on each scan, returns None until a Locked or Conflicted claim reaches its tier, then marks it Unclaimed, starts its claim window, and returns the purchase key and denominations, a Conflicted claim seen again below its tier goes back to Locked at its original price
    fn unlock(&mut self, confirmations: u32, now: u64) -> Option<(Name, Vec<Denomination>)> {
        let purchase_key = match self.status {
            ClaimStatus::Locked(name) | ClaimStatus::Conflicted(name) => name,
            _ => return None,
        };
        if confirmations < self.tier_confirmations {
            self.status = ClaimStatus::Locked(purchase_key);
            return None;
        }
        self.status = ClaimStatus::Unclaimed;
        self.open_until = Some(now.saturating_add(CLAIM_WINDOW_SECS));
        Some((purchase_key, Denomination::split(self.amount)))
    }
}
