use secp256k1::schnorr::Signature;
use secp256k1::{Keypair, PublicKey, SECP256K1, SecretKey};
use sha2::{Digest, Sha256};

use crate::bdhke::{Denomination, MintKeyset};
use crate::mint::{Mint, YearTotals};
use crate::note::{
    Error, EspNote, Month, Note, NoteRequest, NoteResponse, PspNote, ReplaceRequest, Service,
    WithdrawResponse, Year,
};
use crate::psp::PspBurn;

//1 PSP:10^11 ESP/FSP
const ESP_PER_PSP: u128 = 100_000_000_000;

//one note of a redemption as Mint::check_notes and Mint::consume_notes take it: year, amount, mint signature, spend public key and key derivation label
type RedeemInput = (Year, Denomination, PublicKey, PublicKey, Vec<u8>);

//request from a wallet to exchange PSP for ESP at the mint
//SPI checks that the burned amount times ESP_PER_PSP matches the requested amount, every request names the service
//signs with that service's keyset for the current month, then burns the PSP and posts the ESP to the exchange contract
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct EspExchangeRequest {
    pub service: Service,
    pub burns: Vec<PspBurn>,
    pub requests: Vec<NoteRequest<EspNote>>,
}

impl EspExchangeRequest {
    pub(crate) fn new(
        service: Service, burned: &[PspNote], requests: Vec<NoteRequest<EspNote>>,
    ) -> Self {
        let mut exchange = Self { service, burns: Vec::new(), requests };
        let digest = exchange.digest();
        exchange.burns = burned.iter().map(|note| PspBurn::new(note, &digest)).collect();
        exchange
    }
    //called by the wallet and SPI, by the wallet when building an ESP exchange request, by the SPI when the request arrives
    //makes one 32-byte SHA-256 hash from a fixed tag, plus service key and each note request's digest, in order
    //each PSP burn signs the hash, tying the burns to the service and the requests
    pub fn digest(&self) -> [u8; 32] {
        NoteRequest::digest_all(
            Sha256::new()
                .chain_update(b"mint/esp-exchange/v1")
                .chain_update(self.service.0.serialize()),
            &self.requests,
        )
        .finalize()
        .into()
    }
    //called by the wallet before creating the exchange contract and by Esp::exchange, checks the burned PSP matches the requested ESP at exchange rate and that every request names the service
    pub fn check(&self) -> Result<(), Error> {
        let burned: u128 = self.burns.iter().map(|burn| u128::from(burn.amount.units())).sum();
        NoteRequest::check_total(&self.requests, burned * ESP_PER_PSP)?;
        if self.requests.iter().any(|request| request.terms != self.service) {
            return Err(Error::WrongRequest);
        }
        Ok(())
    }
}

//request from a wallet to recycle unspent ESP notes onto a different service with maturity reset from the current month, SPI checks the request, signs the fresh ESP under the new service and current month, consumes the old ESP all or nothing, and posts the signed ESP to the recycle contract
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct EspRecycleRequest {
    pub service: Service,
    pub notes: Vec<WithdrawResponse<EspNote>>,
    pub requests: Vec<NoteRequest<EspNote>>,
}

impl EspRecycleRequest {
    //called by Wallet::esp_recycle before creating the recycle contract and by Esp::recycle, checks the batch is non-empty, totals match, every output names the new service, and no input is already bound to that service
    pub fn check(&self) -> Result<(), Error> {
        if self.notes.is_empty() {
            return Err(Error::WrongRequest);
        }
        let total: u128 =
            self.notes.iter().map(|spend| u128::from(spend.note.base().amount().units())).sum();
        NoteRequest::check_total(&self.requests, total)?;
        if self.requests.iter().any(|request| request.terms != self.service) {
            return Err(Error::WrongRequest);
        }
        if self.notes.iter().any(|spend| spend.note.service() == self.service) {
            return Err(Error::WrongRequest);
        }
        Ok(())
    }
}

//request from a service's wallet to redeem matured ESP at the SPI, holding the notes, a memo naming where the payout goes, and the service key's signature over both; the SPI checks it, holds it for the operator, and on approval burns every note all or nothing
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct EspRedeemRequest {
    pub service: Service,
    pub notes: Vec<EspNote>,
    pub memo: String,
    pub signature: Signature,
}

impl EspRedeemRequest {
    pub(crate) fn new(notes: Vec<EspNote>, memo: String, service_key: &SecretKey) -> Self {
        let service = Service(service_key.public_key(SECP256K1));
        let digest = Self::digest(service, &notes, &memo);
        let signature =
            SECP256K1.sign_schnorr(&digest, &Keypair::from_secret_key(SECP256K1, service_key));
        Self { service, notes, memo, signature }
    }
    //called by Esp::redeem and Spi::pending_redeems, sums the ESP units of every note in the redemption
    pub fn total(&self) -> u128 {
        self.notes.iter().map(|note| u128::from(note.base().amount().units())).sum()
    }
    //called by EspRedeemRequest::new and Esp::redeem_inputs, hashes the service, every note and the memo so the service's signature covers the whole redemption
    fn digest(service: Service, notes: &[EspNote], memo: &str) -> [u8; 32] {
        let mut hash = Sha256::new()
            .chain_update(b"mint/esp-redeem/v1")
            .chain_update(service.0.serialize())
            .chain_update((notes.len() as u64).to_be_bytes());
        for note in notes {
            let base = note.base();
            hash.update(base.amount().units().to_be_bytes());
            hash.update(base.issuer().serialize());
            hash.update(base.year().0.to_be_bytes());
            hash.update(base.signature().serialize());
            hash.update(base.public_key().serialize());
            hash.update(note.service().0.serialize());
            hash.update(note.issued().0.to_be_bytes());
        }
        hash.chain_update((memo.len() as u64).to_be_bytes())
            .chain_update(memo.as_bytes())
            .finalize()
            .into()
    }
}

//ESP mint inside the SPI, wraps the shared Mint that holds its master secret, current year, and spent note lists
#[derive(Debug)]
pub struct Esp {
    mint: Mint,
}

impl Esp {
    pub fn new(issuer: PublicKey, master: SecretKey, year: Year) -> Self {
        Self { mint: Mint::new(issuer, master, year) }
    }
    //called by the ESP mint to serve or publish public keys for a particular issue month and service ID
    pub fn keyset(&self, year: Year, service: Service, month: Month) -> Result<MintKeyset, Error> {
        self.mint.keyset(year, &Self::label(service, month))
    }
    //called by the SPI audit code, returns the ESP mint's current, previous, and retired issued and redeemed totals
    pub fn totals(&self) -> YearTotals {
        self.mint.totals()
    }
    //called by the SPI on UTC year rollover to advance the ESP mint's active year and roll over its spent note lists
    pub fn rotate_keysets(&mut self, year: Year) {
        self.mint.rotate_keysets(year);
    }
    //called by the ESP mint, through Spi::response, after a wallet's exchange contract requests PSP for ESP
    pub fn exchange(
        &self, exchange: &EspExchangeRequest, now: u64,
    ) -> Result<Vec<NoteResponse<EspNote>>, Error> {
        exchange.check()?;
        let month = Month::new(now);
        self.mint.sign(&exchange.requests, &Self::label(exchange.service, month), month)
    }
    //called by Spi::response after Esp::exchange and Psp::burn both succeed, adds the issued ESP amounts to the current year issued total
    pub fn record_issued(&mut self, requests: &[NoteRequest<EspNote>]) {
        self.mint.record_issued(requests);
    }
    //called by the ESP mint through Spi::response, swaps a batch of ESP notes all or nothing
    pub fn replace(
        &mut self, replaces: &[ReplaceRequest<EspNote>],
    ) -> Result<Vec<NoteResponse<EspNote>>, Error> {
        self.mint.replace(replaces, |replace| Self::label(replace.request.terms, replace.issued))
    }
    //called by the ESP mint through Spi::response, checks a recycle request, signs fresh ESP bound to the new service and current month, verifies and marks the old ESP notes spent all or nothing, and records the issued total
    pub fn recycle(
        &mut self, recycle: &EspRecycleRequest, now: u64,
    ) -> Result<Vec<NoteResponse<EspNote>>, Error> {
        recycle.check()?;
        if recycle.notes.iter().any(|spend| spend.note.base().issuer() != self.mint.issuer) {
            return Err(Error::WrongRequest);
        }
        let month = Month::new(now);
        let responses =
            self.mint.sign(&recycle.requests, &Self::label(recycle.service, month), month)?;
        let inputs: Vec<_> = recycle
            .notes
            .iter()
            .map(|spend| {
                let base = spend.note.base();
                (
                    base.year(),
                    base.amount(),
                    base.signature(),
                    base.public_key(),
                    Self::label(spend.note.service(), spend.note.issued()),
                )
            })
            .collect();
        self.mint.consume_notes(&inputs)?;
        self.mint.record_issued(&recycle.requests);
        Ok(responses)
    }
    //called by Spi::response when a redemption arrives, validates the whole batch without burning anything so invalid redemptions never reach the operator
    pub fn check_redeem(&self, redeem: &EspRedeemRequest, now: u64) -> Result<(), Error> {
        let inputs = self.redeem_inputs(redeem, now)?;
        self.mint.check_notes(&inputs)
    }
    //called by Spi::approve_redeem after the operator approves, validates the whole batch again, burns every note all or nothing and returns the ESP units burned
    pub fn redeem(&mut self, redeem: &EspRedeemRequest, now: u64) -> Result<u128, Error> {
        let inputs = self.redeem_inputs(redeem, now)?;
        self.mint.consume_notes(&inputs)?;
        Ok(redeem.total())
    }
    //called by the ESP mint through Spi::response, returns whether each listed note is spent
    pub fn check_state(&self, keys: &[PublicKey]) -> Vec<bool> {
        self.mint.check_state(keys)
    }
    //called by Esp::check_redeem and Esp::redeem, refuses an empty batch or a bad service signature, checks every note is bound to the service, issued by this mint and mature, and returns the notes for Mint to verify
    fn redeem_inputs(
        &self, redeem: &EspRedeemRequest, now: u64,
    ) -> Result<Vec<RedeemInput>, Error> {
        if redeem.notes.is_empty() {
            return Err(Error::WrongRequest);
        }
        let digest = EspRedeemRequest::digest(redeem.service, &redeem.notes, &redeem.memo);
        SECP256K1
            .verify_schnorr(&redeem.signature, &digest, &redeem.service.0.x_only_public_key().0)
            .map_err(|_| Error::InvalidSignature)?;
        let month = Month::new(now);
        let mut inputs = Vec::with_capacity(redeem.notes.len());
        for note in &redeem.notes {
            let base = note.base();
            if note.service() != redeem.service
                || base.issuer() != self.mint.issuer
                || month < note.matures()
            {
                return Err(Error::WrongRequest);
            }
            inputs.push((
                base.year(),
                base.amount(),
                base.signature(),
                base.public_key(),
                Self::label(note.service(), note.issued()),
            ));
        }
        Ok(inputs)
    }
    //called by Esp::keyset, exchange, replace, recycle, and redeem_inputs to build the key derivation label for a service and issue month
    fn label(service: Service, month: Month) -> Vec<u8> {
        [&b"esp"[..], &service.0.serialize(), &month.0.to_be_bytes()].concat()
    }
}
