use secp256k1::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};

use crate::bdhke::MintKeyset;
use crate::mint::{Mint, YearTotals};
use crate::note::{
    Error, EspNote, Month, Note, NoteRequest, NoteResponse, PspNote, ReplaceRequest, Service,
    WithdrawResponse, Year,
};
use crate::psp::PspBurn;

//1 PSP:10^11 ESP/FSP
const ESP_PER_PSP: u128 = 100_000_000_000;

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
    //called by the ESP mint through Spi::response, returns whether each listed note is spent
    pub fn check_state(&self, keys: &[PublicKey]) -> Vec<bool> {
        self.mint.check_state(keys)
    }
    //called by Esp::keyset, exchange, replace, and recycle to build the key derivation label for a service and issue month
    fn label(service: Service, month: Month) -> Vec<u8> {
        [&b"esp"[..], &service.0.serialize(), &month.0.to_be_bytes()].concat()
    }
}
