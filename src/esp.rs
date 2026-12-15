use secp256k1::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};

use crate::bdhke::{MintKeyset, SecretKeyset};
use crate::mint::Mint;
use crate::note::{Error, EspNote, Month, NoteRequest, NoteResponse, ReplaceRequest};
use crate::psp::PspBurn;

//1 PSP:10^11 ESP/FSP
const ESP_PER_PSP: u128 = 100_000_000_000;

//request from a wallet to exchange PSP for ESP at the mint
//SPI checks that the burned amount times ESP_PER_PSP matches the requested amount, every request names the service
//signs with that service's keyset for the current month, then burns the PSP and posts the ESP to the exchange contract
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct EspExchangeRequest {
    pub service: PublicKey,
    pub burns: Vec<PspBurn>,
    pub requests: Vec<NoteRequest<EspNote>>,
}

impl EspExchangeRequest {
    //called by the wallet and SPI, by the wallet when building an ESP exchange request, by the SPI when the request arrives
    //makes one 32-byte SHA-256 hash from a fixed tag, plus service key and each note request's digest, in order
    //each PSP burn signs the hash, tying the burns to the service and the requests
    pub fn digest(&self) -> [u8; 32] {
        NoteRequest::digest_all(
            Sha256::new()
                .chain_update(b"mint/esp-exchange/v1")
                .chain_update(self.service.serialize()),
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

//the ASO's batch of ESP replace requests, sent to the SPI in a replace contract during an FSP exchange, all or nothing
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct EspReplaceRequest {
    pub replaces: Vec<ReplaceRequest<EspNote>>,
}

//ESP mint, master secret from which every key is derived and shared mint struct that tracks issued and spent notes
#[derive(Debug)]
pub struct Esp {
    master: SecretKey,
    mint: Mint,
}

impl Esp {
    pub fn new(master: SecretKey, issuer: PublicKey) -> Self {
        Self { master, mint: Mint::new(issuer) }
    }
    //called by the ESP mint to serve or publish public keys for a particular issue month and service ID
    pub fn keyset(&self, service: PublicKey, month: Month) -> MintKeyset {
        self.keys(service, month).keyset()
    }
    //called by the ESP mint, through Spi::response, after a wallet's exchange contract requests PSP for ESP
    pub fn exchange(
        &self, exchange: &EspExchangeRequest, now: u64,
    ) -> Result<Vec<NoteResponse<EspNote>>, Error> {
        exchange.check()?;
        let month = Month::new(now);
        let keys = self.keys(exchange.service, month);
        self.mint.sign(&exchange.requests, &keys, month)
    }
    //called by the ESP mint through Spi::response, swaps an ASO's batch of ESP notes all or nothing
    pub fn replace(
        &mut self, replaces: &[ReplaceRequest<EspNote>],
    ) -> Result<Vec<NoteResponse<EspNote>>, Error> {
        let keys: Vec<_> = replaces
            .iter()
            .map(|replace| self.keys(replace.request.terms, replace.issued))
            .collect();
        self.mint.replace(replaces, &keys)
    }
    //called by ESP mint, whenever it needs secret keys for a particular issue month and service ID
    fn keys(&self, service: PublicKey, month: Month) -> SecretKeyset {
        let label = [&service.serialize()[..], &month.0.to_be_bytes()].concat();
        SecretKeyset::derive(&self.master, &label)
    }
}
