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
//signs with that service's keyset for the current month, then burns the PSP and then returns the ESP
#[derive(Clone, Debug, PartialEq, Eq)]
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
}

//mint response to PSP/ESP exchange request, contains the signed responses, wallet looks up maturity month keyset,
//wallet completes its pending ESP notes with the month keyset, and then burns its PSP and adds ESP to its purse
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EspExchangeResponse {
    pub responses: Vec<NoteResponse<EspNote>>,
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
    //called by the ESP mint, through Spi::exchange, after a wallet requests to exchange PSP for ESP
    pub fn exchange(
        &self, exchange: &EspExchangeRequest, now: u64,
    ) -> Result<EspExchangeResponse, Error> {
        let burned: u128 = exchange.burns.iter().map(|burn| u128::from(burn.amount.units())).sum();
        NoteRequest::check_total(&exchange.requests, burned * ESP_PER_PSP)?;
        if exchange.requests.iter().any(|request| request.terms != exchange.service) {
            return Err(Error::WrongRequest);
        }
        let month = Month::new(now);
        let keys = self.keys(exchange.service, month);
        Ok(EspExchangeResponse { responses: self.mint.sign(&exchange.requests, &keys, month)? })
    }
    //called by the ESP mint when handling a replacerequest from a wallet, used when swapping old notes for new notes to prevent double spend
    pub fn replace(
        &mut self, replace: &ReplaceRequest<EspNote>,
    ) -> Result<NoteResponse<EspNote>, Error> {
        self.mint.replace(replace, &self.keys(replace.request.terms, replace.issued))
    }
    //called by ESP mint, whenever it needs secret keys for a particular issue month and service ID
    fn keys(&self, service: PublicKey, month: Month) -> SecretKeyset {
        let label = [&service.serialize()[..], &month.0.to_be_bytes()].concat();
        SecretKeyset::derive(&self.master, &label)
    }
}
