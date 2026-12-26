use air::Id;
use secp256k1::{PublicKey, SecretKey};

use std::collections::HashMap;

use crate::bdhke::MintKeyset;
use crate::mint::{Mint, YearTotals};
use crate::note::{
    Error, EspNote, FspNote, Month, Note, NoteRequest, NoteResponse, Purse, ReplaceRequest,
    Service, SpendRequest, WithdrawResponse, Year,
};

//FSP mint record of an ESP->FSP exchange, the user's FSP requests it will sign after the ESP mint answers
type PendingExchange = Vec<NoteRequest<FspNote>>;

//holds ESP taken out of the user's purse, and users blinded FSP requests
//checked by the wallet and the service: the ESP & FSP totals match, and every note matches the service
//then turns each note into a replace request for the ESP mint and marks the exchange as pending
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct FspExchangeRequest {
    pub notes: Vec<WithdrawResponse<EspNote>>,
    pub requests: Vec<NoteRequest<FspNote>>,
}

impl FspExchangeRequest {
    //called by the wallet before creating the exchange contract and by Fsp::exchange, checks the ESP total matches the FSP total and every ESP note names the service
    pub fn check(&self, service: Service) -> Result<(), Error> {
        let esp_units: u128 =
            self.notes.iter().map(|spend| u128::from(spend.note.base().amount().units())).sum();
        NoteRequest::check_total(&self.requests, esp_units)?;
        if self.notes.iter().any(|spend| spend.note.service() != service) {
            return Err(Error::WrongRequest);
        }
        Ok(())
    }
}

//FSP mint run by an AIR service, includes service's key
#[derive(Debug)]
pub struct Fsp {
    mint: Mint,
    pending: HashMap<Id, PendingExchange>,
}

impl Fsp {
    pub fn new(service: Service, master: SecretKey, year: Year) -> Self {
        Self { mint: Mint::new(service.0, master, year), pending: HashMap::new() }
    }
    //called by the ASO to serve or publish the FSP mint's public keyset for an active year
    pub fn keyset(&self, year: Year) -> Result<MintKeyset, Error> {
        self.mint.keyset(year, b"fsp")
    }
    //called by the ASO audit code, returns the FSP mint's current, previous, and retired issued and redeemed totals
    pub fn totals(&self) -> YearTotals {
        self.mint.totals()
    }
    //called by the ASO on UTC year rollover to advance the FSP mint's active year and roll over its spent note lists
    pub fn rotate_keysets(&mut self, year: Year) {
        self.mint.rotate_keysets(year);
    }
    //called by the FSP mint within the ASO, handles a user's fspexchangerequest from their contract and records it by contract id
    pub fn exchange(
        &mut self, id: Id, esp: &mut Purse<EspNote>, request: FspExchangeRequest,
    ) -> Result<Vec<ReplaceRequest<EspNote>>, Error> {
        request.check(Service(self.mint.issuer))?;
        self.mint.check(&request.requests)?;
        let replaces: Vec<_> =
            request.notes.into_iter().map(|spend| esp.accept_spend(spend)).collect();
        self.pending.insert(id, request.requests);
        Ok(replaces)
    }
    //called by the ASO, true while an FSP exchange for that user contract id waits on the ESP mint
    pub fn is_pending(&self, id: Id) -> bool {
        self.pending.contains_key(&id)
    }
    //called by Aso::response when starting the SPI replace fails, when the SPI refuses, or when AIR rejects Init, removes the pending exchange and cancels the ASO's pending ESP points
    pub fn cancel(&mut self, id: Id, esp: &mut Purse<EspNote>, points: &[PublicKey]) {
        self.pending.remove(&id);
        esp.cancel_points(points);
    }
    //called by the FSP mint inside the ASO, after the SPI answers the replace contract, signs the user's FSP for that contract id
    pub fn complete(
        &mut self, id: Id, esp: &mut Purse<EspNote>, points: &[PublicKey],
        responses: Vec<NoteResponse<EspNote>>,
        keyset: impl Fn(Year, Month) -> Result<MintKeyset, Error>,
    ) -> Result<Vec<NoteResponse<FspNote>>, Error> {
        let requests = self.pending.get(&id).ok_or(Error::UnknownClaim)?;
        let signed = self.mint.sign(requests, b"fsp", ())?;
        esp.complete_all(points, responses, keyset)?;
        let requests = self.pending.remove(&id).ok_or(Error::UnknownClaim)?;
        self.mint.record_issued(&requests);
        Ok(signed)
    }
    //called by the FSP mint through Aso::response, swaps a batch of FSP notes all or nothing
    pub fn replace(
        &mut self, replaces: &[ReplaceRequest<FspNote>],
    ) -> Result<Vec<NoteResponse<FspNote>>, Error> {
        self.mint.replace(replaces, |_| b"fsp".to_vec())
    }
    //called by the FSP mint through Aso::response, returns whether each listed note is spent
    pub fn check_state(&self, keys: &[PublicKey]) -> Vec<bool> {
        self.mint.check_state(keys)
    }
    //called by the service's FSP mint inside ASO, handles the spendrequest built by the user
    pub fn process_spend(
        &mut self, request: &SpendRequest<FspNote>,
    ) -> Result<Vec<NoteResponse<FspNote>>, Error> {
        self.mint.process_spend(request, b"fsp", ())
    }
}
