use secp256k1::PublicKey;

use crate::bdhke::{MintKeyset, SecretKeyset};
use crate::mint::{Mint, SpendRequest, SpendResponse};
use crate::note::{
    Error, EspNote, FspNote, Month, Note, NoteRequest, NoteResponse, Purse, ReplaceRequest,
    WithdrawResponse,
};

//FSP mint records of an ESP->FSP exchange, includes ESP replace requests sent and user's FSP requests it will sign after response
type PendingExchange = (Vec<NoteRequest<EspNote>>, Vec<NoteRequest<FspNote>>);

//holds ESP taken out of the user's purse, and users blinded FSP requests
//when the service receives the request: checks the ESP & FSP totals match, and that every note matches the service
//then turns each note into a replace request for the ESP mint and marks the exchange as pending
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FspExchangeRequest {
    pub notes: Vec<WithdrawResponse<EspNote>>,
    pub requests: Vec<NoteRequest<FspNote>>,
}
//FSP mint's signed response, 1:1 ESP:FSP, wallet uses this to complete its pending FSP notes
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FspExchangeResponse {
    pub responses: Vec<NoteResponse<FspNote>>,
}

//FSP mint run by an AIR service, includes service's key
#[derive(Debug)]
pub struct Fsp {
    mint: Mint,
    pending: Vec<PendingExchange>,
}

impl Fsp {
    pub fn new(service: PublicKey) -> Self {
        Self { mint: Mint::new(service), pending: Vec::new() }
    }
    //called by the FSP mint, within the ASO, handles an fspexchangerequest built by the user
    pub fn exchange(
        &mut self, esp: &mut Purse<EspNote>, request: FspExchangeRequest,
    ) -> Result<Vec<ReplaceRequest<EspNote>>, Error> {
        let esp_units: u128 =
            request.notes.iter().map(|spend| u128::from(spend.note.base().amount().units())).sum();
        NoteRequest::check_total(&request.requests, esp_units)?;
        if request.notes.iter().any(|spend| spend.note.service() != self.mint.issuer) {
            return Err(Error::WrongRequest);
        }
        self.mint.check(&request.requests)?;
        let replaces: Vec<_> =
            request.notes.into_iter().map(|spend| esp.accept_spend(spend)).collect();
        let esp_requests = replaces.iter().map(|replace| replace.request.clone()).collect();
        self.pending.push((esp_requests, request.requests));
        Ok(replaces)
    }
    //called by the service's FSP mint inside ASO, after ESP mint answers replace request from fsp::exchange
    pub fn complete(
        &mut self, esp: &mut Purse<EspNote>, responses: Vec<NoteResponse<EspNote>>,
        keyset: impl Fn(Month) -> MintKeyset, keys: &SecretKeyset,
    ) -> Result<FspExchangeResponse, Error> {
        let index = self
            .pending
            .iter()
            .position(|(esp, _)| {
                esp.len() == responses.len()
                    && esp.iter().all(|request| {
                        responses.iter().any(|response| response.point == request.point)
                    })
            })
            .ok_or(Error::InvalidProof)?;
        let signed = self.mint.sign(&self.pending[index].1, keys, ())?;
        esp.complete_all(responses, keyset)?;
        self.pending.remove(index);
        Ok(FspExchangeResponse { responses: signed })
    }
    //called by the service's FSP mint inside ASO, handles the spendrequest built by the user
    pub fn process_spend(
        &mut self, request: &SpendRequest<FspNote>, keys: &SecretKeyset,
    ) -> Result<SpendResponse<FspNote>, Error> {
        self.mint.process_spend(request, keys, ())
    }
}
