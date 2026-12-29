use air::names::secp256k1::SecretKey;
use air::{
    Contract, Id, Instance, Location, Metadata, Name, Output, Request, Resolver, Response, Secret,
};
use secp256k1::PublicKey;
use serde::{Deserialize, Serialize};

use std::collections::HashMap;
use std::fmt::Debug;
use std::hash::Hash;
use std::marker::PhantomData;

use crate::bdhke::Denomination;
use crate::esp::{EspExchangeRequest, EspRecycleRequest, EspRedeemRequest};
use crate::fsp::FspExchangeRequest;
use crate::note::{
    Error, EspNote, FspNote, Note, NoteRequest, NoteResponse, PspNote, ReplaceBatch, SpendRequest,
};

//only the claim owner may post requests, only the SPI may post responses
#[derive(Clone, Debug, Hash, serde::Serialize, serde::Deserialize)]
pub enum ClaimState {
    Unclaimed(Vec<Denomination>),
    Requests(Vec<NoteRequest<PspNote>>),
    Responses(Vec<NoteResponse<PspNote>>),
}

//AIR contract that carries a PSP claim, moves from unclaimed->wallet's request->mint's response
#[derive(Clone, Debug, Hash, serde::Serialize, serde::Deserialize)]
pub struct ClaimContract {
    txid: [u8; 32],
    claim_name: Name,
    state: ClaimState,
}

impl Contract for ClaimContract {
    type Message = ClaimState;
    type Init = ([u8; 32], Name, Vec<Denomination>);
    type Result = Result<Option<Vec<NoteResponse<PspNote>>>, ()>;
    //contract types fixed id, used by air to determine which code runs this contract
    fn id() -> Id {
        Id::hash("mint/psp-claim-contract/v1")
    }
    //starts a contract from the txid, the claim owners air name, and the denominations owed in the unclaimed state
    fn init(init: Self::Init, _: Metadata) -> Self {
        ClaimContract { txid: init.0, claim_name: init.1, state: ClaimState::Unclaimed(init.2) }
    }
    //state machine, 1. allows a claim to move from unclaimed to requests, claim owner must sign it
    //requested amounts must match owed denominations exactly, in any order
    //2. allows a claim to move from requests to responses, orange_me must sign it, returns the response to the wallet
    fn apply(&mut self, message: Self::Message, metadata: Metadata) -> Self::Result {
        let result = match (&self.state, &message) {
            (ClaimState::Unclaimed(denominations), ClaimState::Requests(requests))
                if metadata.signer == self.claim_name && {
                    let mut wanted: Vec<u64> =
                        denominations.iter().map(|amount| amount.units()).collect();
                    let mut asked: Vec<u64> = NoteRequest::units(requests).collect();
                    wanted.sort_unstable();
                    asked.sort_unstable();
                    wanted == asked
                } =>
            {
                None
            }
            (ClaimState::Requests(_), ClaimState::Responses(responses))
                if metadata.signer == Name::orange_me() =>
            {
                Some(responses.clone())
            }
            _ => return Err(()),
        };
        self.state = message;
        Ok(result)
    }
}

impl ClaimContract {
    //called by psp mint or wallet to derive contract address before writing or reading
    pub fn location(txid: [u8; 32], claim_name: Name) -> Location {
        Location {
            server: Name::orange_me(),
            key: SecretKey::from_array(*Id::hash(&(txid, claim_name))).unwrap(),
            contract: ClaimContract::id(),
            instance: Id::hash(&(txid, claim_name)),
        }
    }
    pub fn state(&self) -> &ClaimState {
        &self.state
    }
    //called by spi::response to get purchase txid
    pub fn txid(&self) -> [u8; 32] {
        self.txid
    }
}

//reason carried in ExchangeState::Refused, sent by the SPI or ASO when rejecting an exchange, replace, recycle, redemption or spend, Spent names the public keys of the spent notes, Declined means the SPI's operator declined a redemption, the wallet converts it back to an Error for its caller
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Refusal {
    WrongAmount,
    WrongRequest,
    InvalidSignature,
    Spent(Vec<PublicKey>),
    Unknown,
    Retired,
    Declined,
}

impl TryFrom<Error> for Refusal {
    type Error = Error;

    fn try_from(error: Error) -> Result<Self, Self::Error> {
        match error {
            Error::WrongAmount => Ok(Self::WrongAmount),
            Error::WrongRequest => Ok(Self::WrongRequest),
            Error::InvalidSignature => Ok(Self::InvalidSignature),
            Error::Spent(keys) => Ok(Self::Spent(keys)),
            Error::Unknown => Ok(Self::Unknown),
            Error::Retired => Ok(Self::Retired),
            Error::Declined => Ok(Self::Declined),
            _ => Err(error),
        }
    }
}

impl From<Refusal> for Error {
    fn from(reason: Refusal) -> Self {
        match reason {
            Refusal::WrongAmount => Self::WrongAmount,
            Refusal::WrongRequest => Self::WrongRequest,
            Refusal::InvalidSignature => Self::InvalidSignature,
            Refusal::Spent(keys) => Self::Spent(keys),
            Refusal::Unknown => Self::Unknown,
            Refusal::Retired => Self::Retired,
            Refusal::Declined => Self::Declined,
        }
    }
}

//returns the state of an fsp or esp exchange, esp recycle, psp, esp or fsp replace, psp or fsp spend or psp, esp or fsp check-state contract
#[derive(Clone, Debug, Hash, Serialize, Deserialize)]
#[serde(bound = "X: Sent")]
pub enum ExchangeState<X: Sent> {
    Requested(X),
    Answered(X::Answer),
    Refused(Refusal),
}

//AIR contract that carries an fsp or esp exchange, an esp recycle, a psp, esp or fsp replace, a psp or fsp spend or a psp, esp or fsp check-state
#[derive(Clone, Debug, Hash, Serialize, Deserialize)]
#[serde(bound = "X: Sent")]
pub struct ExchangeContract<X: Sent> {
    server: Name,
    state: ExchangeState<X>,
}

//wallet's request sent to a mint asking whether each listed note is spent, the mint looks each key up in its current and previous year spent lists and answers with a matching list of bools
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct CheckStateRequest<N: Note> {
    pub keys: Vec<PublicKey>,
    #[serde(skip)]
    note: PhantomData<N>,
}

impl<N: Note> CheckStateRequest<N> {
    pub fn new(keys: Vec<PublicKey>) -> Self {
        Self { keys, note: PhantomData }
    }
}

//any request sent over an exchange contract (exchange, recycle, replace, spend or check-state), names its note type, its answer type and its fixed contract id
pub trait Sent:
    Serialize + for<'a> Deserialize<'a> + Hash + Clone + Debug + Send + Sync + 'static
{
    type Note: Note<ResponseTerms: Serialize + for<'a> Deserialize<'a> + Send + Sync> + Hash;
    type Answer: Serialize + for<'a> Deserialize<'a> + Hash + Clone + Debug + Send + Sync;
    //fixed contract id for an exchange request type
    fn id() -> Id;
}

impl Sent for EspExchangeRequest {
    type Note = EspNote;
    type Answer = Vec<NoteResponse<EspNote>>;
    fn id() -> Id {
        Id::hash("mint/esp-exchange-contract/v1")
    }
}

impl Sent for EspRecycleRequest {
    type Note = EspNote;
    type Answer = Vec<NoteResponse<EspNote>>;
    fn id() -> Id {
        Id::hash("mint/esp-recycle-contract/v1")
    }
}

impl Sent for EspRedeemRequest {
    type Note = EspNote;
    type Answer = ();
    fn id() -> Id {
        Id::hash("mint/esp-redeem-contract/v1")
    }
}

impl Sent for FspExchangeRequest {
    type Note = FspNote;
    type Answer = Vec<NoteResponse<FspNote>>;
    fn id() -> Id {
        Id::hash("mint/fsp-exchange-contract/v1")
    }
}

impl Sent for ReplaceBatch<PspNote> {
    type Note = PspNote;
    type Answer = Vec<NoteResponse<PspNote>>;
    fn id() -> Id {
        Id::hash("mint/psp-replace-contract/v1")
    }
}

impl Sent for ReplaceBatch<EspNote> {
    type Note = EspNote;
    type Answer = Vec<NoteResponse<EspNote>>;
    fn id() -> Id {
        Id::hash("mint/esp-replace-contract/v1")
    }
}

impl Sent for ReplaceBatch<FspNote> {
    type Note = FspNote;
    type Answer = Vec<NoteResponse<FspNote>>;
    fn id() -> Id {
        Id::hash("mint/fsp-replace-contract/v1")
    }
}

impl Sent for SpendRequest<PspNote> {
    type Note = PspNote;
    type Answer = Vec<NoteResponse<PspNote>>;
    fn id() -> Id {
        Id::hash("mint/psp-spend-contract/v1")
    }
}

impl Sent for SpendRequest<FspNote> {
    type Note = FspNote;
    type Answer = Vec<NoteResponse<FspNote>>;
    fn id() -> Id {
        Id::hash("mint/fsp-spend-contract/v1")
    }
}

impl Sent for CheckStateRequest<PspNote> {
    type Note = PspNote;
    type Answer = Vec<bool>;
    fn id() -> Id {
        Id::hash("mint/psp-check-state-contract/v1")
    }
}

impl Sent for CheckStateRequest<EspNote> {
    type Note = EspNote;
    type Answer = Vec<bool>;
    fn id() -> Id {
        Id::hash("mint/esp-check-state-contract/v1")
    }
}

impl Sent for CheckStateRequest<FspNote> {
    type Note = FspNote;
    type Answer = Vec<bool>;
    fn id() -> Id {
        Id::hash("mint/fsp-check-state-contract/v1")
    }
}

impl<X: Sent> Contract for ExchangeContract<X> {
    type Message = ExchangeState<X>;
    type Init = (Name, X);
    type Result = Result<Option<X::Answer>, ()>;
    //contract type's fixed ID
    fn id() -> Id {
        X::id()
    }
    //starts a contract with the server's air name and the wallet's request
    fn init(init: Self::Init, _: Metadata) -> Self {
        ExchangeContract { server: init.0, state: ExchangeState::Requested(init.1) }
    }
    //moves requested to answered or refused after server signs it, returns response to wallet
    fn apply(&mut self, message: Self::Message, metadata: Metadata) -> Self::Result {
        let result = match (&self.state, &message) {
            (ExchangeState::Requested(_), ExchangeState::Answered(responses))
                if metadata.signer == self.server =>
            {
                Some(responses.clone())
            }
            (ExchangeState::Requested(_), ExchangeState::Refused(_))
                if metadata.signer == self.server =>
            {
                None
            }
            _ => return Err(()),
        };
        self.state = message;
        Ok(result)
    }
}

impl<X: Sent> ExchangeContract<X> {
    //get an exchange's current state
    pub fn state(&self) -> &ExchangeState<X> {
        &self.state
    }
    //getter for the server an exchange was made for, the ASO and the SPI's redemption handling drop a contract that names another server before it touches any notes
    pub fn server(&self) -> Name {
        self.server
    }
    //called by the SPI and ASO after Instance::response, if AIR rejected an Answered or Refused post while the contract is still Requested, re-queues that pending state
    pub fn resend_rejected(
        instance: &mut Instance<Self>, output: &Output<<Self as Contract>::Result>,
    ) {
        if !matches!(output, Output::Garbage) {
            return;
        }
        if !matches!(instance.confirmed().map(Self::state), Some(ExchangeState::Requested(_))) {
            return;
        }
        if let Some(state @ (ExchangeState::Answered(_) | ExchangeState::Refused(_))) =
            instance.pending().map(Self::state).cloned()
        {
            let _ = instance.send(state);
        }
    }
    //returns true once the contract is in a terminal state (Answered or Refused) so the server can drop it
    pub fn is_finished(&self) -> bool {
        matches!(self.state, ExchangeState::Answered(_) | ExchangeState::Refused(_))
    }
    //called by the SPI and ASO when they are handed a contract location, joins the contract and tracks it by id, a contract already in progress is kept if it is handed over again
    pub fn receive(
        map: &mut HashMap<Id, Instance<Self>>, secret: &Secret, location: Location,
    ) -> Result<(), Error> {
        let instance =
            Instance::receive(secret.clone(), location).map_err(|_| Error::WrongRequest)?;
        map.entry(instance.id()).or_insert(instance);
        Ok(())
    }
    //called by the SPI and ASO with AIR's answer for a single-step exchange, replace, spend or check-state contract, resends a rejected post, drops the contract once Answered or Refused is confirmed or if it names another server, or handles a requested contract and posts Answered or Refused
    pub async fn respond<R: Resolver, F: FnOnce(&X) -> Result<X::Answer, Error>>(
        map: &mut HashMap<Id, Instance<Self>>, id: Id, server: Name, resolver: &mut R,
        response: Response, handle: F,
    ) -> Result<(), Error> {
        let instance = map.get_mut(&id).ok_or(Error::UnknownClaim)?;
        let output = instance.response(resolver, response).await;
        Self::resend_rejected(instance, &output);
        if instance.confirmed().is_some_and(Self::is_finished) {
            map.remove(&id);
            return Ok(());
        }
        if let Some(contract) = instance.pending() {
            if contract.server != server {
                map.remove(&id);
                return Err(Error::WrongRequest);
            }
            if let ExchangeState::Requested(request) = contract.state() {
                let state = match handle(request) {
                    Ok(signed) => ExchangeState::Answered(signed),
                    Err(error) => ExchangeState::Refused(Refusal::try_from(error)?),
                };
                instance.send(state).map_err(|()| Error::WrongRequest)?;
            }
        }
        Ok(())
    }
}

//called by the SPI and ASO to collect start or pending AIR requests for a map of contracts, tagging each key
pub trait Instances {
    fn start<T>(&mut self, tag: fn(Id) -> T) -> impl Iterator<Item = (T, Request)>;
    fn request<T>(&mut self, tag: fn(Id) -> T) -> impl Iterator<Item = (T, Request)>;
}

impl<C: Contract> Instances for HashMap<Id, Instance<C>> {
    fn start<T>(&mut self, tag: fn(Id) -> T) -> impl Iterator<Item = (T, Request)> {
        self.iter_mut().map(move |(key, instance)| (tag(*key), instance.start()))
    }
    fn request<T>(&mut self, tag: fn(Id) -> T) -> impl Iterator<Item = (T, Request)> {
        self.iter_mut().filter_map(move |(key, instance)| Some((tag(*key), instance.request()?)))
    }
}

//caveat: AIR currently generates the location, the next update will allow us to specify the location

//1. the psp creates a contract with the public did key
//2. the user completes its pending notes with the note responses

//the wallet should be keeping track of the notes in its various states during acquire psp process, so that it can recover its state
//the wallet should hold instances of the psp contract internally and therefore must expose the startrequest and response api that AIR contracts need

//when you start the wallet it will return outstanding psp claims and the request will tell you if there's any changes (gets called after creating a new psp purchase )
//also has the response function which takes in the responses from AIR for any requests which are being listened
