use air::names::secp256k1::SecretKey;
use air::{Contract, Id, Instance, Location, Metadata, Name, Request};
use serde::{Deserialize, Serialize};

use std::collections::HashMap;
use std::fmt::Debug;
use std::hash::Hash;

use crate::bdhke::Denomination;
use crate::esp::EspExchangeRequest;
use crate::fsp::FspExchangeRequest;
use crate::mint::SpendRequest;
use crate::note::{EspNote, FspNote, Note, NoteRequest, NoteResponse, PspNote, ReplaceBatch};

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
    pub fn location(
        txid: [u8; 32], claim_name: Name,
    ) -> Location {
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

//returns the state of an fsp or esp exchange, psp, esp or fsp replace or psp or fsp spend contract
#[derive(Clone, Debug, Hash, Serialize, Deserialize)]
#[serde(bound = "X: Sent")]
pub enum ExchangeState<X: Sent> {
    Requested(X),
    Answered(Vec<NoteResponse<X::Note>>),
}

//AIR contract that carries an fsp or esp exchange, a psp, esp or fsp replace or a psp or fsp spend
#[derive(Clone, Debug, Hash, Serialize, Deserialize)]
#[serde(bound = "X: Sent")]
pub struct ExchangeContract<X: Sent> {
    server: Name,
    state: ExchangeState<X>,
}

//any request sent over an exchange contract (exchange, replace or spend), names its note type and its fixed contract id
pub trait Sent:
    Serialize + for<'a> Deserialize<'a> + Hash + Clone + Debug + Send + Sync + 'static
{
    type Note: Note<ResponseTerms: Serialize + for<'a> Deserialize<'a> + Send + Sync> + Hash;
    //fixed contract id for an exchange request type
    fn id() -> Id;
}

impl Sent for EspExchangeRequest {
    type Note = EspNote;
    fn id() -> Id {
        Id::hash("mint/esp-exchange-contract/v1")
    }
}

impl Sent for FspExchangeRequest {
    type Note = FspNote;
    fn id() -> Id {
        Id::hash("mint/fsp-exchange-contract/v1")
    }
}

impl Sent for ReplaceBatch<PspNote> {
    type Note = PspNote;
    fn id() -> Id {
        Id::hash("mint/psp-replace-contract/v1")
    }
}

impl Sent for ReplaceBatch<EspNote> {
    type Note = EspNote;
    fn id() -> Id {
        Id::hash("mint/esp-replace-contract/v1")
    }
}

impl Sent for ReplaceBatch<FspNote> {
    type Note = FspNote;
    fn id() -> Id {
        Id::hash("mint/fsp-replace-contract/v1")
    }
}

impl Sent for SpendRequest<PspNote> {
    type Note = PspNote;
    fn id() -> Id {
        Id::hash("mint/psp-spend-contract/v1")
    }
}

impl Sent for SpendRequest<FspNote> {
    type Note = FspNote;
    fn id() -> Id {
        Id::hash("mint/fsp-spend-contract/v1")
    }
}

impl<X: Sent> Contract for ExchangeContract<X> {
    type Message = ExchangeState<X>;
    type Init = (Name, X);
    type Result = Result<Option<Vec<NoteResponse<X::Note>>>, ()>;
    //contract type's fixed ID
    fn id() -> Id {
        X::id()
    }
    //starts a contract with the server's air name and the wallet's request
    fn init(init: Self::Init, _: Metadata) -> Self {
        ExchangeContract { server: init.0, state: ExchangeState::Requested(init.1) }
    }
    //moves requested to answered after server signs it, returns response to wallet
    fn apply(&mut self, message: Self::Message, metadata: Metadata) -> Self::Result {
        let result = match (&self.state, &message) {
            (ExchangeState::Requested(_), ExchangeState::Answered(responses))
                if metadata.signer == self.server =>
            {
                Some(responses.clone())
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
}

//called by the spi and wallets to read contracts by start or by key if pending
pub trait Instances<K> {
    fn start(&mut self) -> HashMap<K, Request>;
    fn request(&mut self) -> HashMap<K, Request>;
}

impl<K: Copy + Eq + Hash, C: Contract> Instances<K> for HashMap<K, Instance<C>> {
    fn start(&mut self) -> HashMap<K, Request> {
        self.iter_mut().map(|(key, instance)| (*key, instance.start())).collect()
    }
    fn request(&mut self) -> HashMap<K, Request> {
        self.iter_mut().filter_map(|(key, instance)| Some((*key, instance.request()?))).collect()
    }
}

//caveat: AIR currently generates the location, the next update will allow us to specify the location

//1. the psp creates a contract with the public did key
//2. the user completes its pending notes with the note responses

//the wallet should be keeping track of the notes in its various states during acquire psp process, so that it can recover its state
//the wallet should hold instances of the psp contract internally and therefore must expose the startrequest and response api that AIR contracts need

//when you start the wallet it will return outstanding psp claims and the request will tell you if there's any changes (gets called after creating a new psp purchase )
//also has the response function which takes in the responses from AIR for any requests which are being listened