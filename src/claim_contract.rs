use air::{Contract, Id, Location, Metadata, Name};

use crate::bdhke::Denomination;
use crate::note::{NoteRequest, NoteResponse, PspNote};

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
        key: air::names::secp256k1::SecretKey, txid: [u8; 32], claim_name: Name,
    ) -> Location {
        Location {
            server: Name::orange_me(),
            key,
            contract: ClaimContract::id(),
            instance: Id::hash(&(txid, claim_name)),
        }
    }
}

//caveat: AIR currently generates the location, the next update will allow us to specify the location

//1. the psp creates a contract with the public did key
//2. the user completes its pending notes with the note responses

//the wallet should be keeping track of the notes in its various states during acquire psp process, so that it can recover its state
//the wallet should hold instances of the psp contract internally and therefore must expose the startrequest and response api that AIR contracts need

//when you start the wallet it will return outstanding psp claims and the request will tell you if there's any changes (gets called after creating a new psp purchase )
//also has the response function which takes in the responses from AIR for any requests which are being listened