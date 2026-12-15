use secp256k1::{PublicKey, SECP256K1};

use crate::bdhke::SecretKeyset;
use crate::note::{Error, Note, NoteRequest, NoteResponse, ReplaceRequest, WithdrawResponse};

//users wallet builds this in purse::spend, through pspwallet::spend or fspwallet::spend, and sends it in a spend contract, the mint handles it in mint::process_spend and posts the change
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(bound(serialize = "N: serde::Serialize, N::RequestTerms: serde::Serialize"))]
#[serde(bound(
    deserialize = "N: serde::Deserialize<'de>, N::RequestTerms: serde::Deserialize<'de>"
))]
pub struct SpendRequest<N: Note> {
    pub notes: Vec<WithdrawResponse<N>>,
    pub change: Vec<NoteRequest<N>>,
    pub amount: u64,
}

//a list of spent notes kept by all 3 mints
#[derive(Debug, Default)]
pub struct Spent(Vec<PublicKey>);

impl Spent {
    //check a note against the spent list, called before accepting a note for payment, burn or swap
    pub fn check(&self, keys: &[PublicKey]) -> Result<(), Error> {
        if keys
            .iter()
            .enumerate()
            .any(|(index, key)| self.0.contains(key) || keys[..index].contains(key))
        {
            return Err(Error::Spent);
        }
        Ok(())
    }
    //pushes the key for a spent note into the spent list
    pub fn record(&mut self, keys: impl IntoIterator<Item = PublicKey>) {
        self.0.extend(keys)
    }
}

//shared structure for all 3 mint types, holds the issuer key and a spent note list
#[derive(Debug)]
pub struct Mint {
    pub issuer: PublicKey,
    pub spent: Spent,
}

impl Mint {
    pub fn new(issuer: PublicKey) -> Self {
        Self { issuer, spent: Spent::default() }
    }
    //called by every mint before signing a request with mint::sign, also in fsp::exchange, refuses wrong issuer
    pub fn check<N: Note>(&self, requests: &[NoteRequest<N>]) -> Result<(), Error> {
        if requests.iter().any(|request| request.issuer != self.issuer) {
            return Err(Error::WrongRequest);
        }
        Ok(())
    }
    //called by every mint as the last step of an exchange, claim, or spend to check and then sign a note request
    pub fn sign<N: Note>(
        &self, requests: &[NoteRequest<N>], keys: &SecretKeyset, terms: N::ResponseTerms,
    ) -> Result<Vec<NoteResponse<N>>, Error> {
        self.check(requests)?;
        Ok(NoteRequest::complete_all(requests, keys, terms))
    }
    //handles an incoming spendrequest, checks a user's payment and signs their change
    pub fn process_spend<N: Note>(
        &mut self, request: &SpendRequest<N>, keys: &SecretKeyset, terms: N::ResponseTerms,
    ) -> Result<Vec<NoteResponse<N>>, Error> {
        let notes: Vec<_> = request.notes.iter().map(|spend| spend.note.base()).collect();
        let spent: u128 = notes.iter().map(|note| u128::from(note.amount().units())).sum();
        let paid = spent.checked_sub(u128::from(request.amount)).ok_or(Error::WrongAmount)?;
        NoteRequest::check_total(&request.change, paid)?;
        self.check(&request.change)?;
        //checks the paid notes belong to the mint, are correctly signed and unspent, then marks them spent before signing the change
        if notes.iter().any(|note| note.issuer() != self.issuer) {
            return Err(Error::WrongRequest);
        }
        if notes
            .iter()
            .any(|note| !keys.verify(note.amount(), note.signature(), &note.public_key()))
        {
            return Err(Error::InvalidSignature);
        }
        let public_keys: Vec<_> = notes.iter().map(|note| note.public_key()).collect();
        self.spent.check(&public_keys)?;
        self.spent.record(public_keys);
        self.sign(&request.change, keys, terms)
    }
    //swaps a batch of old notes for new notes all or nothing, every note is checked and signed before any is marked spent
    pub fn replace<N: Note>(
        &mut self, replaces: &[ReplaceRequest<N>], keys: &[SecretKeyset],
    ) -> Result<Vec<NoteResponse<N>>, Error> {
        if replaces.len() != keys.len() {
            return Err(Error::WrongRequest);
        }
        let public_keys: Vec<_> =
            replaces.iter().map(|replace| replace.spend_secret.public_key(SECP256K1)).collect();
        self.spent.check(&public_keys)?;
        let responses = replaces
            .iter()
            .zip(keys)
            .map(|(replace, keys)| replace.complete(keys))
            .collect::<Result<Vec<_>, _>>()?;
        self.spent.record(public_keys);
        Ok(responses)
    }
}
