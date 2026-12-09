use secp256k1::{PublicKey, SECP256K1};

use crate::bdhke::SecretKeyset;
use crate::note::{
    BaseNote, Error, Note, NoteRequest, NoteResponse, ReplaceRequest, WithdrawResponse,
};

//users wallet builds this in purse::spend, through pspclient::spend or fspclient::spend, and sends it to the mint which handles it in mint::process_spend
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendRequest<N: Note> {
    pub notes: Vec<WithdrawResponse<N>>,
    pub change: Vec<NoteRequest<N>>,
    pub amount: u64,
}
//the mint builds this at the end of mint::process_spend and sends it back to the users wallet
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendResponse<N: Note> {
    pub responses: Vec<NoteResponse<N>>,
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
    //called by mint::process_spend when user pays a service with fsp or psp
    pub fn accept(&mut self, notes: &[&BaseNote], keys: &SecretKeyset) -> Result<(), Error> {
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
        Ok(())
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
    ) -> Result<SpendResponse<N>, Error> {
        let notes: Vec<_> = request.notes.iter().map(|spend| spend.note.base()).collect();
        let spent: u128 = notes.iter().map(|note| u128::from(note.amount().units())).sum();
        let paid = spent.checked_sub(u128::from(request.amount)).ok_or(Error::WrongAmount)?;
        NoteRequest::check_total(&request.change, paid)?;
        self.check(&request.change)?;
        self.accept(&notes, keys)?;
        let responses = self.sign(&request.change, keys, terms)?;
        Ok(SpendResponse { responses })
    }
    //swaps an old note for a new note as a shared double spend safe swap, old note is marked spent once new note is signed
    pub fn replace<N: Note>(
        &mut self, replace: &ReplaceRequest<N>, keys: &SecretKeyset,
    ) -> Result<NoteResponse<N>, Error> {
        let public_key = replace.spend_secret.public_key(SECP256K1);
        self.spent.check(&[public_key])?;
        let response = replace.complete(keys)?;
        self.spent.record([public_key]);
        Ok(response)
    }
}
