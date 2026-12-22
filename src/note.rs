use rand::thread_rng;
use secp256k1::schnorr::Signature;
use secp256k1::{Keypair, PublicKey, SECP256K1, SecretKey};
use sha2::{Digest, Sha256};
use std::fmt::Debug;
use std::hash::{Hash, Hasher};

use crate::bdhke::{BlindedMessage, BlindedSignature, Denomination, MintKeyset, SecretKeyset};
use crate::mint::{SpendRequest, Year};

//global error types
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidProof,
    InvalidSignature,
    NoNote,
    WrongRequest,
    InvalidPayload,
    UnknownClaim,
    InvalidClaim,
    ClaimExpired,
    BelowMinimum,
    WrongAmount,
    WrongTxid,
    NoRate,
    Spent(Vec<PublicKey>),
    WrongRefusal,
    Retired,
    Unknown,
}

//a request made by a wallet to its purse for a specific note
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WithdrawRequest<N: Note> {
    pub amount: Denomination,
    pub terms: N::RequestTerms,
    pub issuer: PublicKey,
}

//the note taken out of the purse, handed to another party, who swaps it at the mint via accept_spend
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct WithdrawResponse<N: Note> {
    pub note: N,
}

//primary service points
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct PspNote(BaseNote);

//fast service points
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct FspNote(BaseNote);

//encumbered service points
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct EspNote {
    base: BaseNote,
    service: PublicKey,
    issued: Month,
}

impl EspNote {
    //returns the service of an esp note
    pub fn service(&self) -> PublicKey {
        self.service
    }
    //returns the maturity date of an esp note
    pub fn matures(&self) -> Month {
        Month(self.issued.0 + 25)
    }
}

//generic code for all 3 note types
pub trait Note: Clone + Debug + PartialEq + Eq {
    type RequestTerms: Copy + Debug + PartialEq + Eq + Hash;
    type ResponseTerms: Copy + Debug + PartialEq + Eq + Hash;

    fn new(base: BaseNote, request: Self::RequestTerms, response: Self::ResponseTerms) -> Self;
    fn base(&self) -> &BaseNote;
    fn terms(&self) -> Self::RequestTerms;
    fn issued(&self) -> Self::ResponseTerms;
    fn tag(terms: &Self::RequestTerms) -> Vec<u8>;
    //called by users wallet through purse::accept_spend, also used by fsp mint for fsp::exchange
    //prepares a swap of an old note for a new note
    fn replace(self) -> (PendingNote<Self>, ReplaceRequest<Self>) {
        let pending = PendingNote::new(self.base().amount(), self.terms(), self.base().issuer());
        let request = pending.request();
        (pending, self.base().clone().authorize(request, self.issued()))
    }
}
//psp note type
impl Note for PspNote {
    type RequestTerms = ();
    type ResponseTerms = ();

    fn new(base: BaseNote, _: (), _: ()) -> Self {
        Self(base)
    }
    fn base(&self) -> &BaseNote {
        &self.0
    }
    fn terms(&self) {}
    fn issued(&self) {}
    fn tag(_: &()) -> Vec<u8> {
        vec![2]
    }
}
//fsp note type
impl Note for FspNote {
    type RequestTerms = ();
    type ResponseTerms = ();

    fn new(base: BaseNote, _: (), _: ()) -> Self {
        Self(base)
    }
    fn base(&self) -> &BaseNote {
        &self.0
    }
    fn terms(&self) {}
    fn issued(&self) {}
    fn tag(_: &()) -> Vec<u8> {
        vec![0]
    }
}
//esp note type
impl Note for EspNote {
    type RequestTerms = PublicKey;
    type ResponseTerms = Month;

    fn new(base: BaseNote, service: PublicKey, issued: Month) -> Self {
        Self { base, service, issued }
    }
    fn base(&self) -> &BaseNote {
        &self.base
    }
    fn terms(&self) -> PublicKey {
        self.service
    }
    fn issued(&self) -> Month {
        self.issued
    }
    fn tag(service: &PublicKey) -> Vec<u8> {
        [&[1][..], &service.serialize()].concat()
    }
}

//a request for a note made by a wallet and sent to the mint, mint signs the blinded point and answers with a noteresponse
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NoteRequest<N: Note> {
    pub issuer: PublicKey,
    pub amount: Denomination,
    pub point: PublicKey,
    pub terms: N::RequestTerms,
}

impl<N: Note> Hash for NoteRequest<N> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        (self.issuer, self.amount, self.point, self.terms).hash(state);
    }
}

impl<N: Note> NoteRequest<N> {
    //called by a mint after it issues a note
    fn complete(
        &self, keys: &SecretKeyset, year: Year, terms: N::ResponseTerms,
    ) -> NoteResponse<N> {
        NoteResponse::new(self, keys, year, terms)
    }
    //called by mint through mint::sign after a batch of requests has passed the issuer check
    pub fn complete_all(
        requests: &[Self], keys: &SecretKeyset, year: Year, terms: N::ResponseTerms,
    ) -> Vec<NoteResponse<N>> {
        requests.iter().map(|request| request.complete(keys, year, terms)).collect()
    }
    //called by wallets and the mints, makes a 32-byte SHA-256 hash of one note request from amount, type, issuer key, and blind point
    //allows a signature over a whole request commit to every note inside, preventing anything from being changed
    pub fn digest(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(self.amount.units().to_be_bytes())
            .chain_update(N::tag(&self.terms))
            .chain_update(self.issuer.serialize())
            .chain_update(self.point.serialize())
            .finalize()
            .into()
    }
    //called by espexchangerequest::digest and unclaimednote::digest, adds each noterequest's digest in order to an already started hash
    pub fn digest_all(hash: Sha256, requests: &[Self]) -> Sha256 {
        requests.iter().fold(hash, |hash, request| hash.chain_update(request.digest()))
    }
    //getter for the amounts in a list of noterequests
    pub fn units(requests: &[Self]) -> impl Iterator<Item = u64> + '_ {
        requests.iter().map(|request| request.amount.units())
    }
    //getter for the total amount of a list of noterequests
    pub fn total(requests: &[Self]) -> u128 {
        Self::units(requests).map(u128::from).sum()
    }
    //called by every mint before signing, refuses with wrongamount unless the amount paid matches the total of the noterequests
    pub fn check_total(requests: &[Self], paid: u128) -> Result<(), Error> {
        if paid != Self::total(requests) {
            return Err(Error::WrongAmount);
        }
        Ok(())
    }
}

//the mint's response to a note request from a wallet, wallet uses this to turn a pending note into a note.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NoteResponse<N: Note> {
    pub point: PublicKey,
    pub signature: BlindedSignature,
    pub year: Year,
    pub terms: N::ResponseTerms,
}

impl<N: Note> Hash for NoteResponse<N> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        (self.point, self.signature, self.year, self.terms).hash(state);
    }
}

impl<N: Note> NoteResponse<N> {
    fn new(
        request: &NoteRequest<N>, keys: &SecretKeyset, year: Year, terms: N::ResponseTerms,
    ) -> Self {
        Self {
            point: request.point,
            signature: keys.sign(request.amount, &request.point),
            year,
            terms,
        }
    }
    //called by the wallet through pendingnote::response, checks the response matches the requests blind point and
    //checks that the blinded signature verifies against the published key
    pub fn verify(&self, request: &NoteRequest<N>, keyset: &MintKeyset) -> bool {
        self.point == request.point
            && self.signature.verify(&keyset.key(request.amount), &request.point)
    }
}

//shared note structure between all 3 kinds of notes
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BaseNote {
    amount: Denomination,
    issuer: PublicKey,
    year: Year,
    signature: PublicKey,
    spend_secret: SecretKey,
}

//hashes every field including the spend secret's bytes, so AIR's signature over a message covers the whole note
impl Hash for BaseNote {
    fn hash<H: Hasher>(&self, state: &mut H) {
        (self.amount, self.issuer, self.year, self.signature, self.spend_secret.secret_bytes())
            .hash(state);
    }
}

impl BaseNote {
    pub(crate) fn new(
        amount: Denomination, issuer: PublicKey, year: Year, signature: PublicKey,
        spend_secret: SecretKey,
    ) -> Self {
        Self { amount, issuer, year, signature, spend_secret }
    }

    pub fn amount(&self) -> Denomination {
        self.amount
    }
    pub fn issuer(&self) -> PublicKey {
        self.issuer
    }
    pub fn year(&self) -> Year {
        self.year
    }
    pub fn signature(&self) -> PublicKey {
        self.signature
    }

    pub fn public_key(&self) -> PublicKey {
        self.spend_secret.public_key(SECP256K1)
    }
    //signs a note for spending
    pub fn sign(&self, digest: &[u8; 32]) -> Signature {
        let keypair = Keypair::from_secret_key(SECP256K1, &self.spend_secret);
        SECP256K1.sign_schnorr(digest, &keypair)
    }
    //called by the wallet on note to build a request for a mint to swap it
    fn authorize<N: Note>(
        self, request: NoteRequest<N>, issued: N::ResponseTerms,
    ) -> ReplaceRequest<N> {
        ReplaceRequest {
            request,
            year: self.year,
            issued,
            signature: self.signature,
            spend_secret: self.spend_secret,
        }
    }
}

//wallet sends replacement request to mint to swap one note for a fresh note with otherwise identical parameters
//the mint checks every old note is valid and not spent, signs the new notes, then marks them all spent and answers with a NoteResponse for each
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(bound(
    serialize = "N::RequestTerms: serde::Serialize, N::ResponseTerms: serde::Serialize"
))]
#[serde(bound(
    deserialize = "N::RequestTerms: serde::Deserialize<'de>, N::ResponseTerms: serde::Deserialize<'de>"
))]
pub struct ReplaceRequest<N: Note> {
    pub request: NoteRequest<N>,
    pub year: Year,
    pub issued: N::ResponseTerms,
    pub signature: PublicKey,
    pub spend_secret: SecretKey,
}

impl<N: Note> Hash for ReplaceRequest<N> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        (&self.request, self.year, self.issued, self.signature, self.spend_secret.secret_bytes())
            .hash(state);
    }
}

impl<N: Note> ReplaceRequest<N> {
    //called by a mint after the spent note check, checks old note against amount against requested amount
    pub fn complete(
        &self, verify_keys: &SecretKeyset, sign_keys: &SecretKeyset, year: Year,
    ) -> Result<NoteResponse<N>, Error> {
        let public_key = self.spend_secret.public_key(SECP256K1);
        if !verify_keys.verify(self.request.amount, self.signature, &public_key) {
            return Err(Error::InvalidSignature);
        }
        Ok(self.request.complete(sign_keys, year, self.issued))
    }
    //called by Purse::cancel_replace and the wallet when tracking a rollover, rebuilds the original note from a replace request
    pub fn note(&self) -> N {
        let base = BaseNote::new(
            self.request.amount,
            self.request.issuer,
            self.year,
            self.signature,
            self.spend_secret,
        );
        N::new(base, self.request.terms, self.issued)
    }
}

//batch of replace requests sent to a mint in a replace contract, the mint checks and swaps every note all or nothing and posts the signed replacements
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(bound(
    serialize = "N::RequestTerms: serde::Serialize, N::ResponseTerms: serde::Serialize"
))]
#[serde(bound(
    deserialize = "N::RequestTerms: serde::Deserialize<'de>, N::ResponseTerms: serde::Deserialize<'de>"
))]
pub struct ReplaceBatch<N: Note> {
    pub replaces: Vec<ReplaceRequest<N>>,
}

//a note which has been requested by a wallet with the mint but is not yet fully settled
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingNote<N: Note> {
    amount: Denomination,
    issuer: PublicKey,
    terms: N::RequestTerms,
    spend_secret: SecretKey,
    blinded_message: BlindedMessage,
}

impl<N: Note> PendingNote<N> {
    pub fn new(amount: Denomination, terms: N::RequestTerms, issuer: PublicKey) -> Self {
        let spend_secret = SecretKey::new(&mut thread_rng());
        let blinded_message = BlindedMessage::new(&spend_secret.public_key(SECP256K1));
        Self { amount, issuer, terms, spend_secret, blinded_message }
    }
    //called by the wallet after creating a pendingnote, returns a request for a note which is sent to the mint.
    pub fn request(&self) -> NoteRequest<N> {
        NoteRequest {
            issuer: self.issuer,
            amount: self.amount,
            point: self.blinded_message.point,
            terms: self.terms,
        }
    }
    //getter for the blind point of a pendingnote's blinded message
    pub fn point(&self) -> PublicKey {
        self.blinded_message.point
    }
    //called by the wallet for each noteresponse that matches a pendingnote by blind point
    //verifies the mint's proof and unblinds the signature into a finished note
    pub fn response(self, response: NoteResponse<N>, keyset: &MintKeyset) -> Result<N, Error> {
        if !response.verify(&self.request(), keyset) {
            return Err(Error::InvalidProof);
        }
        let signature =
            self.blinded_message.unblind(&response.signature.signature, &keyset.key(self.amount));
        let base =
            BaseNote::new(self.amount, self.issuer, response.year, signature, self.spend_secret);
        Ok(N::new(base, self.terms, response.terms))
    }
}

//a structure for holding settled, pending and spent notes of a particular kind, spent notes are kept aside so they are not spent again
#[derive(Debug)]
pub struct Purse<N: Note> {
    notes: Vec<N>,
    pending: Vec<PendingNote<N>>,
    spent: Vec<N>,
}

impl<N: Note> Default for Purse<N> {
    fn default() -> Self {
        Self { notes: Vec::new(), pending: Vec::new(), spent: Vec::new() }
    }
}

impl<N: Note> Purse<N> {
    pub fn notes(&self) -> &[N] {
        &self.notes
    }
    //getter for the notes the mint named as spent, kept aside so they are not picked for payment
    pub fn spent(&self) -> &[N] {
        &self.spent
    }
    //add finished notes to the purse
    pub fn add(&mut self, notes: Vec<N>) {
        self.notes.extend(notes)
    }
    //called by WalletContracts on refusal or rejected Init, puts the paid notes back in the purse, or on a Spent refusal moves the named notes to spent, returning WrongRefusal if the refusal is empty or names notes that were not paid
    pub fn restore(&mut self, error: Error, paid: Vec<N>) -> Error {
        let Error::Spent(keys) = error else {
            self.add(paid);
            return error;
        };
        let (named, unnamed): (Vec<_>, Vec<_>) =
            paid.into_iter().partition(|note| keys.contains(&note.base().public_key()));
        self.add(unnamed);
        if keys.is_empty() || named.len() != keys.len() {
            self.add(named);
            return Error::WrongRefusal;
        }
        self.spent.extend(named);
        Error::Spent(keys)
    }

    pub fn pending(&self) -> &[PendingNote<N>] {
        &self.pending
    }
    //called by the wallet when picking notes to hand over in payment
    fn withdraw(&mut self, request: &WithdrawRequest<N>) -> Result<WithdrawResponse<N>, Error> {
        let index = self
            .notes
            .iter()
            .position(|note| {
                note.terms() == request.terms
                    && note.base().amount() == request.amount
                    && note.base().issuer() == request.issuer
            })
            .ok_or(Error::NoNote)?;
        Ok(WithdrawResponse { note: self.notes.remove(index) })
    }
    //called by the wallet, takes all of the notes out of the purse for a withdrawrequest
    pub fn take(
        &mut self, requests: &[WithdrawRequest<N>],
    ) -> Result<Vec<WithdrawResponse<N>>, Error> {
        let mut notes = Vec::new();
        for request in requests {
            match self.withdraw(request) {
                Ok(response) => notes.push(response),
                Err(error) => {
                    self.add(notes.into_iter().map(|response| response.note).collect());
                    return Err(error);
                }
            }
        }
        Ok(notes)
    }
    //called by a receiving wallet, holds and replaces a received note from a withdraw response with a fresh note, returns a replace request
    pub fn accept_spend(&mut self, response: WithdrawResponse<N>) -> ReplaceRequest<N> {
        self.replace_note(response.note)
    }
    //called by the wallet on year rollover, removes notes older than the previous year from the purse and returns them as lost to expiry, also drops retired notes from spent without returning them
    pub fn drop_retired(&mut self, current_year: Year) -> Vec<N> {
        let cutoff = current_year.0.saturating_sub(1);
        let (retired, kept) = std::mem::take(&mut self.notes)
            .into_iter()
            .partition(|note| note.base().year().0 < cutoff);
        self.notes = kept;
        self.spent.retain(|note| note.base().year().0 >= cutoff);
        retired
    }
    //called by the wallet on year rollover, takes previous-year notes matching the issuer and terms, holds their pending notes and returns their replace requests
    pub fn roll_over(
        &mut self, current_year: Year, issuer: PublicKey, terms: N::RequestTerms,
    ) -> Vec<ReplaceRequest<N>> {
        let (to_roll, kept): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.notes).into_iter().partition(|note| {
                current_year.0.checked_sub(1) == Some(note.base().year().0)
                    && note.base().issuer() == issuer
                    && note.terms() == terms
            });
        self.notes = kept;
        to_roll.into_iter().map(|note| self.replace_note(note)).collect()
    }
    //called by the wallet when a replace contract fails to start, drops its pending notes and puts the original notes back in the purse
    pub fn cancel_replace(&mut self, replaces: Vec<ReplaceRequest<N>>) {
        let points: Vec<_> = replaces.iter().map(|replace| replace.request.point).collect();
        self.cancel_points(&points);
        self.add(replaces.iter().map(ReplaceRequest::note).collect());
    }
    //called by the wallet to create a new noterequest and build the pendingnotes that remain in the purse
    pub fn request(
        &mut self, amounts: &[Denomination], terms: N::RequestTerms, issuer: PublicKey,
    ) -> Vec<NoteRequest<N>> {
        let pending: Vec<_> =
            amounts.iter().map(|amount| PendingNote::new(*amount, terms, issuer)).collect();
        let requests = pending.iter().map(PendingNote::request).collect();
        self.pending.extend(pending);
        requests
    }
    //called by Purse::cancel, Purse::cancel_replace, Fsp::cancel and WalletContracts, drops the pending notes whose blind points match
    pub fn cancel_points(&mut self, points: &[PublicKey]) {
        self.pending.retain(|pending| !points.contains(&pending.point()))
    }
    //called by the wallet when an exchange fails before its contract exists, drops the pending notes made for that exchange's requests
    pub fn cancel(&mut self, requests: &[NoteRequest<N>]) {
        let points: Vec<_> = requests.iter().map(|request| request.point).collect();
        self.cancel_points(&points);
    }
    //called by pspwallet::spend and fspwallet::spend, takes the notes out of the purse, builds the change requests and returns the spendrequest
    pub fn spend(
        &mut self, spend: &[WithdrawRequest<N>], change: &[Denomination], terms: N::RequestTerms,
        issuer: PublicKey, amount: u64,
    ) -> Result<SpendRequest<N>, Error> {
        let notes = self.take(spend)?;
        let change = self.request(change, terms, issuer);
        Ok(SpendRequest { notes, change, amount })
    }
    //called after receiving a noteresponse for a replacerequest started by .accept_spend(), completes the pendingnote
    pub fn complete(
        &mut self, response: NoteResponse<N>, keyset: &MintKeyset,
    ) -> Result<(), Error> {
        self.complete_all(vec![response], |_, _| Ok(*keyset))
    }
    //matches each response to a pendingnote by blind point and turns it into a settled note, all or nothing
    pub fn complete_all(
        &mut self, responses: Vec<NoteResponse<N>>,
        keyset: impl Fn(Year, N::ResponseTerms) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        let mut pending = self.pending.clone();
        let mut notes = Vec::new();
        for response in responses {
            let index = pending
                .iter()
                .position(|note| note.point() == response.point)
                .ok_or(Error::InvalidProof)?;
            let keyset = keyset(response.year, response.terms)?;
            notes.push(pending.remove(index).response(response, &keyset)?);
        }
        self.pending = pending;
        self.add(notes);
        Ok(())
    }
    //called by Purse::accept_spend and Purse::roll_over, turns one note into a replace request and holds its pending note
    fn replace_note(&mut self, note: N) -> ReplaceRequest<N> {
        let (pending, replace) = note.replace();
        self.pending.push(pending);
        replace
    }
}

//issue month of an ESP note; with the service, it picks the signing keyset. Maturity is 25 months after issue
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct Month(pub u64);

impl Month {
    pub fn new(now: u64) -> Self {
        let days = now / 86_400 + 719_468;
        let day_of_era = days % 146_097;
        let year_of_era =
            (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        Self((days / 146_097 * 400 + year_of_era) * 12 + (5 * day_of_year + 2) / 153 - 23_638)
    }
}
