use rand::thread_rng;
use secp256k1::{PublicKey, SECP256K1, SecretKey};

use crate::bdhke::{Denomination, MintKeyset};
use crate::esp::{EspExchangeRequest, EspExchangeResponse};
use crate::fsp::{FspExchangeRequest, FspExchangeResponse};
use crate::mint::SpendRequest;
use crate::note::{
    Error, EspNote, FspNote, Month, Note, NoteRequest, NoteResponse, PendingNote, PspNote, Purse,
    WithdrawRequest,
};
use crate::psp::{
    PspBurn, PspClaimRequest, PspClaimResponse, PspPurchaseRequest, PspPurchaseResponse,
    UnclaimedNote,
};

type ClaimId = ([u8; 32], u32);

//every RAMP app user, every developer, and every SPI/ASO holds an ecash wallet
#[derive(Debug, Default)]
pub struct Wallet {
    pub psp_client: PspClient,
    pub esp_client: EspClient,
    pub fsp_client: FspClient,
}

impl Wallet {
    pub fn new() -> Self {
        Self::default()
    }
}

//wallet's record of one purchase, claim secret, payload, txid, pending notes, this is dropped after it's claimed
#[derive(Debug)]
pub struct PspPurchase {
    secret: SecretKey,
    issuer: PublicKey,
    payload: PspPurchaseRequest,
    txid: Option<[u8; 32]>,
    pending: Vec<(ClaimId, PendingNote<PspNote>)>,
    claimed: Vec<ClaimId>,
}

impl PspPurchase {
    //returns a claim public key from a claim secret
    pub fn claim(&self) -> PublicKey {
        self.secret.public_key(SECP256K1)
    }
    //returns a psppurchaserequest to the buyers wallet when they purchase psp
    pub fn payload(&self) -> &PspPurchaseRequest {
        &self.payload
    }
    //stores a btc payment txid
    fn record_txid(&mut self, txid: [u8; 32]) {
        self.txid = Some(txid);
    }
    //called after the mint sends the wallet its psppurchaseresponse, the wallet makes its psp claim requests
    fn answer(&mut self, claims: &PspPurchaseResponse) -> Vec<PspClaimRequest> {
        claims.notes.iter().map(|note| self.answer_note(claims.txid, note)).collect()
    }
    //called after mint sends the wallet its pspclaimresponse, turns the mint's blind signature into spendable notes
    fn unblind_all(
        &mut self, claimed: PspClaimResponse, keyset: &MintKeyset,
    ) -> Result<Vec<PspNote>, Error> {
        let key = (claimed.txid, claimed.id);
        if !self.pending.iter().any(|(pending, _)| *pending == key) {
            return Err(Error::WrongTxid);
        }
        let found = self.find_all(key, claimed.responses)?;
        let indices: Vec<usize> = found.iter().map(|(index, _)| *index).collect();
        let notes = found
            .into_iter()
            .map(|(index, response)| self.pending[index].1.clone().response(response, keyset))
            .collect::<Result<Vec<_>, Error>>()?;
        self.remove(&indices);
        if !self.pending.iter().any(|(pending, _)| *pending == key) {
            self.claimed.push(key);
        }
        Ok(notes)
    }
    //called by the wallet to mark a psppurchase as complete
    fn is_done(&self) -> bool {
        self.txid.is_some_and(|txid| {
            self.claimed.iter().any(|(claimed, _)| *claimed == txid)
                && !self.pending.iter().any(|((pending, _), _)| *pending == txid)
        })
    }
    //called by the wallet on each unclaimednote in a psppurchaseresponse
    fn answer_note(&mut self, txid: [u8; 32], note: &UnclaimedNote) -> PspClaimRequest {
        let key = (txid, note.id);
        if !self.answered(key) {
            let issuer = self.issuer;
            let pending = Denomination::split(note.amount)
                .into_iter()
                .map(|amount| (key, PendingNote::new(amount, (), issuer)));
            self.pending.extend(pending);
        }
        let requests = self
            .pending
            .iter()
            .filter(|(pending, _)| *pending == key)
            .map(|(_, pending)| pending.request())
            .collect();
        PspClaimRequest::new(txid, note, &self.issuer, requests, &self.secret)
    }
    //called on a psppurchase, returns true if a note is already claimed or has pending notes
    fn answered(&self, key: ClaimId) -> bool {
        self.claimed.contains(&key) || self.pending.iter().any(|(pending, _)| *pending == key)
    }
    //calls a single signed note in a pspclaimresponse within .find_all()
    fn find(&self, key: ClaimId, response: &NoteResponse<PspNote>) -> Result<usize, Error> {
        self.pending
            .iter()
            .position(|(pending_key, pending)| {
                *pending_key == key && pending.point() == response.point
            })
            .ok_or(Error::InvalidProof)
    }
    //calls every signed note in a pspclaimresponse
    fn find_all(
        &self, key: ClaimId, responses: Vec<NoteResponse<PspNote>>,
    ) -> Result<Vec<(usize, NoteResponse<PspNote>)>, Error> {
        let mut found = responses
            .into_iter()
            .map(|response| Ok((self.find(key, &response)?, response)))
            .collect::<Result<Vec<_>, Error>>()?;
        found.sort_by_key(|(index, _)| *index);
        found.dedup_by_key(|(index, _)| *index);
        Ok(found)
    }
    //called at the end of a claim after unblinding a note into the purse
    fn remove(&mut self, indices: &[usize]) {
        self.pending = std::mem::take(&mut self.pending)
            .into_iter()
            .enumerate()
            .filter(|(index, _)| !indices.contains(index))
            .map(|(_, pending)| pending)
            .collect();
    }
}

//wallet side, PSP purse + any purchases still pending
#[derive(Debug, Default)]
pub struct PspClient {
    pub psp: Purse<PspNote>,
    purchases: Vec<PspPurchase>,
}

impl PspClient {
    //called by the wallet to start a psp purchase
    pub fn acquire(&mut self, psp_mint: &PublicKey) -> PublicKey {
        let secret = SecretKey::new(&mut thread_rng());
        let payload = PspPurchaseRequest::new(psp_mint, &secret.public_key(SECP256K1));
        self.purchases.push(PspPurchase {
            secret,
            issuer: *psp_mint,
            payload,
            txid: None,
            pending: Vec::new(),
            claimed: Vec::new(),
        });
        self.purchases.last().unwrap().claim()
    }
    //called by the wallet to read one purchase, to read the payload or the claim key, or look up a purchase
    pub fn purchase(&mut self, claim: &PublicKey) -> Result<&mut PspPurchase, Error> {
        self.purchases
            .iter_mut()
            .find(|purchase| purchase.claim() == *claim)
            .ok_or(Error::UnknownClaim)
    }
    //called by the wallet after the BTC payment is broadcast to record the txid
    pub fn record_txid(&mut self, claim: &PublicKey, txid: [u8; 32]) -> Result<(), Error> {
        self.purchase(claim)?.record_txid(txid);
        self.retire();
        Ok(())
    }
    //called by the wallet when the mint's psppurchaseresponse arrives
    pub fn answer(
        &mut self, claim: &PublicKey, claims: &PspPurchaseResponse,
    ) -> Result<Vec<PspClaimRequest>, Error> {
        Ok(self.purchase(claim)?.answer(claims))
    }
    //called by the wallet when the mint's pspclaimresponse arrives
    pub fn complete(
        &mut self, claim: &PublicKey, claimed: PspClaimResponse, keyset: &MintKeyset,
    ) -> Result<(), Error> {
        let notes = self.purchase(claim)?.unblind_all(claimed, keyset)?;
        self.psp.add(notes);
        self.retire();
        Ok(())
    }
    //called by the wallet to build a spendrequest for PSP
    pub fn spend(
        &mut self, spend: &[WithdrawRequest<PspNote>], psp_mint: PublicKey, amount: u64,
        change: &[Denomination],
    ) -> Result<SpendRequest<PspNote>, Error> {
        self.psp.spend(spend, change, (), psp_mint, amount)
    }
    //called by pspclient::record_txid and pspclient::complete to discard completed purchases
    fn retire(&mut self) {
        self.purchases.retain(|purchase| !purchase.is_done());
    }
}

//any exchange request the wallet sends, lets an exchange record read its note requests to check which are still waiting
pub trait Sent {
    type Note: Note;
    //called by exchange::waiting, getter for the noterequests inside a sent exchange request
    fn requests(&self) -> &[NoteRequest<Self::Note>];
}

impl Sent for EspExchangeRequest {
    type Note = EspNote;
    fn requests(&self) -> &[NoteRequest<Self::Note>] {
        &self.requests
    }
}

impl Sent for FspExchangeRequest {
    type Note = FspNote;
    fn requests(&self) -> &[NoteRequest<Self::Note>] {
        &self.requests
    }
}

//wallet's record of one sent ESP or FSP exchange, the request sent and the notes paid in, dropped once every note is answered
#[derive(Clone, Debug)]
pub struct Exchange<R: Sent, P> {
    request: R,
    paid: Vec<P>,
}

impl<R: Sent, P> Exchange<R, P> {
    pub(crate) fn new(request: R, paid: Vec<P>) -> Self {
        Self { request, paid }
    }
    //called by the wallet, getter for the exact exchange request sent to the mint, so it can be resent if the reply is lost
    pub fn request(&self) -> &R {
        &self.request
    }
    //called by the wallet, getter for the notes paid into the exchange, burned or kept if accepted, returned to the purse if refused
    pub fn paid(&self) -> &[P] {
        &self.paid
    }
    //called by espclient::complete and fspclient::complete, returns true while any of the exchange's notes are still pending in the purse
    fn waiting(&self, purse: &Purse<R::Note>) -> bool {
        self.request
            .requests()
            .iter()
            .any(|request| purse.pending().iter().any(|pending| pending.point() == request.point))
    }
}

//wallet side, ESP purse plus pending exchanges, .exchange takes the PSP note out of the purse and builds the request
#[derive(Debug, Default)]
pub struct EspClient {
    pub esp: Purse<EspNote>,
    exchanges: Vec<Exchange<EspExchangeRequest, PspNote>>,
}

impl EspClient {
    //called by the wallet, returns every ESP exchange still waiting on the ESP mint
    pub fn exchanges(&self) -> &[Exchange<EspExchangeRequest, PspNote>] {
        &self.exchanges
    }
    //called by the wallet to initiate a swap of PSP for ESP
    pub fn exchange(
        &mut self, psp: &mut Purse<PspNote>, burn: &[WithdrawRequest<PspNote>], service: PublicKey,
        issuer: PublicKey, amounts: &[Denomination],
    ) -> Result<EspExchangeRequest, Error> {
        let burned: Vec<_> = psp.take(burn)?.into_iter().map(|response| response.note).collect();
        let requests = self.esp.request(amounts, service, issuer);
        let mut exchange = EspExchangeRequest { service, burns: Vec::new(), requests };
        let digest = exchange.digest();
        exchange.burns = burned.iter().map(|note| PspBurn::new(note, &digest)).collect();
        self.exchanges.push(Exchange::new(exchange.clone(), burned));
        Ok(exchange)
    }
    //called by the wallet when the mint's espexchangeresponse arrives, unblinds each answered note into the purse and drops exchanges with nothing left pending
    pub fn complete(
        &mut self, exchanged: EspExchangeResponse, keyset: impl Fn(Month) -> MintKeyset,
    ) -> Result<(), Error> {
        self.esp.complete_all(exchanged.responses, keyset)?;
        self.exchanges.retain(|exchange| exchange.waiting(&self.esp));
        Ok(())
    }
}

//wallet side FSP purse, .exchange takes the ESP note out of the purse and builds the request
#[derive(Debug, Default)]
pub struct FspClient {
    pub fsp: Purse<FspNote>,
    exchanges: Vec<Exchange<FspExchangeRequest, EspNote>>,
}

impl FspClient {
    //called by the wallet, returns every FSP exchange still waiting on the FSP mint
    pub fn exchanges(&self) -> &[Exchange<FspExchangeRequest, EspNote>] {
        &self.exchanges
    }
    //called by the wallet to initiate a swap of ESP for FSP
    pub fn exchange(
        &mut self, esp: &mut Purse<EspNote>, spend: &[WithdrawRequest<EspNote>],
        service: PublicKey, amounts: &[Denomination],
    ) -> Result<FspExchangeRequest, Error> {
        let notes = esp.take(spend)?;
        let paid: Vec<_> = notes.iter().map(|response| response.note.clone()).collect();
        let requests = self.fsp.request(amounts, (), service);
        let exchange = FspExchangeRequest { notes, requests };
        self.exchanges.push(Exchange::new(exchange.clone(), paid));
        Ok(exchange)
    }
    //called by the wallet when the mint's fspexchangeresponse arrives, unblinds each answered note into the purse and drops exchanges with nothing left pending
    pub fn complete(
        &mut self, exchanged: FspExchangeResponse, keyset: &MintKeyset,
    ) -> Result<(), Error> {
        self.fsp.complete_all(exchanged.responses, |_| *keyset)?;
        self.exchanges.retain(|exchange| exchange.waiting(&self.fsp));
        Ok(())
    }
    //called by the wallet to pay a service with FSP
    pub fn spend(
        &mut self, spend: &[WithdrawRequest<FspNote>], service: PublicKey, amount: u64,
        change: &[Denomination],
    ) -> Result<SpendRequest<FspNote>, Error> {
        self.fsp.spend(spend, change, (), service, amount)
    }
}
