use air::{Id, Instance, Location, Name, Output, Request, Resolver, Response, Secret};
use bitcoin::absolute::LockTime;
use bitcoin::address::NetworkUnchecked;
use bitcoin::script::PushBytesBuf;
use bitcoin::transaction::Version;
use bitcoin::{Address, Amount, Network, ScriptBuf, Transaction, TxOut};
use secp256k1::PublicKey;

use std::collections::HashMap;

use crate::bdhke::{Denomination, MintKeyset};
use crate::claim_contract::{ClaimContract, ClaimState, ExchangeContract, ExchangeState, Sent};
use crate::esp::EspExchangeRequest;
use crate::fsp::FspExchangeRequest;
use crate::mint::{SpendRequest, Year};
use crate::note::{
    Error, EspNote, FspNote, Month, Note, NoteResponse, PendingNote, PspNote, Purse, ReplaceBatch,
    ReplaceRequest, WithdrawRequest,
};
use crate::psp::PspPurchaseRequest;

const SPI_ADDRESS: &str = "bc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9e75rs";
const ROLLOVER_GRACE_SECS: u64 = 3_600;

//returned by Wallet::draft_purchase to the wallet app: the unsigned Bitcoin transaction it funds and broadcasts, plus the purchase key and PSP mint key the wallet keeps to record and claim the purchase
#[derive(Clone, Debug)]
pub struct PurchaseDraft {
    pub transaction: Transaction,
    pub purchase_key: Secret,
    pub psp_mint: PublicKey,
}

impl PurchaseDraft {
    pub fn new(psp_mint: &PublicKey, sats: u64) -> Self {
        let purchase_key = Secret::new();
        let payload = PspPurchaseRequest::new(psp_mint, purchase_key.name());
        let spi = SPI_ADDRESS
            .parse::<Address<NetworkUnchecked>>()
            .unwrap()
            .require_network(Network::Bitcoin)
            .unwrap();
        let transaction = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: Vec::new(),
            output: vec![
                TxOut { value: Amount::from_sat(sats), script_pubkey: spi.script_pubkey() },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return(
                        PushBytesBuf::try_from(payload.0).unwrap(),
                    ),
                },
            ],
        };
        Self { transaction, purchase_key, psp_mint: *psp_mint }
    }
}

//tags an AIR contract id as a PSP claim, ESP exchange, FSP exchange, PSP/ESP/FSP replace or PSP/FSP spend, so one start/request/response covers every contract
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContractKey {
    Psp(Id),
    Esp(Id),
    Fsp(Id),
    PspReplace(Id),
    EspReplace(Id),
    FspReplace(Id),
    PspSpend(Id),
    FspSpend(Id),
}

//holds one wallet-side contract with its paid notes and pending blind points until the contract is answered, refused, fails Init, or is swept as retired
#[derive(Debug)]
struct InFlight<X: Sent, P: Note> {
    contract: Instance<ExchangeContract<X>>,
    paid: Vec<P>,
    points: Vec<PublicKey>,
}

impl<X: Sent, P: Note> InFlight<X, P> {
    fn new(contract: Instance<ExchangeContract<X>>, paid: Vec<P>, points: Vec<PublicKey>) -> Self {
        Self { contract, paid, points }
    }
}

//wallet side map of the AIR exchange contracts of one request type, creates them, lists their AIR requests and, once an answer is confirmed, unblinds the signed notes into the purse and drops the contract, or on Refused or rejected Init restores the paid notes through Purse::restore, setting aside notes named as spent, cancels the pending points, and sweeps retired in-flight contracts
#[derive(Debug)]
struct WalletContracts<X: Sent, P: Note> {
    contracts: HashMap<Id, InFlight<X, P>>,
}

impl<X: Sent, P: Note> Default for WalletContracts<X, P> {
    fn default() -> Self {
        Self { contracts: HashMap::new() }
    }
}

impl<X: Sent, P: Note> WalletContracts<X, P> {
    fn create(
        &mut self, request: X, server: Name, paid: Vec<P>, points: Vec<PublicKey>,
    ) -> Result<Location, Error> {
        let instance =
            Instance::new(Secret::new(), (server, request)).map_err(|_| Error::WrongRequest)?;
        let location = *instance.location();
        self.contracts.insert(instance.id(), InFlight::new(instance, paid, points));
        Ok(location)
    }
    fn instances(&mut self) -> impl Iterator<Item = (Id, &mut Instance<ExchangeContract<X>>)> {
        self.contracts.iter_mut().map(|(id, in_flight)| (*id, &mut in_flight.contract))
    }
    fn start(&mut self) -> HashMap<Id, Request> {
        self.instances().map(|(id, contract)| (id, contract.start())).collect()
    }
    fn request(&mut self) -> HashMap<Id, Request> {
        self.instances().filter_map(|(id, contract)| Some((id, contract.request()?))).collect()
    }
    async fn response_exchange<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response, source: &mut Purse<P>,
        target: &mut Purse<X::Note>,
        keyset: impl Fn(Year, <X::Note as Note>::ResponseTerms) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        if let Some((error, paid)) =
            self.handle_response(resolver, id, response, target, keyset).await?
        {
            return Err(source.restore(error, paid));
        }
        Ok(())
    }
    async fn handle_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response, target: &mut Purse<X::Note>,
        keyset: impl Fn(Year, <X::Note as Note>::ResponseTerms) -> Result<MintKeyset, Error>,
    ) -> Result<Option<(Error, Vec<P>)>, Error> {
        let in_flight = self.contracts.get_mut(&id).ok_or(Error::UnknownClaim)?;
        let output = in_flight.contract.response(resolver, response).await;
        if output == Output::Garbage && in_flight.contract.confirmed().is_none() {
            let in_flight = self.contracts.remove(&id).unwrap();
            target.cancel_points(&in_flight.points);
            return Ok(Some((Error::WrongRequest, in_flight.paid)));
        }
        match in_flight.contract.confirmed().map(ExchangeContract::state).cloned() {
            Some(ExchangeState::Answered(responses)) => {
                target.complete_all(responses, keyset)?;
                self.contracts.remove(&id);
                Ok(None)
            }
            Some(ExchangeState::Refused(reason)) => {
                let in_flight = self.contracts.remove(&id).unwrap();
                target.cancel_points(&in_flight.points);
                Ok(Some((Error::from(reason), in_flight.paid)))
            }
            _ => Ok(None),
        }
    }
    fn drop_retired_exchange(
        &mut self, current_year: Year, source: &mut Purse<P>, target: &mut Purse<X::Note>,
    ) -> Vec<P> {
        let (retired, kept) = self.sweep_retired(current_year, target);
        source.add(kept);
        retired
    }
    fn sweep_retired(
        &mut self, current_year: Year, target: &mut Purse<X::Note>,
    ) -> (Vec<P>, Vec<P>) {
        let cutoff = current_year.0.saturating_sub(1);
        let ids: Vec<_> = self
            .contracts
            .iter()
            .filter(|(_, in_flight)| {
                in_flight.paid.iter().any(|note| note.base().year().0 < cutoff)
            })
            .map(|(id, _)| *id)
            .collect();
        let mut retired = Vec::new();
        let mut kept = Vec::new();
        for id in ids {
            let in_flight = self.contracts.remove(&id).unwrap();
            target.cancel_points(&in_flight.points);
            let (expired, valid): (Vec<_>, Vec<_>) =
                in_flight.paid.into_iter().partition(|note| note.base().year().0 < cutoff);
            retired.extend(expired);
            kept.extend(valid);
        }
        (retired, kept)
    }
}

impl<X: Sent> WalletContracts<X, X::Note> {
    async fn response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response, purse: &mut Purse<X::Note>,
        keyset: impl Fn(Year, <X::Note as Note>::ResponseTerms) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        if let Some((error, paid)) =
            self.handle_response(resolver, id, response, purse, keyset).await?
        {
            return Err(purse.restore(error, paid));
        }
        Ok(())
    }
    fn drop_retired(&mut self, current_year: Year, purse: &mut Purse<X::Note>) -> Vec<X::Note> {
        let (retired, kept) = self.sweep_retired(current_year, purse);
        purse.add(kept);
        retired
    }
}

//every RAMP app user, every developer, and every SPI/ASO holds an ecash wallet
#[derive(Debug, Default)]
pub struct Wallet {
    psp_wallet: PspWallet,
    esp_wallet: EspWallet,
    fsp_wallet: FspWallet,
}

impl Wallet {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn psp_notes(&self) -> &Purse<PspNote> {
        &self.psp_wallet.psp
    }
    pub fn esp_notes(&self) -> &Purse<EspNote> {
        &self.esp_wallet.esp
    }
    pub fn fsp_notes(&self) -> &Purse<FspNote> {
        &self.fsp_wallet.fsp
    }
    //called by Spi::response to reissue paid PSP into the SPI's own purse, and by Spi::burn_revenue to take out the notes it burns
    pub fn psp_purse(&mut self) -> &mut Purse<PspNote> {
        &mut self.psp_wallet.psp
    }
    //called by the ASO to reach the wallet's ESP purse, which the FSP mint uses to hold and finish the ESP swapped in from users
    pub fn esp_purse(&mut self) -> &mut Purse<EspNote> {
        &mut self.esp_wallet.esp
    }
    //called by the wallet app on year rollover with the current time, drops retired notes from all three purses and, once past the 1-hour rollover grace period, retired in-flight contracts, and returns them
    pub fn drop_retired(&mut self, now: u64) -> (Vec<PspNote>, Vec<EspNote>, Vec<FspNote>) {
        let mut psp = self.psp_wallet.drop_retired(now);
        let (exchange_psp, mut esp) = self.esp_wallet.drop_retired(&mut self.psp_wallet.psp, now);
        let (exchange_esp, fsp) = self.fsp_wallet.drop_retired(&mut self.esp_wallet.esp, now);
        psp.extend(exchange_psp);
        esp.extend(exchange_esp);
        (psp, esp, fsp)
    }
    //called by the wallet to roll over previous-year PSP notes for an issuer, returns the replace contract location to hand to the SPI or None if there are none
    pub fn psp_roll_over(
        &mut self, current_year: Year, issuer: PublicKey, spi: Name,
    ) -> Result<Option<Location>, Error> {
        self.psp_wallet.roll_over(current_year, issuer, spi)
    }
    //called by the wallet to roll over previous-year ESP notes for an issuer and service, returns the replace contract location to hand to the SPI or None if there are none
    pub fn esp_roll_over(
        &mut self, current_year: Year, issuer: PublicKey, service: PublicKey, spi: Name,
    ) -> Result<Option<Location>, Error> {
        self.esp_wallet.roll_over(current_year, issuer, service, spi)
    }
    //called by the wallet to roll over previous-year FSP notes for a service, returns the replace contract location to hand to the ASO or None if there are none
    pub fn fsp_roll_over(
        &mut self, current_year: Year, service: PublicKey, aso: Name,
    ) -> Result<Option<Location>, Error> {
        self.fsp_wallet.roll_over(current_year, service, aso)
    }
    pub fn draft_purchase(&self, psp_mint: &PublicKey, sats: u64) -> PurchaseDraft {
        self.psp_wallet.draft_purchase(psp_mint, sats)
    }
    pub fn record_purchase(&mut self, draft: PurchaseDraft, txid: [u8; 32]) {
        self.psp_wallet.record_purchase(draft, txid)
    }
    //called by the wallet to initiate a swap of PSP for ESP, returns the exchange contract location to hand to the SPI
    pub fn esp_exchange(
        &mut self, burn: &[WithdrawRequest<PspNote>], service: PublicKey, issuer: PublicKey,
        amounts: &[Denomination], spi: Name,
    ) -> Result<Location, Error> {
        let psp = &mut self.psp_wallet.psp;
        self.esp_wallet.exchange(psp, burn, service, issuer, amounts, spi)
    }
    //called by the wallet to initiate a swap of ESP for FSP, returns the exchange contract location to hand to the ASO
    pub fn fsp_exchange(
        &mut self, spend: &[WithdrawRequest<EspNote>], service: PublicKey,
        amounts: &[Denomination], aso: Name,
    ) -> Result<Location, Error> {
        let esp = &mut self.esp_wallet.esp;
        self.fsp_wallet.exchange(esp, spend, service, amounts, aso)
    }
    //called by the wallet to pay with PSP, returns the spend contract location to hand to the SPI
    pub fn psp_spend(
        &mut self, spend: &[WithdrawRequest<PspNote>], psp_mint: PublicKey, amount: u64,
        change: &[Denomination], spi: Name,
    ) -> Result<Location, Error> {
        self.psp_wallet.spend(spend, psp_mint, amount, change, spi)
    }
    //called by the wallet to pay a service with FSP, returns the spend contract location to hand to the ASO
    pub fn fsp_spend(
        &mut self, spend: &[WithdrawRequest<FspNote>], service: PublicKey, amount: u64,
        change: &[Denomination], aso: Name,
    ) -> Result<Location, Error> {
        self.fsp_wallet.spend(spend, service, amount, change, aso)
    }
    //called by the wallet, returns the AIR requests to send for every pending purchase and exchange, tagged by contract kind
    pub fn start(&mut self) -> HashMap<ContractKey, Request> {
        let psp = self.psp_wallet.start().into_iter();
        psp.chain(self.esp_wallet.start()).chain(self.fsp_wallet.start()).collect()
    }
    //called by the wallet, returns the AIR requests to send for every pending purchase and exchange, tagged by contract kind
    pub fn request(&mut self) -> HashMap<ContractKey, Request> {
        let psp = self.psp_wallet.request().into_iter();
        psp.chain(self.esp_wallet.request()).chain(self.fsp_wallet.request()).collect()
    }
    //called by the wallet with AIR's answer for one PSP purchase
    pub async fn psp_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.psp_wallet.response(resolver, id, response, keyset).await
    }
    //called by the wallet with AIR's answer for one ESP exchange
    pub async fn esp_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year, Month) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        let psp = &mut self.psp_wallet.psp;
        self.esp_wallet.response(psp, resolver, id, response, keyset).await
    }
    //called by the wallet with AIR's answer for one FSP exchange
    pub async fn fsp_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        let esp = &mut self.esp_wallet.esp;
        self.fsp_wallet.response(esp, resolver, id, response, keyset).await
    }
    //called by the wallet with AIR's answer for one PSP spend
    pub async fn psp_spend_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.psp_wallet.spend_response(resolver, id, response, keyset).await
    }
    //called by the wallet with AIR's answer for one FSP spend
    pub async fn fsp_spend_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.fsp_wallet.spend_response(resolver, id, response, keyset).await
    }
    //called by the wallet with AIR's answer for one PSP replace
    pub async fn psp_replace_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.psp_wallet.replace_response(resolver, id, response, keyset).await
    }
    //called by the wallet with AIR's answer for one ESP replace
    pub async fn esp_replace_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year, Month) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.esp_wallet.replace_response(resolver, id, response, keyset).await
    }
    //called by the wallet with AIR's answer for one FSP replace
    pub async fn fsp_replace_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.fsp_wallet.replace_response(resolver, id, response, keyset).await
    }
}

//wallet's record of one purchase, claim secret, payload, txid, pending notes, this is dropped after it's claimed
#[derive(Debug)]
struct PspPurchase {
    issuer: PublicKey,
    pending: Vec<PendingNote<PspNote>>,
    instance: Instance<ClaimContract>,
}

impl PspPurchase {
    fn new(draft: PurchaseDraft, txid: [u8; 32]) -> Self {
        let location = ClaimContract::location(txid, draft.purchase_key.name());
        Self {
            issuer: draft.psp_mint,
            pending: Vec::new(),
            instance: Instance::receive(draft.purchase_key, location).unwrap(),
        }
    }
    //called after the mint sends the wallet its psppurchaseresponse, the wallet makes its psp claim requests
    fn answer(&mut self, denominations: Vec<Denomination>) -> Result<(), Error> {
        self.pending = denominations
            .into_iter()
            .map(|amount| PendingNote::new(amount, (), self.issuer))
            .collect();
        let requests = self.pending.iter().map(PendingNote::request).collect();
        self.instance.send(ClaimState::Requests(requests)).map_err(|()| Error::InvalidClaim)?;
        Ok(())
    }
    //called after mint sends the wallet its pspclaimresponse, turns the mint's blind signature into spendable notes
    fn unblind_all(
        &mut self, responses: Vec<NoteResponse<PspNote>>,
        keyset: impl Fn(Year) -> Result<MintKeyset, Error>,
    ) -> Result<Vec<PspNote>, Error> {
        if responses.len() != self.pending.len() {
            return Err(Error::InvalidProof);
        }
        let notes = self
            .pending
            .iter()
            .cloned()
            .zip(responses)
            .map(|(pending, response)| {
                let keyset = keyset(response.year)?;
                pending.response(response, &keyset)
            })
            .collect::<Result<Vec<_>, Error>>()?;
        self.pending.clear();
        Ok(notes)
    }
}

//wallet side, PSP purse + any purchases still pending
#[derive(Debug, Default)]
pub struct PspWallet {
    psp: Purse<PspNote>,
    purchases: HashMap<Id, PspPurchase>,
    replaces: WalletContracts<ReplaceBatch<PspNote>, PspNote>,
    spends: WalletContracts<SpendRequest<PspNote>, PspNote>,
}

impl PspWallet {
    //called by Wallet::drop_retired with the current time, drops retired PSP notes from the purse and, once past the 1-hour rollover grace period, retired in-flight replaces and spends, and returns them
    pub fn drop_retired(&mut self, now: u64) -> Vec<PspNote> {
        let current_year = Year::new(now);
        let mut retired = self.psp.drop_retired(current_year);
        if now >= current_year.start() + ROLLOVER_GRACE_SECS {
            retired.extend(self.replaces.drop_retired(current_year, &mut self.psp));
            retired.extend(self.spends.drop_retired(current_year, &mut self.psp));
        }
        retired
    }
    //called by the wallet to start a psp purchase
    pub fn draft_purchase(&self, psp_mint: &PublicKey, sats: u64) -> PurchaseDraft {
        PurchaseDraft::new(psp_mint, sats)
    }
    //called by the wallet after it funds the purchasedraft's transaction, records the txid so it can be logged before the transaction is broadcast
    pub fn record_purchase(&mut self, draft: PurchaseDraft, txid: [u8; 32]) {
        self.purchases.insert(Id::from(txid), PspPurchase::new(draft, txid));
    }
    pub fn start(&mut self) -> HashMap<ContractKey, Request> {
        let purchases = self
            .purchases
            .iter_mut()
            .map(|(id, purchase)| (ContractKey::Psp(*id), purchase.instance.start()));
        let replaces = self
            .replaces
            .start()
            .into_iter()
            .map(|(id, start)| (ContractKey::PspReplace(id), start));
        let spends =
            self.spends.start().into_iter().map(|(id, start)| (ContractKey::PspSpend(id), start));
        purchases.chain(replaces).chain(spends).collect()
    }
    pub fn request(&mut self) -> HashMap<ContractKey, Request> {
        let purchases = self.purchases.iter_mut().filter_map(|(id, purchase)| {
            Some((ContractKey::Psp(*id), purchase.instance.request()?))
        });
        let replaces = self
            .replaces
            .request()
            .into_iter()
            .map(|(id, request)| (ContractKey::PspReplace(id), request));
        let spends = self
            .spends
            .request()
            .into_iter()
            .map(|(id, request)| (ContractKey::PspSpend(id), request));
        purchases.chain(replaces).chain(spends).collect()
    }
    pub async fn response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        let purchase = self.purchases.get_mut(&id).ok_or(Error::UnknownClaim)?;
        match purchase.instance.response(resolver, response).await {
            Output::Init(_) => {
                let Some(ClaimState::Unclaimed(denominations)) =
                    purchase.instance.confirmed().map(ClaimContract::state).cloned()
                else {
                    return Ok(());
                };
                purchase.answer(denominations)
            }
            Output::Read(Ok(Some(responses)), _) => {
                let notes = purchase.unblind_all(responses, keyset)?;
                self.psp.add(notes);
                self.purchases.remove(&id);
                Ok(())
            }
            _ => Ok(()),
        }
    }
    //called by the wallet to build a spendrequest for PSP, creates the spend contract and returns its location to hand to the SPI
    pub fn spend(
        &mut self, spend: &[WithdrawRequest<PspNote>], psp_mint: PublicKey, amount: u64,
        change: &[Denomination], spi: Name,
    ) -> Result<Location, Error> {
        let request = self.psp.spend(spend, change, (), psp_mint, amount)?;
        let paid: Vec<_> = request.notes.iter().map(|spend| spend.note.clone()).collect();
        let points: Vec<_> = request.change.iter().map(|change| change.point).collect();
        let Ok(location) = self.spends.create(request.clone(), spi, paid, points) else {
            self.psp.cancel(&request.change);
            self.psp.add(request.notes.into_iter().map(|spend| spend.note).collect());
            return Err(Error::WrongRequest);
        };
        Ok(location)
    }
    //called by the wallet with AIR's answer for one PSP spend, once the SPI's answer is confirmed unblinds the change into the purse and drops the spend, or on refusal or rejected Init cancels the pending points and restores the paid notes, setting aside notes named as spent
    pub async fn spend_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.spends.response(resolver, id, response, &mut self.psp, |year, ()| keyset(year)).await
    }
    //called by the wallet to roll over previous-year PSP notes, creates the replace contract and returns its location to hand to the SPI or None if there are none
    pub fn roll_over(
        &mut self, current_year: Year, issuer: PublicKey, spi: Name,
    ) -> Result<Option<Location>, Error> {
        let replaces = self.psp.roll_over(current_year, issuer, ());
        if replaces.is_empty() {
            return Ok(None);
        }
        let paid: Vec<_> = replaces.iter().map(ReplaceRequest::note).collect();
        let points: Vec<_> = replaces.iter().map(|replace| replace.request.point).collect();
        let Ok(location) =
            self.replaces.create(ReplaceBatch { replaces: replaces.clone() }, spi, paid, points)
        else {
            self.psp.cancel_replace(replaces);
            return Err(Error::WrongRequest);
        };
        Ok(Some(location))
    }
    //called by the wallet with AIR's answer for one PSP replace, once the SPI's answer is confirmed unblinds the fresh notes into the purse and drops the replace, or on refusal or rejected Init cancels the pending points and restores the paid notes, setting aside notes named as spent
    pub async fn replace_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.replaces.response(resolver, id, response, &mut self.psp, |year, ()| keyset(year)).await
    }
}

//wallet side, ESP purse plus its exchange contracts, .exchange takes the PSP note out of the purse, builds the request and creates the contract
#[derive(Debug, Default)]
pub struct EspWallet {
    esp: Purse<EspNote>,
    exchanges: WalletContracts<EspExchangeRequest, PspNote>,
    replaces: WalletContracts<ReplaceBatch<EspNote>, EspNote>,
}

impl EspWallet {
    //called by Wallet::drop_retired with the current time, drops retired ESP notes from the purse and, once past the 1-hour rollover grace period, retired in-flight exchanges and replaces, returning the retired PSP and ESP
    pub fn drop_retired(
        &mut self, psp: &mut Purse<PspNote>, now: u64,
    ) -> (Vec<PspNote>, Vec<EspNote>) {
        let current_year = Year::new(now);
        let mut retired_esp = self.esp.drop_retired(current_year);
        let mut retired_psp = Vec::new();
        if now >= current_year.start() + ROLLOVER_GRACE_SECS {
            retired_psp.extend(self.exchanges.drop_retired_exchange(
                current_year,
                psp,
                &mut self.esp,
            ));
            retired_esp.extend(self.replaces.drop_retired(current_year, &mut self.esp));
        }
        (retired_psp, retired_esp)
    }
    //called by the wallet to initiate a swap of PSP for ESP, returns the exchange contract location to hand to the SPI
    pub fn exchange(
        &mut self, psp: &mut Purse<PspNote>, burn: &[WithdrawRequest<PspNote>], service: PublicKey,
        issuer: PublicKey, amounts: &[Denomination], spi: Name,
    ) -> Result<Location, Error> {
        let burned: Vec<_> = psp.take(burn)?.into_iter().map(|response| response.note).collect();
        let requests = self.esp.request(amounts, service, issuer);
        let exchange = EspExchangeRequest::new(service, &burned, requests);
        if let Err(error) = exchange.check() {
            self.esp.cancel(&exchange.requests);
            psp.add(burned);
            return Err(error);
        }
        let points: Vec<_> = exchange.requests.iter().map(|request| request.point).collect();
        let Ok(location) = self.exchanges.create(exchange.clone(), spi, burned.clone(), points)
        else {
            self.esp.cancel(&exchange.requests);
            psp.add(burned);
            return Err(Error::WrongRequest);
        };
        Ok(location)
    }
    pub fn start(&mut self) -> HashMap<ContractKey, Request> {
        let exchanges =
            self.exchanges.start().into_iter().map(|(id, start)| (ContractKey::Esp(id), start));
        let replaces = self
            .replaces
            .start()
            .into_iter()
            .map(|(id, start)| (ContractKey::EspReplace(id), start));
        exchanges.chain(replaces).collect()
    }
    pub fn request(&mut self) -> HashMap<ContractKey, Request> {
        let exchanges = self
            .exchanges
            .request()
            .into_iter()
            .map(|(id, request)| (ContractKey::Esp(id), request));
        let replaces = self
            .replaces
            .request()
            .into_iter()
            .map(|(id, request)| (ContractKey::EspReplace(id), request));
        exchanges.chain(replaces).collect()
    }
    //called by the wallet with AIR's answer for one exchange, once the SPI's answer is confirmed unblinds the signed notes into the purse and drops the exchange, or on refusal or rejected Init cancels the pending points and restores the paid notes, setting aside notes named as spent
    pub async fn response<R: Resolver>(
        &mut self, psp: &mut Purse<PspNote>, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year, Month) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.exchanges.response_exchange(resolver, id, response, psp, &mut self.esp, keyset).await
    }
    //called by the wallet to roll over previous-year ESP notes for a service, creates the replace contract and returns its location to hand to the SPI or None if there are none
    pub fn roll_over(
        &mut self, current_year: Year, issuer: PublicKey, service: PublicKey, spi: Name,
    ) -> Result<Option<Location>, Error> {
        let replaces = self.esp.roll_over(current_year, issuer, service);
        if replaces.is_empty() {
            return Ok(None);
        }
        let paid: Vec<_> = replaces.iter().map(ReplaceRequest::note).collect();
        let points: Vec<_> = replaces.iter().map(|replace| replace.request.point).collect();
        let Ok(location) =
            self.replaces.create(ReplaceBatch { replaces: replaces.clone() }, spi, paid, points)
        else {
            self.esp.cancel_replace(replaces);
            return Err(Error::WrongRequest);
        };
        Ok(Some(location))
    }
    //called by the wallet with AIR's answer for one ESP replace, once the SPI's answer is confirmed unblinds the fresh notes into the purse and drops the replace, or on refusal or rejected Init cancels the pending points and restores the paid notes, setting aside notes named as spent
    pub async fn replace_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year, Month) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.replaces.response(resolver, id, response, &mut self.esp, keyset).await
    }
}

//wallet side, FSP purse plus its exchange contracts, .exchange takes the ESP note out of the purse, builds the request and creates the contract
#[derive(Debug, Default)]
pub struct FspWallet {
    fsp: Purse<FspNote>,
    exchanges: WalletContracts<FspExchangeRequest, EspNote>,
    replaces: WalletContracts<ReplaceBatch<FspNote>, FspNote>,
    spends: WalletContracts<SpendRequest<FspNote>, FspNote>,
}

impl FspWallet {
    //called by Wallet::drop_retired with the current time, drops retired FSP notes from the purse and, once past the 1-hour rollover grace period, retired in-flight exchanges, replaces and spends, returning the retired ESP and FSP
    pub fn drop_retired(
        &mut self, esp: &mut Purse<EspNote>, now: u64,
    ) -> (Vec<EspNote>, Vec<FspNote>) {
        let current_year = Year::new(now);
        let mut retired_fsp = self.fsp.drop_retired(current_year);
        let mut retired_esp = Vec::new();
        if now >= current_year.start() + ROLLOVER_GRACE_SECS {
            retired_esp.extend(self.exchanges.drop_retired_exchange(
                current_year,
                esp,
                &mut self.fsp,
            ));
            retired_fsp.extend(self.replaces.drop_retired(current_year, &mut self.fsp));
            retired_fsp.extend(self.spends.drop_retired(current_year, &mut self.fsp));
        }
        (retired_esp, retired_fsp)
    }
    //called by the wallet to initiate a swap of ESP for FSP, returns the exchange contract location to hand to the ASO
    pub fn exchange(
        &mut self, esp: &mut Purse<EspNote>, spend: &[WithdrawRequest<EspNote>],
        service: PublicKey, amounts: &[Denomination], aso: Name,
    ) -> Result<Location, Error> {
        let notes = esp.take(spend)?;
        let requests = self.fsp.request(amounts, (), service);
        let exchange = FspExchangeRequest { notes, requests };
        if let Err(error) = exchange.check(service) {
            self.fsp.cancel(&exchange.requests);
            esp.add(exchange.notes.into_iter().map(|spend| spend.note).collect());
            return Err(error);
        }
        let paid: Vec<_> = exchange.notes.iter().map(|spend| spend.note.clone()).collect();
        let points: Vec<_> = exchange.requests.iter().map(|request| request.point).collect();
        let Ok(location) = self.exchanges.create(exchange.clone(), aso, paid, points) else {
            self.fsp.cancel(&exchange.requests);
            esp.add(exchange.notes.into_iter().map(|spend| spend.note).collect());
            return Err(Error::WrongRequest);
        };
        Ok(location)
    }
    pub fn start(&mut self) -> HashMap<ContractKey, Request> {
        let exchanges =
            self.exchanges.start().into_iter().map(|(id, start)| (ContractKey::Fsp(id), start));
        let replaces = self
            .replaces
            .start()
            .into_iter()
            .map(|(id, start)| (ContractKey::FspReplace(id), start));
        let spends =
            self.spends.start().into_iter().map(|(id, start)| (ContractKey::FspSpend(id), start));
        exchanges.chain(replaces).chain(spends).collect()
    }
    pub fn request(&mut self) -> HashMap<ContractKey, Request> {
        let exchanges = self
            .exchanges
            .request()
            .into_iter()
            .map(|(id, request)| (ContractKey::Fsp(id), request));
        let replaces = self
            .replaces
            .request()
            .into_iter()
            .map(|(id, request)| (ContractKey::FspReplace(id), request));
        let spends = self
            .spends
            .request()
            .into_iter()
            .map(|(id, request)| (ContractKey::FspSpend(id), request));
        exchanges.chain(replaces).chain(spends).collect()
    }
    //called by the wallet with AIR's answer for one FSP exchange, once the ASO's answer is confirmed unblinds the signed notes into the purse and drops the exchange, or on refusal or rejected Init cancels the pending points and restores the paid notes, setting aside notes named as spent
    pub async fn response<R: Resolver>(
        &mut self, esp: &mut Purse<EspNote>, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.exchanges
            .response_exchange(resolver, id, response, esp, &mut self.fsp, |year, ()| keyset(year))
            .await
    }
    //called by the wallet to pay a service with FSP, creates the spend contract and returns its location to hand to the ASO
    pub fn spend(
        &mut self, spend: &[WithdrawRequest<FspNote>], service: PublicKey, amount: u64,
        change: &[Denomination], aso: Name,
    ) -> Result<Location, Error> {
        let request = self.fsp.spend(spend, change, (), service, amount)?;
        let paid: Vec<_> = request.notes.iter().map(|spend| spend.note.clone()).collect();
        let points: Vec<_> = request.change.iter().map(|change| change.point).collect();
        let Ok(location) = self.spends.create(request.clone(), aso, paid, points) else {
            self.fsp.cancel(&request.change);
            self.fsp.add(request.notes.into_iter().map(|spend| spend.note).collect());
            return Err(Error::WrongRequest);
        };
        Ok(location)
    }
    //called by the wallet with AIR's answer for one FSP spend, once the ASO's answer is confirmed unblinds the change into the purse and drops the spend, or on refusal or rejected Init cancels the pending points and restores the paid notes, setting aside notes named as spent
    pub async fn spend_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.spends.response(resolver, id, response, &mut self.fsp, |year, ()| keyset(year)).await
    }
    //called by the wallet to roll over previous-year FSP notes for a service, creates the replace contract and returns its location to hand to the ASO or None if there are none
    pub fn roll_over(
        &mut self, current_year: Year, service: PublicKey, aso: Name,
    ) -> Result<Option<Location>, Error> {
        let replaces = self.fsp.roll_over(current_year, service, ());
        if replaces.is_empty() {
            return Ok(None);
        }
        let paid: Vec<_> = replaces.iter().map(ReplaceRequest::note).collect();
        let points: Vec<_> = replaces.iter().map(|replace| replace.request.point).collect();
        let Ok(location) =
            self.replaces.create(ReplaceBatch { replaces: replaces.clone() }, aso, paid, points)
        else {
            self.fsp.cancel_replace(replaces);
            return Err(Error::WrongRequest);
        };
        Ok(Some(location))
    }
    //called by the wallet with AIR's answer for one FSP replace, once the ASO's answer is confirmed unblinds the fresh notes into the purse and drops the replace, or on refusal or rejected Init cancels the pending points and restores the paid notes, setting aside notes named as spent
    pub async fn replace_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.replaces.response(resolver, id, response, &mut self.fsp, |year, ()| keyset(year)).await
    }
}
