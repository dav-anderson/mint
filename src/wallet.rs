use air::{Id, Instance, Location, Name, Output, Request, Resolver, Response, Secret};
use bitcoin::absolute::LockTime;
use bitcoin::address::NetworkUnchecked;
use bitcoin::script::PushBytesBuf;
use bitcoin::transaction::Version;
use bitcoin::{Address, Amount, Network, ScriptBuf, Transaction, TxOut};
use secp256k1::PublicKey;

use std::collections::HashMap;

use crate::bdhke::{Denomination, MintKeyset};
use crate::claim_contract::{
    CheckStateRequest, ClaimContract, ClaimState, ExchangeContract, ExchangeState, Sent,
};
use crate::esp::{EspExchangeRequest, EspRecycleRequest};
use crate::fsp::FspExchangeRequest;
use crate::note::{
    Error, EspNote, FspNote, Month, Note, NoteResponse, PendingNote, PspNote, Purse, ReplaceBatch,
    ReplaceRequest, Service, SpendRequest, WithdrawRequest, Year,
};
use crate::psp::PspPurchaseRequest;

const SPI_ADDRESS: &str = "bc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9e75rs";
const ROLLOVER_GRACE_SECS: u64 = 3_600;

//wallet's record of one check-state contract, the issuer whose mint was asked, and the keys asked about in order, each with whether its note was already in that purse's spent list when the check was created
type PendingCheck<X> = (Instance<ExchangeContract<X>>, PublicKey, Vec<(PublicKey, bool)>);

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

//tags a contract id (or txid for a PSP claim) as a PSP claim, ESP exchange, ESP recycle, FSP exchange, PSP/ESP/FSP replace, PSP/FSP spend or PSP/ESP/FSP check-state, so one start and request covers every contract
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContractKey {
    Psp(Id),
    Esp(Id),
    Fsp(Id),
    PspReplace(Id),
    EspReplace(Id),
    FspReplace(Id),
    EspRecycle(Id),
    PspSpend(Id),
    FspSpend(Id),
    PspCheck(Id),
    EspCheck(Id),
    FspCheck(Id),
}

//every RAMP app user, every developer, and every SPI/ASO holds an ecash wallet
#[derive(Debug, Default)]
pub struct Wallet {
    psp: Purse<PspNote>,
    purchases: HashMap<Id, PspPurchase>,
    psp_replaces: WalletContracts<ReplaceBatch<PspNote>, PspNote>,
    psp_spends: WalletContracts<SpendRequest<PspNote>, PspNote>,
    psp_checks: HashMap<Id, PendingCheck<CheckStateRequest<PspNote>>>,
    esp: Purse<EspNote>,
    esp_exchanges: WalletContracts<EspExchangeRequest, PspNote>,
    esp_replaces: WalletContracts<ReplaceBatch<EspNote>, EspNote>,
    esp_recycles: WalletContracts<EspRecycleRequest, EspNote>,
    esp_checks: HashMap<Id, PendingCheck<CheckStateRequest<EspNote>>>,
    fsp: Purse<FspNote>,
    fsp_exchanges: WalletContracts<FspExchangeRequest, EspNote>,
    fsp_replaces: WalletContracts<ReplaceBatch<FspNote>, FspNote>,
    fsp_spends: WalletContracts<SpendRequest<FspNote>, FspNote>,
    fsp_checks: HashMap<Id, PendingCheck<CheckStateRequest<FspNote>>>,
}

impl Wallet {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn psp_notes(&self) -> &Purse<PspNote> {
        &self.psp
    }
    pub fn esp_notes(&self) -> &Purse<EspNote> {
        &self.esp
    }
    pub fn fsp_notes(&self) -> &Purse<FspNote> {
        &self.fsp
    }
    //called by Spi::response to reissue paid PSP into the SPI's own purse, and by Spi::burn_revenue to take out the notes it burns
    pub fn psp_purse(&mut self) -> &mut Purse<PspNote> {
        &mut self.psp
    }
    //called by the ASO to reach the wallet's ESP purse, which the FSP mint uses to hold and finish the ESP swapped in from users
    pub fn esp_purse(&mut self) -> &mut Purse<EspNote> {
        &mut self.esp
    }
    //called by the wallet app on year rollover with the current time, drops retired notes from all three purses and, once past the 1-hour rollover grace period, retired in-flight exchanges, recycles, replaces and spends, returning the retired PSP, ESP and FSP
    pub fn drop_retired(&mut self, now: u64) -> (Vec<PspNote>, Vec<EspNote>, Vec<FspNote>) {
        let current_year = Year::new(now);
        let mut psp = self.psp.drop_retired(current_year);
        let mut esp = self.esp.drop_retired(current_year);
        let mut fsp = self.fsp.drop_retired(current_year);
        if now >= current_year.start() + ROLLOVER_GRACE_SECS {
            psp.extend(self.psp_replaces.drop_retired(current_year, &mut self.psp));
            psp.extend(self.psp_spends.drop_retired(current_year, &mut self.psp));
            psp.extend(self.esp_exchanges.drop_retired_exchange(
                current_year,
                &mut self.psp,
                &mut self.esp,
            ));
            esp.extend(self.esp_replaces.drop_retired(current_year, &mut self.esp));
            esp.extend(self.esp_recycles.drop_retired(current_year, &mut self.esp));
            esp.extend(self.fsp_exchanges.drop_retired_exchange(
                current_year,
                &mut self.esp,
                &mut self.fsp,
            ));
            fsp.extend(self.fsp_replaces.drop_retired(current_year, &mut self.fsp));
            fsp.extend(self.fsp_spends.drop_retired(current_year, &mut self.fsp));
        }
        (psp, esp, fsp)
    }
    //called by the wallet to roll over previous-year PSP notes for an issuer, creates the replace contract and returns its location to hand to the SPI or None if there are none
    pub fn psp_roll_over(
        &mut self, current_year: Year, issuer: PublicKey, spi: Name,
    ) -> Result<Option<Location>, Error> {
        self.psp_replaces.roll_over(&mut self.psp, current_year, issuer, (), spi)
    }
    //called by the wallet to roll over previous-year ESP notes for an issuer and service, creates the replace contract and returns its location to hand to the SPI or None if there are none
    pub fn esp_roll_over(
        &mut self, current_year: Year, issuer: PublicKey, service: Service, spi: Name,
    ) -> Result<Option<Location>, Error> {
        self.esp_replaces.roll_over(&mut self.esp, current_year, issuer, service, spi)
    }
    //called by the wallet to roll over previous-year FSP notes for a service, creates the replace contract and returns its location to hand to the ASO or None if there are none
    pub fn fsp_roll_over(
        &mut self, current_year: Year, service: Service, aso: Name,
    ) -> Result<Option<Location>, Error> {
        self.fsp_replaces.roll_over(&mut self.fsp, current_year, service.0, (), aso)
    }
    //called by the wallet to start a psp purchase
    pub fn draft_purchase(&self, psp_mint: &PublicKey, sats: u64) -> PurchaseDraft {
        PurchaseDraft::new(psp_mint, sats)
    }
    //called by the wallet after it funds the purchasedraft's transaction, records the txid so it can be logged before the transaction is broadcast
    pub fn record_purchase(&mut self, draft: PurchaseDraft, txid: [u8; 32]) {
        self.purchases.insert(Id::from(txid), PspPurchase::new(draft, txid));
    }
    //called by the wallet to initiate a swap of PSP for ESP, returns the exchange contract location to hand to the SPI
    pub fn esp_exchange(
        &mut self, burn: &[WithdrawRequest<PspNote>], issuer: PublicKey, service: Service,
        amounts: &[Denomination], spi: Name,
    ) -> Result<Location, Error> {
        let burned: Vec<_> =
            self.psp.take(burn)?.into_iter().map(|response| response.note).collect();
        let requests = self.esp.request(amounts, issuer, service);
        let exchange = EspExchangeRequest::new(service, &burned, requests);
        if let Err(error) = exchange.check() {
            self.esp.cancel(&exchange.requests);
            self.psp.add(burned);
            return Err(error);
        }
        let points: Vec<_> = exchange.requests.iter().map(|request| request.point).collect();
        let Ok(location) = self.esp_exchanges.create(exchange.clone(), spi, burned.clone(), points)
        else {
            self.esp.cancel(&exchange.requests);
            self.psp.add(burned);
            return Err(Error::WrongRequest);
        };
        Ok(location)
    }
    //called by the wallet to recycle unspent ESP notes onto a different service, checks the input issuers and request before moving the notes into a recycle contract, returns its location, or restores the notes if checks or contract creation fail
    pub fn esp_recycle(
        &mut self, spend: &[WithdrawRequest<EspNote>], issuer: PublicKey, service: Service,
        amounts: &[Denomination], spi: Name,
    ) -> Result<Location, Error> {
        if spend.iter().any(|request| request.issuer != issuer) {
            return Err(Error::WrongRequest);
        }
        let notes = self.esp.take(spend)?;
        let requests = self.esp.request(amounts, issuer, service);
        let recycle = EspRecycleRequest { service, notes, requests };
        if let Err(error) = recycle.check() {
            self.esp.cancel(&recycle.requests);
            self.esp.add(recycle.notes.into_iter().map(|spend| spend.note).collect());
            return Err(error);
        }
        let paid: Vec<_> = recycle.notes.iter().map(|spend| spend.note.clone()).collect();
        let points: Vec<_> = recycle.requests.iter().map(|request| request.point).collect();
        let Ok(location) = self.esp_recycles.create(recycle.clone(), spi, paid, points) else {
            self.esp.cancel(&recycle.requests);
            self.esp.add(recycle.notes.into_iter().map(|spend| spend.note).collect());
            return Err(Error::WrongRequest);
        };
        Ok(location)
    }
    //called by the wallet to initiate a swap of ESP for FSP, returns the exchange contract location to hand to the ASO
    pub fn fsp_exchange(
        &mut self, spend: &[WithdrawRequest<EspNote>], service: Service, amounts: &[Denomination],
        aso: Name,
    ) -> Result<Location, Error> {
        let notes = self.esp.take(spend)?;
        let requests = self.fsp.request(amounts, service.0, ());
        let exchange = FspExchangeRequest { notes, requests };
        if let Err(error) = exchange.check(service) {
            self.fsp.cancel(&exchange.requests);
            self.esp.add(exchange.notes.into_iter().map(|spend| spend.note).collect());
            return Err(error);
        }
        let paid: Vec<_> = exchange.notes.iter().map(|spend| spend.note.clone()).collect();
        let points: Vec<_> = exchange.requests.iter().map(|request| request.point).collect();
        let Ok(location) = self.fsp_exchanges.create(exchange.clone(), aso, paid, points) else {
            self.fsp.cancel(&exchange.requests);
            self.esp.add(exchange.notes.into_iter().map(|spend| spend.note).collect());
            return Err(Error::WrongRequest);
        };
        Ok(location)
    }
    //called by the wallet to pay with PSP, builds the spendrequest, creates the spend contract and returns its location to hand to the SPI
    pub fn psp_spend(
        &mut self, spend: &[WithdrawRequest<PspNote>], psp_mint: PublicKey, amount: u64,
        change: &[Denomination], spi: Name,
    ) -> Result<Location, Error> {
        self.psp_spends.spend(&mut self.psp, spend, psp_mint, amount, change, spi)
    }
    //called by the wallet to pay a service with FSP, creates the spend contract and returns its location to hand to the ASO
    pub fn fsp_spend(
        &mut self, spend: &[WithdrawRequest<FspNote>], service: Service, amount: u64,
        change: &[Denomination], aso: Name,
    ) -> Result<Location, Error> {
        self.fsp_spends.spend(&mut self.fsp, spend, service.0, amount, change, aso)
    }
    //called by the wallet to ask the SPI whether listed PSP notes are spent, records whether each was already in the spent list and returns the check-state contract location to hand to the SPI
    pub fn psp_check_state(
        &mut self, keys: Vec<PublicKey>, issuer: PublicKey, spi: Name,
    ) -> Result<Location, Error> {
        Self::check_state(&mut self.psp_checks, &self.psp, keys, issuer, spi)
    }
    //called by the wallet to ask the SPI whether listed ESP notes are spent, records whether each was already in the spent list and returns the check-state contract location to hand to the SPI
    pub fn esp_check_state(
        &mut self, keys: Vec<PublicKey>, issuer: PublicKey, spi: Name,
    ) -> Result<Location, Error> {
        Self::check_state(&mut self.esp_checks, &self.esp, keys, issuer, spi)
    }
    //called by the wallet to ask the ASO whether listed FSP notes are spent, records whether each was already in the spent list and returns the check-state contract location to hand to the ASO
    pub fn fsp_check_state(
        &mut self, keys: Vec<PublicKey>, service: Service, aso: Name,
    ) -> Result<Location, Error> {
        Self::check_state(&mut self.fsp_checks, &self.fsp, keys, service.0, aso)
    }
    //called by the wallet, returns the AIR start requests to send for every pending purchase, exchange, recycle, replace, spend and check-state, tagged by contract kind
    pub fn start(&mut self) -> HashMap<ContractKey, Request> {
        let purchases = self
            .purchases
            .iter_mut()
            .map(|(id, purchase)| (ContractKey::Psp(*id), purchase.instance.start()));
        let psp_checks = self
            .psp_checks
            .iter_mut()
            .map(|(id, (check, _, _))| (ContractKey::PspCheck(*id), check.start()));
        let esp_checks = self
            .esp_checks
            .iter_mut()
            .map(|(id, (check, _, _))| (ContractKey::EspCheck(*id), check.start()));
        let fsp_checks = self
            .fsp_checks
            .iter_mut()
            .map(|(id, (check, _, _))| (ContractKey::FspCheck(*id), check.start()));
        purchases
            .chain(self.psp_replaces.start(ContractKey::PspReplace))
            .chain(self.psp_spends.start(ContractKey::PspSpend))
            .chain(psp_checks)
            .chain(self.esp_exchanges.start(ContractKey::Esp))
            .chain(self.esp_replaces.start(ContractKey::EspReplace))
            .chain(self.esp_recycles.start(ContractKey::EspRecycle))
            .chain(esp_checks)
            .chain(self.fsp_exchanges.start(ContractKey::Fsp))
            .chain(self.fsp_replaces.start(ContractKey::FspReplace))
            .chain(self.fsp_spends.start(ContractKey::FspSpend))
            .chain(fsp_checks)
            .collect()
    }
    //called by the wallet, returns any pending AIR requests to send for every purchase, exchange, recycle, replace, spend and check-state, tagged by contract kind
    pub fn request(&mut self) -> HashMap<ContractKey, Request> {
        let purchases = self.purchases.iter_mut().filter_map(|(id, purchase)| {
            Some((ContractKey::Psp(*id), purchase.instance.request()?))
        });
        let psp_checks = self
            .psp_checks
            .iter_mut()
            .filter_map(|(id, (check, _, _))| Some((ContractKey::PspCheck(*id), check.request()?)));
        let esp_checks = self
            .esp_checks
            .iter_mut()
            .filter_map(|(id, (check, _, _))| Some((ContractKey::EspCheck(*id), check.request()?)));
        let fsp_checks = self
            .fsp_checks
            .iter_mut()
            .filter_map(|(id, (check, _, _))| Some((ContractKey::FspCheck(*id), check.request()?)));
        purchases
            .chain(self.psp_replaces.request(ContractKey::PspReplace))
            .chain(self.psp_spends.request(ContractKey::PspSpend))
            .chain(psp_checks)
            .chain(self.esp_exchanges.request(ContractKey::Esp))
            .chain(self.esp_replaces.request(ContractKey::EspReplace))
            .chain(self.esp_recycles.request(ContractKey::EspRecycle))
            .chain(esp_checks)
            .chain(self.fsp_exchanges.request(ContractKey::Fsp))
            .chain(self.fsp_replaces.request(ContractKey::FspReplace))
            .chain(self.fsp_spends.request(ContractKey::FspSpend))
            .chain(fsp_checks)
            .collect()
    }
    //called by the wallet with AIR's answer for one PSP purchase
    pub async fn psp_response<R: Resolver>(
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
    //called by the wallet with AIR's answer for one ESP exchange, once the SPI's answer is confirmed unblinds the signed notes into the purse and drops the exchange, or on refusal or rejected Init cancels the pending points and restores the paid notes, setting aside notes named as spent
    pub async fn esp_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year, Month) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.esp_exchanges
            .response_exchange(resolver, id, response, &mut self.psp, &mut self.esp, keyset)
            .await
    }
    //called by the wallet with AIR's answer for one FSP exchange, once the ASO's answer is confirmed unblinds the signed notes into the purse and drops the exchange, or on refusal or rejected Init cancels the pending points and restores the paid notes, setting aside notes named as spent
    pub async fn fsp_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.fsp_exchanges
            .response_exchange(resolver, id, response, &mut self.esp, &mut self.fsp, |year, ()| {
                keyset(year)
            })
            .await
    }
    //called by the wallet with AIR's answer for one PSP spend, once the SPI's answer is confirmed unblinds the change into the purse and drops the spend, or on refusal or rejected Init cancels the pending points and restores the paid notes, setting aside notes named as spent
    pub async fn psp_spend_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.psp_spends
            .response(resolver, id, response, &mut self.psp, |year, ()| keyset(year))
            .await
    }
    //called by the wallet with AIR's answer for one FSP spend, once the ASO's answer is confirmed unblinds the change into the purse and drops the spend, or on refusal or rejected Init cancels the pending points and restores the paid notes, setting aside notes named as spent
    pub async fn fsp_spend_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.fsp_spends
            .response(resolver, id, response, &mut self.fsp, |year, ()| keyset(year))
            .await
    }
    //called by the wallet with AIR's answer for one PSP replace, once the SPI's answer is confirmed unblinds the fresh notes into the purse and drops the replace, or on refusal or rejected Init cancels the pending points and restores the paid notes, setting aside notes named as spent
    pub async fn psp_replace_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.psp_replaces
            .response(resolver, id, response, &mut self.psp, |year, ()| keyset(year))
            .await
    }
    //called by the wallet with AIR's answer for one ESP replace, once the SPI's answer is confirmed unblinds the fresh notes into the purse and drops the replace, or on refusal or rejected Init cancels the pending points and restores the paid notes, setting aside notes named as spent
    pub async fn esp_replace_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year, Month) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.esp_replaces.response(resolver, id, response, &mut self.esp, keyset).await
    }
    //called by the wallet with AIR's answer for one ESP recycle, once the SPI's answer is confirmed unblinds the fresh notes into the purse and drops the recycle, or on refusal or rejected Init cancels the pending points and restores the old notes, setting aside notes named as spent
    pub async fn esp_recycle_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year, Month) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.esp_recycles.response(resolver, id, response, &mut self.esp, keyset).await
    }
    //called by the wallet with AIR's answer for one FSP replace, once the ASO's answer is confirmed unblinds the fresh notes into the purse and drops the replace, or on refusal or rejected Init cancels the pending points and restores the paid notes, setting aside notes named as spent
    pub async fn fsp_replace_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.fsp_replaces
            .response(resolver, id, response, &mut self.fsp, |year, ()| keyset(year))
            .await
    }
    //called by the wallet with AIR's answer for one PSP check-state, once the SPI's answer is confirmed applies it to that issuer's non-retired notes, a "not spent" answer only brings back notes already spent when the check was sent, drops the check and returns the mint's answers, or drops the check on refusal or a bad answer, or returns None while the answer is not yet confirmed
    pub async fn psp_check_state_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response, current_year: Year,
    ) -> Result<Option<Vec<(PublicKey, bool)>>, Error> {
        Self::check_state_response(
            &mut self.psp_checks,
            &mut self.psp,
            resolver,
            id,
            response,
            current_year,
        )
        .await
    }
    //called by the wallet with AIR's answer for one ESP check-state, once the SPI's answer is confirmed applies it to that issuer's non-retired notes, a "not spent" answer only brings back notes already spent when the check was sent, drops the check and returns the mint's answers, or drops the check on refusal or a bad answer, or returns None while the answer is not yet confirmed
    pub async fn esp_check_state_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response, current_year: Year,
    ) -> Result<Option<Vec<(PublicKey, bool)>>, Error> {
        Self::check_state_response(
            &mut self.esp_checks,
            &mut self.esp,
            resolver,
            id,
            response,
            current_year,
        )
        .await
    }
    //called by the wallet with AIR's answer for one FSP check-state, once the ASO's answer is confirmed applies it to that issuer's non-retired notes, a "not spent" answer only brings back notes already spent when the check was sent, drops the check and returns the mint's answers, or drops the check on refusal or a bad answer, or returns None while the answer is not yet confirmed
    pub async fn fsp_check_state_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response, current_year: Year,
    ) -> Result<Option<Vec<(PublicKey, bool)>>, Error> {
        Self::check_state_response(
            &mut self.fsp_checks,
            &mut self.fsp,
            resolver,
            id,
            response,
            current_year,
        )
        .await
    }
    //called by Wallet::psp_check_state, esp_check_state and fsp_check_state, records for each key whether its note is already in the spent list, creates the check-state contract and returns its location, moves no notes
    fn check_state<X: Sent<Answer = Vec<bool>> + From<CheckStateRequest<X::Note>>>(
        checks: &mut HashMap<Id, PendingCheck<X>>, purse: &Purse<X::Note>, keys: Vec<PublicKey>,
        issuer: PublicKey, server: Name,
    ) -> Result<Location, Error> {
        let recorded: Vec<_> =
            keys.iter()
                .map(|&key| {
                    let spent = purse.spent().iter().any(|note| {
                        note.base().issuer() == issuer && note.base().public_key() == key
                    });
                    (key, spent)
                })
                .collect();
        let instance =
            Instance::new(Secret::new(), (server, X::from(CheckStateRequest::new(keys))))
                .map_err(|_| Error::WrongRequest)?;
        let location = *instance.location();
        checks.insert(instance.id(), (instance, issuer, recorded));
        Ok(location)
    }
    //called by Wallet::psp_check_state_response, esp_check_state_response and fsp_check_state_response, once the mint's answer is confirmed drops the check, applies the answers to that issuer's non-retired notes except a "not spent" answer only brings back notes already spent when the check was sent, and returns the mint's answers, or drops the check on refusal or a bad answer, or returns None while the answer is not yet confirmed
    async fn check_state_response<R: Resolver, X: Sent<Answer = Vec<bool>>>(
        checks: &mut HashMap<Id, PendingCheck<X>>, purse: &mut Purse<X::Note>, resolver: &mut R,
        id: Id, response: Response, current_year: Year,
    ) -> Result<Option<Vec<(PublicKey, bool)>>, Error> {
        let (instance, _, _) = checks.get_mut(&id).ok_or(Error::UnknownClaim)?;
        let output = instance.response(resolver, response).await;
        if output == Output::Garbage && instance.confirmed().is_none() {
            checks.remove(&id);
            return Err(Error::WrongRequest);
        }
        match instance.confirmed().map(ExchangeContract::state).cloned() {
            Some(ExchangeState::Answered(bools)) => {
                let (_, issuer, recorded) = checks.remove(&id).unwrap();
                if bools.len() != recorded.len() {
                    return Err(Error::WrongRequest);
                }
                let mut answers = Vec::with_capacity(recorded.len());
                let mut to_apply = Vec::new();
                for ((key, was_spent), spent) in recorded.into_iter().zip(bools) {
                    answers.push((key, spent));
                    if spent || was_spent {
                        to_apply.push((key, spent));
                    }
                }
                purse.check_state(issuer, current_year, &to_apply);
                Ok(Some(answers))
            }
            Some(ExchangeState::Refused(reason)) => {
                checks.remove(&id);
                Err(Error::from(reason))
            }
            _ => Ok(None),
        }
    }
}

//wallet's record of one purchase, issuer key, pending notes and claim contract instance, this is dropped after it's claimed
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
    //called after the claim contract reaches Unclaimed with the denominations, the wallet makes and posts its psp note requests
    fn answer(&mut self, denominations: Vec<Denomination>) -> Result<(), Error> {
        self.pending = denominations
            .into_iter()
            .map(|amount| PendingNote::new(amount, self.issuer, ()))
            .collect();
        let requests = self.pending.iter().map(PendingNote::request).collect();
        self.instance.send(ClaimState::Requests(requests)).map_err(|()| Error::InvalidClaim)?;
        Ok(())
    }
    //called after the claim contract reaches Responses with the mint's responses, turns the blind signatures into spendable notes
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
    fn start(
        &mut self, tag: fn(Id) -> ContractKey,
    ) -> impl Iterator<Item = (ContractKey, Request)> {
        self.instances().map(move |(id, contract)| (tag(id), contract.start()))
    }
    fn request(
        &mut self, tag: fn(Id) -> ContractKey,
    ) -> impl Iterator<Item = (ContractKey, Request)> {
        self.instances().filter_map(move |(id, contract)| Some((tag(id), contract.request()?)))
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

impl<N: Note, X: Sent<Note = N, Answer = Vec<NoteResponse<N>>>, P: Note> WalletContracts<X, P> {
    async fn response_exchange<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response, source: &mut Purse<P>,
        target: &mut Purse<N>,
        keyset: impl Fn(Year, N::ResponseTerms) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        if let Some((error, paid)) =
            self.handle_response(resolver, id, response, target, keyset).await?
        {
            return Err(source.restore(error, paid));
        }
        Ok(())
    }
    async fn handle_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response, target: &mut Purse<N>,
        keyset: impl Fn(Year, N::ResponseTerms) -> Result<MintKeyset, Error>,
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
                target.complete_all(&in_flight.points, responses, keyset)?;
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
}

impl<X: Sent> WalletContracts<X, X::Note> {
    fn drop_retired(&mut self, current_year: Year, purse: &mut Purse<X::Note>) -> Vec<X::Note> {
        let (retired, kept) = self.sweep_retired(current_year, purse);
        purse.add(kept);
        retired
    }
}

impl<N: Note, X: Sent<Note = N, Answer = Vec<NoteResponse<N>>>> WalletContracts<X, N> {
    async fn response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response, purse: &mut Purse<N>,
        keyset: impl Fn(Year, N::ResponseTerms) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        if let Some((error, paid)) =
            self.handle_response(resolver, id, response, purse, keyset).await?
        {
            return Err(purse.restore(error, paid));
        }
        Ok(())
    }
}

impl<X: Sent + From<ReplaceBatch<X::Note>>> WalletContracts<X, X::Note> {
    //called by Wallet::psp_roll_over, esp_roll_over and fsp_roll_over, moves previous-year notes out of the purse into a replace contract and returns its location or None if there are none, puts the notes back if the contract cannot be created
    fn roll_over(
        &mut self, purse: &mut Purse<X::Note>, current_year: Year, issuer: PublicKey,
        terms: <X::Note as Note>::RequestTerms, server: Name,
    ) -> Result<Option<Location>, Error> {
        let replaces = purse.roll_over(current_year, issuer, terms);
        if replaces.is_empty() {
            return Ok(None);
        }
        let paid: Vec<_> = replaces.iter().map(ReplaceRequest::note).collect();
        let points: Vec<_> = replaces.iter().map(|replace| replace.request.point).collect();
        let Ok(location) =
            self.create(X::from(ReplaceBatch { replaces: replaces.clone() }), server, paid, points)
        else {
            purse.cancel_replace(replaces);
            return Err(Error::WrongRequest);
        };
        Ok(Some(location))
    }
}

impl<N: Note<RequestTerms = ()>, X: Sent<Note = N> + From<SpendRequest<N>>> WalletContracts<X, N> {
    //called by Wallet::psp_spend and Wallet::fsp_spend, moves the notes to pay with out of the purse into a spend contract with any change requested and returns its location, puts the notes back if the contract cannot be created
    fn spend(
        &mut self, purse: &mut Purse<N>, spend: &[WithdrawRequest<N>], issuer: PublicKey,
        amount: u64, change: &[Denomination], server: Name,
    ) -> Result<Location, Error> {
        let request = purse.spend(spend, change, issuer, (), amount)?;
        let paid: Vec<_> = request.notes.iter().map(|spend| spend.note.clone()).collect();
        let points: Vec<_> = request.change.iter().map(|change| change.point).collect();
        let Ok(location) = self.create(X::from(request.clone()), server, paid, points) else {
            purse.cancel(&request.change);
            purse.add(request.notes.into_iter().map(|spend| spend.note).collect());
            return Err(Error::WrongRequest);
        };
        Ok(location)
    }
}
