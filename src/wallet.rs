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
    ClaimContract, ClaimState, ExchangeContract, ExchangeState, Instances, Sent,
};
use crate::esp::EspExchangeRequest;
use crate::fsp::FspExchangeRequest;
use crate::mint::{SpendRequest, Year};
use crate::note::{
    Error, EspNote, FspNote, Month, Note, NoteResponse, PendingNote, PspNote, Purse, ReplaceBatch,
    WithdrawRequest,
};
use crate::psp::PspPurchaseRequest;

const SPI_ADDRESS: &str = "bc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9e75rs";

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

//wallet side map of the AIR exchange contracts of one request type, creates them, lists their AIR requests and, once an answer is confirmed, unblinds the signed notes into the purse and drops the contract
#[derive(Debug)]
struct WalletContracts<X: Sent> {
    contracts: HashMap<Id, Instance<ExchangeContract<X>>>,
}

impl<X: Sent> Default for WalletContracts<X> {
    fn default() -> Self {
        Self { contracts: HashMap::new() }
    }
}

impl<X: Sent> WalletContracts<X> {
    fn create(&mut self, request: X, server: Name) -> Result<Location, Error> {
        let instance =
            Instance::new(Secret::new(), (server, request)).map_err(|_| Error::WrongRequest)?;
        let location = *instance.location();
        self.contracts.insert(instance.id(), instance);
        Ok(location)
    }
    fn start(&mut self) -> HashMap<Id, Request> {
        self.contracts.start()
    }
    fn request(&mut self) -> HashMap<Id, Request> {
        self.contracts.request()
    }
    async fn response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response, purse: &mut Purse<X::Note>,
        keyset: impl Fn(Year, <X::Note as Note>::ResponseTerms) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        let contract = self.contracts.get_mut(&id).ok_or(Error::UnknownClaim)?;
        contract.response(resolver, response).await;
        if let Some(ExchangeState::Answered(responses)) =
            contract.confirmed().map(ExchangeContract::state).cloned()
        {
            purse.complete_all(responses, keyset)?;
            self.contracts.remove(&id);
        }
        Ok(())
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
    //called by the ASO to reach the wallet's ESP purse, which the FSP mint uses to hold and finish the ESP swapped in from users
    pub fn esp_purse(&mut self) -> &mut Purse<EspNote> {
        &mut self.esp_wallet.esp
    }
    //called by the wallet app on year rollover, drops retired notes from all three purses and returns them
    pub fn drop_retired(
        &mut self, current_year: Year,
    ) -> (Vec<PspNote>, Vec<EspNote>, Vec<FspNote>) {
        (
            self.psp_wallet.psp.drop_retired(current_year),
            self.esp_wallet.esp.drop_retired(current_year),
            self.fsp_wallet.fsp.drop_retired(current_year),
        )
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
        self.esp_wallet.response(resolver, id, response, keyset).await
    }
    //called by the wallet with AIR's answer for one FSP exchange
    pub async fn fsp_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.fsp_wallet.response(resolver, id, response, keyset).await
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
    replaces: WalletContracts<ReplaceBatch<PspNote>>,
    spends: WalletContracts<SpendRequest<PspNote>>,
}

impl PspWallet {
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
        let Ok(location) = self.spends.create(request.clone(), spi) else {
            self.psp.cancel(&request.change);
            self.psp.add(request.notes.into_iter().map(|spend| spend.note).collect());
            return Err(Error::WrongRequest);
        };
        Ok(location)
    }
    //called by the wallet with AIR's answer for one PSP spend, once the SPI's answer is confirmed unblinds the change into the purse and drops the spend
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
        let Ok(location) = self.replaces.create(ReplaceBatch { replaces: replaces.clone() }, spi)
        else {
            self.psp.cancel_replace(replaces);
            return Err(Error::WrongRequest);
        };
        Ok(Some(location))
    }
    //called by the wallet with AIR's answer for one PSP replace, once the SPI's answer is confirmed unblinds the fresh notes into the purse and drops the replace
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
    exchanges: WalletContracts<EspExchangeRequest>,
    replaces: WalletContracts<ReplaceBatch<EspNote>>,
}

impl EspWallet {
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
        let Ok(location) = self.exchanges.create(exchange.clone(), spi) else {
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
    //called by the wallet with AIR's answer for one exchange, once the SPI's answer is confirmed unblinds the signed notes into the purse and drops the exchange
    pub async fn response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year, Month) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.exchanges.response(resolver, id, response, &mut self.esp, keyset).await
    }
    //called by the wallet to roll over previous-year ESP notes for a service, creates the replace contract and returns its location to hand to the SPI or None if there are none
    pub fn roll_over(
        &mut self, current_year: Year, issuer: PublicKey, service: PublicKey, spi: Name,
    ) -> Result<Option<Location>, Error> {
        let replaces = self.esp.roll_over(current_year, issuer, service);
        if replaces.is_empty() {
            return Ok(None);
        }
        let Ok(location) = self.replaces.create(ReplaceBatch { replaces: replaces.clone() }, spi)
        else {
            self.esp.cancel_replace(replaces);
            return Err(Error::WrongRequest);
        };
        Ok(Some(location))
    }
    //called by the wallet with AIR's answer for one ESP replace, once the SPI's answer is confirmed unblinds the fresh notes into the purse and drops the replace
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
    exchanges: WalletContracts<FspExchangeRequest>,
    replaces: WalletContracts<ReplaceBatch<FspNote>>,
    spends: WalletContracts<SpendRequest<FspNote>>,
}

impl FspWallet {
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
        let Ok(location) = self.exchanges.create(exchange.clone(), aso) else {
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
    //called by the wallet with AIR's answer for one FSP exchange, once the ASO's answer is confirmed unblinds the signed notes into the purse and drops the exchange
    pub async fn response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.exchanges
            .response(resolver, id, response, &mut self.fsp, |year, ()| keyset(year))
            .await
    }
    //called by the wallet to pay a service with FSP, creates the spend contract and returns its location to hand to the ASO
    pub fn spend(
        &mut self, spend: &[WithdrawRequest<FspNote>], service: PublicKey, amount: u64,
        change: &[Denomination], aso: Name,
    ) -> Result<Location, Error> {
        let request = self.fsp.spend(spend, change, (), service, amount)?;
        let Ok(location) = self.spends.create(request.clone(), aso) else {
            self.fsp.cancel(&request.change);
            self.fsp.add(request.notes.into_iter().map(|spend| spend.note).collect());
            return Err(Error::WrongRequest);
        };
        Ok(location)
    }
    //called by the wallet with AIR's answer for one FSP spend, once the ASO's answer is confirmed unblinds the change into the purse and drops the spend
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
        let Ok(location) = self.replaces.create(ReplaceBatch { replaces: replaces.clone() }, aso)
        else {
            self.fsp.cancel_replace(replaces);
            return Err(Error::WrongRequest);
        };
        Ok(Some(location))
    }
    //called by the wallet with AIR's answer for one FSP replace, once the ASO's answer is confirmed unblinds the fresh notes into the purse and drops the replace
    pub async fn replace_response<R: Resolver>(
        &mut self, resolver: &mut R, id: Id, response: Response,
        keyset: impl Fn(Year) -> Result<MintKeyset, Error>,
    ) -> Result<(), Error> {
        self.replaces.response(resolver, id, response, &mut self.fsp, |year, ()| keyset(year)).await
    }
}
