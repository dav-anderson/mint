use air::{Contract, Id, Instance, Location, Request, Resolver, Response, Secret};

use std::collections::HashMap;

use crate::bdhke::SecretKeyset;
use crate::claim_contract::{
    ClaimContract, ClaimState, ExchangeContract, ExchangeState, Instances,
};
use crate::esp::{Esp, EspExchangeRequest, EspReplaceRequest};
use crate::mint::SpendRequest;
use crate::note::{Error, PspNote};
use crate::psp::{Psp, PspPurchaseRequest};
use crate::wallet::{ContractKey, Wallet};

//Service points issuer, runs PSP & ESP mint
#[derive(Debug)]
pub struct Spi {
    pub psp: Psp,
    pub esp: Esp,
    pub wallet: Wallet,
    secret: Secret,
    claims: HashMap<Id, Instance<ClaimContract>>,
    exchanges: HashMap<Id, Instance<ExchangeContract<EspExchangeRequest>>>,
    replaces: HashMap<Id, Instance<ExchangeContract<EspReplaceRequest>>>,
    spends: HashMap<Id, Instance<ExchangeContract<SpendRequest<PspNote>>>>,
}

impl Spi {
    pub fn new(psp: Psp, esp: Esp, wallet: Wallet, secret: Secret) -> Self {
        Self {
            psp,
            esp,
            wallet,
            secret,
            claims: HashMap::new(),
            exchanges: HashMap::new(),
            replaces: HashMap::new(),
            spends: HashMap::new(),
        }
    }
    pub fn receive(
        &mut self, payload: &PspPurchaseRequest, txid: [u8; 32], sats: u64, now: u64,
    ) -> Result<(), Error> {
        let (txid, claim_name, _denominations) = self.psp.receive(payload, txid, sats, now)?;
        let location = ClaimContract::location(txid, claim_name);
        let claim =
            Instance::receive(self.secret.clone(), location).map_err(|_| Error::InvalidClaim)?;
        //placeholder until AIR can create a contract at a given location, then the SPI posts the denominations owed so the wallet can make its claim requests
        // claim.send(ClaimState::Unclaimed(denominations));
        self.claims.insert(Id::from(txid), claim);
        Ok(())
    }
    //called by the SPI when it is handed an ESP exchange, ESP replace or PSP spend contract location, refuses any other contract and joins it
    pub fn receive_exchange(&mut self, location: Location) -> Result<(), Error> {
        if location.contract == ExchangeContract::<EspExchangeRequest>::id() {
            let exchange = Instance::receive(self.secret.clone(), location)
                .map_err(|_| Error::WrongRequest)?;
            self.exchanges.insert(exchange.id(), exchange);
        } else if location.contract == ExchangeContract::<EspReplaceRequest>::id() {
            let replace = Instance::receive(self.secret.clone(), location)
                .map_err(|_| Error::WrongRequest)?;
            self.replaces.insert(replace.id(), replace);
        } else if location.contract == ExchangeContract::<SpendRequest<PspNote>>::id() {
            let spend = Instance::receive(self.secret.clone(), location)
                .map_err(|_| Error::WrongRequest)?;
            self.spends.insert(spend.id(), spend);
        } else {
            return Err(Error::WrongRequest);
        }
        Ok(())
    }
    pub fn start(&mut self) -> HashMap<ContractKey, Request> {
        let claims =
            self.claims.start().into_iter().map(|(id, start)| (ContractKey::Psp(id), start));
        let exchanges =
            self.exchanges.start().into_iter().map(|(id, start)| (ContractKey::Esp(id), start));
        let replaces =
            self.replaces.start().into_iter().map(|(id, start)| (ContractKey::Replace(id), start));
        let spends =
            self.spends.start().into_iter().map(|(id, start)| (ContractKey::PspSpend(id), start));
        claims.chain(exchanges).chain(replaces).chain(spends).collect()
    }
    pub fn request(&mut self) -> HashMap<ContractKey, Request> {
        let claims =
            self.claims.request().into_iter().map(|(id, request)| (ContractKey::Psp(id), request));
        let exchanges = self
            .exchanges
            .request()
            .into_iter()
            .map(|(id, request)| (ContractKey::Esp(id), request));
        let replaces = self
            .replaces
            .request()
            .into_iter()
            .map(|(id, request)| (ContractKey::Replace(id), request));
        let spends = self
            .spends
            .request()
            .into_iter()
            .map(|(id, request)| (ContractKey::PspSpend(id), request));
        claims.chain(exchanges).chain(replaces).chain(spends).collect()
    }
    //called by the SPI with AIR's answer for one contract, signs a requested PSP claim, or signs a requested ESP exchange, burns the PSP and posts the answer in the same step, or swaps a requested ESP replace batch and posts the answer in the same step, or checks a requested PSP spend and posts the signed change in the same step
    pub async fn response<R: Resolver>(
        &mut self, resolver: &mut R, key: ContractKey, response: Response, psp_keys: &SecretKeyset,
        now: u64,
    ) -> Result<(), Error> {
        match key {
            ContractKey::Psp(id) => {
                let claim = self.claims.get_mut(&id).ok_or(Error::UnknownClaim)?;
                claim.response(resolver, response).await;
                if let Some((txid, ClaimState::Requests(requests))) =
                    claim.pending().map(|contract| (contract.txid(), contract.state()))
                {
                    let responses = self.psp.sign_claim(txid, requests, psp_keys, now)?;
                    claim
                        .send(ClaimState::Responses(responses))
                        .map_err(|()| Error::InvalidClaim)?;
                }
                Ok(())
            }
            ContractKey::Esp(id) => {
                let exchange = self.exchanges.get_mut(&id).ok_or(Error::UnknownClaim)?;
                exchange.response(resolver, response).await;
                if let Some(ExchangeState::Requested(request)) =
                    exchange.pending().map(ExchangeContract::state)
                {
                    let responses = self.esp.exchange(request, now)?;
                    self.psp.burn(&request.burns, &request.digest(), psp_keys)?;
                    exchange
                        .send(ExchangeState::Answered(responses))
                        .map_err(|()| Error::WrongRequest)?;
                }
                Ok(())
            }
            ContractKey::Replace(id) => {
                let replace = self.replaces.get_mut(&id).ok_or(Error::UnknownClaim)?;
                replace.response(resolver, response).await;
                if let Some(ExchangeState::Requested(request)) =
                    replace.pending().map(ExchangeContract::state)
                {
                    let responses = self.esp.replace(&request.replaces)?;
                    replace
                        .send(ExchangeState::Answered(responses))
                        .map_err(|()| Error::WrongRequest)?;
                }
                Ok(())
            }
            ContractKey::PspSpend(id) => {
                let spend = self.spends.get_mut(&id).ok_or(Error::UnknownClaim)?;
                spend.response(resolver, response).await;
                if let Some(ExchangeState::Requested(request)) =
                    spend.pending().map(ExchangeContract::state)
                {
                    let responses = self.psp.process_spend(request, psp_keys)?;
                    spend
                        .send(ExchangeState::Answered(responses))
                        .map_err(|()| Error::WrongRequest)?;
                }
                Ok(())
            }
            ContractKey::Fsp(_) | ContractKey::FspSpend(_) => Err(Error::WrongRequest),
        }
    }
}
