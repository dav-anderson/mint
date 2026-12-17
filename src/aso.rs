use air::{Contract, Id, Instance, Location, Name, Request, Resolver, Response, Secret};

use std::collections::HashMap;

use crate::bdhke::MintKeyset;
use crate::claim_contract::{ExchangeContract, ExchangeState, Instances};
use crate::fsp::{Fsp, FspExchangeRequest};
use crate::mint::{SpendRequest, Year};
use crate::note::{Error, EspNote, FspNote, Month, ReplaceBatch};
use crate::wallet::{ContractKey, Wallet};

//Fsp mint service & its ecash wallet
#[derive(Debug)]
pub struct Aso {
    pub fsp: Fsp,
    pub wallet: Wallet,
    secret: Secret,
    exchanges: HashMap<Id, Instance<ExchangeContract<FspExchangeRequest>>>,
    esp_replaces: HashMap<Id, Instance<ExchangeContract<ReplaceBatch<EspNote>>>>,
    fsp_replaces: HashMap<Id, Instance<ExchangeContract<ReplaceBatch<FspNote>>>>,
    spends: HashMap<Id, Instance<ExchangeContract<SpendRequest<FspNote>>>>,
}

impl Aso {
    pub fn new(fsp: Fsp, wallet: Wallet, secret: Secret) -> Self {
        Self {
            fsp,
            wallet,
            secret,
            exchanges: HashMap::new(),
            esp_replaces: HashMap::new(),
            fsp_replaces: HashMap::new(),
            spends: HashMap::new(),
        }
    }
    //called by the ASO when it is handed an FSP exchange, FSP replace or FSP spend contract location, refuses any other contract and joins it
    pub fn receive_exchange(&mut self, location: Location) -> Result<(), Error> {
        if location.contract == ExchangeContract::<FspExchangeRequest>::id() {
            let exchange = Instance::receive(self.secret.clone(), location)
                .map_err(|_| Error::WrongRequest)?;
            self.exchanges.insert(exchange.id(), exchange);
        } else if location.contract == ExchangeContract::<ReplaceBatch<FspNote>>::id() {
            let replace = Instance::receive(self.secret.clone(), location)
                .map_err(|_| Error::WrongRequest)?;
            self.fsp_replaces.insert(replace.id(), replace);
        } else if location.contract == ExchangeContract::<SpendRequest<FspNote>>::id() {
            let spend = Instance::receive(self.secret.clone(), location)
                .map_err(|_| Error::WrongRequest)?;
            self.spends.insert(spend.id(), spend);
        } else {
            return Err(Error::WrongRequest);
        }
        Ok(())
    }
    pub fn start(&mut self) -> HashMap<ContractKey, Request> {
        let exchanges =
            self.exchanges.start().into_iter().map(|(id, start)| (ContractKey::Fsp(id), start));
        let esp_replaces = self
            .esp_replaces
            .start()
            .into_iter()
            .map(|(id, start)| (ContractKey::EspReplace(id), start));
        let fsp_replaces = self
            .fsp_replaces
            .start()
            .into_iter()
            .map(|(id, start)| (ContractKey::FspReplace(id), start));
        let spends =
            self.spends.start().into_iter().map(|(id, start)| (ContractKey::FspSpend(id), start));
        exchanges.chain(esp_replaces).chain(fsp_replaces).chain(spends).collect()
    }
    pub fn request(&mut self) -> HashMap<ContractKey, Request> {
        let exchanges = self
            .exchanges
            .request()
            .into_iter()
            .map(|(id, request)| (ContractKey::Fsp(id), request));
        let esp_replaces = self
            .esp_replaces
            .request()
            .into_iter()
            .map(|(id, request)| (ContractKey::EspReplace(id), request));
        let fsp_replaces = self
            .fsp_replaces
            .request()
            .into_iter()
            .map(|(id, request)| (ContractKey::FspReplace(id), request));
        let spends = self
            .spends
            .request()
            .into_iter()
            .map(|(id, request)| (ContractKey::FspSpend(id), request));
        exchanges.chain(esp_replaces).chain(fsp_replaces).chain(spends).collect()
    }
    //called by the ASO with AIR's answer for one contract, starts the ESP replace with the SPI for a requested FSP exchange, or once the SPI answers signs the FSP and posts it to the user, or swaps a requested FSP replace batch and posts the answer in the same step, or checks a requested FSP spend and posts the signed change in the same step
    pub async fn response<R: Resolver>(
        &mut self, resolver: &mut R, key: ContractKey, response: Response, spi: Name,
        esp_keyset: impl Fn(Year, Month) -> Result<MintKeyset, Error>,
    ) -> Result<Option<Location>, Error> {
        match key {
            ContractKey::Fsp(id) => {
                let exchange = self.exchanges.get_mut(&id).ok_or(Error::UnknownClaim)?;
                exchange.response(resolver, response).await;
                let Some(ExchangeState::Requested(request)) =
                    exchange.pending().map(ExchangeContract::state)
                else {
                    return Ok(None);
                };
                if self.fsp.is_pending(id) {
                    return Ok(None);
                }
                let esp = self.wallet.esp_purse();
                let replaces = self.fsp.exchange(id, esp, request.clone())?;
                let replace = Instance::new(self.secret.clone(), (spi, ReplaceBatch { replaces }))
                    .map_err(|_| Error::WrongRequest)?;
                let location = *replace.location();
                self.esp_replaces.insert(id, replace);
                Ok(Some(location))
            }
            ContractKey::EspReplace(id) => {
                let replace = self.esp_replaces.get_mut(&id).ok_or(Error::UnknownClaim)?;
                replace.response(resolver, response).await;
                if let Some(ExchangeState::Answered(responses)) =
                    replace.confirmed().map(ExchangeContract::state).cloned()
                {
                    let exchange = self.exchanges.get_mut(&id).ok_or(Error::UnknownClaim)?;
                    let esp = self.wallet.esp_purse();
                    let signed = self.fsp.complete(id, esp, responses, esp_keyset)?;
                    exchange
                        .send(ExchangeState::Answered(signed))
                        .map_err(|()| Error::WrongRequest)?;
                    self.esp_replaces.remove(&id);
                }
                Ok(None)
            }
            ContractKey::FspReplace(id) => {
                let replace = self.fsp_replaces.get_mut(&id).ok_or(Error::UnknownClaim)?;
                replace.response(resolver, response).await;
                if let Some(ExchangeState::Requested(request)) =
                    replace.pending().map(ExchangeContract::state)
                {
                    let responses = self.fsp.replace(&request.replaces)?;
                    replace
                        .send(ExchangeState::Answered(responses))
                        .map_err(|()| Error::WrongRequest)?;
                }
                Ok(None)
            }
            ContractKey::FspSpend(id) => {
                let spend = self.spends.get_mut(&id).ok_or(Error::UnknownClaim)?;
                spend.response(resolver, response).await;
                if let Some(ExchangeState::Requested(request)) =
                    spend.pending().map(ExchangeContract::state)
                {
                    let responses = self.fsp.process_spend(request)?;
                    spend
                        .send(ExchangeState::Answered(responses))
                        .map_err(|()| Error::WrongRequest)?;
                }
                Ok(None)
            }
            ContractKey::Psp(_)
            | ContractKey::Esp(_)
            | ContractKey::PspReplace(_)
            | ContractKey::PspSpend(_) => Err(Error::WrongRequest),
        }
    }
}
