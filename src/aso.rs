use air::{Contract, Id, Instance, Location, Name, Request, Resolver, Response, Secret};

use std::collections::HashMap;

use crate::bdhke::{MintKeyset, SecretKeyset};
use crate::claim_contract::{ExchangeContract, ExchangeState, Instances};
use crate::esp::EspReplaceRequest;
use crate::fsp::{Fsp, FspExchangeRequest};
use crate::mint::SpendRequest;
use crate::note::{Error, FspNote, Month};
use crate::wallet::{ContractKey, Wallet};

//Fsp mint service & its ecash wallet
#[derive(Debug)]
pub struct Aso {
    pub fsp: Fsp,
    pub wallet: Wallet,
    secret: Secret,
    exchanges: HashMap<Id, Instance<ExchangeContract<FspExchangeRequest>>>,
    replaces: HashMap<Id, Instance<ExchangeContract<EspReplaceRequest>>>,
    spends: HashMap<Id, Instance<ExchangeContract<SpendRequest<FspNote>>>>,
}

impl Aso {
    pub fn new(fsp: Fsp, wallet: Wallet, secret: Secret) -> Self {
        Self {
            fsp,
            wallet,
            secret,
            exchanges: HashMap::new(),
            replaces: HashMap::new(),
            spends: HashMap::new(),
        }
    }
    //called by the ASO when it is handed an FSP exchange or FSP spend contract location, refuses any other contract and joins it
    pub fn receive_exchange(&mut self, location: Location) -> Result<(), Error> {
        if location.contract == ExchangeContract::<FspExchangeRequest>::id() {
            let exchange = Instance::receive(self.secret.clone(), location)
                .map_err(|_| Error::WrongRequest)?;
            self.exchanges.insert(exchange.id(), exchange);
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
        let replaces =
            self.replaces.start().into_iter().map(|(id, start)| (ContractKey::Replace(id), start));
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
            .map(|(id, request)| (ContractKey::Replace(id), request));
        let spends = self
            .spends
            .request()
            .into_iter()
            .map(|(id, request)| (ContractKey::FspSpend(id), request));
        exchanges.chain(replaces).chain(spends).collect()
    }
    //called by the ASO with AIR's answer for one contract, starts the ESP replace with the SPI for a requested FSP exchange, or once the SPI answers signs the FSP and posts it to the user, or checks a requested FSP spend and posts the signed change in the same step
    pub async fn response<R: Resolver>(
        &mut self, resolver: &mut R, key: ContractKey, response: Response, spi: Name,
        esp_keyset: impl Fn(Month) -> MintKeyset, fsp_keys: &SecretKeyset,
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
                let replace =
                    Instance::new(self.secret.clone(), (spi, EspReplaceRequest { replaces }))
                        .map_err(|_| Error::WrongRequest)?;
                let location = *replace.location();
                self.replaces.insert(id, replace);
                Ok(Some(location))
            }
            ContractKey::Replace(id) => {
                let replace = self.replaces.get_mut(&id).ok_or(Error::UnknownClaim)?;
                replace.response(resolver, response).await;
                if let Some(ExchangeState::Answered(responses)) =
                    replace.confirmed().map(ExchangeContract::state).cloned()
                {
                    let exchange = self.exchanges.get_mut(&id).ok_or(Error::UnknownClaim)?;
                    let esp = self.wallet.esp_purse();
                    let signed = self.fsp.complete(id, esp, responses, esp_keyset, fsp_keys)?;
                    exchange
                        .send(ExchangeState::Answered(signed))
                        .map_err(|()| Error::WrongRequest)?;
                    self.replaces.remove(&id);
                }
                Ok(None)
            }
            ContractKey::FspSpend(id) => {
                let spend = self.spends.get_mut(&id).ok_or(Error::UnknownClaim)?;
                spend.response(resolver, response).await;
                if let Some(ExchangeState::Requested(request)) =
                    spend.pending().map(ExchangeContract::state)
                {
                    let responses = self.fsp.process_spend(request, fsp_keys)?;
                    spend
                        .send(ExchangeState::Answered(responses))
                        .map_err(|()| Error::WrongRequest)?;
                }
                Ok(None)
            }
            ContractKey::Psp(_) | ContractKey::Esp(_) | ContractKey::PspSpend(_) => {
                Err(Error::WrongRequest)
            }
        }
    }
}
