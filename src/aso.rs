use air::{Contract, Id, Instance, Location, Name, Output, Request, Resolver, Response, Secret};
use secp256k1::PublicKey;

use std::collections::HashMap;

use crate::bdhke::MintKeyset;
use crate::claim_contract::{ExchangeContract, ExchangeState, Instances, Refusal};
use crate::fsp::{Fsp, FspExchangeRequest};
use crate::mint::{SpendRequest, Year};
use crate::note::{Error, EspNote, FspNote, Month, ReplaceBatch};
use crate::wallet::{ContractKey, Wallet};

//ASO's outgoing ESP replace contract with the SPI, paired with the pending ESP blind points to cancel on refusal
type PendingEspReplace = (Instance<ExchangeContract<ReplaceBatch<EspNote>>>, Vec<PublicKey>);

//Fsp mint service & its ecash wallet
#[derive(Debug)]
pub struct Aso {
    pub fsp: Fsp,
    pub wallet: Wallet,
    secret: Secret,
    exchanges: HashMap<Id, Instance<ExchangeContract<FspExchangeRequest>>>,
    esp_replaces: HashMap<Id, PendingEspReplace>,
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
            .iter_mut()
            .map(|(id, (replace, _))| (ContractKey::EspReplace(*id), replace.start()));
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
        let esp_replaces = self.esp_replaces.iter_mut().filter_map(|(id, (replace, _))| {
            Some((ContractKey::EspReplace(*id), replace.request()?))
        });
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
    //called by the ASO with AIR's answer for one contract, resends a rejected post, starts the ESP replace with the SPI for a requested FSP exchange or posts Refused for a bad request, rolling back the pending exchange if starting the SPI replace fails, or once the SPI answers signs the FSP and posts it to the user, or when the SPI refuses or AIR rejects Init cancels the pending ESP and forwards the refusal to the user, or swaps a requested FSP replace batch and posts the answer or Refused in the same step, or checks a requested FSP spend and posts the signed change or Refused in the same step
    pub async fn response<R: Resolver>(
        &mut self, resolver: &mut R, key: ContractKey, response: Response, spi: Name,
        esp_keyset: impl Fn(Year, Month) -> Result<MintKeyset, Error>,
    ) -> Result<Option<Location>, Error> {
        match key {
            ContractKey::Fsp(id) => {
                let exchange = self.exchanges.get_mut(&id).ok_or(Error::UnknownClaim)?;
                let output = exchange.response(resolver, response).await;
                ExchangeContract::resend_rejected(exchange, &output);
                let Some(ExchangeState::Requested(request)) =
                    exchange.pending().map(ExchangeContract::state)
                else {
                    return Ok(None);
                };
                if self.fsp.is_pending(id) {
                    return Ok(None);
                }
                let esp = self.wallet.esp_purse();
                let replaces = match self.fsp.exchange(id, esp, request.clone()) {
                    Ok(replaces) => replaces,
                    Err(error) => {
                        let reason = Refusal::try_from(error)?;
                        exchange
                            .send(ExchangeState::Refused(reason))
                            .map_err(|()| Error::WrongRequest)?;
                        return Ok(None);
                    }
                };
                let points: Vec<_> = replaces.iter().map(|replace| replace.request.point).collect();
                let Ok(replace) =
                    Instance::new(self.secret.clone(), (spi, ReplaceBatch { replaces }))
                else {
                    self.fsp.cancel(id, esp, &points);
                    return Err(Error::WrongRequest);
                };
                let location = *replace.location();
                self.esp_replaces.insert(id, (replace, points));
                Ok(Some(location))
            }
            ContractKey::EspReplace(id) => {
                let (replace, _) = self.esp_replaces.get_mut(&id).ok_or(Error::UnknownClaim)?;
                let output = replace.response(resolver, response).await;
                let state = if output == Output::Garbage && replace.confirmed().is_none() {
                    Some(ExchangeState::Refused(Refusal::WrongRequest))
                } else {
                    replace.confirmed().map(ExchangeContract::state).cloned()
                };
                match state {
                    Some(ExchangeState::Answered(responses)) => {
                        let exchange = self.exchanges.get_mut(&id).ok_or(Error::UnknownClaim)?;
                        let esp = self.wallet.esp_purse();
                        let signed = self.fsp.complete(id, esp, responses, esp_keyset)?;
                        exchange
                            .send(ExchangeState::Answered(signed))
                            .map_err(|()| Error::WrongRequest)?;
                        self.esp_replaces.remove(&id);
                    }
                    Some(ExchangeState::Refused(reason)) => {
                        let exchange = self.exchanges.get_mut(&id).ok_or(Error::UnknownClaim)?;
                        let (_, points) = self.esp_replaces.remove(&id).unwrap();
                        let esp = self.wallet.esp_purse();
                        self.fsp.cancel(id, esp, &points);
                        exchange
                            .send(ExchangeState::Refused(reason))
                            .map_err(|()| Error::WrongRequest)?;
                    }
                    _ => {}
                }
                Ok(None)
            }
            ContractKey::FspReplace(id) => {
                let replace = self.fsp_replaces.get_mut(&id).ok_or(Error::UnknownClaim)?;
                let output = replace.response(resolver, response).await;
                ExchangeContract::resend_rejected(replace, &output);
                if let Some(ExchangeState::Requested(request)) =
                    replace.pending().map(ExchangeContract::state)
                {
                    let state = match self.fsp.replace(&request.replaces) {
                        Ok(signed) => ExchangeState::Answered(signed),
                        Err(error) => ExchangeState::Refused(Refusal::try_from(error)?),
                    };
                    replace.send(state).map_err(|()| Error::WrongRequest)?;
                }
                Ok(None)
            }
            ContractKey::FspSpend(id) => {
                let spend = self.spends.get_mut(&id).ok_or(Error::UnknownClaim)?;
                let output = spend.response(resolver, response).await;
                ExchangeContract::resend_rejected(spend, &output);
                if let Some(ExchangeState::Requested(request)) =
                    spend.pending().map(ExchangeContract::state)
                {
                    let state = match self.fsp.process_spend(request) {
                        Ok(signed) => ExchangeState::Answered(signed),
                        Err(error) => ExchangeState::Refused(Refusal::try_from(error)?),
                    };
                    spend.send(state).map_err(|()| Error::WrongRequest)?;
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
