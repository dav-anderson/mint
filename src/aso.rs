use air::{Contract, Id, Instance, Location, Name, Output, Request, Resolver, Response, Secret};
use secp256k1::PublicKey;

use std::collections::HashMap;

use crate::bdhke::MintKeyset;
use crate::claim_contract::{
    CheckStateRequest, ExchangeContract, ExchangeState, Instances, Refusal,
};
use crate::fsp::{Fsp, FspExchangeRequest};
use crate::note::{Error, EspNote, FspNote, Month, ReplaceBatch, SpendRequest, Year};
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
    fsp_checks: HashMap<Id, Instance<ExchangeContract<CheckStateRequest<FspNote>>>>,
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
            fsp_checks: HashMap::new(),
        }
    }
    //called by the ASO when it is handed an FSP exchange, FSP replace, FSP spend or FSP check-state contract location, refuses any other contract and joins it
    pub fn receive_exchange(&mut self, location: Location) -> Result<(), Error> {
        if location.contract == ExchangeContract::<FspExchangeRequest>::id() {
            ExchangeContract::receive(&mut self.exchanges, &self.secret, location)?;
        } else if location.contract == ExchangeContract::<ReplaceBatch<FspNote>>::id() {
            ExchangeContract::receive(&mut self.fsp_replaces, &self.secret, location)?;
        } else if location.contract == ExchangeContract::<SpendRequest<FspNote>>::id() {
            ExchangeContract::receive(&mut self.spends, &self.secret, location)?;
        } else if location.contract == ExchangeContract::<CheckStateRequest<FspNote>>::id() {
            ExchangeContract::receive(&mut self.fsp_checks, &self.secret, location)?;
        } else {
            return Err(Error::WrongRequest);
        }
        Ok(())
    }
    pub fn start(&mut self) -> HashMap<ContractKey, Request> {
        let exchanges = self.exchanges.start(ContractKey::Fsp);
        let esp_replaces = self
            .esp_replaces
            .iter_mut()
            .map(|(id, (replace, _))| (ContractKey::EspReplace(*id), replace.start()));
        let fsp_replaces = self.fsp_replaces.start(ContractKey::FspReplace);
        let spends = self.spends.start(ContractKey::FspSpend);
        let fsp_checks = self.fsp_checks.start(ContractKey::FspCheck);
        exchanges.chain(esp_replaces).chain(fsp_replaces).chain(spends).chain(fsp_checks).collect()
    }
    pub fn request(&mut self) -> HashMap<ContractKey, Request> {
        let exchanges = self.exchanges.request(ContractKey::Fsp);
        let esp_replaces = self.esp_replaces.iter_mut().filter_map(|(id, (replace, _))| {
            Some((ContractKey::EspReplace(*id), replace.request()?))
        });
        let fsp_replaces = self.fsp_replaces.request(ContractKey::FspReplace);
        let spends = self.spends.request(ContractKey::FspSpend);
        let fsp_checks = self.fsp_checks.request(ContractKey::FspCheck);
        exchanges.chain(esp_replaces).chain(fsp_replaces).chain(spends).chain(fsp_checks).collect()
    }
    //called by the ASO with AIR's answer for one contract, resends a rejected post, once the whole contract has been read starts the ESP replace with the SPI for a requested FSP exchange or posts Refused for a bad request, rolling back the pending exchange if starting the SPI replace fails, or once the SPI answers signs the FSP and posts it to the user, or when the SPI refuses or AIR rejects Init cancels the pending ESP and forwards the refusal to the user, or returns UnknownClaim if the user's exchange is gone or finished, or swaps a requested FSP replace batch and posts the answer or Refused in the same step, or checks a requested FSP spend and posts the signed change or Refused in the same step, or answers a requested FSP check-state with which of its notes are spent in the same step, and drops any contract once its terminal state is confirmed or if it names another server
    pub async fn response<R: Resolver>(
        &mut self, resolver: &mut R, key: ContractKey, response: Response, spi: Name,
        esp_keyset: impl Fn(Year, Month) -> Result<MintKeyset, Error>,
    ) -> Result<Option<Location>, Error> {
        match key {
            ContractKey::Fsp(id) => {
                let exchange = self.exchanges.get_mut(&id).ok_or(Error::UnknownClaim)?;
                let output = exchange.response(resolver, response).await;
                ExchangeContract::resend_rejected(exchange, &output);
                if exchange.confirmed().is_some_and(ExchangeContract::is_finished) {
                    self.exchanges.remove(&id);
                    return Ok(None);
                }
                let Some(contract) = exchange.pending() else {
                    return Ok(None);
                };
                if contract.server() != self.secret.name() {
                    self.exchanges.remove(&id);
                    return Err(Error::WrongRequest);
                }
                let ExchangeState::Requested(request) = contract.state() else {
                    return Ok(None);
                };
                if exchange.subscription().is_none() || self.fsp.is_pending(id) {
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
                let (replace, points) =
                    self.esp_replaces.get_mut(&id).ok_or(Error::UnknownClaim)?;
                let output = replace.response(resolver, response).await;
                let state = if output == Output::Garbage && replace.confirmed().is_none() {
                    Some(ExchangeState::Refused(Refusal::WrongRequest))
                } else {
                    replace.confirmed().map(ExchangeContract::state).cloned()
                };
                match state {
                    Some(ExchangeState::Answered(responses)) => {
                        let exchange = self
                            .exchanges
                            .get_mut(&id)
                            .filter(|exchange| exchange.pending().is_some())
                            .ok_or(Error::UnknownClaim)?;
                        let esp = self.wallet.esp_purse();
                        let signed = self.fsp.complete(id, esp, points, responses, esp_keyset)?;
                        exchange
                            .send(ExchangeState::Answered(signed))
                            .map_err(|()| Error::WrongRequest)?;
                        self.esp_replaces.remove(&id);
                    }
                    Some(ExchangeState::Refused(reason)) => {
                        let (_, points) = self.esp_replaces.remove(&id).unwrap();
                        let esp = self.wallet.esp_purse();
                        self.fsp.cancel(id, esp, &points);
                        let exchange = self
                            .exchanges
                            .get_mut(&id)
                            .filter(|exchange| exchange.pending().is_some())
                            .ok_or(Error::UnknownClaim)?;
                        exchange
                            .send(ExchangeState::Refused(reason))
                            .map_err(|()| Error::WrongRequest)?;
                    }
                    _ => {}
                }
                Ok(None)
            }
            ContractKey::FspReplace(id) => {
                ExchangeContract::respond(
                    &mut self.fsp_replaces,
                    id,
                    self.secret.name(),
                    resolver,
                    response,
                    |request| self.fsp.replace(&request.replaces),
                )
                .await?;
                Ok(None)
            }
            ContractKey::FspSpend(id) => {
                ExchangeContract::respond(
                    &mut self.spends,
                    id,
                    self.secret.name(),
                    resolver,
                    response,
                    |request| self.fsp.process_spend(request),
                )
                .await?;
                Ok(None)
            }
            ContractKey::FspCheck(id) => {
                ExchangeContract::respond(
                    &mut self.fsp_checks,
                    id,
                    self.secret.name(),
                    resolver,
                    response,
                    |request| Ok(self.fsp.check_state(&request.keys)),
                )
                .await?;
                Ok(None)
            }
            ContractKey::Psp(_)
            | ContractKey::Esp(_)
            | ContractKey::PspReplace(_)
            | ContractKey::EspRecycle(_)
            | ContractKey::EspRedeem(_)
            | ContractKey::PspSpend(_)
            | ContractKey::PspCheck(_)
            | ContractKey::EspCheck(_) => Err(Error::WrongRequest),
        }
    }
}
