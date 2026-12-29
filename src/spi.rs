use air::{Contract, Id, Instance, Location, Request, Resolver, Response, Secret};
use sha2::{Digest, Sha256};

use std::collections::HashMap;

use crate::claim_contract::{
    CheckStateRequest, ClaimContract, ClaimState, ExchangeContract, ExchangeState, Instances,
    Refusal,
};
use crate::esp::{Esp, EspExchangeRequest, EspRecycleRequest, EspRedeemRequest};
use crate::note::{Error, EspNote, PspNote, ReplaceBatch, Service, SpendRequest, WithdrawRequest};
use crate::psp::{Psp, PspBurn, PspPurchaseRequest};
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
    psp_replaces: HashMap<Id, Instance<ExchangeContract<ReplaceBatch<PspNote>>>>,
    esp_replaces: HashMap<Id, Instance<ExchangeContract<ReplaceBatch<EspNote>>>>,
    esp_recycles: HashMap<Id, Instance<ExchangeContract<EspRecycleRequest>>>,
    esp_redeems: HashMap<Id, Instance<ExchangeContract<EspRedeemRequest>>>,
    spends: HashMap<Id, Instance<ExchangeContract<SpendRequest<PspNote>>>>,
    psp_checks: HashMap<Id, Instance<ExchangeContract<CheckStateRequest<PspNote>>>>,
    esp_checks: HashMap<Id, Instance<ExchangeContract<CheckStateRequest<EspNote>>>>,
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
            psp_replaces: HashMap::new(),
            esp_replaces: HashMap::new(),
            esp_recycles: HashMap::new(),
            esp_redeems: HashMap::new(),
            spends: HashMap::new(),
            psp_checks: HashMap::new(),
            esp_checks: HashMap::new(),
        }
    }
    //called by the SPI's scan for each bitcoin payment, creates the claim contract only once the payment reaches its tier
    pub fn receive(
        &mut self, payload: &PspPurchaseRequest, txid: [u8; 32], sats: u64, confirmations: u32,
        now: u64,
    ) -> Result<(), Error> {
        let Some((claim_name, _denominations)) =
            self.psp.receive(payload, txid, sats, confirmations, now)?
        else {
            return Ok(());
        };
        let location = ClaimContract::location(txid, claim_name);
        let claim =
            Instance::receive(self.secret.clone(), location).map_err(|_| Error::InvalidClaim)?;
        //placeholder until AIR can create a contract at a given location, then the SPI posts the denominations owed so the wallet can make its claim requests
        // claim.send(ClaimState::Unclaimed(denominations));
        self.claims.insert(Id::from(txid), claim);
        Ok(())
    }
    //called by the SPI when it is handed an ESP exchange, ESP recycle, ESP redemption, PSP or ESP replace, PSP spend or PSP or ESP check-state contract location, refuses any other contract and joins it
    pub fn receive_exchange(&mut self, location: Location) -> Result<(), Error> {
        if location.contract == ExchangeContract::<EspExchangeRequest>::id() {
            ExchangeContract::receive(&mut self.exchanges, &self.secret, location)?;
        } else if location.contract == ExchangeContract::<ReplaceBatch<PspNote>>::id() {
            ExchangeContract::receive(&mut self.psp_replaces, &self.secret, location)?;
        } else if location.contract == ExchangeContract::<ReplaceBatch<EspNote>>::id() {
            ExchangeContract::receive(&mut self.esp_replaces, &self.secret, location)?;
        } else if location.contract == ExchangeContract::<EspRecycleRequest>::id() {
            ExchangeContract::receive(&mut self.esp_recycles, &self.secret, location)?;
        } else if location.contract == ExchangeContract::<EspRedeemRequest>::id() {
            ExchangeContract::receive(&mut self.esp_redeems, &self.secret, location)?;
        } else if location.contract == ExchangeContract::<SpendRequest<PspNote>>::id() {
            ExchangeContract::receive(&mut self.spends, &self.secret, location)?;
        } else if location.contract == ExchangeContract::<CheckStateRequest<PspNote>>::id() {
            ExchangeContract::receive(&mut self.psp_checks, &self.secret, location)?;
        } else if location.contract == ExchangeContract::<CheckStateRequest<EspNote>>::id() {
            ExchangeContract::receive(&mut self.esp_checks, &self.secret, location)?;
        } else {
            return Err(Error::WrongRequest);
        }
        Ok(())
    }
    pub fn start(&mut self) -> HashMap<ContractKey, Request> {
        let claims = self.claims.start(ContractKey::Psp);
        let exchanges = self.exchanges.start(ContractKey::Esp);
        let psp_replaces = self.psp_replaces.start(ContractKey::PspReplace);
        let esp_replaces = self.esp_replaces.start(ContractKey::EspReplace);
        let esp_recycles = self.esp_recycles.start(ContractKey::EspRecycle);
        let esp_redeems = self.esp_redeems.start(ContractKey::EspRedeem);
        let spends = self.spends.start(ContractKey::PspSpend);
        let psp_checks = self.psp_checks.start(ContractKey::PspCheck);
        let esp_checks = self.esp_checks.start(ContractKey::EspCheck);
        claims
            .chain(exchanges)
            .chain(psp_replaces)
            .chain(esp_replaces)
            .chain(esp_recycles)
            .chain(esp_redeems)
            .chain(spends)
            .chain(psp_checks)
            .chain(esp_checks)
            .collect()
    }
    pub fn request(&mut self) -> HashMap<ContractKey, Request> {
        let claims = self.claims.request(ContractKey::Psp);
        let exchanges = self.exchanges.request(ContractKey::Esp);
        let psp_replaces = self.psp_replaces.request(ContractKey::PspReplace);
        let esp_replaces = self.esp_replaces.request(ContractKey::EspReplace);
        let esp_recycles = self.esp_recycles.request(ContractKey::EspRecycle);
        let esp_redeems = self.esp_redeems.request(ContractKey::EspRedeem);
        let spends = self.spends.request(ContractKey::PspSpend);
        let psp_checks = self.psp_checks.request(ContractKey::PspCheck);
        let esp_checks = self.esp_checks.request(ContractKey::EspCheck);
        claims
            .chain(exchanges)
            .chain(psp_replaces)
            .chain(esp_replaces)
            .chain(esp_recycles)
            .chain(esp_redeems)
            .chain(spends)
            .chain(psp_checks)
            .chain(esp_checks)
            .collect()
    }
    //called by the SPI with AIR's answer for one contract, resends a rejected exchange post, signs a requested PSP claim, or signs a requested ESP exchange, burns the PSP and posts the answer or Refused on a mint error in the same step, or recycles a requested ESP batch onto a new service and posts the answer or Refused on a mint error in the same step, or checks a requested ESP redemption and holds it for the operator or posts Refused if it is invalid, or swaps a requested PSP or ESP replace batch and posts the answer or Refused on a mint error in the same step, or checks a requested PSP spend, reissues the paid amount to the SPI's wallet and posts the signed change or Refused on a mint error in the same step, or answers a requested PSP or ESP check-state with which of its notes are spent in the same step, and drops any contract once its terminal state is confirmed
    pub async fn response<R: Resolver>(
        &mut self, resolver: &mut R, key: ContractKey, response: Response, now: u64,
    ) -> Result<(), Error> {
        match key {
            ContractKey::Psp(id) => {
                let claim = self.claims.get_mut(&id).ok_or(Error::UnknownClaim)?;
                claim.response(resolver, response).await;
                if matches!(
                    claim.confirmed().map(ClaimContract::state),
                    Some(ClaimState::Responses(_))
                ) {
                    self.claims.remove(&id);
                    return Ok(());
                }
                if let Some((txid, ClaimState::Requests(requests))) =
                    claim.pending().map(|contract| (contract.txid(), contract.state()))
                {
                    let responses = self.psp.sign_claim(txid, requests, now)?;
                    claim
                        .send(ClaimState::Responses(responses))
                        .map_err(|()| Error::InvalidClaim)?;
                }
                Ok(())
            }
            ContractKey::Esp(id) => {
                ExchangeContract::respond(
                    &mut self.exchanges,
                    id,
                    self.secret.name(),
                    resolver,
                    response,
                    |request| {
                        self.esp.exchange(request, now).and_then(|responses| {
                            self.psp.burn(&request.burns, &request.digest())?;
                            self.esp.record_issued(&request.requests);
                            Ok(responses)
                        })
                    },
                )
                .await
            }
            ContractKey::PspReplace(id) => {
                ExchangeContract::respond(
                    &mut self.psp_replaces,
                    id,
                    self.secret.name(),
                    resolver,
                    response,
                    |request| self.psp.replace(&request.replaces),
                )
                .await
            }
            ContractKey::EspReplace(id) => {
                ExchangeContract::respond(
                    &mut self.esp_replaces,
                    id,
                    self.secret.name(),
                    resolver,
                    response,
                    |request| self.esp.replace(&request.replaces),
                )
                .await
            }
            ContractKey::EspRecycle(id) => {
                ExchangeContract::respond(
                    &mut self.esp_recycles,
                    id,
                    self.secret.name(),
                    resolver,
                    response,
                    |request| self.esp.recycle(request, now),
                )
                .await
            }
            ContractKey::EspRedeem(id) => {
                let instance = self.esp_redeems.get_mut(&id).ok_or(Error::UnknownClaim)?;
                let output = instance.response(resolver, response).await;
                ExchangeContract::resend_rejected(instance, &output);
                if instance.confirmed().is_some_and(ExchangeContract::is_finished) {
                    self.esp_redeems.remove(&id);
                    return Ok(());
                }
                if instance
                    .pending()
                    .is_some_and(|contract| contract.server() != self.secret.name())
                {
                    self.esp_redeems.remove(&id);
                    return Err(Error::WrongRequest);
                }
                if let Some(Err(error)) = Self::pending_redeem(instance)
                    .map(|request| self.esp.check_redeem(request, now))
                {
                    instance
                        .send(ExchangeState::Refused(Refusal::try_from(error)?))
                        .map_err(|()| Error::WrongRequest)?;
                }
                Ok(())
            }
            ContractKey::PspSpend(id) => {
                ExchangeContract::respond(
                    &mut self.spends,
                    id,
                    self.secret.name(),
                    resolver,
                    response,
                    |request| self.psp.process_spend(request, self.wallet.psp_purse()),
                )
                .await
            }
            ContractKey::PspCheck(id) => {
                ExchangeContract::respond(
                    &mut self.psp_checks,
                    id,
                    self.secret.name(),
                    resolver,
                    response,
                    |request| Ok(self.psp.check_state(&request.keys)),
                )
                .await
            }
            ContractKey::EspCheck(id) => {
                ExchangeContract::respond(
                    &mut self.esp_checks,
                    id,
                    self.secret.name(),
                    resolver,
                    response,
                    |request| Ok(self.esp.check_state(&request.keys)),
                )
                .await
            }
            ContractKey::Fsp(_)
            | ContractKey::FspReplace(_)
            | ContractKey::FspSpend(_)
            | ContractKey::FspCheck(_) => Err(Error::WrongRequest),
        }
    }
    //called by the SPI program, lists each redemption waiting for the operator with its contract id, service, total and memo
    pub fn pending_redeems(&self) -> Vec<(Id, Service, u128, String)> {
        self.esp_redeems
            .iter()
            .filter_map(|(&id, instance)| {
                let request = Self::pending_redeem(instance)?;
                Some((id, request.service, request.total(), request.memo.clone()))
            })
            .collect()
    }
    //called by the SPI program when the operator approves a redemption, validates it again and burns every note, posts the answer and returns the service, total and memo to record as a payout, or posts Refused and returns the error if the notes are no longer valid
    pub fn approve_redeem(&mut self, id: Id, now: u64) -> Result<(Service, u128, String), Error> {
        let instance = self.esp_redeems.get_mut(&id).ok_or(Error::UnknownClaim)?;
        let request = Self::pending_redeem(instance).ok_or(Error::WrongRequest)?;
        match self.esp.redeem(request, now) {
            Ok(total) => {
                let payout = (request.service, total, request.memo.clone());
                let _ = instance.send(ExchangeState::Answered(()));
                Ok(payout)
            }
            Err(error) => {
                let refusal = Refusal::try_from(error.clone())?;
                instance.send(ExchangeState::Refused(refusal)).map_err(|()| Error::WrongRequest)?;
                Err(error)
            }
        }
    }
    //called by the SPI program when the operator declines a redemption, posts Refused(Declined) without burning any notes so the service's wallet takes them back
    pub fn decline_redeem(&mut self, id: Id) -> Result<(), Error> {
        let instance = self.esp_redeems.get_mut(&id).ok_or(Error::UnknownClaim)?;
        Self::pending_redeem(instance).ok_or(Error::WrongRequest)?;
        instance
            .send(ExchangeState::Refused(Refusal::Declined))
            .map_err(|()| Error::WrongRequest)?;
        Ok(())
    }
    //called by the SPI to burn PSP from its own wallet by hand, takes the picked notes out of the purse and burns them one at a time, drops any note even if the burn is refused, and returns how much PSP was burned
    pub fn burn_revenue(&mut self, spend: &[WithdrawRequest<PspNote>]) -> Result<u128, Error> {
        let notes = self.wallet.psp_purse().take(spend)?;
        let digest: [u8; 32] = Sha256::digest(b"mint/psp-revenue-burn/v1").into();
        let mut burned = 0u128;
        for withdraw in notes {
            let burn = PspBurn::new(&withdraw.note, &digest);
            if self.psp.burn(&[burn], &digest).is_ok() {
                burned += u128::from(burn.amount.units());
            }
        }
        Ok(burned)
    }
    //called by Spi::response, pending_redeems, approve_redeem and decline_redeem, returns a redemption's request only once AIR has delivered the whole contract and it is still undecided
    fn pending_redeem(
        instance: &Instance<ExchangeContract<EspRedeemRequest>>,
    ) -> Option<&EspRedeemRequest> {
        instance.subscription()?;
        match instance.pending()?.state() {
            ExchangeState::Requested(request) => Some(request),
            _ => None,
        }
    }
}
