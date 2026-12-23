use air::{Contract, Id, Instance, Location, Request, Resolver, Response, Secret};
use sha2::{Digest, Sha256};

use std::collections::HashMap;

use crate::claim_contract::{ClaimContract, ClaimState, ExchangeContract, Instances};
use crate::esp::{Esp, EspExchangeRequest};
use crate::mint::SpendRequest;
use crate::note::{Error, EspNote, PspNote, ReplaceBatch, WithdrawRequest};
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
            psp_replaces: HashMap::new(),
            esp_replaces: HashMap::new(),
            spends: HashMap::new(),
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
    //called by the SPI when it is handed an ESP exchange, PSP or ESP replace or PSP spend contract location, refuses any other contract and joins it
    pub fn receive_exchange(&mut self, location: Location) -> Result<(), Error> {
        if location.contract == ExchangeContract::<EspExchangeRequest>::id() {
            let exchange = Instance::receive(self.secret.clone(), location)
                .map_err(|_| Error::WrongRequest)?;
            self.exchanges.insert(exchange.id(), exchange);
        } else if location.contract == ExchangeContract::<ReplaceBatch<PspNote>>::id() {
            let replace = Instance::receive(self.secret.clone(), location)
                .map_err(|_| Error::WrongRequest)?;
            self.psp_replaces.insert(replace.id(), replace);
        } else if location.contract == ExchangeContract::<ReplaceBatch<EspNote>>::id() {
            let replace = Instance::receive(self.secret.clone(), location)
                .map_err(|_| Error::WrongRequest)?;
            self.esp_replaces.insert(replace.id(), replace);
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
        let psp_replaces = self
            .psp_replaces
            .start()
            .into_iter()
            .map(|(id, start)| (ContractKey::PspReplace(id), start));
        let esp_replaces = self
            .esp_replaces
            .start()
            .into_iter()
            .map(|(id, start)| (ContractKey::EspReplace(id), start));
        let spends =
            self.spends.start().into_iter().map(|(id, start)| (ContractKey::PspSpend(id), start));
        claims.chain(exchanges).chain(psp_replaces).chain(esp_replaces).chain(spends).collect()
    }
    pub fn request(&mut self) -> HashMap<ContractKey, Request> {
        let claims =
            self.claims.request().into_iter().map(|(id, request)| (ContractKey::Psp(id), request));
        let exchanges = self
            .exchanges
            .request()
            .into_iter()
            .map(|(id, request)| (ContractKey::Esp(id), request));
        let psp_replaces = self
            .psp_replaces
            .request()
            .into_iter()
            .map(|(id, request)| (ContractKey::PspReplace(id), request));
        let esp_replaces = self
            .esp_replaces
            .request()
            .into_iter()
            .map(|(id, request)| (ContractKey::EspReplace(id), request));
        let spends = self
            .spends
            .request()
            .into_iter()
            .map(|(id, request)| (ContractKey::PspSpend(id), request));
        claims.chain(exchanges).chain(psp_replaces).chain(esp_replaces).chain(spends).collect()
    }
    //called by the SPI with AIR's answer for one contract, resends a rejected exchange post, signs a requested PSP claim, or signs a requested ESP exchange, burns the PSP and posts the answer or Refused on a mint error in the same step, or swaps a requested PSP or ESP replace batch and posts the answer or Refused on a mint error in the same step, or checks a requested PSP spend, reissues the paid amount to the SPI's wallet and posts the signed change or Refused on a mint error in the same step, and drops any contract once its terminal state is confirmed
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
                ExchangeContract::respond(&mut self.exchanges, id, resolver, response, |request| {
                    self.esp.exchange(request, now).and_then(|responses| {
                        self.psp.burn(&request.burns, &request.digest())?;
                        self.esp.record_issued(&request.requests);
                        Ok(responses)
                    })
                })
                .await
            }
            ContractKey::PspReplace(id) => {
                ExchangeContract::respond(
                    &mut self.psp_replaces,
                    id,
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
                    resolver,
                    response,
                    |request| self.esp.replace(&request.replaces),
                )
                .await
            }
            ContractKey::PspSpend(id) => {
                ExchangeContract::respond(&mut self.spends, id, resolver, response, |request| {
                    self.psp.process_spend(request, self.wallet.psp_purse())
                })
                .await
            }
            ContractKey::Fsp(_) | ContractKey::FspReplace(_) | ContractKey::FspSpend(_) => {
                Err(Error::WrongRequest)
            }
        }
    }
    //called by the SPI to burn PSP from its own wallet by hand, takes the picked notes out of the purse and burns them one at a time, drops any that are expired or already spent, and returns how much PSP was burned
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
}
