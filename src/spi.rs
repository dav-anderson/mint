use crate::bdhke::SecretKeyset;
use crate::esp::{Esp, EspExchangeRequest, EspExchangeResponse};
use crate::note::Error;
use crate::psp::Psp;
use crate::wallet::Wallet;

//Service points issuer, runs PSP & ESP mint
#[derive(Debug)]
pub struct Spi {
    pub psp: Psp,
    pub esp: Esp,
    pub wallet: Wallet,
}

impl Spi {
    //called by the SPI to facilitate a PSP->ESP exchange
    pub fn exchange(
        &mut self, exchange: &EspExchangeRequest, psp_keys: &SecretKeyset, now: u64,
    ) -> Result<EspExchangeResponse, Error> {
        let exchanged = self.esp.exchange(exchange, now)?;
        self.psp.burn(&exchange.burns, &exchange.digest(), psp_keys)?;
        Ok(exchanged)
    }
}
