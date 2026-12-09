use crate::fsp::Fsp;
use crate::wallet::Wallet;

//Fsp mint service & its ecash wallet
#[derive(Debug)]
pub struct Aso {
    pub fsp: Fsp,
    pub wallet: Wallet,
}
