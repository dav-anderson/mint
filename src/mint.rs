use secp256k1::{PublicKey, SECP256K1, SecretKey};

use std::collections::HashSet;

use crate::bdhke::{Denomination, MintKeyset, SecretKeyset};
use crate::note::{Error, Note, NoteRequest, NoteResponse, ReplaceRequest, SpendRequest, Year};

//holds issued, redeemed, and paid totals in units for one year or for all retired years combined, paid is what users paid in spends without their change, counted in the year of the spend
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    pub issued: u128,
    pub redeemed: u128,
    pub paid: u128,
}

impl Totals {
    //called by Mint::rotate_keysets, adds a finished year's totals to the retired totals
    fn add(&mut self, other: Totals) {
        self.issued += other.issued;
        self.redeemed += other.redeemed;
        self.paid += other.paid;
    }
}

//holds current, previous, and retired Totals for a mint, returned by the totals getters for audit views
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct YearTotals {
    pub current: Totals,
    pub previous: Totals,
    pub retired: Totals,
}

impl YearTotals {
    //for audit views, returns issued minus redeemed over the current and previous years, the units users still hold and can spend or roll over
    pub fn outstanding(&self) -> u128 {
        self.current.issued + self.previous.issued - self.current.redeemed - self.previous.redeemed
    }
    //for audit views, returns issued minus redeemed over all retired years, the units that expired without being spent or rolled over
    pub fn expired(&self) -> u128 {
        self.retired.issued - self.retired.redeemed
    }
}

//shared structure for all 3 mint types, holds the issuer key, master secret, current year, spent note lists for the current and previous years, and issued and redeemed totals
#[derive(Debug)]
pub struct Mint {
    pub issuer: PublicKey,
    master: SecretKey,
    current_year: Year,
    current_year_spent: Spent,
    previous_year_spent: Spent,
    totals: YearTotals,
}

impl Mint {
    pub fn new(issuer: PublicKey, master: SecretKey, year: Year) -> Self {
        Self {
            issuer,
            master,
            current_year: year,
            current_year_spent: Spent::default(),
            previous_year_spent: Spent::default(),
            totals: YearTotals::default(),
        }
    }
    //called by Psp::keyset, Esp::keyset, and Fsp::keyset to derive the public keyset for an active year and label
    pub fn keyset(&self, year: Year, label: &[u8]) -> Result<MintKeyset, Error> {
        Ok(self.derive_keys(year, label)?.keyset())
    }
    //called by Psp::totals, Esp::totals, and Fsp::totals, returns the mint's current, previous, and retired totals
    pub fn totals(&self) -> YearTotals {
        self.totals
    }
    //called by all three mints on UTC year rollover, shifts current spent notes and totals to previous on +1 year, clears spent notes and retires totals on >1 year, keeps retired totals accumulated, and ignores older or equal years
    pub fn rotate_keysets(&mut self, year: Year) {
        if year.0 <= self.current_year.0 {
            return;
        }
        if year.0 - self.current_year.0 == 1 {
            self.previous_year_spent = std::mem::take(&mut self.current_year_spent);
            let previous = std::mem::take(&mut self.totals.previous);
            self.totals.retired.add(previous);
            self.totals.previous = std::mem::take(&mut self.totals.current);
        } else {
            self.previous_year_spent = Spent::default();
            self.current_year_spent = Spent::default();
            let current = std::mem::take(&mut self.totals.current);
            let previous = std::mem::take(&mut self.totals.previous);
            self.totals.retired.add(current);
            self.totals.retired.add(previous);
        }
        self.current_year = year;
    }
    //called by every mint before signing a request with mint::sign, in mint::replace, and in fsp::exchange, refuses wrong issuer or repeated blind point in the batch
    pub fn check<'a, N: Note + 'a>(
        &self, requests: impl IntoIterator<Item = &'a NoteRequest<N>>,
    ) -> Result<(), Error> {
        let mut seen = HashSet::new();
        for request in requests {
            if request.issuer != self.issuer || !seen.insert(request.point) {
                return Err(Error::WrongRequest);
            }
        }
        Ok(())
    }
    //called by every mint as the last step of an exchange, claim, or spend to check and then sign a note request
    pub fn sign<N: Note>(
        &self, requests: &[NoteRequest<N>], label: &[u8], terms: N::ResponseTerms,
    ) -> Result<Vec<NoteResponse<N>>, Error> {
        self.check(requests)?;
        let keys = self.derive_keys(self.current_year, label)?;
        Ok(NoteRequest::complete_all(requests, &keys, self.current_year, terms))
    }
    //called by Mint::process_spend, Mint::replace, Psp::process_spend, Psp::sign_claim, Esp::record_issued, Esp::recycle, and Fsp::complete after their operation succeeds, adds the signed request amounts to the current year issued total
    pub fn record_issued<'a, N: Note + 'a>(
        &mut self, requests: impl IntoIterator<Item = &'a NoteRequest<N>>,
    ) {
        self.totals.current.issued +=
            requests.into_iter().map(|request| u128::from(request.amount.units())).sum::<u128>();
    }
    //called by Mint::consume_notes and Esp::check_redeem, verifies each note's signature for its year and label and checks the spent lists without marking anything spent
    pub fn check_notes<L: AsRef<[u8]>>(
        &self, notes: &[(Year, Denomination, PublicKey, PublicKey, L)],
    ) -> Result<(), Error> {
        for (year, amount, signature, public_key, label) in notes {
            let keys = self.derive_keys(*year, label.as_ref())?;
            if !keys.verify(*amount, *signature, public_key) {
                return Err(Error::InvalidSignature);
            }
        }
        let spent: Vec<_> = notes.iter().map(|(year, _, _, key, _)| (*year, *key)).collect();
        self.check_spent(&spent)
    }
    //called by Mint::process_spend, Psp::burn, Esp::recycle, and Esp::redeem, runs Mint::check_notes on the batch and marks it spent all or nothing
    pub fn consume_notes<L: AsRef<[u8]>>(
        &mut self, notes: &[(Year, Denomination, PublicKey, PublicKey, L)],
    ) -> Result<(), Error> {
        self.check_notes(notes)?;
        let marked = notes.iter().map(|(year, amount, _, key, _)| (*year, *key, *amount)).collect();
        self.mark_spent(marked);
        Ok(())
    }
    //handles an incoming spendrequest, checks a user's payment and signs their change
    pub fn process_spend<N: Note>(
        &mut self, request: &SpendRequest<N>, label: &[u8], terms: N::ResponseTerms,
    ) -> Result<Vec<NoteResponse<N>>, Error> {
        let notes: Vec<_> = request.notes.iter().map(|spend| spend.note.base()).collect();
        let spent: u128 = notes.iter().map(|note| u128::from(note.amount().units())).sum();
        let paid = spent.checked_sub(u128::from(request.amount)).ok_or(Error::WrongAmount)?;
        NoteRequest::check_total(&request.change, paid)?;
        //checks the paid notes belong to the mint, then signs the change before consume_notes checks they are validly signed and unspent and marks them spent
        if notes.iter().any(|note| note.issuer() != self.issuer) {
            return Err(Error::WrongRequest);
        }
        let change = self.sign(&request.change, label, terms)?;
        let inputs: Vec<_> = notes
            .iter()
            .map(|note| (note.year(), note.amount(), note.signature(), note.public_key(), label))
            .collect();
        self.consume_notes(&inputs)?;
        self.record_issued(&request.change);
        self.totals.current.paid += u128::from(request.amount);
        Ok(change)
    }
    //swaps a batch of old notes for new notes all or nothing, every note is checked and signed before any is marked spent
    pub fn replace<N: Note>(
        &mut self, replaces: &[ReplaceRequest<N>], label: impl Fn(&ReplaceRequest<N>) -> Vec<u8>,
    ) -> Result<Vec<NoteResponse<N>>, Error> {
        self.check(replaces.iter().map(|replace| &replace.request))?;
        let notes: Vec<_> = replaces
            .iter()
            .map(|replace| (replace.year, replace.spend_secret.public_key(SECP256K1)))
            .collect();
        self.check_spent(&notes)?;
        let responses = replaces
            .iter()
            .map(|replace| {
                let label = label(replace);
                let verify_keys = self.derive_keys(replace.year, &label)?;
                if replace.year == self.current_year {
                    replace.complete(&verify_keys, &verify_keys, self.current_year)
                } else {
                    let sign_keys = self.derive_keys(self.current_year, &label)?;
                    replace.complete(&verify_keys, &sign_keys, self.current_year)
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        let spent = replaces
            .iter()
            .map(|replace| {
                (replace.year, replace.spend_secret.public_key(SECP256K1), replace.request.amount)
            })
            .collect();
        self.mark_spent(spent);
        self.record_issued(replaces.iter().map(|replace| &replace.request));
        Ok(responses)
    }
    //called by Psp::check_state, Esp::check_state and Fsp::check_state, returns whether each listed note is in the current or previous year spent list
    pub fn check_state(&self, keys: &[PublicKey]) -> Vec<bool> {
        keys.iter()
            .map(|key| {
                self.current_year_spent.0.contains(key) || self.previous_year_spent.0.contains(key)
            })
            .collect()
    }
    //called internally by Mint to derive the secret keyset for an active year and label, refusing unknown future years and retired older years
    fn derive_keys(&self, year: Year, label: &[u8]) -> Result<SecretKeyset, Error> {
        if year > self.current_year {
            return Err(Error::Unknown);
        }
        if year.0 < self.current_year.0.saturating_sub(1) {
            return Err(Error::Retired);
        }
        let label = [&year.0.to_be_bytes()[..], label].concat();
        Ok(SecretKeyset::derive(&self.master, &label))
    }
    //called by Mint::consume_notes and Mint::replace, checks each note's year is active and returns Spent naming every key already spent in the current or previous year spent list
    fn check_spent(&self, notes: &[(Year, PublicKey)]) -> Result<(), Error> {
        let mut current = Vec::new();
        let mut previous = Vec::new();
        for &(year, key) in notes {
            if year > self.current_year {
                return Err(Error::Unknown);
            }
            if year.0 < self.current_year.0.saturating_sub(1) {
                return Err(Error::Retired);
            }
            if year == self.current_year {
                current.push(key);
            } else {
                previous.push(key);
            }
        }
        let mut all = self.current_year_spent.check(&current);
        all.extend(self.previous_year_spent.check(&previous));
        if !all.is_empty() {
            return Err(Error::Spent(all));
        }
        Ok(())
    }
    //called by Mint::consume_notes and Mint::replace after checks pass, appends each note's public key to the current or previous year spent list and adds each note's amount to that year's redeemed total
    fn mark_spent(&mut self, notes: Vec<(Year, PublicKey, Denomination)>) {
        for (year, key, amount) in notes {
            if year == self.current_year {
                self.current_year_spent.record([key]);
                self.totals.current.redeemed += u128::from(amount.units());
            } else {
                self.previous_year_spent.record([key]);
                self.totals.previous.redeemed += u128::from(amount.units());
            }
        }
    }
}

//a set of spent note keys kept by all 3 mints
#[derive(Debug, Default)]
struct Spent(HashSet<PublicKey>);

impl Spent {
    //called by Mint::check_spent, returns every key already in the spent set or repeated earlier in the batch, checked before accepting a note for payment, burn or swap
    fn check(&self, keys: &[PublicKey]) -> Vec<PublicKey> {
        let mut seen = HashSet::new();
        keys.iter().filter(|key| self.0.contains(key) || !seen.insert(**key)).copied().collect()
    }
    //adds the keys for spent notes to the spent set
    fn record(&mut self, keys: impl IntoIterator<Item = PublicKey>) {
        self.0.extend(keys)
    }
}
