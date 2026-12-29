#![no_std]
//! Opens Intent smart accounts at addresses known in advance.
//!
//! An address comes from the owner's passkey and a salt, so a user can receive
//! money before their account exists. Anyone may deploy any account: the only
//! owner it can get is the passkey its address was made from.
//!
//! There is no admin and nothing can be changed after deployment. The address
//! does not depend on the account code, so whoever could change that code could
//! take the money waiting at every address not yet deployed. New account code
//! means a new factory.

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype,
    deploy::DeployerWithAddress, Address, Bytes, BytesN, ContractExecutable, Env, Vec,
};

#[cfg(test)]
mod test;

#[contracterror]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum FactoryError {
    InvalidKey = 1,
    InvalidLimit = 2,
}

#[contractevent]
pub struct AccountDeployed {
    #[topic]
    pub account: Address,
    pub key: BytesN<65>,
}

/// The account contract's `AssetLimit`. Importing it would put the account's
/// functions into this contract.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetLimit {
    pub asset: Address,
    pub daily: i128,
    pub per_payment: i128,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Hash of the account wasm every deployment uses.
    pub account_wasm: BytesN<32>,
    /// The shared passkey verifier every account is bound to.
    pub verifier: Address,
    /// The shared phone key verifier every account is bound to.
    pub phone_verifier: Address,
    /// The shared agent session verifier every account is bound to.
    pub session_verifier: Address,
    /// What every account starts with. Its owner can change them later.
    pub limits: Vec<AssetLimit>,
}

#[contracttype]
enum DataKey {
    Config,
}

const DAY_IN_LEDGERS: u32 = 17280;
const TTL_EXTEND_TO: u32 = 30 * DAY_IN_LEDGERS;
const TTL_THRESHOLD: u32 = TTL_EXTEND_TO - DAY_IN_LEDGERS;

#[contract]
pub struct IntentFactory;

#[contractimpl]
impl IntentFactory {
    /// `account_wasm` must already be uploaded to this network.
    pub fn __constructor(
        e: &Env,
        account_wasm: BytesN<32>,
        verifier: Address,
        phone_verifier: Address,
        session_verifier: Address,
        limits: Vec<AssetLimit>,
    ) -> Result<(), FactoryError> {
        // An account refuses these, so none could ever be opened.
        if limits
            .iter()
            .any(|l| l.per_payment < 0 || l.per_payment > l.daily)
        {
            return Err(FactoryError::InvalidLimit);
        }
        let config = Config {
            account_wasm,
            verifier,
            phone_verifier,
            session_verifier,
            limits,
        };
        e.storage().instance().set(&DataKey::Config, &config);
        Ok(())
    }

    pub fn config(e: &Env) -> Config {
        e.storage()
            .instance()
            .get(&DataKey::Config)
            .expect("set by the constructor")
    }

    /// The address `deploy` gives this passkey and salt, deployed or not.
    pub fn predict_address(
        e: &Env,
        key: BytesN<65>,
        salt: BytesN<32>,
    ) -> Result<Address, FactoryError> {
        Ok(deployer(e, &key, &salt)?.deployed_address())
    }

    /// Opens the account, or returns it if it is already open. Needs no
    /// authorization: the passkey the address was made from is the only owner
    /// it can get, whoever calls this.
    pub fn deploy(e: &Env, key: BytesN<65>, salt: BytesN<32>) -> Result<Address, FactoryError> {
        let deployer = deployer(e, &key, &salt)?;
        e.storage()
            .instance()
            .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        let account = deployer.deployed_address();
        if !account.exists() {
            let config = Self::config(e);
            deployer.deploy_contract(
                ContractExecutable::Wasm(config.account_wasm),
                (
                    config.verifier,
                    config.phone_verifier,
                    config.session_verifier,
                    key.clone(),
                    config.limits,
                ),
            );
            AccountDeployed {
                account: account.clone(),
                key,
            }
            .publish(e);
        }
        Ok(account)
    }
}

fn deployer(
    e: &Env,
    key: &BytesN<65>,
    salt: &BytesN<32>,
) -> Result<DeployerWithAddress, FactoryError> {
    if key.get_unchecked(0) != 0x04 {
        return Err(FactoryError::InvalidKey);
    }
    let mut seed: Bytes = key.clone().into();
    seed.append(&salt.clone().into());
    let seed = e.crypto().sha256(&seed);
    Ok(e.deployer().with_current_contract(seed))
}
