//! Device-owned Solana PDA wallet. Keys never enter program data. This program
//! accepts native Ed25519 transaction signatures; device/TEE custody of that key
//! must be independently established by I-Mortal enrollment.
// I_Mortal: this staging contract is not an admitted signing authority.
// No feature/target bypass. Cargo dependency execution needs separate admission.
compile_error!("I_Mortal_PREBUILD_SECURITY_DENIED");

use borsh::{BorshDeserialize, BorshSerialize};
use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint,
    entrypoint::ProgramResult,
    hash::hash,
    instruction::{AccountMeta, Instruction},
    program::{invoke, invoke_signed},
    program_error::ProgramError,
    pubkey::Pubkey,
    sysvar::{clock::Clock, rent::Rent, Sysvar},
};
use solana_sdk_ids::system_program;
use solana_system_interface::instruction as system_instruction;
#[cfg(not(feature = "no-entrypoint"))]
entrypoint!(process_instruction);
const WALLET_LEN: usize = 51;
const ACTION_LEN: usize = 123;
const MAX_EXPIRY: i64 = 186 * 24 * 60 * 60;
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct Wallet {
    pub version: u8,
    pub owner: [u8; 32],
    pub nonce: u64,
    pub bump: u8,
    pub epoch: u64,
    pub frozen: bool,
}
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct Action {
    pub version: u8,
    pub wallet: [u8; 32],
    pub delegate: [u8; 32],
    pub nonce: u64,
    pub expires: i64,
    pub digest: [u8; 32],
    pub epoch: u64,
    pub consumed: bool,
    pub bump: u8,
}
#[derive(BorshSerialize, BorshDeserialize)]
pub enum Command {
    Initialize,
    OwnerTransfer {
        nonce: u64,
        amount: u64,
    },
    OwnerInvoke {
        nonce: u64,
        data: Vec<u8>,
    },
    ApproveAction {
        nonce: u64,
        delegate: [u8; 32],
        digest: [u8; 32],
        expires: i64,
    },
    ExecuteAction {
        data: Vec<u8>,
    },
    RevokeAction {
        nonce: u64,
    },
    Freeze {
        nonce: u64,
        value: bool,
    },
}
fn denied() -> ProgramError {
    ProgramError::Custom(1)
}
fn write<T: BorshSerialize>(account: &AccountInfo, value: &T) -> ProgramResult {
    if !account.is_writable {
        return Err(denied());
    }
    let encoded = borsh::to_vec(value).map_err(|_| ProgramError::InvalidAccountData)?;
    let mut data = account.try_borrow_mut_data()?;
    if data.len() != encoded.len() {
        return Err(ProgramError::InvalidAccountData);
    }
    data.copy_from_slice(&encoded);
    Ok(())
}
fn wallet(program: &Pubkey, account: &AccountInfo) -> Result<Wallet, ProgramError> {
    if account.owner != program {
        return Err(denied());
    }
    let state = Wallet::try_from_slice(&account.try_borrow_data()?)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    let owner = Pubkey::new_from_array(state.owner);
    let (expected, bump) = Pubkey::find_program_address(&[b"wallet", owner.as_ref()], program);
    if state.version != 1 || expected != *account.key || state.bump != bump {
        return Err(denied());
    }
    Ok(state)
}
fn owner(actor: &AccountInfo, state: &Wallet, nonce: u64) -> ProgramResult {
    if !actor.is_signer || actor.key.to_bytes() != state.owner || state.nonce != nonce {
        return Err(denied());
    }
    Ok(())
}
fn next_nonce(state: &mut Wallet) -> ProgramResult {
    state.nonce = state
        .nonce
        .checked_add(1)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    Ok(())
}
fn create_pda<'a>(
    program: &Pubkey,
    payer: &AccountInfo<'a>,
    account: &AccountInfo<'a>,
    system: &AccountInfo<'a>,
    space: usize,
    seeds: &[&[u8]],
) -> ProgramResult {
    if *system.key != system_program::id()
        || account.owner != &system_program::id()
        || !account.data_is_empty()
        || !account.is_writable
        || !payer.is_signer
        || payer.key == account.key
    {
        return Err(denied());
    }
    let rent = Rent::get()?.minimum_balance(space);
    let missing = rent.saturating_sub(account.lamports());
    if missing > 0 {
        invoke(
            &system_instruction::transfer(payer.key, account.key, missing),
            &[payer.clone(), account.clone(), system.clone()],
        )?;
    }
    // Handles prefunded PDA addresses without allowing initialization takeover.
    invoke_signed(
        &system_instruction::allocate(account.key, space as u64),
        &[account.clone(), system.clone()],
        &[seeds],
    )?;
    invoke_signed(
        &system_instruction::assign(account.key, program),
        &[account.clone(), system.clone()],
        &[seeds],
    )
}
fn cpi<'a>(
    program: &Pubkey,
    wallet_info: &AccountInfo<'a>,
    state: &Wallet,
    target: &AccountInfo<'a>,
    remaining: &[AccountInfo<'a>],
    data: &[u8],
) -> ProgramResult {
    if target.key == program || !target.executable || remaining.len() > 32 || data.len() > 4096 {
        return Err(denied());
    }
    let mut metas = Vec::with_capacity(remaining.len());
    for account in remaining {
        if account.owner == program && account.key != wallet_info.key {
            return Err(denied());
        }
        if account.key == wallet_info.key {
            metas.push(AccountMeta::new_readonly(*account.key, true));
        } else if account.is_writable {
            metas.push(AccountMeta::new(*account.key, account.is_signer));
        } else {
            metas.push(AccountMeta::new_readonly(*account.key, account.is_signer));
        }
    }
    let ix = Instruction {
        program_id: *target.key,
        accounts: metas,
        data: data.to_vec(),
    };
    let bump = [state.bump];
    let seeds: &[&[u8]] = &[b"wallet", &state.owner, &bump];
    let mut infos = remaining.to_vec();
    infos.push(target.clone());
    invoke_signed(&ix, &infos, &[seeds])
}
pub fn action_digest(
    program: &Pubkey,
    wallet: &Pubkey,
    nonce: u64,
    target: &Pubkey,
    remaining: &[AccountInfo],
    data: &[u8],
) -> [u8; 32] {
    let mut bytes = b"I-MORTAL/SOLANA/ONE-ACTION/V1".to_vec();
    bytes.extend(program.as_ref());
    bytes.extend(wallet.as_ref());
    bytes.extend(nonce.to_le_bytes());
    bytes.extend(target.as_ref());
    bytes.extend((remaining.len() as u32).to_le_bytes());
    for a in remaining {
        bytes.extend(a.key.as_ref());
        let wallet_authority = a.key == wallet;
        bytes.push((wallet_authority || a.is_signer) as u8);
        bytes.push((!wallet_authority && a.is_writable) as u8);
    }
    bytes.extend((data.len() as u32).to_le_bytes());
    bytes.extend(data);
    hash(&bytes).to_bytes()
}
fn validate_action(
    state: &Wallet,
    action: &Action,
    delegate: &AccountInfo,
    wallet_key: &Pubkey,
    now: i64,
    digest: [u8; 32],
) -> ProgramResult {
    if state.frozen
        || action.version != 1
        || action.consumed
        || action.epoch != state.epoch
        || action.wallet != wallet_key.to_bytes()
        || !delegate.is_signer
        || action.delegate != delegate.key.to_bytes()
        || now >= action.expires
        || digest != action.digest
    {
        return Err(denied());
    }
    Ok(())
}
pub fn process_instruction(
    program: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    if data.len() > 8192 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let command =
        Command::try_from_slice(data).map_err(|_| ProgramError::InvalidInstructionData)?;
    let mut iter = accounts.iter();
    let actor = next_account_info(&mut iter)?;
    let wallet_info = next_account_info(&mut iter)?;
    if let Command::Initialize = command {
        let system = next_account_info(&mut iter)?;
        if iter.next().is_some() || !actor.is_signer {
            return Err(denied());
        }
        let (expected, bump) =
            Pubkey::find_program_address(&[b"wallet", actor.key.as_ref()], program);
        if expected != *wallet_info.key {
            return Err(denied());
        }
        let bump_bytes = [bump];
        create_pda(
            program,
            actor,
            wallet_info,
            system,
            WALLET_LEN,
            &[b"wallet", actor.key.as_ref(), &bump_bytes],
        )?;
        return write(
            wallet_info,
            &Wallet {
                version: 1,
                owner: actor.key.to_bytes(),
                nonce: 0,
                bump,
                epoch: 0,
                frozen: false,
            },
        );
    }
    let mut state = wallet(program, wallet_info)?;
    match command {
        Command::OwnerTransfer { nonce, amount } => {
            owner(actor, &state, nonce)?;
            if state.frozen || amount == 0 {
                return Err(denied());
            }
            let to = next_account_info(&mut iter)?;
            if iter.next().is_some() || to.key == wallet_info.key || !to.is_writable {
                return Err(denied());
            }
            let remaining = wallet_info
                .lamports()
                .checked_sub(amount)
                .ok_or(ProgramError::InsufficientFunds)?;
            if remaining < Rent::get()?.minimum_balance(WALLET_LEN) {
                return Err(ProgramError::InsufficientFunds);
            }
            let new_to = to
                .lamports()
                .checked_add(amount)
                .ok_or(ProgramError::ArithmeticOverflow)?;
            next_nonce(&mut state)?;
            write(wallet_info, &state)?;
            **wallet_info.try_borrow_mut_lamports()? = remaining;
            **to.try_borrow_mut_lamports()? = new_to;
            Ok(())
        }
        Command::OwnerInvoke { nonce, data } => {
            owner(actor, &state, nonce)?;
            if state.frozen {
                return Err(denied());
            }
            let target = next_account_info(&mut iter)?;
            next_nonce(&mut state)?;
            write(wallet_info, &state)?;
            cpi(program, wallet_info, &state, target, iter.as_slice(), &data)
        }
        Command::ApproveAction {
            nonce,
            delegate,
            digest,
            expires,
        } => {
            owner(actor, &state, nonce)?;
            let now = Clock::get()?.unix_timestamp;
            if state.frozen
                || delegate == [0; 32]
                || digest == [0; 32]
                || expires <= now
                || expires > now.checked_add(MAX_EXPIRY).ok_or(denied())?
            {
                return Err(denied());
            }
            let action = next_account_info(&mut iter)?;
            let system = next_account_info(&mut iter)?;
            if iter.next().is_some() {
                return Err(denied());
            }
            let nonce_bytes = nonce.to_le_bytes();
            let (expected, bump) = Pubkey::find_program_address(
                &[b"action", wallet_info.key.as_ref(), &nonce_bytes],
                program,
            );
            if expected != *action.key {
                return Err(denied());
            }
            let bump_bytes = [bump];
            create_pda(
                program,
                actor,
                action,
                system,
                ACTION_LEN,
                &[
                    b"action",
                    wallet_info.key.as_ref(),
                    &nonce_bytes,
                    &bump_bytes,
                ],
            )?;
            write(
                action,
                &Action {
                    version: 1,
                    wallet: wallet_info.key.to_bytes(),
                    delegate,
                    nonce,
                    expires,
                    digest,
                    epoch: state.epoch,
                    consumed: false,
                    bump,
                },
            )?;
            next_nonce(&mut state)?;
            write(wallet_info, &state)
        }
        Command::ExecuteAction { data } => {
            let action_info = next_account_info(&mut iter)?;
            let target = next_account_info(&mut iter)?;
            if action_info.owner != program {
                return Err(denied());
            }
            let mut action = Action::try_from_slice(&action_info.try_borrow_data()?)
                .map_err(|_| ProgramError::InvalidAccountData)?;
            let nonce = action.nonce.to_le_bytes();
            let (expected, bump) = Pubkey::find_program_address(
                &[b"action", wallet_info.key.as_ref(), &nonce],
                program,
            );
            if expected != *action_info.key || bump != action.bump {
                return Err(denied());
            }
            let digest = action_digest(
                program,
                wallet_info.key,
                action.nonce,
                target.key,
                iter.as_slice(),
                &data,
            );
            validate_action(
                &state,
                &action,
                actor,
                wallet_info.key,
                Clock::get()?.unix_timestamp,
                digest,
            )?;
            action.consumed = true;
            write(action_info, &action)?;
            cpi(program, wallet_info, &state, target, iter.as_slice(), &data)
        }
        Command::RevokeAction { nonce } => {
            owner(actor, &state, nonce)?;
            let action_info = next_account_info(&mut iter)?;
            if iter.next().is_some() || action_info.owner != program {
                return Err(denied());
            }
            let mut action = Action::try_from_slice(&action_info.try_borrow_data()?)
                .map_err(|_| ProgramError::InvalidAccountData)?;
            let action_nonce = action.nonce.to_le_bytes();
            let (expected, bump) = Pubkey::find_program_address(
                &[b"action", wallet_info.key.as_ref(), &action_nonce],
                program,
            );
            if action.wallet != wallet_info.key.to_bytes()
                || expected != *action_info.key
                || bump != action.bump
            {
                return Err(denied());
            }
            action.consumed = true;
            write(action_info, &action)?;
            next_nonce(&mut state)?;
            write(wallet_info, &state)
        }
        Command::Freeze { nonce, value } => {
            owner(actor, &state, nonce)?;
            if iter.next().is_some() {
                return Err(denied());
            }
            state.frozen = value;
            state.epoch = state
                .epoch
                .checked_add(1)
                .ok_or(ProgramError::ArithmeticOverflow)?;
            next_nonce(&mut state)?;
            write(wallet_info, &state)
        }
        Command::Initialize => Err(denied()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layouts_match_allocation() {
        assert_eq!(
            borsh::to_vec(&Wallet {
                version: 1,
                owner: [1; 32],
                nonce: 0,
                bump: 0,
                epoch: 0,
                frozen: false
            })
            .unwrap()
            .len(),
            WALLET_LEN
        );
        assert_eq!(
            borsh::to_vec(&Action {
                version: 1,
                wallet: [1; 32],
                delegate: [2; 32],
                nonce: 0,
                expires: 10,
                digest: [3; 32],
                epoch: 0,
                consumed: false,
                bump: 0
            })
            .unwrap()
            .len(),
            ACTION_LEN
        );
    }
    #[test]
    fn unsigned_owner_or_wrong_nonce_denies() {
        let k = Pubkey::new_unique();
        let o = system_program::id();
        let mut l = 0;
        let mut d = [];
        let a = AccountInfo::new(&k, false, false, &mut l, &mut d, &o, false, 0);
        let w = Wallet {
            version: 1,
            owner: k.to_bytes(),
            nonce: 2,
            bump: 0,
            epoch: 0,
            frozen: false,
        };
        assert!(owner(&a, &w, 2).is_err());
    }
    #[test]
    fn action_rejects_expiry_consumption_freeze_epoch_and_digest_changes() {
        let k = Pubkey::new_unique();
        let wallet_key = Pubkey::new_unique();
        let o = system_program::id();
        let mut l = 0;
        let mut d = [];
        let a = AccountInfo::new(&k, true, false, &mut l, &mut d, &o, false, 0);
        let mut w = Wallet {
            version: 1,
            owner: k.to_bytes(),
            nonce: 2,
            bump: 0,
            epoch: 0,
            frozen: false,
        };
        let mut p = Action {
            version: 1,
            wallet: wallet_key.to_bytes(),
            delegate: k.to_bytes(),
            nonce: 0,
            expires: 100,
            digest: [3; 32],
            epoch: 0,
            consumed: false,
            bump: 0,
        };
        assert!(validate_action(&w, &p, &a, &wallet_key, 99, [3; 32]).is_ok());
        assert!(validate_action(&w, &p, &a, &wallet_key, 100, [3; 32]).is_err());
        assert!(validate_action(&w, &p, &a, &wallet_key, 99, [4; 32]).is_err());
        p.consumed = true;
        assert!(validate_action(&w, &p, &a, &wallet_key, 99, [3; 32]).is_err());
        p.consumed = false;
        w.frozen = true;
        assert!(validate_action(&w, &p, &a, &wallet_key, 99, [3; 32]).is_err());
        w.frozen = false;
        w.epoch = 1;
        assert!(validate_action(&w, &p, &a, &wallet_key, 99, [3; 32]).is_err());
    }
    #[test]
    fn digest_binds_program_wallet_nonce_target_and_instruction() {
        let p = Pubkey::new_unique();
        let w = Pubkey::new_unique();
        let t = Pubkey::new_unique();
        let h = action_digest(&p, &w, 1, &t, &[], b"test");
        assert_ne!(h, action_digest(&p, &w, 2, &t, &[], b"test"));
        assert_ne!(h, action_digest(&p, &w, 1, &t, &[], b"other"));
        assert_ne!(h, action_digest(&p, &t, 1, &t, &[], b"test"));
    }
}
