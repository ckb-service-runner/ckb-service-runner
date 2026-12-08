//! Signing locks: locks that unlock only with a signature. An input counts as the consent of its lock hash only
//! if its lock is one of them (`spec/registry.md` §4). Shared with `csr-service-manifest` via `#[path]` (needs a
//! `mol` module at the crate root, i.e. `csr-registry/src/mol.rs`).

use crate::mol;
use ckb_std::ckb_constants::{CellField, Source};
use ckb_std::error::SysError;
use ckb_std::syscalls;

/// `secp256k1_blake160_sighash_all` as deployed in the genesis block of every CKB chain (hash type `type`):
/// `0x9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8`.
pub const SIGHASH_ALL: [u8; 32] = [
    0x9b, 0xd7, 0xe0, 0x6f, 0x3e, 0xcf, 0x4b, 0xe0, 0xf2, 0xfc, 0xd2, 0x18, 0x8b, 0x23, 0xf1, 0xb9, 0xfc, 0xc8, 0x8e, 0x5d,
    0x4b, 0x65, 0xa8, 0x63, 0x7b, 0x17, 0x72, 0x3b, 0xbd, 0xa3, 0xcc, 0xe8,
];
/// `secp256k1_blake160_multisig_all` (genesis deployment, hash type `type`):
/// `0x5c5069eb0857efc65e1bca0c07df34c31663b3622fd3876c876320fc9634e2a8`.
pub const MULTISIG_ALL: [u8; 32] = [
    0x5c, 0x50, 0x69, 0xeb, 0x08, 0x57, 0xef, 0xc6, 0x5e, 0x1b, 0xca, 0x0c, 0x07, 0xdf, 0x34, 0xc3, 0x16, 0x63, 0xb3, 0x62,
    0x2f, 0xd3, 0x87, 0x6c, 0x87, 0x63, 0x20, 0xfc, 0x96, 0x34, 0xe2, 0xa8,
];
pub const HASH_TYPE_TYPE: u8 = 1;

/// Whether this (molecule) lock script is a signing lock.
pub fn is_signing_lock(lock: &[u8]) -> bool {
    mol::script(lock).map_or(false, |(code_hash, hash_type, _)| {
        hash_type == HASH_TYPE_TYPE && (*code_hash == SIGHASH_ALL || *code_hash == MULTISIG_ALL)
    })
}

/// Whether an input has the lock hash `want` **and** its lock is a signing lock.
pub fn signed_by(want: &[u8]) -> Result<bool, SysError> {
    let mut hash = [0u8; 32];
    for i in 0.. {
        match syscalls::load_cell_by_field(&mut hash, 0, i, Source::Input, CellField::LockHash) {
            Ok(_) if hash[..] == *want => {
                // Every input with this hash has the same lock. Signing locks are at most 81 bytes long.
                let mut lock = [0u8; 128];
                return match syscalls::load_cell_by_field(&mut lock, 0, i, Source::Input, CellField::Lock) {
                    Ok(n) => Ok(is_signing_lock(&lock[..n])),
                    Err(SysError::LengthNotEnough(_)) => Ok(false),
                    Err(e) => Err(e),
                };
            }
            Ok(_) => {}
            Err(SysError::IndexOutOfBound) => break,
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}
