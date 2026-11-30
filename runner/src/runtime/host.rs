//! Host interface: CKB syscalls answered from the virtual transaction plus the CSR service calls
//! (7001–7099, see `spec/host-interface.md`).

use super::vtx::VirtualTx;
use crate::storage::{Put, Store, MAX_KEY_BYTES};
use ckb_vm::registers::{A0, A1, A2, A3, A4, A5, A7};
use ckb_vm::{Error, Memory, Register, SupportMachine, Syscalls};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Domain prefix of service signatures (`sign`, 7020).
pub const SIGN_DOMAIN: &[u8] = b"CSR-SERVICE-SIGN-v1\n";

pub const MAX_RESULT_BYTES: usize = 65_536;
pub const MAX_DEBUG_LINES: usize = 64;
pub const MAX_DEBUG_LINE_BYTES: usize = 1024;
/// Cycles charged per syscall (CKB uses 500).
const SYSCALL_CYCLES: u64 = 500;
/// Extra cycles for a call that makes a node RPC (chain_read, cells_query).
pub const NODE_CALL_CYCLES: u64 = 100_000;
/// Extra cycles for a call that writes to the storage (kv_put, kv_delete, kv_mark_secret, delete_on_consume).
pub const STORAGE_WRITE_CYCLES: u64 = 100_000;
/// Storage write calls per run; more return `SVC_QUOTA_EXCEEDED`.
pub const MAX_STORAGE_WRITES: u32 = 256;
/// Largest object `chain_read` hands to a service.
pub const MAX_CHAIN_READ_BYTES: usize = 1024 * 1024;
/// The debug call (2177) reads at most this many bytes looking for the terminating zero.
pub const MAX_DEBUG_SCAN: usize = 1024;
/// Most bytes one `random_bytes` (7050) call returns.
pub const MAX_RANDOM_BYTES: u64 = 1024;

/// Cycles for moving `bytes` between the VM and the host: one cycle per 4 bytes, rounded up.
pub fn data_cycles(bytes: usize) -> u64 {
    (bytes as u64).div_ceil(4)
}

// Return codes of CKB syscalls.
const SUCCESS: u64 = 0;
const INDEX_OUT_OF_BOUND: u64 = 1;
const ITEM_MISSING: u64 = 2;

// Return codes of service calls.
pub const SVC_OK: u64 = 0;
pub const SVC_MISSING: u64 = 1;
pub const SVC_NOT_SUPPORTED: u64 = 2;
pub const SVC_QUOTA_EXCEEDED: u64 = 10;
pub const SVC_TOO_LARGE: u64 = 11;
pub const SVC_INVALID_ARGUMENT: u64 = 12;
/// `kv_put`: a `delete_on_consume` rule for this key was applied before the key existed.
pub const SVC_CONSUMED: u64 = 13;

/// Tags carried in `Error::External` to stop a run with a specific status.
pub const STOP_RESULT_TOO_LARGE: &str = "csr:result_too_large";

const SRC_INPUT: u64 = 1;
const SRC_OUTPUT: u64 = 2;
const SRC_CELL_DEP: u64 = 3;
const SRC_HEADER_DEP: u64 = 4;
const SRC_GROUP_INPUT: u64 = 0x0100_0000_0000_0001;
const SRC_GROUP_OUTPUT: u64 = 0x0100_0000_0000_0002;

/// What a run collects; shared between the VM and the caller.
pub struct HostState {
    pub vtx: VirtualTx,
    pub block_info: [u64; 3],
    pub debug: Vec<String>,
    pub result: Option<Vec<u8>>,
    pub skeleton: Option<Vec<u8>>,
    /// Encrypted storage of the service; `None` makes the storage calls return 2.
    pub store: Option<Store>,
    /// Service key and code hash for `sign`; `None` makes it return 2.
    pub signer: Option<(secp256k1::SecretKey, [u8; 32])>,
    /// Node access for `chain_read` / `cells_query`; `None` (local runs) makes them return 2.
    pub chain: Option<Box<dyn ChainAccess>>,
    /// End of the run's wall time; no host call starts or waits after it. Set by `runtime::run`.
    pub deadline: Option<Instant>,
    /// Set from outside to stop the run (the service is no longer approved, or the runner shuts down).
    pub stop: Arc<AtomicBool>,
    /// A node call failed because the node cannot be reached or is behind.
    pub node_unavailable: bool,
    /// Storage write calls so far.
    storage_writes: u32,
}

/// Maximum number of out points `cells_query` returns.
pub const MAX_QUERY_RESULTS: usize = 64;

/// Why a node call gave no answer.
#[derive(Debug, PartialEq)]
pub enum ChainError {
    /// The deadline of the run has passed.
    Deadline,
    /// The node cannot be reached or is behind: the run may be tried again.
    Unavailable(String),
    Failed(String),
}

/// Blocking node access for the chain service calls (`spec/host-interface.md`). A call returns
/// `ChainError::Deadline` at `deadline` at the latest.
pub trait ChainAccess: Send {
    /// `kind` 0 = live cell output (molecule `CellOutput`), 1 = live cell data (key = 36-byte out
    /// point), 2 = header (molecule `Header`), 3 = transaction (molecule `Transaction`) (key =
    /// 32-byte hash). `Ok(None)` = not found / not live.
    fn read(
        &self,
        kind: u64,
        key: &[u8],
        deadline: Option<Instant>,
    ) -> Result<Option<Vec<u8>>, ChainError>;
    /// Live cells whose lock (`script_type` 0) or type (1) matches `script` (molecule `Script`,
    /// args as prefix): 36-byte out points, at most `MAX_QUERY_RESULTS`. `Ok(None)` = `script` is malformed.
    fn query(
        &self,
        script: &[u8],
        script_type: u64,
        deadline: Option<Instant>,
    ) -> Result<Option<Vec<[u8; 36]>>, ChainError>;
}

impl HostState {
    pub fn new(vtx: VirtualTx, block_info: [u64; 3]) -> Self {
        HostState {
            vtx,
            block_info,
            debug: Vec::new(),
            result: None,
            skeleton: None,
            store: None,
            signer: None,
            chain: None,
            deadline: None,
            stop: Arc::new(AtomicBool::new(false)),
            node_unavailable: false,
            storage_writes: 0,
        }
    }

    /// Whether the run must end now: its wall time is over, or it was stopped from outside.
    fn must_stop(&self) -> bool {
        self.stop.load(Ordering::SeqCst) || self.deadline.is_some_and(|d| Instant::now() >= d)
    }

    pub fn with_stop(mut self, stop: Arc<AtomicBool>) -> Self {
        self.stop = stop;
        self
    }

    pub fn with_store(mut self, store: Store) -> Self {
        self.store = Some(store);
        self
    }

    pub fn with_chain(mut self, chain: Box<dyn ChainAccess>) -> Self {
        self.chain = Some(chain);
        self
    }

    pub fn with_signer(mut self, key: secp256k1::SecretKey, code_hash: [u8; 32]) -> Self {
        self.signer = Some((key, code_hash));
        self
    }

    /// The result: `result_put` bytes, else the last `CSR-RESULT:0x<hex>` debug line, else empty.
    pub fn final_result(&self) -> Vec<u8> {
        if let Some(r) = &self.result {
            return r.clone();
        }
        self.debug
            .iter()
            .rev()
            .find_map(|l| l.trim_end().strip_prefix("CSR-RESULT:0x"))
            .and_then(|h| hex::decode(h).ok())
            .unwrap_or_default()
    }
}

pub struct Host {
    pub state: Arc<Mutex<HostState>>,
}

/// Writes `data[offset..]` to `addr` following CKB's partial-loading convention: `*len_ptr` holds
/// the buffer size on entry and the full data length on return.
fn write_partial<Mac: SupportMachine>(
    m: &mut Mac,
    data: &[u8],
    addr: u64,
    len_ptr: u64,
    offset: u64,
) -> Result<u64, Error> {
    let cap = m
        .memory_mut()
        .load64(&Mac::REG::from_u64(len_ptr))?
        .to_u64();
    let start = offset.min(data.len() as u64) as usize;
    let n = usize::try_from(cap)
        .unwrap_or(usize::MAX)
        .min(data.len() - start);
    m.add_cycles(data_cycles(n))?;
    copy_partial(m, data, addr, len_ptr, offset)
}

/// As `write_partial`, for data that is already charged with its full size.
fn copy_partial<Mac: SupportMachine>(
    m: &mut Mac,
    data: &[u8],
    addr: u64,
    len_ptr: u64,
    offset: u64,
) -> Result<u64, Error> {
    let cap = m
        .memory_mut()
        .load64(&Mac::REG::from_u64(len_ptr))?
        .to_u64();
    let full = data.len() as u64;
    let start = offset.min(full) as usize;
    let n = usize::try_from(cap)
        .unwrap_or(usize::MAX)
        .min(data.len() - start);
    if n > 0 {
        m.memory_mut().store_bytes(addr, &data[start..start + n])?;
    }
    m.memory_mut()
        .store64(&Mac::REG::from_u64(len_ptr), &Mac::REG::from_u64(full))?;
    Ok(SUCCESS)
}

/// Charges `bytes` of host work.
fn charge<Mac: SupportMachine>(m: &mut Mac, bytes: u64) -> Result<(), Error> {
    m.add_cycles(bytes.div_ceil(4))
}

/// Charges a storage write and counts it; false when the run has no writes left.
fn charge_write<Mac: SupportMachine>(m: &mut Mac, writes: &mut u32) -> Result<bool, Error> {
    if *writes >= MAX_STORAGE_WRITES {
        return Ok(false);
    }
    *writes += 1;
    m.add_cycles(STORAGE_WRITE_CYCLES)?;
    Ok(true)
}

fn storage_error(e: String) -> Error {
    Error::External(format!("csr:storage: {e}"))
}

/// Reads a storage key; `None` when its length is 0 or above the limit.
fn read_key<Mac: SupportMachine>(
    m: &mut Mac,
    addr: u64,
    len: u64,
) -> Result<Option<Vec<u8>>, Error> {
    if len == 0 || len as usize > MAX_KEY_BYTES {
        return Ok(None);
    }
    read_mem(m, addr, len).map(Some)
}

fn read_mem<Mac: SupportMachine>(m: &mut Mac, addr: u64, len: u64) -> Result<Vec<u8>, Error> {
    if len == 0 {
        return Ok(Vec::new());
    }
    m.add_cycles(data_cycles(usize::try_from(len).unwrap_or(usize::MAX)))?;
    Ok(m.memory_mut().load_bytes(addr, len)?.to_vec())
}

impl<Mac: SupportMachine> Syscalls<Mac> for Host {
    fn initialize(&mut self, _machine: &mut Mac) -> Result<(), Error> {
        Ok(())
    }

    fn ecall(&mut self, m: &mut Mac) -> Result<bool, Error> {
        let n = m.registers()[A7].to_u64();
        let arg = |m: &Mac, r: usize| m.registers()[r].to_u64();
        let (a0, a1, a2, a3, a4, a5) = (
            arg(m, A0),
            arg(m, A1),
            arg(m, A2),
            arg(m, A3),
            arg(m, A4),
            arg(m, A5),
        );
        let known = matches!(
            n,
            2041 | 2042
                | 2052
                | 2061
                | 2062
                | 2071..=2074
                | 2081..=2083
                | 2091
                | 2092
                | 2104
                | 2177
                | 7001..=7099
        );
        if !known {
            return Ok(false);
        }
        m.add_cycles_no_checking(SYSCALL_CYCLES)?;
        let ret = {
            let state = self.state.clone();
            let mut st = state.lock().unwrap();
            if st.must_stop() {
                return Err(Error::Pause);
            }
            self.dispatch(m, &mut st, n, [a0, a1, a2, a3, a4, a5])?
        };
        m.set_register(A0, Mac::REG::from_u64(ret));
        Ok(true)
    }
}

impl Host {
    fn dispatch<Mac: SupportMachine>(
        &mut self,
        m: &mut Mac,
        st: &mut HostState,
        n: u64,
        [a0, a1, a2, a3, a4, a5]: [u64; 6],
    ) -> Result<u64, Error> {
        Ok(match n {
            2041 => 2, // vm_version
            2042 => m.cycles(),
            2052 => {
                let d = st.vtx.script().to_molecule();
                write_partial(m, &d, a0, a1, a2)?
            }
            2061 => {
                let d = st.vtx.tx_hash;
                write_partial(m, &d, a0, a1, a2)?
            }
            2062 => {
                let d = st.vtx.script().hash();
                write_partial(m, &d, a0, a1, a2)?
            }
            // load_cell(addr, len, offset, index, source)
            2071 => match cell_at(&st.vtx, a3, a4) {
                Lookup::Cell(c) => write_partial(m, &c.output_molecule(), a0, a1, a2)?,
                Lookup::Missing(code) => code,
            },
            // load_input(addr, len, offset, index, source)
            2073 => match input_at(&st.vtx, a3, a4) {
                Lookup::Cell(_) => {
                    let mut d = Vec::with_capacity(44);
                    d.extend_from_slice(&0u64.to_le_bytes()); // since
                    d.extend_from_slice(&out_point(&st.vtx));
                    write_partial(m, &d, a0, a1, a2)?
                }
                Lookup::Missing(code) => code,
            },
            // load_witness(addr, len, offset, index, source)
            2074 => match witness_at(&st.vtx, a3, a4) {
                Ok(i) => {
                    write_partial(m, &st.vtx.witnesses[i], a0, a1, a2)?
                }
                Err(code) => code,
            },
            // load_cell_by_field(addr, len, offset, index, source, field)
            2081 => match cell_at(&st.vtx, a3, a4) {
                Lookup::Cell(c) => {
                    // The first load of a data hash pays for hashing the whole data.
                    if a5 == 1 && c.hash.get().is_none() {
                        charge(m, c.data.len() as u64)?;
                    }
                    let d: Option<Vec<u8>> = match a5 {
                        0 => Some(c.capacity.to_le_bytes().to_vec()),
                        1 => Some(c.data_hash().to_vec()),
                        2 => Some(c.lock.to_molecule()),
                        3 => Some(c.lock.hash().to_vec()),
                        4 => c.type_.as_ref().map(|s| s.to_molecule()),
                        5 => c.type_.as_ref().map(|s| s.hash().to_vec()),
                        6 => Some(c.occupied_capacity().to_le_bytes().to_vec()),
                        _ => return Ok(ITEM_MISSING),
                    };
                    match d {
                        Some(d) => write_partial(m, &d, a0, a1, a2)?,
                        None => ITEM_MISSING,
                    }
                }
                Lookup::Missing(code) => code,
            },
            // load_header / load_header_by_field: the virtual transaction has no header deps.
            2072 | 2082 => INDEX_OUT_OF_BOUND,
            // load_input_by_field(addr, len, offset, index, source, field)
            2083 => match input_at(&st.vtx, a3, a4) {
                Lookup::Cell(_) => match a5 {
                    0 => write_partial(m, &out_point(&st.vtx), a0, a1, a2)?,
                    1 => write_partial(m, &0u64.to_le_bytes(), a0, a1, a2)?,
                    _ => ITEM_MISSING,
                },
                Lookup::Missing(code) => code,
            },
            // load_cell_data_as_code(addr, memory_size, content_offset, content_size, index, source)
            2091 => match cell_at(&st.vtx, a4, a5) {
                Lookup::Cell(c) => {
                    let data = &c.data;
                    let (off, size) = (a2 as usize, a3 as usize);
                    if off > data.len() || size > data.len() - off || size as u64 > a1 {
                        return Ok(SVC_INVALID_ARGUMENT);
                    }
                    m.add_cycles(data_cycles(size))?;
                    m.memory_mut().store_bytes(a0, &data[off..off + size])?;
                    SUCCESS
                }
                Lookup::Missing(code) => code,
            },
            // load_cell_data(addr, len, offset, index, source)
            2092 => match cell_at(&st.vtx, a3, a4) {
                Lookup::Cell(c) => write_partial(m, &c.data, a0, a1, a2)?,
                Lookup::Missing(code) => code,
            },
            2104 => INDEX_OUT_OF_BOUND, // load_block_extension: no headers
            2177 => {
                let mut bytes = Vec::new();
                let mut p = a0;
                loop {
                    if p - a0 >= MAX_DEBUG_SCAN as u64 {
                        break;
                    }
                    let b = m.memory_mut().load8(&Mac::REG::from_u64(p))?.to_u8();
                    if b == 0 {
                        break;
                    }
                    if bytes.len() < MAX_DEBUG_LINE_BYTES {
                        bytes.push(b);
                    }
                    p += 1;
                }
                m.add_cycles(data_cycles(bytes.len()))?;
                if st.debug.len() < MAX_DEBUG_LINES {
                    st.debug.push(String::from_utf8_lossy(&bytes).into_owned());
                }
                return Ok(a0); // debug has no return value; keep a0 unchanged
            }
            // job_payload(addr, len_ptr, offset)
            7001 => {
                write_partial(m, &st.vtx.witnesses[0], a0, a1, a2)?;
                SVC_OK
            }
            // block_info(addr): tip number, packed epoch, median time (ms), u64 LE each
            7002 => {
                let mut d = Vec::with_capacity(24);
                for v in st.block_info {
                    d.extend_from_slice(&v.to_le_bytes());
                }
                m.add_cycles(data_cycles(d.len()))?;
                m.memory_mut().store_bytes(a0, &d)?;
                SVC_OK
            }
            // tx_skeleton_put(addr, len)
            7030 => {
                let d = read_mem(m, a0, a1)?;
                st.skeleton = Some(d);
                SVC_OK
            }
            // result_put(addr, len)
            7031 => {
                if a1 as usize > MAX_RESULT_BYTES {
                    return Err(Error::External(STOP_RESULT_TOO_LARGE.into()));
                }
                st.result = Some(read_mem(m, a0, a1)?);
                SVC_OK
            }
            // kv_get(key, key_len, addr, len_ptr, offset)
            7010 => {
                let Some(store) = &st.store else {
                    return Ok(SVC_NOT_SUPPORTED);
                };
                let Some(key) = read_key(m, a0, a1)? else {
                    return Ok(SVC_INVALID_ARGUMENT);
                };
                // The whole value is read and decrypted, however much is copied.
                charge(m, store.value_len(&key))?;
                match store.get(&key).map_err(storage_error)? {
                    Some(v) => {
                        copy_partial(m, &v, a2, a3, a4)?;
                        SVC_OK
                    }
                    None => SVC_MISSING,
                }
            }
            // kv_put(key, key_len, val, val_len)
            7011 => {
                let Some(store) = &st.store else {
                    return Ok(SVC_NOT_SUPPORTED);
                };
                if a1 as usize > MAX_KEY_BYTES || a3 as usize > crate::storage::MAX_VALUE_BYTES {
                    return Ok(SVC_TOO_LARGE);
                }
                let key = read_mem(m, a0, a1)?;
                if key.is_empty() {
                    return Ok(SVC_INVALID_ARGUMENT);
                }
                if !charge_write(m, &mut st.storage_writes)? {
                    return Ok(SVC_QUOTA_EXCEEDED);
                }
                // The old value and the rules file are read too.
                charge(m, store.value_len(&key).saturating_add(store.rules_len()))?;
                let val = read_mem(m, a2, a3)?;
                match store.put(&key, &val).map_err(storage_error)? {
                    Put::Ok => SVC_OK,
                    Put::QuotaExceeded => SVC_QUOTA_EXCEEDED,
                    Put::TooLarge => SVC_TOO_LARGE,
                    Put::InvalidArgument => SVC_INVALID_ARGUMENT,
                    Put::Consumed => SVC_CONSUMED,
                }
            }
            // kv_delete(key, key_len)
            7012 | 7013 => {
                let Some(store) = &st.store else {
                    return Ok(SVC_NOT_SUPPORTED);
                };
                let Some(key) = read_key(m, a0, a1)? else {
                    return Ok(SVC_INVALID_ARGUMENT);
                };
                if !charge_write(m, &mut st.storage_writes)? {
                    return Ok(SVC_QUOTA_EXCEEDED);
                }
                let found = if n == 7012 {
                    charge(m, store.rules_len())?;
                    store.delete(&key)
                } else {
                    // The whole value is read and written again.
                    charge(m, store.value_len(&key).saturating_mul(2))?;
                    store.mark_secret(&key)
                };
                if found.map_err(storage_error)? {
                    SVC_OK
                } else {
                    SVC_MISSING
                }
            }
            // delete_on_consume(key, key_len, outpoint)
            7014 => {
                let Some(store) = &st.store else {
                    return Ok(SVC_NOT_SUPPORTED);
                };
                let Some(key) = read_key(m, a0, a1)? else {
                    return Ok(SVC_INVALID_ARGUMENT);
                };
                let op: [u8; 36] = read_mem(m, a2, 36)?.try_into().expect("36 bytes");
                if !charge_write(m, &mut st.storage_writes)? {
                    return Ok(SVC_QUOTA_EXCEEDED);
                }
                charge(m, store.rules_len())?;
                match store.delete_on_consume(&key, &op).map_err(storage_error)? {
                    Put::Ok => SVC_OK,
                    Put::QuotaExceeded => SVC_QUOTA_EXCEEDED,
                    _ => SVC_QUOTA_EXCEEDED,
                }
            }
            // random_bytes(addr, len): `len` bytes from the operating system's CSPRNG (OsRng), in
            // every mode. The bytes go only to VM memory: never logged, captured or stored by the host.
            7050 => {
                if a1 == 0 {
                    return Ok(SVC_INVALID_ARGUMENT);
                }
                if a1 > MAX_RANDOM_BYTES {
                    return Ok(SVC_TOO_LARGE);
                }
                let mut buf = vec![0u8; a1 as usize];
                rand::RngCore::try_fill_bytes(&mut rand::rngs::OsRng, &mut buf)
                    .map_err(|e| Error::External(format!("csr:os_rng_failed: {e}")))?;
                m.add_cycles(data_cycles(buf.len()))?;
                let stored = m.memory_mut().store_bytes(a0, &buf);
                buf.iter_mut().for_each(|b| *b = 0);
                stored?;
                SVC_OK
            }
            // sign(msg32, sig_out64)
            7020 => {
                let Some((key, code_hash)) = &st.signer else {
                    return Ok(SVC_NOT_SUPPORTED);
                };
                let msg = read_mem(m, a0, 32)?;
                let mut h = Sha256::new();
                h.update(SIGN_DOMAIN);
                h.update(code_hash);
                h.update(&msg);
                let digest = secp256k1::Message::from_digest(h.finalize().into());
                let sig = secp256k1::Secp256k1::signing_only().sign_ecdsa(&digest, key);
                m.add_cycles(data_cycles(64))?;
                m.memory_mut().store_bytes(a1, &sig.serialize_compact())?;
                SVC_OK
            }
            // chain_read(kind, key, addr, len_ptr, offset)
            7003 => {
                let Some(chain) = &st.chain else {
                    return Ok(SVC_NOT_SUPPORTED);
                };
                let key_len = match a0 {
                    0 | 1 => 36,
                    2 | 3 => 32,
                    _ => return Ok(SVC_INVALID_ARGUMENT),
                };
                m.add_cycles(NODE_CALL_CYCLES)?;
                let key = read_mem(m, a1, key_len)?;
                let answer = chain.read(a0, &key, st.deadline);
                st.node_unavailable |= matches!(answer, Err(ChainError::Unavailable(_)));
                match answer.map_err(chain_error)? {
                    Some(d) if d.len() > MAX_CHAIN_READ_BYTES => SVC_TOO_LARGE,
                    Some(d) => {
                        // The size is only known now: the whole object is charged, however much is copied.
                        charge(m, d.len() as u64)?;
                        copy_partial(m, &d, a2, a3, a4)?;
                        SVC_OK
                    }
                    None => SVC_MISSING,
                }
            }
            // cells_query(script, script_len, script_type, addr, len_ptr, offset)
            7004 => {
                let Some(chain) = &st.chain else {
                    return Ok(SVC_NOT_SUPPORTED);
                };
                if a1 == 0 || a1 > 4096 || a2 > 1 {
                    return Ok(SVC_INVALID_ARGUMENT);
                }
                m.add_cycles(NODE_CALL_CYCLES)?;
                let script = read_mem(m, a0, a1)?;
                let answer = chain.query(&script, a2, st.deadline);
                st.node_unavailable |= matches!(answer, Err(ChainError::Unavailable(_)));
                match answer.map_err(chain_error)? {
                    Some(ops) => {
                        write_partial(m, &out_point_vec(&ops), a3, a4, a5)?;
                        SVC_OK
                    }
                    None => SVC_INVALID_ARGUMENT,
                }
            }
            // CRT calls and unassigned numbers: not available.
            _ => SVC_NOT_SUPPORTED,
        })
    }
}

fn chain_error(e: ChainError) -> Error {
    match e {
        ChainError::Deadline => Error::Pause,
        ChainError::Unavailable(e) | ChainError::Failed(e) => Error::External(format!("csr:chain: {}", crate::presign::printable(&e))),
    }
}

/// Molecule `OutPointVec` (fixvec: item count u32 LE, then 36-byte items).
pub fn out_point_vec(ops: &[[u8; 36]]) -> Vec<u8> {
    let mut d = (ops.len() as u32).to_le_bytes().to_vec();
    for op in ops {
        d.extend_from_slice(op);
    }
    d
}

fn out_point(vtx: &VirtualTx) -> Vec<u8> {
    let mut d = vtx.input_out_point.0.to_vec();
    d.extend_from_slice(&vtx.input_out_point.1.to_le_bytes());
    d
}

enum Lookup<'a> {
    Cell(&'a super::vtx::Cell),
    Missing(u64),
}

fn input_at(vtx: &VirtualTx, index: u64, source: u64) -> Lookup<'_> {
    match source {
        SRC_INPUT | SRC_GROUP_INPUT if index == 0 => Lookup::Cell(&vtx.input),
        SRC_INPUT | SRC_GROUP_INPUT => Lookup::Missing(INDEX_OUT_OF_BOUND),
        _ => Lookup::Missing(INDEX_OUT_OF_BOUND),
    }
}

fn cell_at(vtx: &VirtualTx, index: u64, source: u64) -> Lookup<'_> {
    match source {
        SRC_INPUT | SRC_GROUP_INPUT => input_at(vtx, index, source),
        SRC_CELL_DEP => match vtx.cell_deps.get(index as usize) {
            Some(c) => Lookup::Cell(c),
            None => Lookup::Missing(INDEX_OUT_OF_BOUND),
        },
        SRC_OUTPUT | SRC_GROUP_OUTPUT | SRC_HEADER_DEP => Lookup::Missing(INDEX_OUT_OF_BOUND),
        _ => Lookup::Missing(ITEM_MISSING),
    }
}

/// Witness index for `source`; the group contains only input 0 so group index 0 maps to witness 0.
fn witness_at(vtx: &VirtualTx, index: u64, source: u64) -> Result<usize, u64> {
    match source {
        SRC_INPUT | SRC_GROUP_INPUT if (index as usize) < vtx.witnesses.len() => Ok(index as usize),
        SRC_OUTPUT | SRC_GROUP_OUTPUT if (index as usize) < vtx.witnesses.len() => {
            Ok(index as usize)
        }
        SRC_INPUT | SRC_GROUP_INPUT | SRC_OUTPUT | SRC_GROUP_OUTPUT => Err(INDEX_OUT_OF_BOUND),
        _ => Err(ITEM_MISSING),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ckb_vm::machine::{DefaultCoreMachine, VERSION2};
    use ckb_vm::memory::sparse::SparseMemory;
    use ckb_vm::{CoreMachine, ISA_B, ISA_IMC, ISA_MOP};

    type Core = DefaultCoreMachine<u64, SparseMemory<u64>>;

    const ADDR: u64 = 0x1000;

    /// A local-mode host (no store, chain or signer), as `csr service run-local` uses.
    fn local_host() -> Host {
        Host {
            state: Arc::new(Mutex::new(HostState::new(
                super::super::vtx::VirtualTx::new(vec![], vec![], vec![], vec![]),
                [0; 3],
            ))),
        }
    }

    /// Calls `random_bytes(ADDR, len)`; returns (return code, the `len` bytes at ADDR, cycles).
    fn draw(host: &mut Host, len: u64) -> (u64, Vec<u8>, u64) {
        let mut m = Core::new(ISA_IMC | ISA_B | ISA_MOP, VERSION2, u64::MAX);
        m.set_register(A7, 7050);
        m.set_register(A0, ADDR);
        m.set_register(A1, len);
        assert!(host.ecall(&mut m).unwrap());
        let code = m.registers()[A0];
        let n = len.min(MAX_RANDOM_BYTES + 1);
        let bytes = m.memory_mut().load_bytes(ADDR, n).unwrap().to_vec();
        (code, bytes, m.cycles())
    }

    #[test]
    fn random_bytes_fills_len() {
        let mut h = local_host();
        let (code, a, cycles) = draw(&mut h, 32);
        assert_eq!(code, SVC_OK);
        assert_eq!(a.len(), 32);
        assert!(
            a.iter().any(|b| *b != 0),
            "32 random bytes are not all zero"
        );
        assert_eq!(cycles, 500 + 8);
        let (_, b, _) = draw(&mut h, 32);
        assert_ne!(a, b, "two draws differ");
        let (code, full, cycles) = draw(&mut h, MAX_RANDOM_BYTES);
        assert_eq!(code, SVC_OK);
        assert_eq!(cycles, 500 + 256);
        assert!(full.iter().any(|b| *b != 0));
    }

    #[test]
    fn random_bytes_len_zero_is_12() {
        let (code, bytes, _) = draw(&mut local_host(), 0);
        assert_eq!(code, SVC_INVALID_ARGUMENT);
        assert!(bytes.is_empty());
    }

    #[test]
    fn random_bytes_len_over_1024_is_11() {
        let (code, bytes, _) = draw(&mut local_host(), MAX_RANDOM_BYTES + 1);
        assert_eq!(code, SVC_TOO_LARGE);
        assert!(bytes.iter().all(|b| *b == 0), "nothing written");
    }

    #[test]
    fn random_bytes_local_mode_works() {
        let mut h = local_host();
        {
            let st = h.state.lock().unwrap();
            assert!(st.store.is_none() && st.chain.is_none() && st.signer.is_none());
        }
        let (code, bytes, _) = draw(&mut h, 16);
        assert_eq!(code, SVC_OK);
        assert!(bytes.iter().any(|b| *b != 0));
    }

    #[test]
    fn random_bytes_never_in_debug() {
        let mut h = local_host();
        let (_, bytes, _) = draw(&mut h, 32);
        let st = h.state.lock().unwrap();
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert!(
            st.debug.iter().all(|l| !l.contains(&hex)),
            "bytes in the debug capture"
        );
        assert!(st.result.is_none() && st.skeleton.is_none());
        let src = include_str!("host.rs");
        let arm = &src[src.find("7050 => {").unwrap()..];
        let arm = &arm[..arm.find("// sign(msg32").unwrap()];
        for forbidden in [
            "log::",
            "tracing::",
            "debug.push",
            "println!",
            "eprintln!",
            "st.result",
            "store.",
        ] {
            assert!(
                !arm.contains(forbidden),
                "random_bytes must not use {forbidden}"
            );
        }
    }

    #[test]
    fn out_point_vec_is_a_molecule_fixvec() {
        let v = out_point_vec(&[[1; 36], [2; 36]]);
        assert_eq!(v.len(), 4 + 72);
        assert_eq!(&v[..4], &2u32.to_le_bytes());
        assert_eq!(v[4 + 36], 2);
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use ckb_vm::machine::{DefaultCoreMachine, VERSION2};
    use ckb_vm::memory::sparse::SparseMemory;
    use ckb_vm::{CoreMachine, ISA_B, ISA_IMC, ISA_MOP};

    type Core = DefaultCoreMachine<u64, SparseMemory<u64>>;

    /// Makes a call with "k" at 0x1000 and zeros elsewhere; returns the result and the cycles.
    fn call(h: &mut Host, n: u64, args: [u64; 6], max_cycles: u64) -> (Result<u64, Error>, u64) {
        let mut m = Core::new(ISA_IMC | ISA_B | ISA_MOP, VERSION2, max_cycles);
        m.memory_mut().store_bytes(0x1000, b"k").unwrap();
        m.set_register(A7, n);
        for (r, v) in [A0, A1, A2, A3, A4, A5].into_iter().zip(args) {
            m.set_register(r, v);
        }
        let r = h.ecall(&mut m).map(|_| m.registers()[A0]);
        (r, m.cycles())
    }

    fn host(state: HostState) -> Host {
        Host { state: Arc::new(Mutex::new(state)) }
    }

    #[test]
    fn audit_p1_9_kv_get_charged_full_size() {
        const MIB: u64 = 1024 * 1024;
        let tmp = crate::test_tmp();
        let store = || Store::new(tmp.path(), &"aa".repeat(32), [7; 32], 2, 10);
        store().put(b"k", &vec![0; MIB as usize]).unwrap();
        assert_eq!(store().value_len(b"k"), MIB);
        assert_eq!(store().value_len(b"missing"), 0);
        let vtx = VirtualTx::new(vec![], vec![], vec![], vec![]);
        let mut h = host(HostState::new(vtx, [0; 3]).with_store(store()));

        // A buffer of length 0 (`*len_ptr` = 0): the whole value is charged.
        let get = [0x1000, 1, 0x3000, 0x2000, 0, 0];
        let full = SYSCALL_CYCLES + 1 + MIB / 4;
        let (r, cycles) = call(&mut h, 7010, get, u64::MAX);
        assert_eq!((r.unwrap(), cycles), (SVC_OK, full));
        // It is charged before the read: without the cycles, even an unreadable entry is not opened.
        for e in std::fs::read_dir(tmp.path().join("aa".repeat(32))).unwrap().flatten() {
            std::fs::write(e.path(), vec![0u8; MIB as usize]).unwrap();
        }
        let (r, _) = call(&mut h, 7010, get, full / 2);
        assert!(matches!(r, Err(Error::CyclesExceeded)), "{r:?}");
        let (r, _) = call(&mut h, 7010, get, u64::MAX);
        assert!(matches!(r, Err(Error::External(_))), "{r:?}");

        // Writes have a fixed cost and a limit per run.
        let put = [0x1000, 1, 0x1000, 1, 0, 0];
        let tmp = crate::test_tmp();
        let store = Store::new(tmp.path(), &"bb".repeat(32), [7; 32], 2, 10);
        let vtx = VirtualTx::new(vec![], vec![], vec![], vec![]);
        let mut h = host(HostState::new(vtx, [0; 3]).with_store(store));
        for _ in 0..MAX_STORAGE_WRITES {
            let (r, cycles) = call(&mut h, 7011, put, u64::MAX);
            assert_eq!(r.unwrap(), SVC_OK);
            assert!(cycles >= SYSCALL_CYCLES + STORAGE_WRITE_CYCLES, "{cycles}");
        }
        for (n, args) in [(7011, put), (7012, get), (7013, get), (7014, get)] {
            assert_eq!(call(&mut h, n, args, u64::MAX).0.unwrap(), SVC_QUOTA_EXCEEDED, "{n}");
        }
        // Reading is still possible, and nothing was deleted.
        assert_eq!(call(&mut h, 7010, get, u64::MAX).0.unwrap(), SVC_OK);
    }

    #[test]
    fn audit_p1_9_data_hash_charged_full_size() {
        let program = vec![0u8; 500_000];
        let vtx = VirtualTx::new(program.clone(), vec![], vec![], vec![]);
        let mut h = host(HostState::new(vtx, [0; 3]));
        // The data hash of the program, into a buffer of length 0.
        let load = [0x3000, 0x2000, 0, 0, SRC_CELL_DEP, 1];
        let full = SYSCALL_CYCLES + 500_000 / 4;
        // Charged before the work: without the cycles nothing is hashed.
        let (r, _) = call(&mut h, 2081, load, full - 1);
        assert!(matches!(r, Err(Error::CyclesExceeded)), "{r:?}");
        assert!(h.state.lock().unwrap().vtx.cell_deps[0].hash.get().is_none());
        let (r, cycles) = call(&mut h, 2081, load, u64::MAX);
        assert_eq!((r.unwrap(), cycles), (SUCCESS, full));
        // Computed once per cell, then reused.
        let known = h.state.lock().unwrap().vtx.cell_deps[0].hash.get().copied();
        assert_eq!(known, Some(super::super::vtx::ckb_hash(&program)));
        let (r, cycles) = call(&mut h, 2081, load, u64::MAX);
        assert_eq!((r.unwrap(), cycles), (SUCCESS, SYSCALL_CYCLES));

        // `chain_read`: the whole object is charged, and its size is limited.
        struct Node(usize);
        impl ChainAccess for Node {
            fn read(&self, _: u64, _: &[u8], _: Option<Instant>) -> Result<Option<Vec<u8>>, ChainError> {
                Ok(Some(vec![0; self.0]))
            }
            fn query(
                &self,
                _: &[u8],
                _: u64,
                _: Option<Instant>,
            ) -> Result<Option<Vec<[u8; 36]>>, ChainError> {
                Ok(None)
            }
        }
        let max = MAX_CHAIN_READ_BYTES;
        for (size, code, cost) in [(max, SVC_OK, max as u64 / 4), (max + 1, SVC_TOO_LARGE, 0)] {
            let vtx = VirtualTx::new(vec![], vec![], vec![], vec![]);
            let mut h = host(HostState::new(vtx, [0; 3]).with_chain(Box::new(Node(size))));
            let (r, cycles) = call(&mut h, 7003, [1, 0x1000, 0x3000, 0x2000, 0, 0], u64::MAX);
            assert_eq!(r.unwrap(), code);
            assert_eq!(cycles, SYSCALL_CYCLES + NODE_CALL_CYCLES + 9 + cost);
        }
    }
}
