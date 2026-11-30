# Negative result: boundary pointers and lengths

This is not a finding. It supports the statement that no pointer or length problem was found in the host calls.

## Setup (no source file of the repository is edited)

The test is pasted into a throw-away copy of the commit.

```sh
W=$(mktemp -d) && git archive 78a411b | tar -x -C "$W" && cd "$W"
# paste the test as described below, then:
export CARGO_TARGET_DIR="$W/target"
```

**Paste into** the end of `runner/src/runtime/host.rs`:

```rust
#[cfg(test)]
mod poc_pass1_host {
    use super::*;
    use ckb_vm::machine::{DefaultCoreMachine, VERSION2};
    use ckb_vm::memory::sparse::SparseMemory;
    use ckb_vm::{CoreMachine, ISA_B, ISA_IMC, ISA_MOP};
    type Core = DefaultCoreMachine<u64, SparseMemory<u64>>;

    fn call(h: &mut Host, n: u64, a: [u64; 6]) -> (Result<u64, Error>, u64, std::time::Duration) {
        let mut m = Core::new(ISA_IMC | ISA_B | ISA_MOP, VERSION2, u64::MAX);
        m.memory_mut().store_bytes(0x1000, b"k").unwrap();
        m.set_register(A7, n);
        for (r, v) in [A0, A1, A2, A3, A4, A5].into_iter().zip(a) {
            m.set_register(r, v);
        }
        let t = std::time::Instant::now();
        let r = h.ecall(&mut m).map(|_| m.registers()[A0]);
        (r, m.cycles(), t.elapsed())
    }

    #[test]
    fn check_bad_pointers_are_errors_not_panics() {
        let tmp = crate::test_tmp();
        let vtx = VirtualTx::new(vec![1; 5000], vec![], vec![], vec![2; 10]);
        let store = Store::new(tmp.path(), &"aa".repeat(32), [7; 32], 1, 10);
        let key = secp256k1::SecretKey::from_slice(&[3; 32]).unwrap();
        let st = HostState::new(vtx, [0; 3]).with_store(store).with_signer(key, [1; 32]);
        let mut h = Host { state: Arc::new(Mutex::new(st)) };
        let vals = [0, 1, 36, 1024, 0x1000, (4 << 20) - 1, 4 << 20, 1 << 32, (1 << 32) + 1, u64::MAX - 7, u64::MAX,
            SRC_CELL_DEP, SRC_GROUP_INPUT];
        let mut n = 0u64;
        for call_no in (2041..=2042).chain([2052, 2061, 2062, 2104, 2177]).chain(2071..=2074).chain(2081..=2083)
            .chain(2091..=2092).chain([7001, 7002, 7010, 7011, 7012, 7013, 7014, 7020, 7030, 7031, 7050, 7051]) {
            let mut x = 0x9e37_79b9_7f4a_7c15u64 ^ call_no;
            for _ in 0..300 {
                let mut a = [0u64; 6];
                for v in a.iter_mut() {
                    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
                    *v = vals[(x % vals.len() as u64) as usize];
                }
                let _ = call(&mut h, call_no, a);
                n += 1;
            }
        }
        println!("{n} host calls with boundary pointers/lengths/offsets/indexes: no panic");
    }
}
```

## Command

```sh
cargo test --offline -p csr --bin csr -- --nocapture --test-threads=1 check_bad_pointers
```

## Output of my run

```text
8400 host calls with boundary pointers/lengths/offsets/indexes: no panic
ok
```

## Limits of this check

- It uses ckb-vm's `SparseMemory` through the Rust interface, like the repository's own host tests. The daemon uses the assembly
  machine; I checked its bounds checks by reading the code (`ckb-vm-0.24.15/src/memory/mod.rs`, `src/machine/asm/mod.rs`).
- 28 call numbers, 300 pseudo-random argument sets each. This is not a coverage-guided fuzzer, and results other than panics are not checked.
- `chain_read` and `cells_query` are not included (P1-2 covers `cells_query`).
