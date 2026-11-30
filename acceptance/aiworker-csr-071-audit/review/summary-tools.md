# Pass 9 appendix: every tool item

Commit `78a411b` (v0.7.0). This is the full list for [summary.md](summary.md). Each item has one class and a one-line reason.

- **Real:** a problem that affects CSR and is reported as a finding.
- **False positive:** the reported problem does not apply to this code or build, or cannot be reached.
- **Low value:** the message is correct, but it is style, test or developer code, or has no useful security effect here.

A class applies only to the tool message. It does not mean that the line has no other problem. Style classes follow the lint type; I did not
review each style line by hand. I read the source lines of all cast lints that can truncate, wrap or lose a sign. The Clippy list
has the 360 messages with a location. The 8 "generated N warnings" lines are totals, not extra items.

| Report | Real | False positive | Low value | Total |
|---|---:|---:|---:|---:|
| `cargo-audit.txt` | 2 | 5 | 2 | 9 |
| `cargo-audit-contracts.txt` | 0 | 6 | 1 | 7 |
| `cargo-deny.txt` | 2 | 2 | 21 | 25 |
| `semgrep.txt` | 0 | 14 | 0 | 14 |
| `psscriptanalyzer.txt` | 0 | 5 | 79 | 84 |
| `clippy.txt` | 0 | 25 | 335 | 360 |
| **All** | **4** | **57** | **438** | **499** |

## cargo-audit.txt

| # | Advisory | Crate | Title | Class | Reason |
|---|---|---|---|---|---|
| 1 | RUSTSEC-2026-0620 | curve25519-dalek 4.1.3 | Scalar Multiplication Arithmetic Bug in AVX-512 Backend | False positive | Not reachable: 4.1.3 uses AVX-512 only when built with nightly Rust; the release workflow uses stable, and the advisory says a wrong result only makes a valid signature look invalid. |
| 2 | RUSTSEC-2026-0459 | libsqlite3-sys 0.38.2 | `libsqlite3-sys` via C SQLite CVE-2026-119375 | Low value | The bundled SQLite is affected, but an attacker must first write `csr.db` and its `-wal`. That needs write access to the data folder (on Windows, see P2-3). Update rusqlite. |
| 3 | RUSTSEC-2026-0382 | rustls-webpki 0.103.15 | Certificate verification may accept distrusted intermediates | Real | P9-1: this verifier checks all monitor and GitHub TLS connections, and has no check for the emSign keys. |
| 4 | RUSTSEC-2026-0592 | url 2.5.8 | Stack overflow in `Url::origin()` on nested `blob:` URLs | False positive | Not reachable: no call to `origin()` in `runner/src` or in the 300 dependency source folders searched; CSR only parses URLs. Update anyway. |
| 5 | RUSTSEC-2026-0381 | webpki-roots 1.0.9 | Bundled root certificates allow trust in distrusted emSign intermediates | Real | P9-1: the affected root is in the trust list of both HTTP clients, without name constraints. |
| 6 | RUSTSEC-2024-0436 | paste 1.0.15 | paste - no longer maintained | Low value | Unmaintained build-time macro from the CKB crates. No vulnerability is reported. |
| 7 | RUSTSEC-2026-0306 | faster-hex 0.6.1 | `hex_decode_unchecked` AVX2 path reads past `src` | False positive | Not reachable in the code checked: the CKB JSON types call `hex_decode`, which checks the length first, not `hex_decode_unchecked` directly. |
| 8 | RUSTSEC-2026-0097 | rand 0.7.3 | Rand is unsound with a custom logger using `rand::rng()` | False positive | Not reachable: the `log` feature of rand 0.7.3 is off, and the bug needs a custom logger. In the contracts workspace, it is only a build tool of the test dependencies. |
| 9 | RUSTSEC-2026-0486 | rustix 1.1.5 | xattr functions mark unwritten bytes as initialized when given a zero-length buffer | False positive | Not in the product: only test dependencies use rustix (`tempfile`, and `cacache` in the contract tests). |

## cargo-audit-contracts.txt

| # | Advisory | Crate | Title | Class | Reason |
|---|---|---|---|---|---|
| 1 | RUSTSEC-2026-0387 | crypto-bigint 0.5.5 | Multiple timing variability issues in operations intended to be constant-time | False positive | No secret is involved: the contracts use `k256` only to recover public keys (Pass 6). The other use is in the contract tests. |
| 2 | RUSTSEC-2024-0436 | paste 1.0.15 | paste - no longer maintained | Low value | Unmaintained build-time macro from the CKB crates. No vulnerability is reported. |
| 3 | RUSTSEC-2026-0306 | faster-hex 0.6.1 | `hex_decode_unchecked` AVX2 path reads past `src` | False positive | Not reachable in the code checked: the CKB JSON types call `hex_decode`, which checks the length first, not `hex_decode_unchecked` directly. |
| 4 | RUSTSEC-2026-0253 | lru 0.7.8 | Potential use-after-free due to lack of panic safety in `LruCache::pop()` | False positive | Not in the product: only `ckb-testtool`, in the contract tests, uses it. |
| 5 | RUSTSEC-2026-0186 | memmap2 0.5.10 | Unchecked pointer offset in crate `memmap2` | False positive | Not in the product: only `ckb-testtool` (through `cacache`), in the contract tests, uses it. |
| 6 | RUSTSEC-2026-0097 | rand 0.7.3 | Rand is unsound with a custom logger using `rand::rng()` | False positive | Not reachable: the `log` feature of rand 0.7.3 is off, and the bug needs a custom logger. In the contracts workspace, it is only a build tool of the test dependencies. |
| 7 | RUSTSEC-2026-0486 | rustix 1.1.5 | xattr functions mark unwritten bytes as initialized when given a zero-length buffer | False positive | Not in the product: only test dependencies use rustix (`tempfile`, and `cacache` in the contract tests). |

## cargo-deny.txt

| # | Item | Class | Reason |
|---|---|---|---|
| 1 | No config file found; default settings used | Low value | Setup message. The last line of the report lists only the advisories, bans and sources checks, not licenses. |
| 2 | found 2 duplicate entries for crate 'base64' | Low value | Two or more versions in one build. This adds code to maintain, but is not a vulnerability. |
| 3 | found 2 duplicate entries for crate 'block-buffer' | Low value | Two or more versions in one build. This adds code to maintain, but is not a vulnerability. |
| 4 | found 2 duplicate entries for crate 'cpufeatures' | Low value | Two or more versions in one build. This adds code to maintain, but is not a vulnerability. |
| 5 | found 2 duplicate entries for crate 'crypto-common' | Low value | Two or more versions in one build. This adds code to maintain, but is not a vulnerability. |
| 6 | found 2 duplicate entries for crate 'derive_more' | Low value | Two or more versions in one build. This adds code to maintain, but is not a vulnerability. |
| 7 | found 2 duplicate entries for crate 'digest' | Low value | Two or more versions in one build. This adds code to maintain, but is not a vulnerability. |
| 8 | found 2 duplicate entries for crate 'getrandom' | Low value | Two or more versions in one build. This adds code to maintain, but is not a vulnerability. |
| 9 | found 2 duplicate entries for crate 'goblin' | Low value | Two or more versions in one build. This adds code to maintain, but is not a vulnerability. |
| 10 | found 2 duplicate entries for crate 'hashbrown' | Low value | Two or more versions in one build. This adds code to maintain, but is not a vulnerability. |
| 11 | found 2 duplicate entries for crate 'rand' | Low value | Two or more versions in one build. This adds code to maintain, but is not a vulnerability. |
| 12 | found 2 duplicate entries for crate 'rand_chacha' | Low value | Two or more versions in one build. This adds code to maintain, but is not a vulnerability. |
| 13 | found 2 duplicate entries for crate 'rand_core' | Low value | Two or more versions in one build. This adds code to maintain, but is not a vulnerability. |
| 14 | found 2 duplicate entries for crate 'sha2' | Low value | Two or more versions in one build. This adds code to maintain, but is not a vulnerability. |
| 15 | found 2 duplicate entries for crate 'siphasher' | Low value | Two or more versions in one build. This adds code to maintain, but is not a vulnerability. |
| 16 | found 3 duplicate entries for crate 'syn' | Low value | Two or more versions in one build. This adds code to maintain, but is not a vulnerability. |
| 17 | found 2 duplicate entries for crate 'thiserror' | Low value | Two or more versions in one build. This adds code to maintain, but is not a vulnerability. |
| 18 | found 2 duplicate entries for crate 'thiserror-impl' | Low value | Two or more versions in one build. This adds code to maintain, but is not a vulnerability. |
| 19 | found 2 duplicate entries for crate 'wasi' | Low value | Two or more versions in one build. This adds code to maintain, but is not a vulnerability. |
| 20 | found 2 duplicate entries for crate 'windows-sys' | Low value | Two or more versions in one build. This adds code to maintain, but is not a vulnerability. |
| 21 | Bundled root certificates allow trust in distrusted emSign intermediates (RUSTSEC-2026-0381) | Real | Same item as in cargo-audit: P9-1: the affected root is in the trust list of both HTTP clients, without name constraints. |
| 22 | Certificate verification may accept distrusted intermediates (RUSTSEC-2026-0382) | Real | Same item as in cargo-audit: P9-1: this verifier checks all monitor and GitHub TLS connections, and has no check for the emSign keys. |
| 23 | `libsqlite3-sys` via C SQLite CVE-2026-119375 (RUSTSEC-2026-0459) | Low value | Same item as in cargo-audit: The bundled SQLite is affected, but an attacker must first write `csr.db` and its `-wal`. That needs write access to the data folder (on Windows, see P2-3). Update rusqlite. |
| 24 | Stack overflow in `Url::origin()` on nested `blob:` URLs (RUSTSEC-2026-0592) | False positive | Same item as in cargo-audit: Not reachable: no call to `origin()` in `runner/src` or in the 300 dependency source folders searched; CSR only parses URLs. Update anyway. |
| 25 | Scalar Multiplication Arithmetic Bug in AVX-512 Backend (RUSTSEC-2026-0620) | False positive | Same item as in cargo-audit: Not reachable: 4.1.3 uses AVX-512 only when built with nightly Rust; the release workflow uses stable, and the advisory says a wrong result only makes a valid signature look invalid. |

## semgrep.txt

| # | Location | Rule | Class | Reason |
|---|---|---|---|---|
| 1 | runner/src/main.rs:568 | args_os | False positive | Only counts the arguments, to show the Windows double-click hint. No security decision. |
| 2 | runner/src/main.rs:571 | current_exe | False positive | Only looks for `install.cmd` to show a hint. Nothing is run from this path. |
| 3 | runner/src/main.rs:591 | unsafe-usage | False positive | `umask(0o077)` uses no pointers and makes new files private. |
| 4 | services/rust/badsyscall/src/main.rs:9 | unsafe-usage | False positive | Test service: calls an unknown syscall on purpose. It runs inside the VM. |
| 5 | services/rust/csr-svc/src/lib.rs:42 | unsafe-usage | False positive | `result_put` wrapper inside the VM. Pointers and lengths come from the same Rust buffers; the host checks VM memory itself (Pass 1). |
| 6 | services/rust/csr-svc/src/lib.rs:48 | unsafe-usage | False positive | `job_payload` wrapper inside the VM. Pointers and lengths come from the same Rust buffers; the host checks VM memory itself (Pass 1). |
| 7 | services/rust/csr-svc/src/lib.rs:60 | unsafe-usage | False positive | `kv_get` wrapper inside the VM. Pointers and lengths come from the same Rust buffers; the host checks VM memory itself (Pass 1). |
| 8 | services/rust/csr-svc/src/lib.rs:78 | unsafe-usage | False positive | `kv_put` wrapper inside the VM. Pointers and lengths come from the same Rust buffers; the host checks VM memory itself (Pass 1). |
| 9 | services/rust/csr-svc/src/lib.rs:88 | unsafe-usage | False positive | `kv_delete` wrapper inside the VM. Pointers and lengths come from the same Rust buffers; the host checks VM memory itself (Pass 1). |
| 10 | services/rust/csr-svc/src/lib.rs:93 | unsafe-usage | False positive | `kv_mark_secret` wrapper inside the VM. Pointers and lengths come from the same Rust buffers; the host checks VM memory itself (Pass 1). |
| 11 | services/rust/csr-svc/src/lib.rs:98 | unsafe-usage | False positive | `delete_on_consume` wrapper inside the VM. Pointers and lengths come from the same Rust buffers; the host checks VM memory itself (Pass 1). |
| 12 | services/rust/csr-svc/src/lib.rs:108 | unsafe-usage | False positive | `sign` wrapper inside the VM. Pointers and lengths come from the same Rust buffers; the host checks VM memory itself (Pass 1). |
| 13 | services/rust/csr-svc/src/lib.rs:114 | unsafe-usage | False positive | `random_bytes` wrapper inside the VM. Pointers and lengths come from the same Rust buffers; the host checks VM memory itself (Pass 1). |
| 14 | services/rust/memhog/src/main.rs:9 | unsafe-usage | False positive | Test service: writes outside the VM memory on purpose, to test the limit. |

## psscriptanalyzer.txt

| # | Location | Rule | Class | Reason |
|---|---|---|---|---|
| 1 | scripts/uninstall.ps1:63 | PSAvoidUsingEmptyCatchBlock | Low value | Ignores a timeout while the service stops. The script then checks the exit code of `sc.exe delete`. Whole-script review: Pass 7. |
| 2 | scripts/uninstall.ps1:58 | PSAvoidOverwritingBuiltInCmdlets | Low value | The script uses its own `Remove-Service` on purpose. A clearer name would help. |
| 3 | scripts/uninstall.ps1:23 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 4 | scripts/uninstall.ps1:50 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 5 | scripts/uninstall.ps1:54 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 6 | scripts/uninstall.ps1:55 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 7 | scripts/uninstall.ps1:60 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 8 | scripts/uninstall.ps1:66 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 9 | scripts/uninstall.ps1:67 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 10 | scripts/uninstall.ps1:77 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 11 | scripts/uninstall.ps1:82 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 12 | scripts/uninstall.ps1:96 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 13 | scripts/uninstall.ps1:112 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 14 | scripts/uninstall.ps1:119 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 15 | scripts/uninstall.ps1:121 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 16 | scripts/uninstall.ps1:129 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 17 | scripts/uninstall.ps1:131 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 18 | scripts/uninstall.ps1:134 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 19 | scripts/uninstall.ps1:137 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 20 | scripts/uninstall.ps1:139 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 21 | scripts/uninstall.ps1:35 | PSUseShouldProcessForStateChangingFunctions | Low value | No `-WhatIf` support for this helper function. Not a security check. |
| 22 | scripts/uninstall.ps1:58 | PSUseShouldProcessForStateChangingFunctions | Low value | No `-WhatIf` support for this helper function. Not a security check. |
| 23 | scripts/uninstall.ps1:86 | PSUseShouldProcessForStateChangingFunctions | Low value | No `-WhatIf` support for this helper function. Not a security check. |
| 24 | scripts/install.ps1:710 | PSAvoidUsingEmptyCatchBlock | Low value | Only ignores an error when the browser is opened. |
| 25 | scripts/install.ps1:59 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 26 | scripts/install.ps1:80 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 27 | scripts/install.ps1:80 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 28 | scripts/install.ps1:81 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 29 | scripts/install.ps1:82 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 30 | scripts/install.ps1:83 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 31 | scripts/install.ps1:83 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 32 | scripts/install.ps1:307 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 33 | scripts/install.ps1:310 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 34 | scripts/install.ps1:313 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 35 | scripts/install.ps1:316 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 36 | scripts/install.ps1:317 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 37 | scripts/install.ps1:319 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 38 | scripts/install.ps1:666 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 39 | scripts/install.ps1:667 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 40 | scripts/install.ps1:669 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 41 | scripts/install.ps1:676 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 42 | scripts/install.ps1:746 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 43 | scripts/install.ps1:747 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 44 | scripts/install.ps1:748 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 45 | scripts/install.ps1:749 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 46 | scripts/install.ps1:750 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 47 | scripts/install.ps1:751 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 48 | scripts/install.ps1:755 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 49 | scripts/install.ps1:756 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 50 | scripts/install.ps1:757 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 51 | scripts/install.ps1:758 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 52 | scripts/install.ps1:759 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 53 | scripts/install.ps1:760 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 54 | scripts/install.ps1:761 | PSAvoidUsingWriteHost | Low value | Installer messages for the user. No security effect. |
| 55 | scripts/install.ps1:45 | PSReviewUnusedParameter | False positive | The parameter is used inside functions (line 246-247); the rule does not follow script scope. |
| 56 | scripts/install.ps1:46 | PSReviewUnusedParameter | False positive | The parameter is used inside functions (line 193, 252 and 290); the rule does not follow script scope. |
| 57 | scripts/install.ps1:47 | PSReviewUnusedParameter | False positive | The parameter is used inside functions (line 203 and 544); the rule does not follow script scope. |
| 58 | scripts/install.ps1:48 | PSReviewUnusedParameter | False positive | The parameter is used inside functions (line 381); the rule does not follow script scope. |
| 59 | scripts/install.ps1:50 | PSReviewUnusedParameter | False positive | The parameter is used inside functions (line 708); the rule does not follow script scope. |
| 60 | scripts/install.ps1:488 | PSUseApprovedVerbs | Low value | Naming style only. The real question about `Restrict-DataRoot` is P2-3, which this rule does not check. |
| 61 | scripts/install.ps1:83 | PSUseShouldProcessForStateChangingFunctions | Low value | No `-WhatIf` support for this helper function. Not a security check. |
| 62 | scripts/install.ps1:331 | PSUseShouldProcessForStateChangingFunctions | Low value | No `-WhatIf` support for this helper function. Not a security check. |
| 63 | scripts/install.ps1:397 | PSUseShouldProcessForStateChangingFunctions | Low value | No `-WhatIf` support for this helper function. Not a security check. |
| 64 | scripts/install.ps1:516 | PSUseShouldProcessForStateChangingFunctions | Low value | No `-WhatIf` support for this helper function. Not a security check. |
| 65 | scripts/install.ps1:528 | PSUseShouldProcessForStateChangingFunctions | Low value | No `-WhatIf` support for this helper function. Not a security check. |
| 66 | scripts/install.ps1:567 | PSUseShouldProcessForStateChangingFunctions | Low value | No `-WhatIf` support for this helper function. Not a security check. |
| 67 | scripts/install.ps1:581 | PSUseShouldProcessForStateChangingFunctions | Low value | No `-WhatIf` support for this helper function. Not a security check. |
| 68 | scripts/install.ps1:590 | PSUseShouldProcessForStateChangingFunctions | Low value | No `-WhatIf` support for this helper function. Not a security check. |
| 69 | scripts/install.ps1:611 | PSUseShouldProcessForStateChangingFunctions | Low value | No `-WhatIf` support for this helper function. Not a security check. |
| 70 | scripts/install.ps1:626 | PSUseShouldProcessForStateChangingFunctions | Low value | No `-WhatIf` support for this helper function. Not a security check. |
| 71 | scripts/install.ps1:654 | PSUseShouldProcessForStateChangingFunctions | Low value | No `-WhatIf` support for this helper function. Not a security check. |
| 72 | scripts/install.ps1:672 | PSUseShouldProcessForStateChangingFunctions | Low value | No `-WhatIf` support for this helper function. Not a security check. |
| 73 | scripts/install.ps1:693 | PSUseShouldProcessForStateChangingFunctions | Low value | No `-WhatIf` support for this helper function. Not a security check. |
| 74 | scripts/install.ps1:94 | PSUseSingularNouns | Low value | Naming style only. |
| 75 | scripts/install.ps1:158 | PSUseSingularNouns | Low value | Naming style only. |
| 76 | scripts/install.ps1:174 | PSUseSingularNouns | Low value | Naming style only. |
| 77 | scripts/install.ps1:190 | PSUseSingularNouns | Low value | Naming style only. |
| 78 | scripts/install.ps1:228 | PSUseSingularNouns | Low value | Naming style only. |
| 79 | scripts/install.ps1:243 | PSUseSingularNouns | Low value | Naming style only. |
| 80 | scripts/install.ps1:300 | PSUseSingularNouns | Low value | Naming style only. |
| 81 | scripts/install.ps1:326 | PSUseSingularNouns | Low value | Naming style only. |
| 82 | scripts/install.ps1:327 | PSUseSingularNouns | Low value | Naming style only. |
| 83 | scripts/install.ps1:445 | PSUseSingularNouns | Low value | Naming style only. |
| 84 | scripts/install.ps1:707 | PSUseSingularNouns | Low value | Naming style only. |

## clippy.txt

| # | Location | Lint | Class | Reason |
|---|---|---|---|---|
| 1 | acceptance/aiworker-csr-keeper-robustness/keeper_robustness_tests.rs:60:5 | assert_is_empty | Low value | Test code; not in the released program. |
| 2 | acceptance/aiworker-csr-keeper-robustness/keeper_robustness_tests.rs:71:5 | assert_is_empty | Low value | Test code; not in the released program. |
| 3 | acceptance/aiworker-csr-keeper-robustness/keeper_robustness_tests.rs:101:5 | assert_is_empty | Low value | Test code; not in the released program. |
| 4 | acceptance/aiworker-csr-keeper-robustness/keeper_robustness_tests.rs:144:5 | assert_is_empty | Low value | Test code; not in the released program. |
| 5 | runner/src/catalog.rs:713:9 | assert_is_empty | Low value | Style or readability only; no security effect. |
| 6 | runner/src/catalog.rs:714:9 | assert_is_empty | Low value | Style or readability only; no security effect. |
| 7 | runner/src/catalog.rs:750:9 | assert_is_empty | Low value | Style or readability only; no security effect. |
| 8 | runner/src/catalog.rs:751:9 | assert_is_empty | Low value | Style or readability only; no security effect. |
| 9 | runner/src/keeper.rs:791:9 | assert_is_empty | Low value | Style or readability only; no security effect. |
| 10 | runner/src/logs.rs:223:9 | assert_is_empty | Low value | Style or readability only; no security effect. |
| 11 | runner/src/node/r2.rs:279:9 | assert_is_empty | Low value | Style or readability only; no security effect. |
| 12 | runner/src/runtime/host.rs:630:9 | assert_is_empty | Low value | Style or readability only; no security effect. |
| 13 | runner/tests/network_api.rs:106:5 | assert_is_empty | Low value | Test code; not in the released program. |
| 14 | runner/tests/network_api.rs:114:5 | assert_is_empty | Low value | Test code; not in the released program. |
| 15 | runner/tests/ping_flows.rs:110:5 | assert_is_empty | Low value | Test code; not in the released program. |
| 16 | runner/tests/ping_flows.rs:118:5 | assert_is_empty | Low value | Test code; not in the released program. |
| 17 | acceptance/aiworker-csr-sandbox-storage/sandbox_storage_tests.rs:127:5 | assertions_on_constants | Low value | Test code; not in the released program. |
| 18 | runner/src/main.rs:458:9 | assigning_clones | Low value | Small performance hint. |
| 19 | runner/src/publish.rs:260:9 | assigning_clones | Low value | Small performance hint. |
| 20 | runner/src/publish.rs:263:9 | assigning_clones | Low value | Small performance hint. |
| 21 | runner/src/publish.rs:269:9 | assigning_clones | Low value | Small performance hint. |
| 22 | runner/src/publish.rs:272:9 | assigning_clones | Low value | Small performance hint. |
| 23 | runner/src/publish.rs:275:9 | assigning_clones | Low value | Small performance hint. |
| 24 | runner/src/publish.rs:278:9 | assigning_clones | Low value | Small performance hint. |
| 25 | runner/src/storage/mod.rs:135:13 | case_sensitive_file_extension_comparisons | Low value | CSR writes the `.e` file names itself, in lower case. |
| 26 | runner/src/storage/mod.rs:361:30 | case_sensitive_file_extension_comparisons | Low value | CSR writes the `.e` file names itself, in lower case. |
| 27 | contracts/csr-registry/src/consent.rs:125:21 | cast_lossless | Low value | The conversion loses nothing; only the style differs. |
| 28 | contracts/csr-registry/src/consent.rs:125:35 | cast_lossless | Low value | The conversion loses nothing; only the style differs. |
| 29 | contracts/csr-registry/src/consent.rs:126:22 | cast_lossless | Low value | The conversion loses nothing; only the style differs. |
| 30 | devtools/csr-dev/src/main.rs:993:53 | cast_lossless | Low value | Developer tool; not in the released program. |
| 31 | devtools/csr-dev/src/main.rs:1144:58 | cast_lossless | Low value | Developer tool; not in the released program. |
| 32 | runner/src/address.rs:24:43 | cast_lossless | Low value | The conversion loses nothing; only the style differs. |
| 33 | runner/src/address.rs:48:12 | cast_lossless | Low value | The conversion loses nothing; only the style differs. |
| 34 | runner/src/address.rs:51:31 | cast_lossless | Low value | The conversion loses nothing; only the style differs. |
| 35 | runner/src/attest.rs:59:34 | cast_lossless | Low value | The conversion loses nothing; only the style differs. |
| 36 | runner/src/attest.rs:157:42 | cast_lossless | Low value | The conversion loses nothing; only the style differs. |
| 37 | runner/src/catalog.rs:585:14 | cast_lossless | Low value | The conversion loses nothing; only the style differs. |
| 38 | runner/src/consent.rs:56:36 | cast_lossless | Low value | The conversion loses nothing; only the style differs. |
| 39 | runner/src/db.rs:431:17 | cast_lossless | Low value | The conversion loses nothing; only the style differs. |
| 40 | runner/src/identity.rs:202:25 | cast_lossless | Low value | The conversion loses nothing; only the style differs. |
| 41 | runner/src/identity.rs:204:22 | cast_lossless | Low value | The conversion loses nothing; only the style differs. |
| 42 | runner/src/identity.rs:226:22 | cast_lossless | Low value | The conversion loses nothing; only the style differs. |
| 43 | runner/src/jobs.rs:195:14 | cast_lossless | Low value | The conversion loses nothing; only the style differs. |
| 44 | runner/src/jobs.rs:197:14 | cast_lossless | Low value | The conversion loses nothing; only the style differs. |
| 45 | runner/src/jobs.rs:197:25 | cast_lossless | Low value | The conversion loses nothing; only the style differs. |
| 46 | runner/src/jobs.rs:197:36 | cast_lossless | Low value | The conversion loses nothing; only the style differs. |
| 47 | runner/src/jobs.rs:445:24 | cast_lossless | Low value | The conversion loses nothing; only the style differs. |
| 48 | runner/src/ping/protocol.rs:142:25 | cast_lossless | Low value | The conversion loses nothing; only the style differs. |
| 49 | runner/src/ping/protocol.rs:142:39 | cast_lossless | Low value | The conversion loses nothing; only the style differs. |
| 50 | acceptance/aiworker-csr-dashboard-security/dashboard_security_tests.rs:64:50 | cast_possible_truncation | Low value | Test code; not in the released program. |
| 51 | acceptance/aiworker-csr-sandbox-storage/sandbox_storage_tests.rs:23:30 | cast_possible_truncation | Low value | Test code; not in the released program. |
| 52 | acceptance/aiworker-csr-sandbox-storage/sandbox_storage_tests.rs:101:34 | cast_possible_truncation | Low value | Test code; not in the released program. |
| 53 | contracts/csr-registry/src/consent.rs:127:26 | cast_possible_truncation | False positive | The borrow step keeps the value between 0 and 255. |
| 54 | devtools/csr-dev/src/chain.rs:128:21 | cast_possible_truncation | Low value | Developer tool; not in the released program. |
| 55 | devtools/csr-dev/src/chain.rs:165:17 | cast_possible_truncation | Low value | Developer tool; not in the released program. |
| 56 | devtools/csr-dev/src/chain.rs:203:62 | cast_possible_truncation | Low value | Developer tool; not in the released program. |
| 57 | devtools/csr-dev/src/chain.rs:225:62 | cast_possible_truncation | Low value | Developer tool; not in the released program. |
| 58 | devtools/csr-dev/src/chain.rs:429:14 | cast_possible_truncation | False positive | A signature recovery ID is always 0 to 3. |
| 59 | devtools/csr-dev/src/main.rs:480:40 | cast_possible_truncation | Low value | Developer tool; not in the released program. |
| 60 | devtools/csr-dev/src/main.rs:585:13 | cast_possible_truncation | Low value | Developer tool; not in the released program. |
| 61 | devtools/csr-dev/src/main.rs:676:14 | cast_possible_truncation | False positive | A signature recovery ID is always 0 to 3. |
| 62 | devtools/csr-dev/src/main.rs:811:14 | cast_possible_truncation | False positive | A signature recovery ID is always 0 to 3. |
| 63 | devtools/csr-dev/src/main.rs:890:19 | cast_possible_truncation | Low value | Developer tool; not in the released program. |
| 64 | devtools/csr-dev/src/main.rs:893:32 | cast_possible_truncation | Low value | Developer tool; not in the released program. |
| 65 | devtools/csr-dev/src/main.rs:926:9 | cast_possible_truncation | Low value | Developer tool; not in the released program. |
| 66 | devtools/csr-dev/src/main.rs:971:10 | cast_possible_truncation | Low value | Developer tool; not in the released program. |
| 67 | runner/src/address.rs:55:22 | cast_possible_truncation | False positive | The value is masked to 8 bits or fewer, or is an index into a 32-character set. |
| 68 | runner/src/address.rs:60:22 | cast_possible_truncation | False positive | The value is masked to 8 bits or fewer, or is an index into a 32-character set. |
| 69 | runner/src/address.rs:100:63 | cast_possible_truncation | False positive | The value is masked to 8 bits or fewer, or is an index into a 32-character set. |
| 70 | runner/src/attest.rs:33:13 | cast_possible_truncation | Low value | Length or position of data in memory; it would need more than 4 GiB or 4 billion items. |
| 71 | runner/src/attest.rs:170:18 | cast_possible_truncation | Low value | Current time in milliseconds; far below the limit of the type. |
| 72 | runner/src/attest.rs:322:18 | cast_possible_truncation | False positive | A signature recovery ID is always 0 to 3. |
| 73 | runner/src/catalog.rs:31:26 | cast_possible_truncation | Low value | Length or position of data in memory; it would need more than 4 GiB or 4 billion items. |
| 74 | runner/src/catalog.rs:33:12 | cast_possible_truncation | False positive | On-chain manifests have at most 4 data cells. Even if the count wrapped, the total length would still keep the hash input unambiguous. |
| 75 | runner/src/catalog.rs:392:18 | cast_possible_truncation | Low value | Current time in milliseconds; far below the limit of the type. |
| 76 | runner/src/catalog.rs:562:10 | cast_possible_truncation | Low value | Length or position of data in memory; it would need more than 4 GiB or 4 billion items. |
| 77 | runner/src/catalog.rs:565:17 | cast_possible_truncation | Low value | Length or position of data in memory; it would need more than 4 GiB or 4 billion items. |
| 78 | runner/src/catalog.rs:588:19 | cast_possible_truncation | Low value | Length or position of data in memory; it would need more than 4 GiB or 4 billion items. |
| 79 | runner/src/catalog.rs:593:32 | cast_possible_truncation | Low value | Length or position of data in memory; it would need more than 4 GiB or 4 billion items. |
| 80 | runner/src/chain.rs:160:13 | cast_possible_truncation | Low value | A too-large cell index from the RPC wraps. A fake RPC can name any cell anyway; use `try_from` with fix A. |
| 81 | runner/src/chain.rs:248:9 | cast_possible_truncation | Low value | The index comes from the deployment file, not from an attacker. |
| 82 | runner/src/chain.rs:359:62 | cast_possible_truncation | Low value | Length or position of data in memory; it would need more than 4 GiB or 4 billion items. |
| 83 | runner/src/chain.rs:436:19 | cast_possible_truncation | Low value | Length or position of data in memory; it would need more than 4 GiB or 4 billion items. |
| 84 | runner/src/chain.rs:439:32 | cast_possible_truncation | Low value | Length or position of data in memory; it would need more than 4 GiB or 4 billion items. |
| 85 | runner/src/chain.rs:449:17 | cast_possible_truncation | Low value | Length or position of data in memory; it would need more than 4 GiB or 4 billion items. |
| 86 | runner/src/chain.rs:769:14 | cast_possible_truncation | False positive | A signature recovery ID is always 0 to 3. |
| 87 | runner/src/chain.rs:1719:27 | cast_possible_truncation | Low value | Used only to look up a JSON item. No value is lost on 64-bit, and a missing item is skipped. Request cost: P5-9. |
| 88 | runner/src/identity.rs:224:25 | cast_possible_truncation | False positive | Index into the Base58 alphabet, always below 58. |
| 89 | runner/src/jobs.rs:393:23 | cast_possible_truncation | Low value | Length or position of data in memory; it would need more than 4 GiB or 4 billion items. |
| 90 | runner/src/jobs.rs:398:36 | cast_possible_truncation | Low value | Length or position of data in memory; it would need more than 4 GiB or 4 billion items. |
| 91 | runner/src/ping/protocol.rs:148:22 | cast_possible_truncation | False positive | The borrow step keeps the value between 0 and 255. |
| 92 | runner/src/runtime/host.rs:144:17 | cast_possible_truncation | Low value | No value is lost on the 64-bit release targets (Pass 1). Use `try_from` before any 32-bit build. |
| 93 | runner/src/runtime/host.rs:145:13 | cast_possible_truncation | Low value | No value is lost on the 64-bit release targets (Pass 1). Use `try_from` before any 32-bit build. |
| 94 | runner/src/runtime/host.rs:165:20 | cast_possible_truncation | Low value | No value is lost on the 64-bit release targets (Pass 1). Use `try_from` before any 32-bit build. |
| 95 | runner/src/runtime/host.rs:304:40 | cast_possible_truncation | Low value | No value is lost on the 64-bit release targets (Pass 1). Use `try_from` before any 32-bit build. |
| 96 | runner/src/runtime/host.rs:304:53 | cast_possible_truncation | Low value | No value is lost on the 64-bit release targets (Pass 1). Use `try_from` before any 32-bit build. |
| 97 | runner/src/runtime/host.rs:366:20 | cast_possible_truncation | Low value | No value is lost on the 64-bit release targets (Pass 1). Use `try_from` before any 32-bit build. |
| 98 | runner/src/runtime/host.rs:393:20 | cast_possible_truncation | Low value | No value is lost on the 64-bit release targets (Pass 1). Use `try_from` before any 32-bit build. |
| 99 | runner/src/runtime/host.rs:393:51 | cast_possible_truncation | Low value | No value is lost on the 64-bit release targets (Pass 1). Use `try_from` before any 32-bit build. |
| 100 | runner/src/runtime/host.rs:448:41 | cast_possible_truncation | False positive | The length is checked before this cast: at most 1,024. |
| 101 | runner/src/runtime/host.rs:523:17 | cast_possible_truncation | Low value | Number of items in memory; it would need more than 4 billion items. |
| 102 | runner/src/runtime/host.rs:552:49 | cast_possible_truncation | Low value | No value is lost on the 64-bit release targets (Pass 1). Use `try_from` before any 32-bit build. |
| 103 | runner/src/runtime/host.rs:564:40 | cast_possible_truncation | Low value | No value is lost on the 64-bit release targets (Pass 1). Use `try_from` before any 32-bit build. |
| 104 | runner/src/runtime/host.rs:564:85 | cast_possible_truncation | Low value | No value is lost on the 64-bit release targets (Pass 1). Use `try_from` before any 32-bit build. |
| 105 | runner/src/runtime/host.rs:565:42 | cast_possible_truncation | Low value | No value is lost on the 64-bit release targets (Pass 1). Use `try_from` before any 32-bit build. |
| 106 | runner/src/runtime/host.rs:566:16 | cast_possible_truncation | Low value | No value is lost on the 64-bit release targets (Pass 1). Use `try_from` before any 32-bit build. |
| 107 | runner/src/runtime/vtx.rs:33:33 | cast_possible_truncation | Low value | Length or position of data in memory; it would need more than 4 GiB or 4 billion items. |
| 108 | runner/src/runtime/vtx.rs:48:28 | cast_possible_truncation | Low value | Length or position of data in memory; it would need more than 4 GiB or 4 billion items. |
| 109 | runner/src/runtime/vtx.rs:51:32 | cast_possible_truncation | Low value | Length or position of data in memory; it would need more than 4 GiB or 4 billion items. |
| 110 | runner/src/storage/mod.rs:210:30 | cast_possible_truncation | False positive | Storage keys have at most 256 bytes (checked in `put`). |
| 111 | runner/src/wallet.rs:70:18 | cast_possible_truncation | Low value | Current time in milliseconds; far below the limit of the type. |
| 112 | acceptance/aiworker-csr-keeper-robustness/keeper_robustness_tests.rs:36:5 | cast_possible_wrap | Low value | Test code; not in the released program. |
| 113 | acceptance/aiworker-csr-runner-fixes/runner_fixes_tests.rs:8:5 | cast_possible_wrap | Low value | Test code; not in the released program. |
| 114 | runner/src/catalog.rs:547:51 | cast_possible_wrap | False positive | The config allows only 1 to 168 hours. |
| 115 | runner/src/db.rs:136:18 | cast_possible_wrap | Low value | Current time in seconds; far below the limit of the type. |
| 116 | runner/src/db.rs:513:21 | cast_possible_wrap | Low value | SQLite stores `i64`, and reading it back restores the same bits. SQL totals of very large tips: see the Pass 5 table. |
| 117 | runner/src/db.rs:514:21 | cast_possible_wrap | Low value | SQLite stores `i64`, and reading it back restores the same bits. SQL totals of very large tips: see the Pass 5 table. |
| 118 | runner/src/db.rs:518:21 | cast_possible_wrap | Low value | SQLite stores `i64`, and reading it back restores the same bits. SQL totals of very large tips: see the Pass 5 table. |
| 119 | runner/src/db.rs:553:35 | cast_possible_wrap | Low value | SQLite stores `i64`, and reading it back restores the same bits. SQL totals of very large tips: see the Pass 5 table. |
| 120 | runner/src/db.rs:613:17 | cast_possible_wrap | Low value | SQLite stores `i64`, and reading it back restores the same bits. SQL totals of very large tips: see the Pass 5 table. |
| 121 | runner/src/db.rs:614:17 | cast_possible_wrap | Low value | SQLite stores `i64`, and reading it back restores the same bits. SQL totals of very large tips: see the Pass 5 table. |
| 122 | runner/src/db.rs:668:17 | cast_possible_wrap | Low value | SQLite stores `i64`, and reading it back restores the same bits. SQL totals of very large tips: see the Pass 5 table. |
| 123 | runner/src/db.rs:681:34 | cast_possible_wrap | Low value | SQLite stores `i64`, and reading it back restores the same bits. SQL totals of very large tips: see the Pass 5 table. |
| 124 | runner/src/db.rs:805:21 | cast_possible_wrap | Low value | SQLite stores `i64`, and reading it back restores the same bits. SQL totals of very large tips: see the Pass 5 table. |
| 125 | runner/src/db.rs:806:21 | cast_possible_wrap | Low value | SQLite stores `i64`, and reading it back restores the same bits. SQL totals of very large tips: see the Pass 5 table. |
| 126 | runner/src/db.rs:862:41 | cast_possible_wrap | Low value | SQLite stores `i64`, and reading it back restores the same bits. SQL totals of very large tips: see the Pass 5 table. |
| 127 | runner/src/db.rs:862:81 | cast_possible_wrap | Low value | SQLite stores `i64`, and reading it back restores the same bits. SQL totals of very large tips: see the Pass 5 table. |
| 128 | runner/src/db.rs:862:115 | cast_possible_wrap | Low value | SQLite stores `i64`, and reading it back restores the same bits. SQL totals of very large tips: see the Pass 5 table. |
| 129 | runner/src/run.rs:31:18 | cast_possible_wrap | Low value | Current time in seconds; far below the limit of the type. |
| 130 | runner/src/run.rs:667:53 | cast_possible_wrap | False positive | The config allows only 1 to 168 hours. |
| 131 | runner/tests/mock_monitor/mod.rs:54:5 | cast_possible_wrap | Low value | Test code; not in the released program. |
| 132 | runner/src/chain.rs:114:13 | cast_precision_loss | Low value | Only for amounts shown in messages. Transaction amounts use integers. |
| 133 | runner/src/chain.rs:114:26 | cast_precision_loss | Low value | Only for amounts shown in messages. Transaction amounts use integers. |
| 134 | runner/src/chain.rs:1001:13 | cast_precision_loss | Low value | Only for amounts shown in messages. Transaction amounts use integers. |
| 135 | runner/src/chain.rs:1001:27 | cast_precision_loss | Low value | Only for amounts shown in messages. Transaction amounts use integers. |
| 136 | runner/src/chain.rs:1002:13 | cast_precision_loss | Low value | Only for amounts shown in messages. Transaction amounts use integers. |
| 137 | runner/src/chain.rs:1002:27 | cast_precision_loss | Low value | Only for amounts shown in messages. Transaction amounts use integers. |
| 138 | runner/src/jobs.rs:117:10 | cast_precision_loss | Low value | Rounding in the job ranking. The real ranking problem is P5-3, which this lint does not check. |
| 139 | runner/src/jobs.rs:117:45 | cast_precision_loss | Low value | Rounding in the job ranking. The real ranking problem is P5-3, which this lint does not check. |
| 140 | runner/src/publish.rs:156:13 | cast_precision_loss | Low value | Only for amounts shown in messages. Transaction amounts use integers. |
| 141 | runner/src/publish.rs:156:27 | cast_precision_loss | Low value | Only for amounts shown in messages. Transaction amounts use integers. |
| 142 | runner/src/publish.rs:157:13 | cast_precision_loss | Low value | Only for amounts shown in messages. Transaction amounts use integers. |
| 143 | runner/src/publish.rs:157:27 | cast_precision_loss | Low value | Only for amounts shown in messages. Transaction amounts use integers. |
| 144 | runner/src/resources.rs:66:21 | cast_precision_loss | False positive | A number of CPU cores is exact as `f64`. |
| 145 | runner/src/wallet.rs:134:9 | cast_precision_loss | Low value | Only for amounts shown in messages. Transaction amounts use integers. |
| 146 | runner/src/wallet.rs:134:25 | cast_precision_loss | Low value | Only for amounts shown in messages. Transaction amounts use integers. |
| 147 | runner/src/wallet.rs:166:9 | cast_precision_loss | Low value | Only for amounts shown in messages. Transaction amounts use integers. |
| 148 | runner/src/wallet.rs:166:23 | cast_precision_loss | Low value | Only for amounts shown in messages. Transaction amounts use integers. |
| 149 | contracts/csr-registry/src/consent.rs:127:26 | cast_sign_loss | False positive | The borrow step keeps the value between 0 and 255. |
| 150 | devtools/csr-dev/src/chain.rs:429:14 | cast_sign_loss | False positive | A signature recovery ID is always 0 to 3. |
| 151 | devtools/csr-dev/src/main.rs:676:14 | cast_sign_loss | False positive | A signature recovery ID is always 0 to 3. |
| 152 | devtools/csr-dev/src/main.rs:811:14 | cast_sign_loss | False positive | A signature recovery ID is always 0 to 3. |
| 153 | runner/src/attest.rs:322:18 | cast_sign_loss | False positive | A signature recovery ID is always 0 to 3. |
| 154 | runner/src/chain.rs:769:14 | cast_sign_loss | False positive | A signature recovery ID is always 0 to 3. |
| 155 | runner/src/chain.rs:769:14 | cast_sign_loss | False positive | A signature recovery ID is always 0 to 3. |
| 156 | runner/src/db.rs:120:23 | cast_sign_loss | Low value | Reads back a `u64` that was stored as `i64`; the bits stay the same. SQL totals of very large tips: see the Pass 5 table. |
| 157 | runner/src/db.rs:121:21 | cast_sign_loss | Low value | Reads back a `u64` that was stored as `i64`; the bits stay the same. SQL totals of very large tips: see the Pass 5 table. |
| 158 | runner/src/db.rs:124:53 | cast_sign_loss | Low value | Reads back a `u64` that was stored as `i64`; the bits stay the same. SQL totals of very large tips: see the Pass 5 table. |
| 159 | runner/src/db.rs:129:60 | cast_sign_loss | Low value | Reads back a `u64` that was stored as `i64`; the bits stay the same. SQL totals of very large tips: see the Pass 5 table. |
| 160 | runner/src/db.rs:398:22 | cast_sign_loss | Low value | Reads back a `u64` that was stored as `i64`; the bits stay the same. SQL totals of very large tips: see the Pass 5 table. |
| 161 | runner/src/db.rs:398:50 | cast_sign_loss | Low value | Reads back a `u64` that was stored as `i64`; the bits stay the same. SQL totals of very large tips: see the Pass 5 table. |
| 162 | runner/src/db.rs:533:60 | cast_sign_loss | Low value | Reads back a `u64` that was stored as `i64`; the bits stay the same. SQL totals of very large tips: see the Pass 5 table. |
| 163 | runner/src/db.rs:592:35 | cast_sign_loss | Low value | Reads back a `u64` that was stored as `i64`; the bits stay the same. SQL totals of very large tips: see the Pass 5 table. |
| 164 | runner/src/db.rs:593:33 | cast_sign_loss | Low value | Reads back a `u64` that was stored as `i64`; the bits stay the same. SQL totals of very large tips: see the Pass 5 table. |
| 165 | runner/src/db.rs:827:35 | cast_sign_loss | Low value | Reads back a `u64` that was stored as `i64`; the bits stay the same. SQL totals of very large tips: see the Pass 5 table. |
| 166 | runner/src/db.rs:828:28 | cast_sign_loss | Low value | Reads back a `u64` that was stored as `i64`; the bits stay the same. SQL totals of very large tips: see the Pass 5 table. |
| 167 | runner/src/db.rs:886:22 | cast_sign_loss | Low value | Reads back a `u64` that was stored as `i64`; the bits stay the same. SQL totals of very large tips: see the Pass 5 table. |
| 168 | runner/src/db.rs:886:50 | cast_sign_loss | Low value | Reads back a `u64` that was stored as `i64`; the bits stay the same. SQL totals of very large tips: see the Pass 5 table. |
| 169 | runner/src/db.rs:905:34 | cast_sign_loss | Low value | Reads back a `u64` that was stored as `i64`; the bits stay the same. SQL totals of very large tips: see the Pass 5 table. |
| 170 | runner/src/db.rs:906:66 | cast_sign_loss | Low value | Reads back a `u64` that was stored as `i64`; the bits stay the same. SQL totals of very large tips: see the Pass 5 table. |
| 171 | runner/src/db.rs:907:71 | cast_sign_loss | Low value | Reads back a `u64` that was stored as `i64`; the bits stay the same. SQL totals of very large tips: see the Pass 5 table. |
| 172 | runner/src/ping/protocol.rs:148:22 | cast_sign_loss | False positive | The borrow step keeps the value between 0 and 255. |
| 173 | runner/src/catalog.rs:741:25 | cloned_ref_to_slice_refs | Low value | Style or readability only; no security effect. |
| 174 | runner/src/run.rs:372:33 | default_trait_access | Low value | Style or readability only; no security effect. |
| 175 | runner/src/run.rs:382:20 | default_trait_access | Low value | Style or readability only; no security effect. |
| 176 | runner/src/run.rs:383:24 | default_trait_access | Low value | Style or readability only; no security effect. |
| 177 | runner/src/run.rs:384:19 | default_trait_access | Low value | Style or readability only; no security effect. |
| 178 | runner/src/run.rs:385:24 | default_trait_access | Low value | Style or readability only; no security effect. |
| 179 | runner/src/run.rs:386:17 | default_trait_access | Low value | Style or readability only; no security effect. |
| 180 | runner/src/run.rs:390:26 | default_trait_access | Low value | Style or readability only; no security effect. |
| 181 | runner/src/run.rs:391:26 | default_trait_access | Low value | Style or readability only; no security effect. |
| 182 | runner/src/run.rs:392:23 | default_trait_access | Low value | Style or readability only; no security effect. |
| 183 | runner/src/run.rs:435:79 | default_trait_access | Low value | Style or readability only; no security effect. |
| 184 | runner/tests/mock_monitor/mod.rs:271:72 | default_trait_access | Low value | Test code; not in the released program. |
| 185 | devtools/csr-dev/src/chain.rs:183:25 | doc_markdown | Low value | Developer tool; not in the released program. |
| 186 | devtools/csr-dev/src/keys.rs:1:18 | doc_markdown | Low value | Developer tool; not in the released program. |
| 187 | devtools/csr-dev/src/main.rs:79:17 | doc_markdown | Low value | Developer tool; not in the released program. |
| 188 | devtools/csr-dev/src/main.rs:91:13 | doc_markdown | Low value | Developer tool; not in the released program. |
| 189 | devtools/csr-dev/src/main.rs:114:48 | doc_markdown | Low value | Developer tool; not in the released program. |
| 190 | devtools/csr-dev/src/main.rs:122:10 | doc_markdown | Low value | Developer tool; not in the released program. |
| 191 | devtools/csr-dev/src/main.rs:154:46 | doc_markdown | Low value | Developer tool; not in the released program. |
| 192 | runner/src/chain.rs:334:21 | doc_markdown | Low value | Comment formatting only. |
| 193 | runner/src/chain.rs:991:25 | doc_markdown | Low value | Comment formatting only. |
| 194 | runner/src/identity.rs:399:7 | doc_markdown | Low value | Comment formatting only. |
| 195 | runner/src/identity.rs:399:18 | doc_markdown | Low value | Comment formatting only. |
| 196 | runner/src/identity.rs:399:53 | doc_markdown | Low value | Comment formatting only. |
| 197 | runner/src/identity.rs:399:74 | doc_markdown | Low value | Comment formatting only. |
| 198 | runner/src/identity.rs:399:85 | doc_markdown | Low value | Comment formatting only. |
| 199 | runner/src/identity.rs:420:58 | doc_markdown | Low value | Comment formatting only. |
| 200 | runner/src/main.rs:206:15 | doc_markdown | Low value | Comment formatting only. |
| 201 | runner/src/main.rs:206:35 | doc_markdown | Low value | Comment formatting only. |
| 202 | runner/src/main.rs:206:76 | doc_markdown | Low value | Comment formatting only. |
| 203 | runner/src/main.rs:298:13 | doc_markdown | Low value | Comment formatting only. |
| 204 | runner/src/main.rs:302:43 | doc_markdown | Low value | Comment formatting only. |
| 205 | runner/src/main.rs:307:56 | doc_markdown | Low value | Comment formatting only. |
| 206 | runner/src/main.rs:377:39 | doc_markdown | Low value | Comment formatting only. |
| 207 | runner/src/main.rs:389:19 | doc_markdown | Low value | Comment formatting only. |
| 208 | runner/src/monitor/mod.rs:101:9 | doc_markdown | Low value | Comment formatting only. |
| 209 | runner/src/ping/protocol.rs:56:29 | doc_markdown | Low value | Comment formatting only. |
| 210 | runner/src/ping/protocol.rs:56:42 | doc_markdown | Low value | Comment formatting only. |
| 211 | runner/src/runtime/host.rs:19:52 | doc_markdown | Low value | Comment formatting only. |
| 212 | runner/src/runtime/host.rs:19:64 | doc_markdown | Low value | Comment formatting only. |
| 213 | runner/src/update.rs:198:16 | doc_markdown | Low value | Comment formatting only. |
| 214 | acceptance/aiworker-csr-dashboard-security/dashboard_security_tests.rs:101:28 | duration_suboptimal_units | Low value | Test code; not in the released program. |
| 215 | runner/src/monitor/mod.rs:328:37 | duration_suboptimal_units | Low value | Style or readability only; no security effect. |
| 216 | runner/src/ping/outbound.rs:130:37 | duration_suboptimal_units | Low value | Style or readability only; no security effect. |
| 217 | runner/src/run.rs:23:34 | duration_suboptimal_units | Low value | Style or readability only; no security effect. |
| 218 | runner/src/update.rs:35:43 | duration_suboptimal_units | Low value | Style or readability only; no security effect. |
| 219 | runner/src/web/auth.rs:29:31 | duration_suboptimal_units | Low value | Style or readability only; no security effect. |
| 220 | runner/src/web/auth.rs:32:36 | duration_suboptimal_units | Low value | Style or readability only; no security effect. |
| 221 | devtools/csr-dev/src/chain.rs:193:31 | explicit_into_iter_loop | Low value | Developer tool; not in the released program. |
| 222 | runner/src/chain.rs:346:27 | explicit_into_iter_loop | Low value | Style or readability only; no security effect. |
| 223 | runner/src/catalog.rs:115:14 | explicit_iter_loop | Low value | Style or readability only; no security effect. |
| 224 | runner/src/identity.rs:203:18 | explicit_iter_loop | Low value | Style or readability only; no security effect. |
| 225 | runner/src/identity.rs:225:18 | explicit_iter_loop | Low value | Style or readability only; no security effect. |
| 226 | runner/src/runtime/host.rs:657:27 | format_collect | Low value | Style or readability only; no security effect. |
| 227 | runner/src/monitor/mod.rs:159:13 | format_push_string | Low value | Style or readability only; no security effect. |
| 228 | runner/src/catalog.rs:433:15 | if_not_else | Low value | Style or readability only; no security effect. |
| 229 | runner/src/ping/inbound.rs:123:22 | if_not_else | Low value | Style or readability only; no security effect. |
| 230 | runner/src/identity.rs:55:20 | ignored_unit_patterns | Low value | Style or readability only; no security effect. |
| 231 | runner/src/main.rs:616:32 | ignored_unit_patterns | Low value | Style or readability only; no security effect. |
| 232 | runner/src/run.rs:88:9 | ignored_unit_patterns | Low value | Style or readability only; no security effect. |
| 233 | runner/src/run.rs:777:9 | ignored_unit_patterns | Low value | Style or readability only; no security effect. |
| 234 | runner/src/run.rs:784:25 | ignored_unit_patterns | Low value | Style or readability only; no security effect. |
| 235 | runner/src/update.rs:447:13 | ignored_unit_patterns | Low value | Style or readability only; no security effect. |
| 236 | runner/src/wallet.rs:76:20 | ignored_unit_patterns | Low value | Style or readability only; no security effect. |
| 237 | runner/src/catalog.rs:425:5 | items_after_statements | Low value | Style or readability only; no security effect. |
| 238 | runner/src/catalog.rs:426:5 | items_after_statements | Low value | Style or readability only; no security effect. |
| 239 | runner/src/run.rs:258:9 | items_after_statements | Low value | Style or readability only; no security effect. |
| 240 | runner/src/main.rs:69:1 | large_enum_variant | Low value | Memory layout hint. |
| 241 | runner/src/main.rs:284:1 | large_enum_variant | Low value | Memory layout hint. |
| 242 | runner/src/identity.rs:214:16 | manual_repeat_n | Low value | Style or readability only; no security effect. |
| 243 | runner/src/catalog.rs:612:17 | manual_string_new | Low value | Style or readability only; no security effect. |
| 244 | runner/src/catalog.rs:614:18 | manual_string_new | Low value | Style or readability only; no security effect. |
| 245 | runner/src/catalog.rs:672:17 | manual_string_new | Low value | Style or readability only; no security effect. |
| 246 | runner/src/web/auth.rs:124:17 | many_single_char_names | Low value | Style or readability only; no security effect. |
| 247 | devtools/csr-dev/src/chain.rs:70:24 | map_unwrap_or | Low value | Developer tool; not in the released program. |
| 248 | devtools/csr-dev/src/main.rs:850:20 | map_unwrap_or | Low value | Developer tool; not in the released program. |
| 249 | runner/src/attest.rs:168:5 | map_unwrap_or | Low value | Other way to write the same default value. |
| 250 | runner/src/catalog.rs:390:5 | map_unwrap_or | Low value | Other way to write the same default value. |
| 251 | runner/src/chain.rs:49:25 | map_unwrap_or | Low value | Other way to write the same default value. |
| 252 | runner/src/chain.rs:1754:27 | map_unwrap_or | Low value | Other way to write the same default value. The unchecked sum here is P1-16, which this lint does not check. |
| 253 | runner/src/db.rs:134:5 | map_unwrap_or | Low value | Other way to write the same default value. |
| 254 | runner/src/logs.rs:193:13 | map_unwrap_or | Low value | Other way to write the same default value. |
| 255 | runner/src/monitor/mod.rs:310:23 | map_unwrap_or | Low value | Other way to write the same default value. |
| 256 | runner/src/password.rs:19:5 | map_unwrap_or | Low value | Other way to write the same default value. |
| 257 | runner/src/renew.rs:35:17 | map_unwrap_or | Low value | Other way to write the same default value. |
| 258 | runner/src/resources.rs:68:37 | map_unwrap_or | Low value | Other way to write the same default value. |
| 259 | runner/src/resources.rs:84:20 | map_unwrap_or | Low value | Other way to write the same default value. |
| 260 | runner/src/run.rs:29:5 | map_unwrap_or | Low value | Other way to write the same default value. |
| 261 | runner/src/run.rs:203:20 | map_unwrap_or | Low value | Other way to write the same default value. |
| 262 | runner/src/run.rs:217:39 | map_unwrap_or | Low value | Other way to write the same default value. |
| 263 | runner/src/run.rs:503:20 | map_unwrap_or | Low value | Other way to write the same default value. |
| 264 | runner/src/run.rs:571:34 | map_unwrap_or | Low value | Other way to write the same default value. |
| 265 | runner/src/runtime/vtx.rs:88:15 | map_unwrap_or | Low value | Other way to write the same default value. |
| 266 | runner/src/storage/mod.rs:229:19 | map_unwrap_or | Low value | Other way to write the same default value. |
| 267 | runner/src/storage/mod.rs:241:22 | map_unwrap_or | Low value | Other way to write the same default value. |
| 268 | runner/src/storage/mod.rs:425:27 | map_unwrap_or | Low value | Other way to write the same default value. |
| 269 | runner/src/update.rs:217:21 | map_unwrap_or | Low value | Other way to write the same default value. |
| 270 | runner/src/wallet.rs:17:5 | map_unwrap_or | Low value | Other way to write the same default value. |
| 271 | runner/src/wallet.rs:28:22 | map_unwrap_or | Low value | Other way to write the same default value. |
| 272 | runner/src/wallet.rs:68:17 | map_unwrap_or | Low value | Other way to write the same default value. |
| 273 | runner/src/web/operator.rs:45:22 | map_unwrap_or | Low value | Other way to write the same default value. |
| 274 | runner/src/web/routes.rs:105:17 | map_unwrap_or | Low value | Other way to write the same default value. |
| 275 | runner/tests/mock_monitor/mod.rs:45:13 | map_unwrap_or | Low value | Test code; not in the released program. |
| 276 | runner/src/update.rs:206:22 | match_bool | Low value | Style or readability only; no security effect. |
| 277 | runner/src/registry.rs:256:9 | match_same_arms | Low value | Equal match arms; readability only. |
| 278 | runner/src/runtime/host.rs:290:13 | match_same_arms | Low value | Equal match arms; readability only. |
| 279 | runner/src/runtime/host.rs:435:21 | match_same_arms | Low value | Equal match arms; readability only. |
| 280 | runner/src/runtime/host.rs:544:9 | match_same_arms | Low value | Equal match arms; readability only. |
| 281 | runner/tests/node_identity.rs:57:13 | match_same_arms | Low value | Test code; not in the released program. |
| 282 | runner/src/main.rs:406:8 | must_use_candidate | Low value | Style or readability only; no security effect. |
| 283 | runner/src/catalog.rs:34:5 | needless_for_each | Low value | Style or readability only; no security effect. |
| 284 | runner/src/catalog.rs:596:5 | needless_for_each | Low value | Style or readability only; no security effect. |
| 285 | runner/src/jobs.rs:401:9 | needless_for_each | Low value | Style or readability only; no security effect. |
| 286 | runner/src/runtime/host.rs:453:17 | needless_for_each | Low value | Style or readability only; no security effect. |
| 287 | devtools/csr-dev/src/rpc.rs:23:46 | needless_pass_by_value | Low value | Developer tool; not in the released program. |
| 288 | runner/src/catalog.rs:564:21 | needless_pass_by_value | Low value | Possible extra copy or move; no security effect. |
| 289 | runner/src/publish.rs:66:24 | needless_pass_by_value | Low value | Possible extra copy or move; no security effect. |
| 290 | runner/src/publish.rs:131:11 | needless_pass_by_value | Low value | Possible extra copy or move; no security effect. |
| 291 | runner/src/publish.rs:132:12 | needless_pass_by_value | Low value | Possible extra copy or move; no security effect. |
| 292 | runner/src/runtime/host.rs:155:21 | needless_pass_by_value | Low value | Possible extra copy or move; no security effect. |
| 293 | runner/src/runtime/host.rs:517:19 | needless_pass_by_value | Low value | Possible extra copy or move; no security effect. |
| 294 | runner/src/web/operator.rs:23:32 | needless_pass_by_value | Low value | Possible extra copy or move; no security effect. |
| 295 | runner/src/web/routes.rs:241:16 | needless_pass_by_value | Low value | Possible extra copy or move; no security effect. |
| 296 | runner/tests/run_basic.rs:22:18 | needless_pass_by_value | Low value | Test code; not in the released program. |
| 297 | runner/src/catalog.rs:543:49 | redundant_closure | Low value | Style or readability only; no security effect. |
| 298 | runner/src/registry.rs:297:41 | redundant_closure | Low value | Style or readability only; no security effect. |
| 299 | runner/src/run.rs:653:54 | redundant_closure | Low value | Style or readability only; no security effect. |
| 300 | runner/src/chain.rs:1065:49 | redundant_closure_for_method_calls | Low value | Style or readability only; no security effect. |
| 301 | runner/src/chain.rs:1853:50 | redundant_closure_for_method_calls | Low value | Style or readability only; no security effect. |
| 302 | runner/src/publish.rs:188:45 | redundant_closure_for_method_calls | Low value | Style or readability only; no security effect. |
| 303 | runner/src/runtime/host.rs:277:51 | redundant_closure_for_method_calls | Low value | Style or readability only; no security effect. |
| 304 | runner/src/runtime/mod.rs:162:38 | redundant_closure_for_method_calls | Low value | Style or readability only; no security effect. |
| 305 | runner/src/runtime/vtx.rs:73:18 | redundant_closure_for_method_calls | Low value | Style or readability only; no security effect. |
| 306 | runner/tests/mock_monitor/mod.rs:272:53 | redundant_closure_for_method_calls | Low value | Test code; not in the released program. |
| 307 | devtools/csr-dev/src/chain.rs:68:1 | ref_option | Low value | Developer tool; not in the released program. |
| 308 | runner/src/publish.rs:236:1 | ref_option | Low value | Style or readability only; no security effect. |
| 309 | runner/src/web/operator.rs:138:27 | result_large_err | Low value | Memory layout hint. |
| 310 | runner/src/catalog.rs:362:17 | semicolon_if_nothing_returned | Low value | Style or readability only; no security effect. |
| 311 | runner/src/consent.rs:29:9 | semicolon_if_nothing_returned | Low value | Style or readability only; no security effect. |
| 312 | runner/src/ping/outbound.rs:238:21 | semicolon_if_nothing_returned | Low value | Style or readability only; no security effect. |
| 313 | runner/src/ping/outbound.rs:241:21 | semicolon_if_nothing_returned | Low value | Style or readability only; no security effect. |
| 314 | runner/src/ping/outbound.rs:244:21 | semicolon_if_nothing_returned | Low value | Style or readability only; no security effect. |
| 315 | runner/src/run.rs:583:29 | semicolon_if_nothing_returned | Low value | Style or readability only; no security effect. |
| 316 | runner/src/update.rs:453:17 | semicolon_if_nothing_returned | Low value | Style or readability only; no security effect. |
| 317 | runner/tests/mock_monitor/mod.rs:106:21 | semicolon_if_nothing_returned | Low value | Test code; not in the released program. |
| 318 | runner/tests/mock_monitor/mod.rs:194:17 | semicolon_if_nothing_returned | Low value | Test code; not in the released program. |
| 319 | runner/src/monitor/mod.rs:301:17 | similar_names | Low value | Style or readability only; no security effect. |
| 320 | runner/src/catalog.rs:441:5 | single_match | Low value | Style or readability only; no security effect. |
| 321 | devtools/csr-dev/src/main.rs:397:52 | single_match_else | Low value | Developer tool; not in the released program. |
| 322 | devtools/csr-dev/src/main.rs:651:21 | single_match_else | Low value | Developer tool; not in the released program. |
| 323 | runner/src/keeper.rs:298:23 | single_match_else | Low value | Style or readability only; no security effect. |
| 324 | runner/src/keeper.rs:356:23 | single_match_else | Low value | Style or readability only; no security effect. |
| 325 | runner/src/main.rs:856:31 | single_match_else | Low value | Style or readability only; no security effect. |
| 326 | runner/src/ping/inbound.rs:126:9 | single_match_else | Low value | Style or readability only; no security effect. |
| 327 | runner/src/web/operator.rs:193:15 | single_match_else | Low value | Style or readability only; no security effect. |
| 328 | acceptance/aiworker-fix-runner-delete-on-consume/consumed_watch_tests.rs:49:5 | stable_sort_primitive | Low value | Test code; not in the released program. |
| 329 | runner/src/storage/mod.rs:458:5 | stable_sort_primitive | Low value | Style or readability only; no security effect. |
| 330 | runner/src/resources.rs:11:1 | struct_field_names | Low value | Style or readability only; no security effect. |
| 331 | runner/src/resources.rs:18:1 | struct_field_names | Low value | Style or readability only; no security effect. |
| 332 | runner/src/runtime/mod.rs:50:1 | struct_field_names | Low value | Style or readability only; no security effect. |
| 333 | devtools/csr-dev/src/main.rs:307:1 | too_many_lines | Low value | Developer tool; not in the released program. |
| 334 | runner/src/chain.rs:1340:5 | too_many_lines | Low value | Long function: harder to review, but not a flaw. |
| 335 | runner/src/chain.rs:1745:5 | too_many_lines | Low value | Long function: harder to review, but not a flaw. |
| 336 | runner/src/config.rs:441:5 | too_many_lines | Low value | Long function: harder to review, but not a flaw. |
| 337 | runner/src/db.rs:163:5 | too_many_lines | Low value | Long function: harder to review, but not a flaw. |
| 338 | runner/src/keeper.rs:507:5 | too_many_lines | Low value | Long function: harder to review, but not a flaw. |
| 339 | runner/src/main.rs:584:1 | too_many_lines | Low value | Long function: harder to review, but not a flaw. |
| 340 | runner/src/ping/inbound.rs:55:1 | too_many_lines | Low value | Long function: harder to review, but not a flaw. |
| 341 | runner/src/ping/outbound.rs:148:1 | too_many_lines | Low value | Long function: harder to review, but not a flaw. |
| 342 | runner/src/publish.rs:290:1 | too_many_lines | Low value | Long function: harder to review, but not a flaw. |
| 343 | runner/src/run.rs:327:1 | too_many_lines | Low value | Long function: harder to review, but not a flaw. |
| 344 | runner/src/runtime/host.rs:224:5 | too_many_lines | Low value | Long function: harder to review, but not a flaw. |
| 345 | acceptance/aiworker-csr-runner-fixes/runner_fixes_tests.rs:68:22 | uninlined_format_args | Low value | Test code; not in the released program. |
| 346 | runner/src/config.rs:284:63 | unnecessary_map_or | Low value | Style or readability only; no security effect. |
| 347 | devtools/csr-dev/src/main.rs:862:1 | unnecessary_wraps | Low value | Developer tool; not in the released program. |
| 348 | acceptance/aiworker-csr-dashboard-security/dashboard_security_tests.rs:113:49 | unreadable_literal | Low value | Test code; not in the released program. |
| 349 | acceptance/aiworker-csr-dashboard-security/dashboard_security_tests.rs:114:49 | unreadable_literal | Low value | Test code; not in the released program. |
| 350 | acceptance/aiworker-csr-dashboard-security/dashboard_security_tests.rs:115:48 | unreadable_literal | Low value | Test code; not in the released program. |
| 351 | acceptance/aiworker-csr-dashboard-security/dashboard_security_tests.rs:116:48 | unreadable_literal | Low value | Test code; not in the released program. |
| 352 | runner/src/ping/protocol.rs:156:44 | unreadable_literal | Low value | Style or readability only; no security effect. |
| 353 | runner/src/keeper.rs:291:14 | unused_self | Low value | `self` is not used; style only. |
| 354 | runner/src/keeper.rs:322:9 | unused_self | Low value | `self` is not used; style only. |
| 355 | runner/src/runtime/host.rs:225:9 | unused_self | Low value | `self` is not used; style only. |
| 356 | runner/src/web/auth.rs:405:10 | used_underscore_binding | Low value | Style only, but this line frees the Argon2 slot: the real problem is P3-3. |
| 357 | runner/src/address.rs:216:13 | useless_borrows_in_formatting | Low value | Style or readability only; no security effect. |
| 358 | runner/src/jobs.rs:84:31 | useless_conversion | Low value | Style or readability only; no security effect. |
| 359 | acceptance/aiworker-csr-keeper-robustness/keeper_robustness_tests.rs:186:34 | useless_format | Low value | Test code; not in the released program. |
| 360 | runner/src/keeper.rs:59:24 | verbose_bit_mask | Low value | Other way to write the same bit check. `AtEpoch` format checks: P5-3. |
