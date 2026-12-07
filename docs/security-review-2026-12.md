# AI-assisted security review: CSR v0.7.0 (78a411b)

> **This is not a paid, independent audit.** It is a structured, AI-assisted review of the CSR source at commit
> `78a411b` (v0.7.0), done by the maintainer. CSR is an open-source project without a budget for a commercial audit; see
> [How CSR is secured](#how-csr-is-secured) for what is done instead, and for the limits of that approach. That section
> has the same text as in the summary, [docs/security-review.md](security-review.md).

## How CSR is secured

CSR has no budget for a commercial audit. Security rests on four layers:

1. **AI-assisted reviews with two different models.** This review used Claude. A second review with an OpenAI GPT model
   is planned, both to check this review's results independently and to complete Pass 7 (installers and update). Each
   later release that changes security-relevant code gets a review in the same way before it is released.
2. **Evidence and regression tests.** A finding counts only with a reproducing test or a clear code path. Fixes get
   regression tests, the proof-of-concepts are run again against the fixes, and a mutation check removes selected
   protections on purpose to find tests that would not notice.
3. **A long public testnet phase.** The Service Runtime runs on testnet for at least four months, with real operators,
   jobs and services, before it can be unlocked on mainnet. Mainnet stays a dashboard until then.
4. **The community.** The code, the specs and, after each release, the review reports are public. Anyone can review them
   and report issues privately (see [SECURITY.md](../SECURITY.md)).

**A later independent audit stays possible.** Once enough developers build on CSR and enough nodes run it, an independent
audit could be funded through a Nervos Community Fund DAO proposal. There is no timeline for this; it depends on
adoption.

**Limits of this approach.** AI review is fast and broad, but not complete. Published 2026 benchmarks of frontier models
on real-world smart-contract incidents report that the best models detect about 38 to 65 percent of the known vulnerabilities, and
the same studies find that models most often miss deep, protocol-specific issues
([ReEVMBench](https://yajin.org/blog/2026-03-18-ai-smart-contract-audit-reevmbench/),
[CyberChainBench](https://arxiv.org/abs/2606.26216)). A second model, the testnet phase and community review are meant
to cover part of that gap; they do not close it completely. Operators should treat CSR as pre-alpha software and keep
the amounts at stake small.

## Method

The review ran in nine passes: sandbox and storage, keys and wallet, dashboard, ping and monitor client, jobs and
settlement, contracts, installers and update (not completed), node checks, and a summary pass that merged the results
with the tool reports.

- Each pass read the code in full, and every finding needed **evidence**: a proof-of-concept test that reproduces it, or a
  clear code path. Ideas without evidence were dropped. Each finding has a cause, a scenario, the reason the existing
  checks do not stop it, and a fix. Confidence is given per finding in the pass reports.
- Automated tools on the reviewed commit (`78a411b`): `cargo audit`, `cargo deny`, `cargo clippy`, `semgrep` and
  PSScriptAnalyzer. All **499** items from these tools were classified (`cargo audit` also ran on the contracts workspace);
  see the tool classification below.
- GitHub CodeQL and secret scanning were enabled during the review. Their results are on newer commits and are not part of
  the 499 items or of the tool classification. The first CodeQL run on `main` was on 29 November 2026, at `5f05bd9`.
- **CodeQL:** all **17** alerts open on `main` on 1 December 2026 were checked one by one (JavaScript results from `980429d`,
  Rust results from `a074367`; the two commits differ only in a document): **1 real, 3 false positives, 13 in test code
  only**. The real one has a low impact: a dashboard link with a special page name could break the page in that browser
  tab, without running code or reaching data. It is fixed in 0.7.1 with a regression test
  (`audit_codeql_router_opens_only_own_pages`). It is not one of the 81 findings. No alert was dismissed on GitHub, and
  CodeQL has not run on the 0.7.1 code yet.
- The passes ran offline in scratch copies, against mock nodes and a private development chain; no public network was
  used.

**Pass 7 (installers and update) was not completed.** Its result is not "clean": it is a gap. See "Not reviewed".

The review found **81 findings: 5 High, 24 Medium, 36 Low, 16 Info**. This table lists all of them with their status
in release 0.7.1. Reports and proofs of concept stay in the repository:

- [Summary](../acceptance/aiworker-csr-071-audit/review/summary.md), [tool classification](../acceptance/aiworker-csr-071-audit/review/summary-tools.md)
- Passes: [1 sandbox and storage](../acceptance/aiworker-csr-071-audit/review/pass-1.md),
  [2 keys, identity, wallet](../acceptance/aiworker-csr-071-audit/review/pass-2.md),
  [3 dashboard](../acceptance/aiworker-csr-071-audit/review/pass-3.md),
  [4 ping and monitor client](../acceptance/aiworker-csr-071-audit/review/pass-4.md),
  [5 jobs and settlement](../acceptance/aiworker-csr-071-audit/review/pass-5.md),
  [6 contracts](../acceptance/aiworker-csr-071-audit/review/pass-6.md),
  [8 node checks](../acceptance/aiworker-csr-071-audit/review/pass-8.md)
- Proofs of concept: [poc/](../acceptance/aiworker-csr-071-audit/review/poc/)

## Status in 0.7.1

The regression tests of the runner fixes have the `audit_` prefix; the contract tests are in
`contracts/csr-contract-tests`. Not every test covers the whole scenario of its proof of concept (see "Verification").
The contract fixes are done in code and tests; they take effect only after the contracts are
redeployed on testnet (old testnet cells keep the old code). P2-3 and P2-7 are Windows issues: the fixes are in the
installer and the password prompt, but nobody has tested them on Windows, so they stay open until the owner confirms them.
P2-6, P2-9, P4-4 and the protocol part of P4-5 need the next monitor protocol version and the monitor repository.

## Findings

| ID | Severity | Title | Status |
|---|---|---|---|
| P1-1 | High | Invalid enum byte in a skeleton panics the keeper task and ends the daemon | fixed in 0.7.1 |
| P2-1 | High | Anyone can block the runner wallet with one 69 CKB cell | fixed in 0.7.1 |
| P5-1 | High | A fake RPC can **steal** wallet cells through a job settlement | fixed in 0.7.1 |
| P6-1 | High | Anyone can publish a manifest in another publisher's name, with their own data cells and args | fixed in code, contract redeploy pending |
| P6-2 | High | A registered runner can freeze a job's refund and demand a ransom, by adding a type script to the refund output | fixed in code, contract redeploy pending |
| P1-2 | Medium | `cells_query` with an invalid `hash_type` panics and aborts the whole batch, including other services' jobs | fixed in 0.7.1 |
| P1-3 | Medium | Unlimited, repeated node requests for skeleton inputs outside all sandbox limits | fixed in 0.7.1 |
| P1-4 | Medium | `run-local` manifests can read any file and take over another service's storage and signing identity | fixed in 0.7.1 |
| P1-5 | Medium | Tiny entries bypass the storage quota; each `kv_put` scans every service's files | fixed in 0.7.1 |
| P1-6 | Medium | Unlocked storage: a `delete_on_consume` rule can be lost although the call returned 0 | fixed in 0.7.1 |
| P2-2 | Medium | A password change does not affect the running server, and its next config save undoes the change | fixed in 0.7.1 |
| P2-3 | Medium | **OPEN, unconfirmed on Windows:** a local user can prepare the data folder before installation and keep access to the keys, or choose them | open: needs a Windows test |
| P3-1 | Medium | "Add & approve" in the catalog works without a dashboard password | fixed in 0.7.1 |
| P3-2 | Medium | Parallel logins bypass the login limit (the note from pass 2) | fixed in 0.7.1 |
| P3-3 | Medium | Aborted logins remove the limit on parallel Argon2 hashes: gigabytes of memory without a login | fixed in 0.7.1 |
| P3-4 | Medium | The session cookie alone is enough for every action, and browsers also send it to other ports of the same host | fixed in 0.7.1 |
| P4-1 | Medium | Monitor answers have no size limit: a small answer uses up the runner's memory, again after each restart | fixed in 0.7.1 |
| P4-2 | Medium | Behind a reverse proxy, ten junk requests a minute block the monitor's challenges | fixed in 0.7.1 |
| P4-3 | Medium | The ping listener has no timeouts and no connection limit, and can use up the runner's file limit (P3-8 on a public port) | fixed in 0.7.1 |
| P5-2 | Medium | `csr service publish --update` can lock the publisher's CKB behind a type script chosen by the RPC | fixed in 0.7.1 |
| P5-3 | Medium | Jobs that can never be settled run three times for free, and impossible jobs go first | fixed in 0.7.1 |
| P5-4 | Medium | The skeleton guard does not protect registrations of the old deployment | fixed in 0.7.1 |
| P5-5 | Medium | Stored run results are loaded on each batch check and can exceed the service's memory limit, also after a restart | fixed in 0.7.1 |
| P6-3 | Medium | Anyone-can-pay (ACP) locks count as authorisation: expired jobs and operator-owned registrations can be taken without a signature | fixed in code, contract redeploy pending |
| P6-4 | Medium | The job funding check can be bypassed by an update into the job lock; unfunded jobs with high tips then go first | fixed in code, contract redeploy pending |
| P6-5 | Medium | One clock update can disable a whole deployment for good | fixed in code, contract redeploy pending |
| P8-1 | Medium | A process on the node's RPC port can make CSR sign away the wallet as a fee | fixed in 0.7.1 |
| P8-2 | Medium | A node whose tip is a year old counts as Synced | fixed in 0.7.1 |
| P9-1 | Medium | The built-in trust list and certificate check accept emSign intermediates whose private keys are publicly known | fixed in 0.7.1 |
| P1-7 | Low | One unreadable `rules.bin` stops `delete_on_consume` for all services | fixed in 0.7.1 |
| P1-8 | Low | A value stored after its out point was consumed is never deleted | fixed in 0.7.1 |
| P1-9 | Low | Host work is done before it is charged, or is not charged | fixed in 0.7.1 |
| P1-10 | Low | The wall-time limit cannot interrupt a host call | fixed in 0.7.1 |
| P1-11 | Low | Revoking a service does not stop its started batch, including signing and sending | fixed in 0.7.1 |
| P1-12 | Low | Rules that can never apply cause node requests on every new tip, without limit in time | fixed in 0.7.1 |
| P1-13 | Low | Secrets are deleted without waiting for confirmations, so a reorg can destroy one whose cell is live again | fixed in 0.7.1 |
| P1-14 | Low | A crash during a write can leave a `.tmp` copy that `kv_delete` and `delete_on_consume` miss | fixed in 0.7.1 |
| P2-4 | Low | Wallet sends leave no pending marker, so a later transaction can replace a payment reported as sent | fixed in 0.7.1 |
| P2-5 | Low | Copies of the node's P2P key stay in memory after it is "erased" | fixed in 0.7.1 |
| P2-6 | Low | The signature for `/v1/attest` never expires and does not cover the stake | open (monitor protocol, next release) |
| P2-7 | Low | Windows: `set-password` shows the password while it is typed and looks for `stty` through `PATH` | open: needs a Windows test |
| P3-5 | Low | The Host check is off for some loopback addresses, and it follows the saved setting instead of the open port | fixed in 0.7.1 |
| P3-6 | Low | Anyone who can reach the dashboard can block all logins | partly fixed; global lockout remains, local unlock command |
| P3-7 | Low | Another website can log the operator out; there is no logout, and old sessions stay valid | fixed in 0.7.1 |
| P3-8 | Low | Unfinished requests are never closed, and connections are not limited | fixed in 0.7.1 |
| P4-4 | Low | A challenge does not name its runner, so anyone who gets one can create false dashboard messages on others | open (monitor protocol, next release) |
| P4-5 | Low | A check-in does not name its monitor, so one monitor can pass it on to another | local part fixed in 0.7.1; protocol part open (monitor protocol, next release) |
| P4-6 | Low | A monitor can make the node connect to local and private addresses | fixed in 0.7.1 |
| P4-7 | Low | A monitor can write false log lines and remove the log history | fixed in 0.7.1 |
| P4-8 | Low | Rejected requests are stored, and each one makes the next one slower | fixed in 0.7.1 |
| P5-6 | Low | A job can run just before it expires and be refunded before settlement (the note from pass 6) | fixed in 0.7.1 |
| P5-7 | Low | One replaced settlement drops all later ones in its batch | fixed in 0.7.1 |
| P5-8 | Low | Any dead input or dep marks a live job as `Lost` for good | fixed in 0.7.1 |
| P5-9 | Low | Job creators can cause many node requests | fixed in 0.7.1 |
| P5-10 | Low | A registration refresh signs a payout lock that the RPC chose | fixed in 0.7.1 |
| P5-11 | Low | `Settled` is final after one confirmation | fixed in 0.7.1 |
| P6-6 | Low | A stake consent never expires and can be reused for a new owner or a new registration | fixed for new owners; same-owner reuse until expiry accepted, expiry capped at 30 days (contract redeploy pending) |
| P6-7 | Low | Jobs under two job-lock versions can share one tip (F-CON-003 is only partly fixed) | mitigated by a deployment rule; contract not changed |
| P6-8 | Low | Large `Every` jobs can be created but not settled | fixed in code, contract redeploy pending |
| P8-3 | Low | Seven fixed answers pass as a full node; only the chain's name is checked | genesis check added; fixed answers can still pass, cannot be fixed locally |
| P8-4 | Low | The consumed-cell watch deletes secrets whatever the node's chain or sync state | fixed in 0.7.1 |
| P8-5 | Low | A syncing node turns waiting jobs into Lost for good | fixed in 0.7.1 |
| P8-6 | Low | After an RPC URL change, the old node's state covers the new node's data until a restart | fixed in 0.7.1 |
| P8-7 | Low | A slow node keeps its old Synced state during a poll; the keeper can also use an old hold result | fixed in 0.7.1 |
| P8-8 | Low | RPC answers have no size limit | fixed in 0.7.1 |
| P1-15 | Info | Services running in parallel can slightly exceed the total quota | fixed in 0.7.1 |
| P1-16 | Info | The sum of skeleton output capacities is unchecked and can wrap in release builds | fixed in 0.7.1 |
| P1-17 | Info | Results and debug lines are stored as plain text | fixed in 0.7.1 |
| P2-8 | Info | The P2P key is also read when nothing is signed, which the security model rules out | fixed in 0.7.1 |
| P2-9 | Info | A node-identity proof does not name the monitor it is for | open (monitor protocol, next release) |
| P3-9 | Info | A Type ID with a multi-byte character causes a panic | fixed in 0.7.1 |
| P3-10 | Info | "Add & approve" does not send the service ID shown; only the contract keeps the code the same | fixed in 0.7.1 |
| P4-9 | Info | The challenge time check wraps for extreme values | fixed in 0.7.1 |
| P4-10 | Info | Turning inbound mode off leaves the listener open and answering until a restart | fixed in 0.7.1 |
| P4-11 | Info | Update downloads are limited, but together they can come close to the memory limit | fixed in 0.7.1 |
| P5-12 | Info | Interrupted runs do not count as attempts | fixed in 0.7.1 |
| P5-13 | Info | The mainnet lock does not cover `csr service run-local` or approvals | fixed in 0.7.1 |
| P6-9 | Info | The config type does not fix the config cell's lock | fixed in code, contract redeploy pending |
| P6-10 | Info | Publisher binding proves ownership of one copy of the code, not authorship | fixed in code, contract redeploy pending |
| P6-11 | Info | Two statements in the specs do not match the contracts | fixed in code, contract redeploy pending |
| P8-9 | Info | Ranking and attestation requests do not need a synced node locally | fixed in 0.7.1 |

## Verification

### Summary

- **Proofs of concept:** after the fixes, the 57 proof-of-concepts that are code tests were run again against the fixed
  code and against 0.7.0 as a control (two findings have no code proof-of-concept: a Windows installer issue, P2-3, and a
  dependency advisory, P9-1). All 57 reproduce on 0.7.0. On the fixed code, 50 no longer worked. Of the other seven, two
  belong to the next monitor protocol version (P4-4, P4-5), four are partly or fully accepted limits (P3-6, P6-6, P6-7,
  P8-3), and one was a remaining bug (P8-2). It was fixed afterwards, and its proof-of-concept and those of two further
  follow-up changes were run again; the others were not re-run after the follow-up changes.
- **Tests:** the fixes were given regression tests, and all suites pass. Not every test covers the whole attack
  scenario, and the Windows-specific fixes have not been tested on Windows yet. A mutation check removed nine selected
  protections on purpose: in the first round, none of the nine removals was noticed by any test, and six of them let
  an attack work again; after new tests, all but one removal is noticed.
  One finding (P6-7) is handled by a deployment rule instead of a contract check.
- **Open after 0.7.1:** a new version of the monitor protocol (several Low and Info findings), Pass 7, confirmation of
  the Windows-specific fixes on a real Windows machine, one remaining test gap from the mutation check (P4-7), and the
  second review with another AI model (see [How CSR is secured](#how-csr-is-secured)). Until the testnet contracts are
  redeployed, the contract findings remain open on testnet.

### Details

The fixes were checked in a separate AI-assisted run. This is not an independent audit either. All **57** proofs of concept
(PoCs) were run again without network access, first on 0.7.0, where all of them reproduce, and then on the fixed code
(commit `2dba97f`). Many had to be adapted to the new interfaces. P2-3 and P9-1 were not part of it.

| Status at that time | PoCs | No longer reproduce | Still reproduce |
|---|---|---|---|
| fixed in 0.7.1 | 47 | 44 | P8-3; in part P3-6 and P8-2 |
| fixed in code, contract redeploy pending | 8 | 6 | P6-7; in part P6-6 |
| open, or protocol part open | 2 | 0 | P4-4; in part P4-5 (the local part is fixed) |
| **Total** | **57** | **50** | **7** |

Changes after that:

- **P8-2** is fixed. Its PoC was run again on the new code, together with variants, and no longer reproduces. A node that
  was `Synced` can still keep that state for two polls with an old tip; this is intended (AD8).
- **P6-6:** the expiry of a consent is limited to 30 days. Reuse by the same owner until then is accepted. The contract
  redeploy is still pending.
- **P6-7:** the deployment rule is in `docs/release.md`, and `csr-dev deploy-contracts --keep-config` checks it. The
  contract is unchanged.
- **P1-4:** on Unix, `run-local` also refuses files with more than one hard link and other names for a key file.
- **P3-6 and P8-3:** only their status was corrected. P4-4 and the protocol part of P4-5 stay open.

**Mutation check.** Nine protections (for P1-4, P2-5, P3-3, P3-8 with P4-3, P4-1, P4-7, P8-2, P8-3 and P8-7) were removed
together in a scratch copy. At first no test failed, and six of the removals let an attack work again. New tests now use
the real code paths, and they also cover the production values of the server limits, the size limits for `/v1/network`
and `/v1/monitor` answers, and the erasing of the P2P key. Each protection was then removed on its own, some in several
parts. For **eight of the nine**, at least one new test fails each time. The exception is the second layer of the log
protection (P4-7): the log writer's own check is only tested as a function. The first layer, where the monitor code
cleans its messages, has its own tests.

Also added: contract tests for the consent limit and for the accepted reuse, a test of the deployment rule, and a test of
the hard-link rule; each of the three checks was also removed once, and its test failed. The test for P4-8 no longer
depends on the running time. `acceptance/aiworker-csr-071-audit/named.mjs` requires all new tests and three older ones that
were missing.

**Limits.** This covers the PoCs and the variants that were tried, not every possible variant. After the changes above,
only the PoCs of P8-2, P6-6 and P1-4 (hard link) were run again. Most runner PoCs used mock nodes, and the contracts ran in
`ckb-testtool`, not on a devnet. Windows, testnet, mainnet and the real monitor were not tested. The mutation check
covers the chosen protections, not all fixes.

## Not reviewed

- **Pass 7, not completed.** From `AGENTS.md`, these are still open:
  - the install, uninstall, update, release and package scripts, `update.rs` as a whole, and `winservice.rs`
  - privilege boundaries, Windows permissions (including the node key entry), and planted programs or DLLs
  - races between download, check and install; the full signature and `SHA256SUMS` process
  - unquoted paths and arguments in `sc.exe`, `icacls` and `schtasks`
  - systemd hardening and the `.path` units
  - GitHub Actions: pinned actions, token permissions, `pull_request_target` and provenance

  Other passes read only parts of these files. Give these points to Pass 7: P2-3 (folder, links and races), the installer part
  of P2-7, the RPC choice in P8-1, the file handling in P4-11, and the missing Windows memory limit noted in P3-3, P4-1 and P8-8.
  For this summary, I only read the code needed to classify tool items.
- **Windows:** no Windows machine was available. P2-3 and P2-7 are not confirmed there, and other Windows effects were not tested.
- **The monitor:** its code is not in this repository. The effects on ranking, attestations and location are not verified.
- **Real systems:** there was no full test with a synced node, testnet or mainnet, real browsers, proxies or a registered runner.
  Pass 2 used a private dev chain for P2-1 and P2-4. See each report for its limits.
- **Dependencies:** no full audit, and no coverage-guided fuzzing. For the tool items, I checked the dependency trees and the code needed
  for each reason. The `origin()` search covered 300 source folders, found by package name and version from the runner's
  dependency list for all targets. It is a text search, not proof that no path exists. The tool reports are from 29 November
  2026, and I did not run the tools again. The `cargo-deny` result line lists advisories, bans and sources, but not licenses.
- **Tool limits:** I did not review each Clippy style line by hand, as the appendix explains. Semgrep skipped 17 ignored files
  and 1 large file, and the report does not name them.
- **Earlier findings:** I merged them from the reports and did not run their PoCs again. The proposed fixes were not implemented
  or tested.

## Limits

The findings table gives the confidence for each finding. It is about whether the problem exists, not how likely an attack is.
Where there are two levels, the text says what each covers. **P2-3 has medium confidence from the code, but is not confirmed on Windows.**
The mainnet column comes from the code and the reports, not from a mainnet test.

## Additional scan with the Claude Security plugin

The Claude Security plugin (version 0.13.1, effort medium) scanned `dfcee63` on 1 to 6 Dec 2026. Its research stage
proposed 155 candidates (2 High, 63 Medium, 90 Low by its own rating). Its verification stage could not finish on the
available plan, so all 155 were **unverified**. The plugin also had no conclusion for the self-updater and the Windows
installer. The High and Medium candidates (65) and 13 review leads were then checked one by one with tests: a candidate
counted as real only when a test reproduced it on the unchanged code. The verdicts are in `security/scan-verdicts.md`.

| Verdict | Count |
|---|---|
| FIXED | 56 |
| REJECTED | 0 |
| NO-ISSUE | 9 |
| KNOWN | 3 |
| DUPLICATE | 13 |
| DEFERRED | 0 |

`KNOWN` and `DUPLICATE` are counted without their target row. Fixed rows (the ID is the verdict-file ID, tests are
named `scan_<id>_…`):

- C1 (Installer values and signature), FIXED: root code execution from a local account. Fix: one validator loopback_rpc_url (scripts/install.sh:115) accepts only http://127.0.0.1, localhost or [::1] with a port of 1 to 5 digits in 1..65535 and nothing after it, and prints http://127.0.0.1:<po. Tests: node:scan_c1_listen_address_must_be_loopback_port, node:scan_c1_planted_ckb_toml_runs_no_command, node:scan_c1_csr_config_rpc_url_runs_no_command, node:scan_c1_write_instance_config_refuses_bad_url, node:scan_c1_rpc_argument_is_checked_and_normalised, node:scan_c1_config_values_are_written_as_data.
- C2 (Installer values and signature), FIXED: root code execution from a local account or from the csr account. Fix: safe_key_path (scripts/install.sh:127) accepts only absolute paths of A-Z a-z 0-9 . _ / - without // or ..; setup_identity checks every candidate first and skips any other path with a warning before A. Tests: node:scan_c2_found_key_path_runs_no_command, node:scan_c2_configured_key_path_runs_no_command, node:scan_c2_key_argument_path_is_checked, node:scan_c2_key_path_rule, node:scan_c2_set_key_writes_the_path_as_data.
- C62 (Installer values and signature), FIXED: unit-file value injection; impact limited to the mount list of csr@<net>. Fix: the key-path rule of C2 excludes space, colon, percent, quotes and backslash; setup_identity skips such a path with a warning (scripts/install.sh:499) and write_dropin refuses to write one into a unit. Tests: node:scan_c62_dropin_refuses_unit_syntax_in_key_path, node:scan_c62_home_key_with_mount_syntax_is_skipped.
- C16 (Installer values and signature), FIXED: install_binary trusted SHA256SUMS from the same release as the tarball. Fix: see verdict file. Tests: node:scan_c16_installer_key_matches_update_rs, node:scan_c16_good_signature_raw_and_hex, node:scan_c16_wrong_key_refused, node:scan_c16_changed_file_refused, node:scan_c16_malformed_signature_refused, node:scan_c16_missing_openssl_stops, node:scan_c16_unsigned_release_installs_nothing, node:scan_c16_signed_release_installs, node:scan_c16_signature_is_checked_before_any_hash.
- L1 (Installer values and signature), FIXED: Lead at the checksum line of install_binary. Besides the missing signature (C16), the tarball name was taken unchecked f. Fix: release_tarball (scripts/install.sh:321) requires exactly one line <64 hex>  csr-<A-Za-z0-9._->-linux-x86_64.tar.gz without .. and the hash check matches the name exactly with awk instead of a grep re. Tests: node:scan_l1_tarball_name_from_sums_is_checked.
- C8 (Root file operations (installer, updater, CLI)), FIXED: csr to root: chown/chmod of any file. Fix: root no longer changes files in the csr-owned data dir by path. Tests: node:scan_c8_new_config_is_not_chowned_through_a_link, node:scan_c8_new_config_is_renamed_into_place_with_its_mode, node:scan_c48_config_link_to_directory_is_refused, node:scan_c48_dangling_config_link_creates_nothing, node:scan_c48_existing_config_link_to_file_is_refused, node:scan_c48_config_edits_refuse_links.
- C15 (Root file operations (installer, updater, CLI)), FIXED: csr reads root-only files. Fix: setup_identity grants access only to --key (single node) or to keys the installer's own search found (scripts/install.sh:519); a configured path only selects among those, and when the search does not. Tests: node:scan_c15_configured_key_path_gets_no_acl, node:scan_c15_configured_key_found_by_search_is_used, node:scan_c15_found_key_link_or_in_data_dir_gets_no_acl, node:scan_c15_acl_does_not_follow_a_final_link.
- C31 (Root file operations (installer, updater, CLI)), FIXED: csr-owned file placed by root into any directory. Fix: migrate_legacy refuses a source that is a link or not a regular file (scripts/install.sh:379), treats any existing entry at the destination, including a dangling link, as existing, and moves as csr wi. Tests: node:scan_c31_migration_does_not_move_into_a_linked_directory, node:scan_c31_migration_refuses_a_linked_source, node:scan_c31_migration_still_moves_a_plain_file.
- C22 (Root file operations (installer, updater, CLI)), FIXED: csr to root by a race on the account choice. Fix: CSR_USER=csr is a constant (scripts/install-update.sh:13) and every file operation in the update directory runs as runuser -u csr (scripts/install-update.sh:25), whatever the path points to; the scrip. Tests: node:scan_c22_updater_never_takes_its_account_from_the_path, node:scan_c22_updater_account_is_a_constant, node:scan_c22_updater_runs_staged_file_operations_as_csr.
- C57 (Root file operations (installer, updater, CLI)), FIXED: root writes csr-controlled bytes through links. Fix: new module runner/src/safe_fs.rs: replace_file (runner/src/safe_fs.rs:119) writes a new file with a random name (create_new + O_NOFOLLOW) and renames it over the target, used for the config and its .b. Tests: runner:scan_c57_backup_and_temp_links_are_not_followed, runner:scan_c57_lock_link_is_not_followed, runner:scan_c57_root_refuses_a_linked_config, runner:scan_c57_root_save_of_a_regular_config_still_works.
- C61 (Root file operations (installer, updater, CLI)), FIXED: root appends to or creates files through csr's links; root deletes in linked service folders. Fix: the deletion log is opened with O_NOFOLLOW for every user (safe_fs::open_append_nofollow, runner/src/safe_fs.rs:107), and simulate_consumed_as (injectable as_root) refuses before any file operation wh. Tests: runner:scan_c61_deletion_log_link_is_not_followed, runner:scan_c61_root_refuses_a_foreign_data_root.
- N1 (Root file operations (installer, updater, CLI)), FIXED: Group 3. Found in the L12 review: install-update.sh copied the csr-staged files into a root-owned work directory under /. Fix: copy_staged (scripts/install-update.sh:37) reads each file as csr with head -c limit+1, at most 64 MiB for csr.new (the runner's own download limit, MAX_BIN at scripts/install-update.sh:19) and 64 KiB. Tests: node:scan_n1_updater_copies_staged_files_with_a_size_limit, node:scan_n1_updater_small_files_are_bounded.
- N2 (Root file operations (installer, updater, CLI)), FIXED: Group 3. Found while fixing C57/C61: Identity::load_or_create, used by many CLI commands (identity, register, wallet, jo. Fix: load_or_create_as (runner/src/identity.rs:152) refuses as root (injectable parameter) when the network directory or a parent is not owned by root, with a message to run the command as that account (su. Tests: runner:scan_n2_identity_as_root_refuses_a_foreign_dir, runner:scan_c61_root_refuses_a_foreign_data_root.
- C24 (Windows installer and CLI), FIXED: Grant-NodeKeyRead ran icacls /grant as Administrator on the p2p_key_file path read from the service-writable config after only Test-Path. Fix: see verdict file. Tests: node:scan_c24_key_grant_only_after_checks_and_confirmation.
- C43 (Windows installer and CLI), FIXED: the elevated uninstall. Fix: scripts/uninstall.cmd (and install.cmd, same pattern, whose current folder is the user-writable unpacked zip) start %SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe and %SystemRoot%\System3. Tests: node:scan_c43_uninstall_cmd_uses_full_paths_and_leaves_temp_alone.
- C44 (Windows installer and CLI), FIXED: -RepairDataRoot ran icacls /setowner /T and /reset /T over the tree before it looked for links, so a junction made by a local user or the service account was walked. Fix: Initialize-DataRoot lists the tree with Get-DataTree (never enters a link, an unlistable folder is a problem) and stops with nothing changed if any link exists; the tree is checked again after the TRU. Tests: node:scan_c44_repair_checks_the_whole_tree_before_any_recursive_change.
- C45 (Windows installer and CLI), FIXED: the update checked the data root while the CSR services still ran as accounts that can write it, then reset ACLs recursively without a second look. Fix: Install-Csr stops both services before Initialize-DataRoot; Restrict-DataRoot checks the top folder and the whole tree for links before its first icacls call, refuses with nothing changed, and verifie. Tests: node:scan_c45_services_stop_before_the_data_root_is_checked_and_links_are_rechecked_before_the_acl_change.
- C46 (Windows installer and CLI), FIXED: inherits ProgramData, writable by Users. Fix: New-DataRoot creates the folder with a DirectorySecurity (owner Administrators, inheritance off, Administrators full control only) in the creating call; Initialize-DataRoot then runs the full trust ch. Tests: node:scan_c46_new_data_root_gets_its_final_acl_in_the_creating_call.
- C49 (Windows installer and CLI), FIXED: the -C folder of every ckb. Fix: Test-LocalAbsolutePath (X:\ only on a fixed drive; refuses \\server\share, \\?\, \\.\, relative, stream and .. forms; the regexes are evaluated by the test) runs in Get-RunningNodeDirs before Test-Pat. Tests: node:scan_c49_running_node_folders_must_be_local_absolute_before_any_access, node:scan_c49_path_rule_accepts_only_local_absolute_paths.
- C50 (Windows installer and CLI), FIXED: after the repair only the top folder was re-read, while recursive icacls errors were ignored. Fix: the final Get-DataRootProblems covers links, unlistable folders and owner and ACL of every item (see C54, C64); any problem stops the install. Tests: node:scan_c50_repair_result_is_checked_for_the_whole_tree.
- C51 (Windows installer and CLI), FIXED: the TRUST prompt listed only files whose names look like keys, so planted csr-*. Fix: Initialize-DataRoot prints every file and folder with its current owner (config files marked [CONFIG], key files [KEY FILE]) before anything is changed, then asks for TRUST, then re-checks and changes. Tests: node:scan_c51_trust_prompt_lists_everything_including_config_files_before_any_change.
- C54 (Windows installer and CLI), FIXED: an existing data folder was trusted after checking the owner and ACL of the top folder only. Fix: Get-AclProblems (owner must be Administrators, SYSTEM or NT SERVICE\CSR-*, no other account with write, delete or permission rights) runs on the data root and on every item found by Get-DataTree. Tests: node:scan_c54_owner_and_acl_of_every_item_are_checked.
- C64 (Windows installer and CLI), FIXED: and a junction below it. Fix: Get-DataTree lists folder by folder with -ErrorAction Stop, records every listing failure and every link as a problem, never enters a link, and does not use -Recurse; any problem makes the data root u. Tests: node:scan_c64_a_folder_that_cannot_be_listed_is_a_problem_and_links_are_not_entered.
- C152 (Windows installer and CLI), FIXED: Set-Identity passed p2p_key_file from the service-writable config to Test-Path as Administrator. Fix: the configured value is used only if Test-LocalAbsolutePath accepts it; otherwise a warning, the value is cleared and the installer searches the known node folders instead. Tests: node:scan_c152_configured_key_path_must_be_local_before_it_is_opened.
- C35 (Windows installer and CLI), FIXED: Real: FileRules::read called canonicalize() on any manifest path before the folder rules, and Manifest::load joined text. Fix: runner/src/runtime/manifest.rs check_path_text refuses text starting with two slashes or backslashes (network, \\?\ and \\.\ paths), with a colon (drive, stream) or a NUL byte, on every platform; it r. Tests: runner:scan_c35_text_check_refuses_network_device_and_drive_paths, runner:scan_c35_run_local_rules_refuse_before_opening, runner:scan_c35_manifest_with_network_path_is_refused_in_both_modes.
- C36 (Windows installer and CLI), FIXED: no path rule, any file type, no size limit. Fix: Manifest::read_files applies check_path_text, opens the file, requires a regular file and reads at most MAX_FILE_BYTES (runner/src/runtime/manifest.rs); relative ../ paths of the repository manifests. Tests: runner:scan_c36_add_local_reads_only_regular_files, runner:scan_c35_manifest_with_network_path_is_refused_in_both_modes.
- L4 (Windows installer and CLI), FIXED: Lead at Invoke-Csr (scripts/install.ps1:488): csr.exe runs as Administrator with --config and --data-root of the service. Fix: Invoke-Csr reads node.p2p_key_file and refuses to start csr.exe (Code 1, message) unless it is a local absolute path; the data root is also checked link-free and the services are stopped before any el. Tests: node:scan_l4_invoke_csr_refuses_a_config_with_a_non_local_key_path.
- N3 (Windows installer and CLI), FIXED: Group 4. Found in the L13 review: uninstall.ps1 Remove-KeyEntry opened and ran icacls as Administrator on the p2p_key_fi. Fix: Remove-KeyEntry requires a local absolute path before any access; Remove-DataTree removes every link below the data folder as a link ([IO.Directory]::Delete, target untouched) while walking without en. Tests: node:scan_n3_uninstaller_does_not_open_a_non_local_key_path_and_does_not_follow_links_when_deleting_data.
- C3 (Dashboard and ping listener), FIXED: Real. Fix: runner/src/web/settings.rs parses the body into a strict typed struct (deny_unknown_fields, sections must be objects, payout is a map that is then typed with String/u64 fields, password must be a stri. Tests: runner:scan_c3_payout_as_array_needs_password, runner:scan_c30_settings_body_is_strict.
- C17 (Dashboard and ping listener), FIXED: Real. Fix: runner/src/web/routes.rs sets DefaultBodyLimit 4 KiB for login and logout and runner/src/web/mod.rs 64 KiB for the other API routes; runner/src/web/auth.rs reads the login body as a typed struct (othe. Tests: runner:scan_c17_login_body_is_limited.
- C56 (Dashboard and ping listener), FIXED: Real. Fix: runner/src/server.rs counts handled requests per client address (X-Forwarded-For only when the peer is a trusted proxy, ServerLimits.per_client_requests 16) and answers more with 429 and Connection: c. Tests: runner:scan_c56_one_proxied_client_cannot_use_all_slots.
- C12 (Dashboard and ping listener), FIXED: Real. Fix: runner/src/ping/inbound.rs logs the first rejection of a minute and one summary line with the count per minute (RejectLog); runner/src/logs.rs writes warn and error lines also to a separate bounded hi. Tests: runner:scan_c12_rejected_requests_are_summarised_in_the_log, runner:scan_c12_events_survive_a_flood_of_info_lines.
- C32 (Dashboard and ping listener), FIXED: Real. Fix: runner/src/ping/inbound.rs KeyQuota is keyed by verified monitor key plus client address (X-Forwarded-For only via trusted proxies), table bounded to 4096 with a shared overflow bucket per key. Tests: runner:scan_c32_relayed_challenges_do_not_use_the_monitors_quota, runner:scan_c32_quota_table_is_bounded.
- C33 (Dashboard and ping listener), FIXED: Real. Fix: runner/src/server.rs ServerLimits::ping has keep_alive false, max_requests 1 and a 20 s connection lifetime (also bounds responses); the per-address cap (4, IPv6 by /64) and total (64) stay. Tests: runner:scan_c33_ping_connection_does_not_stay_open.
- C53 (Dashboard and ping listener), FIXED: Real. Fix: runner/src/server.rs wraps the stream in WriteDeadline: a pending write, vectored write, flush or shutdown that accepts no byte for ServerLimits.write_timeout (dashboard 15 s, ping 5 s) fails with Tim. Tests: runner:scan_c53_unread_responses_free_the_slot.
- C6 (Chain listings, wallet inputs, catalog output), FIXED: Real. Fix: runner/src/catalog.rs cli_lines and runner/src/registry.rs list_lines (used by main.rs) pass every field through logs::terminal_text, which escapes control characters, line and paragraph separators, z. Tests: runner:scan_c6_catalog_listing_escapes_control_characters, runner:scan_c7_catalog_listing_text_is_cut, runner:scan_c6_service_list_escapes_control_characters.
- C13 (Chain listings, wallet inputs, catalog output), FIXED: Real. Fix: the services page matches an added service to the item with its manifest_type_id (the manifest the operator approved) and only while that item still has the same service ID; a service without manifest. Tests: node:scan_c13_added_service_shows_the_approved_manifest_only, node:scan_c13_manifest_that_changed_its_service_id_is_not_shown, node:scan_c13_service_without_a_manifest_shows_no_manifest_of_a_stranger.
- C37 (Chain listings, wallet inputs, catalog output), FIXED: Real. Fix: runner/src/journal.rs follow() lowers sent_block of pending entries and submit_block of submitting runs to the tip whenever the node is Synced (Db::journal_lower_sent_block), so waiting times end norm. Tests: runner:scan_c37_made_up_tip_does_not_lock_the_wallet.
- C10 (Chain listings, wallet inputs, catalog output), FIXED: . Fix: runner/src/chain.rs job_cells asks the node only for cells with the job type and data of at most a job (filter.script, output_data_len_range), still checks every cell itself, and get_page re-reads a t. Tests: runner:scan_c10_large_untyped_cells_do_not_stop_job_discovery.
- C55 (Chain listings, wallet inputs, catalog output), FIXED: . Fix: job_cells lists newest first (desc) with the job-type filter, so cells created later are always read first; flood cells without the job type are never returned; a cut-off list is reported as complete=. Tests: runner:scan_c55_old_cells_under_the_job_lock_do_not_hide_new_jobs.
- C59 (Chain listings, wallet inputs, catalog output), FIXED: . Fix: registry_cell asks the node only for registry cells that contain this runner's service key (filter.output_data partial), re-checks every cell, and a cut-off listing is no error when the own cell was f. Tests: runner:scan_c59_many_registry_cells_do_not_stop_the_registration_lookup.
- C63 (Chain listings, wallet inputs, catalog output), FIXED: . Fix: same as C59 (key filter) plus get_page shrinking the page and skipping a single cell that is still too big; test also with a node that ignores the filter. Tests: runner:scan_c63_large_registry_cells_do_not_stop_the_registration_lookup.
- C29 (Chain listings, wallet inputs, catalog output), FIXED: . Fix: plain_cells reads at most `pages` pages without error, wallet_tx and free_wallet_cell stop as soon as enough free cells are found, status/capacity are lower bounds with an incomplete flag in runner_ce. Tests: runner:scan_c29_many_small_wallet_cells_do_not_disable_the_wallet, runner:scan_c29_wallet_listing_stops_when_enough_cells_are_found.
- C18 (Chain listings, wallet inputs, catalog output), FIXED: . Fix: Cell carries block_number and tx_index; mature_cells drops cellbase outputs until the tip epoch is 4 epochs after the epoch of their block (get_header_by_number; unreadable header = not mature), in pl. Tests: runner:scan_c18_immature_block_reward_is_not_a_wallet_input, runner:scan_c18_cellbase_maturity_is_four_epochs.
- C4 (Keeper and storage), FIXED: testnet runtime. Fix: Submission::run sorts a CyclesExceeded under a job limit below limits.max_cycles_per_job (job_caused_failure) and a skeleton above the job's max_fee_shannons (fee_limit_failure in Submission::fail) in. Tests: runner:scan_c4_jobs_failing_under_their_own_cycle_limit_do_not_lock_the_service, runner:scan_c4_only_service_failures_count, runner:a_service_with_six_failed_runs_is_skipped_for_100_blocks.
- C39 (Keeper and storage), FIXED: testnet runtime. Fix: the lock is stored only after the trial settlement is accepted (Keeper::trial); every tick protect_refund_locks marks the locks of the jobs that are runnable now (plan.selected) as live, and put_refun. Tests: runner:scan_c39_locks_of_runnable_jobs_survive_other_creators, runner:scan_c39_a_refused_job_stores_no_refund_lock.
- C14 (Keeper and storage), FIXED: witnesses included. Fix: remember (runner/src/presign.rs) stores owned copies of output, out point and data and counts all three plus the key against the 16 MiB bound (entry_bytes). Tests: runner:scan_c14_cached_cell_does_not_keep_its_transaction.
- C19 (Keeper and storage), FIXED: Chain::find_lock returned a Script that is a view into the whole parsed creating transaction and the verdict map held it for an hour. Fix: find_lock returns owned_script (runner/src/chain.rs), a copy with its own buffer, on both return paths. Tests: runner:scan_c19_found_refund_lock_is_not_a_view_into_the_transaction.
- C20 (Keeper and storage), FIXED: kv_put wrote at once and nothing undid it when the run ended with cycles_exceeded or any other status. Fix: Store::journaled records the first content and last written hash of every file a run changes (runner/src/storage/mod.rs); the keeper (runner/src/keeper.rs) and csr service run-local call Store::rollba. Tests: runner:scan_c20_storage_of_an_aborted_run_does_not_persist, runner:scan_c20_rollback_restores_and_never_undoes_later_changes.
- C60 (Keeper and storage), FIXED: SpendWatch only stopped checking a rule whose out point index is beyond the verified parent's outputs; the rule kept its slot of 256. Fix: SpendWatch::never_exists (runner/src/consumed.rs) tells RuleWatch::round, which applies the rule with storage::apply_unspendable: its entry is deleted and the rule removed, with no consumed marker, so. Tests: runner:scan_c60_rules_for_cells_that_can_never_exist_free_their_slots, runner:audit_p1_12_watch_requests_bounded.
- C11 (Service catalog and csr-dev), FIXED: Group 8. Fix: at most MAX_ROWS (2000) cells enter the table per scan (runner/src/catalog.rs:apply_scan, a longer list also never marks anything removed), removed rows are deleted after 14 days and the table is cut. Tests: runner:scan_c11_rows_are_bounded_and_removed_rows_expire.
- C40 (Service catalog and csr-dev), FIXED: Group 8. Fix: status_json asks Db::catalog_newest_live for one row by type_id for at most 64 unseen ids (indexed primary key) instead of loading the table; with C11 the table is bounded. Tests: runner:scan_c40_status_does_not_need_the_whole_table.
- C47 (Service catalog and csr-dev), FIXED: Group 8. Fix: parse_raw (runner/src/catalog.rs) skips cells whose lock args exceed MAX_LOCK_ARGS (128 bytes) before the address is built. Tests: runner:scan_c47_lock_args_are_bounded.
- C28 (Service catalog and csr-dev), FIXED: Group 8. Fix: plain_cells and cell_by_type (devtools/csr-dev/src/chain.rs) send script_search_mode exact, and plain_cells drops every cell whose lock, type or data is not exactly a plain cell of the requested lock. Tests: csr-dev:scan_c28_cell_search_is_exact_and_checks_the_lock.
- C41 (Service catalog and csr-dev), FIXED: Group 8. Fix: every picked input is read from its creating transaction, hashed locally (Chain::verified_plain_capacity), must be a plain cell of the key lock, and its capacity is taken from there (build_funded_with. Tests: csr-dev:scan_c41_input_values_come_from_the_creating_transaction, csr-dev:scan_c41_node_must_have_the_testnet_genesis_and_return_the_sent_hash.
- C42 (Service catalog and csr-dev), FIXED: Group 8. Fix: checked_header (devtools/csr-dev/src/chain.rs) hashes the header locally, refuses a hash mismatch and a timestamp more than 10 minutes ahead of the local clock; clock_update also checks the config cel. Tests: csr-dev:scan_c42_tip_header_is_hashed_locally_and_not_ahead_of_the_clock.

No candidate was rejected outright: every candidate that was not fixed was either already fixed by the earlier review
or the planned contract redeploy (`KNOWN`), shared a root cause with another row (`DUPLICATE`), or was a review lead
where nothing needed a change (`NO-ISSUE`). No row was deferred to 0.7.2. The three `KNOWN` rows describe the contract
binaries pinned in the old testnet deployment; the current sources already stop them, and they stay exploitable on the
live testnet deployment until the redeploy.

The 90 Low candidates were not decided; they wait for 0.7.2 (`security/scan-verdicts.md` notes the Lows that share a
cause with a fixed row, and open points for the owner).

Limits: the plugin and these checks read and tested code; they are not a proof of absence of faults. The Windows fixes
are content-tested only (the tests read the PowerShell and command files) until the owner's Windows VM test. Candidates
that need the runtime on mainnet were judged on testnet because the mainnet runtime stays locked.
