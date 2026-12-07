# AI-assisted security review: CSR v0.7.0 (78a411b)

> **This is not a paid, independent audit.** It is a structured, AI-assisted review of the CSR source at commit
> `78a411b` (v0.7.0), done by the maintainer. CSR is an open-source project without a budget for a commercial audit; see
> [How CSR is secured](#how-csr-is-secured) for what is done instead, and for the limits of that approach. That section
> has the same text as in the summary, [docs/security-review.md](security-review.md).

## How CSR is secured

CSR has no budget for a commercial audit. Security rests on four layers:

1. **AI-assisted reviews with two different models.** This review used Claude. A second review with another AI model is
   planned, both to check this review's results independently and to complete Pass 7 (installers and update). Each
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

The review found **81 findings: 5 High, 24 Medium, 36 Low, 16 Info**. The table below lists the **73** that are fixed
or mitigated in release 0.7.1. The other eight are not described here: two Windows-specific findings whose fixes are in
0.7.1 but not yet confirmed on a Windows machine, and six Low or Info findings that are open or only partly fixed. They
are planned for 0.7.2, and their details will be published once they are fixed. For the same reason, the raw pass
reports and proofs of concept are not published; the fixed findings are covered by regression tests (see
[What the security tests cover](security-testing.md)).

## Status in 0.7.1

The regression tests of the runner fixes have the `audit_` prefix; the contract tests are in
`contracts/csr-contract-tests`. Not every test covers the whole scenario of its proof of concept (see "Verification").
The contract fixes are done in code and tests, and the contracts were deployed on testnet on 8 Dec 2026 (old testnet cells
keep the old code).

## Findings

| ID | Severity | Title | Status |
|---|---|---|---|
| P1-1 | High | Invalid enum byte in a skeleton panics the keeper task and ends the daemon | fixed in 0.7.1 |
| P2-1 | High | Anyone can block the runner wallet with one 69 CKB cell | fixed in 0.7.1 |
| P5-1 | High | A fake RPC can **steal** wallet cells through a job settlement | fixed in 0.7.1 |
| P6-1 | High | Anyone can publish a manifest in another publisher's name, with their own data cells and args | fixed in code, deployed on testnet on 8 Dec 2026 |
| P6-2 | High | A registered runner can freeze a job's refund and demand a ransom, by adding a type script to the refund output | fixed in code, deployed on testnet on 8 Dec 2026 |
| P1-2 | Medium | `cells_query` with an invalid `hash_type` panics and aborts the whole batch, including other services' jobs | fixed in 0.7.1 |
| P1-3 | Medium | Unlimited, repeated node requests for skeleton inputs outside all sandbox limits | fixed in 0.7.1 |
| P1-4 | Medium | `run-local` manifests can read any file and take over another service's storage and signing identity | fixed in 0.7.1 |
| P1-5 | Medium | Tiny entries bypass the storage quota; each `kv_put` scans every service's files | fixed in 0.7.1 |
| P1-6 | Medium | Unlocked storage: a `delete_on_consume` rule can be lost although the call returned 0 | fixed in 0.7.1 |
| P2-2 | Medium | A password change does not affect the running server, and its next config save undoes the change | fixed in 0.7.1 |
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
| P6-3 | Medium | Anyone-can-pay (ACP) locks count as authorisation: expired jobs and operator-owned registrations can be taken without a signature | fixed in code, deployed on testnet on 8 Dec 2026 |
| P6-4 | Medium | The job funding check can be bypassed by an update into the job lock; unfunded jobs with high tips then go first | fixed in code, deployed on testnet on 8 Dec 2026 |
| P6-5 | Medium | One clock update can disable a whole deployment for good | fixed in code, deployed on testnet on 8 Dec 2026 |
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
| P3-5 | Low | The Host check is off for some loopback addresses, and it follows the saved setting instead of the open port | fixed in 0.7.1 |
| P3-7 | Low | Another website can log the operator out; there is no logout, and old sessions stay valid | fixed in 0.7.1 |
| P3-8 | Low | Unfinished requests are never closed, and connections are not limited | fixed in 0.7.1 |
| P4-6 | Low | A monitor can make the node connect to local and private addresses | fixed in 0.7.1 |
| P4-7 | Low | A monitor can write false log lines and remove the log history | fixed in 0.7.1 |
| P4-8 | Low | Rejected requests are stored, and each one makes the next one slower | fixed in 0.7.1 |
| P5-6 | Low | A job can run just before it expires and be refunded before settlement (the note from pass 6) | fixed in 0.7.1 |
| P5-7 | Low | One replaced settlement drops all later ones in its batch | fixed in 0.7.1 |
| P5-8 | Low | Any dead input or dep marks a live job as `Lost` for good | fixed in 0.7.1 |
| P5-9 | Low | Job creators can cause many node requests | fixed in 0.7.1 |
| P5-10 | Low | A registration refresh signs a payout lock that the RPC chose | fixed in 0.7.1 |
| P5-11 | Low | `Settled` is final after one confirmation | fixed in 0.7.1 |
| P6-6 | Low | A stake consent never expires and can be reused for a new owner or a new registration | fixed for new owners; same-owner reuse until expiry accepted, expiry capped at 30 days (deployed on testnet on 8 Dec 2026) |
| P6-7 | Low | Jobs under two job-lock versions can share one tip (F-CON-003 is only partly fixed) | mitigated by a deployment rule; contract not changed |
| P6-8 | Low | Large `Every` jobs can be created but not settled | fixed in code, deployed on testnet on 8 Dec 2026 |
| P8-4 | Low | The consumed-cell watch deletes secrets whatever the node's chain or sync state | fixed in 0.7.1 |
| P8-5 | Low | A syncing node turns waiting jobs into Lost for good | fixed in 0.7.1 |
| P8-6 | Low | After an RPC URL change, the old node's state covers the new node's data until a restart | fixed in 0.7.1 |
| P8-7 | Low | A slow node keeps its old Synced state during a poll; the keeper can also use an old hold result | fixed in 0.7.1 |
| P8-8 | Low | RPC answers have no size limit | fixed in 0.7.1 |
| P1-15 | Info | Services running in parallel can slightly exceed the total quota | fixed in 0.7.1 |
| P1-16 | Info | The sum of skeleton output capacities is unchecked and can wrap in release builds | fixed in 0.7.1 |
| P1-17 | Info | Results and debug lines are stored as plain text | fixed in 0.7.1 |
| P2-8 | Info | The P2P key is also read when nothing is signed, which the security model rules out | fixed in 0.7.1 |
| P3-9 | Info | A Type ID with a multi-byte character causes a panic | fixed in 0.7.1 |
| P3-10 | Info | "Add & approve" does not send the service ID shown; only the contract keeps the code the same | fixed in 0.7.1 |
| P4-9 | Info | The challenge time check wraps for extreme values | fixed in 0.7.1 |
| P4-10 | Info | Turning inbound mode off leaves the listener open and answering until a restart | fixed in 0.7.1 |
| P4-11 | Info | Update downloads are limited, but together they can come close to the memory limit | fixed in 0.7.1 |
| P5-12 | Info | Interrupted runs do not count as attempts | fixed in 0.7.1 |
| P5-13 | Info | The mainnet lock does not cover `csr service run-local` or approvals | fixed in 0.7.1 |
| P6-9 | Info | The config type does not fix the config cell's lock | fixed in code, deployed on testnet on 8 Dec 2026 |
| P6-10 | Info | Publisher binding proves ownership of one copy of the code, not authorship | fixed in code, deployed on testnet on 8 Dec 2026 |
| P6-11 | Info | Two statements in the specs do not match the contracts | fixed in code, deployed on testnet on 8 Dec 2026 |
| P8-9 | Info | Ranking and attestation requests do not need a synced node locally | fixed in 0.7.1 |

## Verification

### Summary

- **Proofs of concept:** after the fixes, the 57 proof-of-concepts that are code tests were run again against the fixed
  code and against 0.7.0 as a control (two findings have no code proof-of-concept: a Windows installer issue and a
  dependency advisory, P9-1). All 57 reproduce on 0.7.0. On the fixed code, 50 no longer worked. Of the other seven,
  two belong to findings planned for 0.7.2, four are partly fixed or accepted limits, and one was a remaining bug
  (P8-2). It was fixed afterwards, and its proof-of-concept and those of two further follow-up changes were run again;
  the others were not re-run after the follow-up changes.
- **Tests:** the fixes were given regression tests, and all suites pass. Not every test covers the whole attack
  scenario, and the Windows-specific fixes have not been tested on Windows yet. A mutation check removed nine selected
  protections on purpose: in the first round, none of the nine removals was noticed by any test, and six of them let
  an attack work again; after new tests, all but one removal is noticed.
  One finding (P6-7) is handled by a deployment rule instead of a contract check.
- **Open after 0.7.1:** a few Low and Info findings and the remaining scan candidates (planned for 0.7.2), Pass 7,
  confirmation of the Windows-specific fixes on a real Windows machine, one remaining test gap from the mutation check
  (P4-7), and the second review with another AI model (see [How CSR is secured](#how-csr-is-secured)).
  The contract fixes were deployed on testnet on 8 Dec 2026.
- **What the tests cover and how to run them:** [docs/security-testing.md](security-testing.md).

### Details

The fixes were checked in a separate AI-assisted run. This is not an independent audit either. All **57** proofs of concept
(PoCs) were run again without network access, first on 0.7.0, where all of them reproduce, and then on the fixed code
(commit `2dba97f`). Many had to be adapted to the new interfaces. The Windows installer finding and P9-1 were not
part of it.

| Status at that time | PoCs | No longer reproduce | Still reproduce |
|---|---|---|---|
| fixed in 0.7.1 | 47 | 44 | 3: P8-2 (fixed afterwards, see below) and two partly fixed or accepted limits |
| fixed in code, contract redeploy pending | 8 | 6 | P6-7 (deployment rule); in part P6-6 (accepted reuse) |
| planned for 0.7.2 | 2 | 0 | 2 |
| **Total** | **57** | **50** | **7** |

Changes after that:

- **P8-2** is fixed. Its PoC was run again on the new code, together with variants, and no longer reproduces. A node that
  was `Synced` can still keep that state for two polls with an old tip; this is intended (AD8).
- **P6-6:** the expiry of a consent is limited to 30 days. Reuse by the same owner until then is accepted. The contract
  was deployed on testnet on 8 Dec 2026.
- **P6-7:** the deployment rule is in `docs/release.md`, and `csr-dev deploy-contracts --keep-config` checks it. The
  contract is unchanged.
- **P1-4:** on Unix, `run-local` also refuses files with more than one hard link and other names for a key file.

**Mutation check.** Nine protections (for P1-4, P2-5, P3-3, P3-8 with P4-3, P4-1, P4-7, P8-2, the genesis check and P8-7) were removed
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

- **Pass 7, not completed.** The installers, the uninstaller, the self-updater, the release and package scripts, the
  Windows service code, the systemd units and the GitHub Actions workflows were not reviewed as a whole in this review.
  Other passes read only parts of these files. The Claude Security plugin scan below later covered the installers and the
  self-updater in part; a full Pass 7 is still planned. For this summary, I only read the code needed to classify tool
  items.
- **Windows:** no Windows machine was available. The Windows-specific fixes are not confirmed there, and other Windows effects were not tested.
- **The monitor:** its code is not in this repository and was not reviewed.
- **Real systems:** there was no full test with a synced node, testnet or mainnet, real browsers, proxies or a registered runner.
  Pass 2 used a private dev chain for P2-1 and P2-4.
- **Dependencies:** no full audit, and no coverage-guided fuzzing. For the tool items, I checked the dependency trees and the code needed
  for each reason. The `origin()` search covered 300 source folders, found by package name and version from the runner's
  dependency list for all targets. It is a text search, not proof that no path exists. The tool reports are from 29 November
  2026, and I did not run the tools again. The `cargo-deny` result line lists advisories, bans and sources, but not licenses.
- **Tool limits:** I did not review each Clippy style line by hand, as the appendix explains. Semgrep skipped 17 ignored files
  and 1 large file, and the report does not name them.
- **Earlier findings:** I merged them from the reports and did not run their PoCs again. The proposed fixes were not implemented
  or tested.

## Limits

Each finding was given a confidence in its pass report. It is about whether the problem exists, not how likely an attack
is. The effects on mainnet come from the code and the reports, not from a mainnet test.

## Additional scan with the Claude Security plugin

The Claude Security plugin (version 0.13.1, effort medium) scanned `dfcee63` on 1 to 6 Dec 2026. Its research stage
proposed 155 candidates (2 High, 63 Medium, 90 Low by its own rating). Its verification stage could not finish on the
available plan, so all 155 were **unverified**. The plugin also had no conclusion for the self-updater and the Windows
installer. The High and Medium candidates (65) and 13 review leads were then checked one by one with tests: a candidate
counted as real only when a test reproduced it on the unchanged code.

| Verdict | Count |
|---|---|
| FIXED (fixed or hardened) | 56 |
| REJECTED | 0 |
| NO-ISSUE | 9 |
| KNOWN | 3 |
| DUPLICATE | 13 |
| DEFERRED | 0 |

`KNOWN` and `DUPLICATE` are counted without their target row. Of the 56 FIXED rows, **46 were fixed**: a test showed
the problem on the unchanged code. **10 were hardened**: the test showed a missing check or bound, but no attack was
shown with it. The tests are named `scan_<id>_…` (a few rows also use the tests of a duplicate or of an older fix);
`node` tests are in `tests/scan/`, `runner` and `csr-dev` tests are Rust unit tests. How to run them:
[docs/security-testing.md](security-testing.md).

| ID | Area | Result | What holds now | Tests |
|---|---|---|---|---|
| C1 | Linux installer | fixed | An RPC URL from `ckb.toml`, a config or `--rpc` is accepted only as a loopback address with a port, and config values are written as data, never run as commands. | node, 6 |
| C2 | Linux installer | fixed | A node key path is used only if it is a plain absolute path, and it is written as data, never run. | node, 5 |
| C62 | Linux installer | fixed | A key path with characters that mean something in a systemd unit is skipped and never written into a unit. | node, 2 |
| C16 | Linux installer | fixed | The installer checks the signature of `SHA256SUMS` with the same key as the self-updater before it trusts any hash; an unsigned or changed release installs nothing. | node, 9 |
| L1 | Linux installer | fixed | The release file name taken from `SHA256SUMS` must have the expected form; other names are refused. | node, 1 |
| C8 | Linux installer | fixed | Root no longer changes owner or mode of files in the data folder by path, and config edits there refuse links. | node, 6 (with `scan_c48_…`) |
| C15 | Linux installer | fixed | The `csr` account gets read access only to a node key given with `--key` or found by the installer's own search. | node, 4 |
| C31 | Linux installer | fixed | Old files are migrated only if they are regular files, never through links. | node, 3 |
| C22 | Self-updater | fixed | The update helper runs every file operation in the update folder as the fixed `csr` account. | node, 3 |
| N1 | Self-updater | hardened | The update helper copies staged files with a size limit. | node, 2 |
| C57 | Runner as root | fixed | Config, backup and lock files are written without following links; as root, a config in a folder another account controls is refused. | runner, 4 |
| C61 | Runner as root | fixed | The deletion log is opened without following links, and root refuses to work on a data folder it does not own. | runner, 2 |
| N2 | Runner as root | fixed | Commands run as root refuse a key folder that another account controls. | runner, 2 |
| C24 | Windows installer | fixed | Read access to the node key is granted only for a local path that passed all checks, and only after confirmation. | node, 1 |
| C43 | Windows installer | fixed | `install.cmd` and `uninstall.cmd` start PowerShell and system tools by their full path. | node, 1 |
| C44 | Windows installer | fixed | `-RepairDataRoot` checks the whole data folder for links before any recursive change. | node, 1 |
| C45 | Windows installer | fixed | An update stops the CSR services before it checks the data folder, and checks for links again before it changes permissions. | node, 1 |
| C46 | Windows installer | fixed | A new data folder gets its final permissions in the call that creates it. | node, 1 |
| C49 | Windows installer | fixed | Folders of running `ckb.exe` processes are used only if they are local absolute paths on a fixed drive. | node, 2 |
| C50 | Windows installer | fixed | After a repair, owner and permissions of every item are checked; any problem stops the install. | node, 1 |
| C51 | Windows installer | fixed | Before the TRUST question, every file and folder is listed with its owner. | node, 1 |
| C54 | Windows installer | fixed | Owner and permissions of every item of an existing data folder are checked, not only the top folder. | node, 1 |
| C64 | Windows installer | fixed | A folder that cannot be listed counts as a problem, and links are never entered. | node, 1 |
| C152 | Windows installer | fixed | A key path from the config is used only if it is a local absolute path. | node, 1 |
| L4 | Windows installer | hardened | The installer does not start `csr.exe` as Administrator with a config whose key path is not local. | node, 1 |
| N3 | Windows installer | fixed | The uninstaller does not open a key path that is not local, and deletes links in the data folder without following them. | node, 1 |
| C35 | Service manifests | fixed | Manifest paths that name a network share, a device, a drive or a stream are refused before any file is opened. | runner, 3 |
| C36 | Service manifests | fixed | `csr service add-local` reads only regular files of limited size. | runner, 2 |
| C3 | Dashboard | fixed | Settings changes are read into a strict form; a payout change always needs the password. | runner, 2 (with `scan_c30_…`) |
| C17 | Dashboard | fixed | Login and other request bodies have size limits. | runner, 1 |
| C56 | Dashboard | fixed | One client behind a trusted proxy cannot take all server slots. | runner, 1 |
| C53 | Dashboard | fixed | A client that does not read its answers loses its slot after a write timeout. | runner, 1 |
| C12 | Ping listener | fixed | Rejected ping requests are summarised in the log, and warnings survive a flood of other log lines. | runner, 2 |
| C32 | Ping listener | fixed | The challenge allowance is kept per sender address and monitor key, in a bounded table. | runner, 2 |
| C33 | Ping listener | fixed | A ping connection is closed after one request. | runner, 1 |
| C6 | Chain listings | fixed | Text from the chain is escaped before it is printed in the terminal. | runner, 3 (with `scan_c7_…`) |
| C13 | Chain listings | fixed | The services page shows only the manifest that the operator approved for that service. | node, 3 |
| C10 | Chain listings | fixed | Large cells without the job type do not stop job discovery. | runner, 1 |
| C55 | Chain listings | fixed | Old cells under the job lock cannot hide new jobs. | runner, 1 |
| C59 | Chain listings | fixed | Many registry cells do not stop the runner from finding its own registration. | runner, 1 |
| C63 | Chain listings | fixed | Large registry cells do not stop the registration lookup. | runner, 1 |
| C37 | Wallet | fixed | A false tip from the node cannot lock the wallet. | runner, 1 |
| C29 | Wallet | fixed | Many small cells sent to the wallet do not disable it. | runner, 2 |
| C18 | Wallet | fixed | Block rewards are used as wallet inputs only after they have matured. | runner, 2 |
| C4 | Keeper and jobs | fixed | A job that fails under its own cycle or fee limit ends without counting against the service. | runner, 3 |
| C39 | Keeper and jobs | fixed | The refund locks of runnable jobs cannot be pushed out by other job creators. | runner, 2 |
| C14 | Keeper and jobs | hardened | Cached verified cells are copies, not views into whole transactions, and are counted against the cache limit. | runner, 1 |
| C19 | Keeper and jobs | hardened | Found refund locks are copies, not views into whole transactions. | runner, 1 |
| C20 | Service storage | fixed | Storage changes of a run that does not succeed are rolled back. | runner, 2 |
| C60 | Service storage | fixed | Deletion rules for cells that can never exist free their slots. | runner, 2 (with `audit_p1_12_…`) |
| C11 | Service catalog | hardened | The catalog table has a row limit, and removed rows expire. | runner, 1 |
| C40 | Service catalog | hardened | The status page looks up single catalog rows instead of loading the whole table. | runner, 1 |
| C47 | Service catalog | hardened | Cells with oversized lock args are skipped. | runner, 1 |
| C28 | csr-dev | hardened | Cell searches are exact, and csr-dev checks the lock of each cell itself. | csr-dev, 1 |
| C41 | csr-dev | hardened | Input values come from the verified creating transaction, and the node must have the testnet genesis. | csr-dev, 2 |
| C42 | csr-dev | hardened | Block headers are hashed locally, and timestamps ahead of the local clock are refused. | csr-dev, 1 |

No candidate was rejected outright: every candidate that was not fixed was either already fixed by the earlier review
or the contract redeploy (`KNOWN`), shared a root cause with another row (`DUPLICATE`), or was a review lead
where nothing needed a change (`NO-ISSUE`). No row was deferred to 0.7.2. The three `KNOWN` rows describe the contract
binaries of the old testnet deployment, which the 0.7.1 redeploy (8 Dec 2026) replaced; the current contract sources stop them.

The 90 Low candidates were not decided; they are planned for 0.7.2.

Limits: the plugin and these checks read and tested code; they are not a proof of absence of faults. The Windows fixes
are content-tested only (the tests read the PowerShell and command files) until the owner's Windows VM test. Candidates
that need the runtime on mainnet were judged on testnet because the mainnet runtime stays locked.

## Independent reading with another AI model

On 6 Dec 2026 a community member ran a targeted reading of `main` (`980429d`) with another AI model and reported five
points. Three were already fixed in 0.7.1: the release signature check in the Linux installer, the Windows installer
stopping on permission errors, and size limits in the update helper. Two are planned for 0.7.2: separate accounts per
network, and refusing a plain-HTTP remote dashboard.
