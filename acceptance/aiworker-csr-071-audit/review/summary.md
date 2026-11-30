# Pass 9: summary of the security review

CSR v0.7.0, commit `78a411b`. This summary merges passes 1 to 6 and 8 with the tool reports. No existing file was changed.

## Status

| Pass | Status |
|---|---|
| 1 to 6, and 8 | Completed within the limits listed in each report: [1](pass-1.md), [2](pass-2.md), [3](pass-3.md), [4](pass-4.md), [5](pass-5.md), [6](pass-6.md), [8](pass-8.md) |
| **7: installers and update** | **NOT COMPLETED** |
| 9: summary | This file. The full tool list is in [summary-tools.md](summary-tools.md) |

- **Pass 7 is an open gap, not a clean result.** You asked me to refer to `review/pass-7-scope.md`, but **this file does not exist**.
  I did not find it elsewhere on this machine (in folders I can read) or in the Git history of `review/`. I did not guess its
  contents. The scope below comes from `AGENTS.md`. If you have the file, add it and check it against that section.
- **P2-3 is open and unconfirmed on Windows.** Its [test steps](poc/P2-3.md) were not run. Medium is its provisional severity.
- **81 findings: 5 High, 24 Medium, 36 Low, 16 Info.** 80 come from the earlier passes, and **P9-1 is new** (from the tool
  reports). I kept all severities from the earlier passes. These numbers do not include any Pass 7 review.

**How I removed duplicates.** Each problem has one row. Notes that were passed on between passes are not extra findings: the
login note in pass 2 is P3-2, and the expiry note in pass 6 is P5-6. Pass 5 also answered questions from other passes about
P1-16, P8-1 and a kill during sending (P5-12). Findings with a **shared fix** stay separate if their attack, effect or
severity differs. Closing one does not close the others: **test each finding after the fix.**

## Findings

- **Mainnet today:** **Yes** = affects normal mainnet functions; the attack's own conditions still apply. **Cond.** = also needs
  a special setup or an unconfirmed condition. **No** = not affected on mainnet today, as far as reviewed. Details are below the fix table.
- **Shared fix:** the letters refer to the next table, and the IDs in brackets share that fix. "See" means related, but not
  fixed by the same change.
- **Evidence and confidence** come from the pass reports. A PoC covers only the part that its report names.

| ID | Severity | Title | Location | Evidence | Confidence | Mainnet today | Shared fix or related |
|---|---|---|---|---|---|---|---|
| P1-1 | **High** | Invalid enum byte in a skeleton panics the keeper task and ends the daemon | `runner/src/chain.rs:1892`, `runner/src/keeper.rs:539-589`, `runner/src/run.rs:782-795` | [PoC](poc/P1-1.md) (panic) | High | No | **H** (P1-2, P1-3, P1-16) |
| P2-1 | **High** | Anyone can block the runner wallet with one 69 CKB cell | `runner/src/chain.rs:962-973`, `:987-990`, `:1013-1055`, `:1672-1684` | [PoC](poc/P2-1.md) (real node) | High | Yes | **A** (P5-1, P8-1, P5-2, P5-10) |
| P5-1 | **High** | A fake RPC can **steal** wallet cells through a job settlement | `runner/src/chain.rs:154-170`, `:1129-1183`, `:1656-1684`, `:1745-1866` | [PoC](poc/P5-1.md) (full tick, VM) | High (signing, scripts), Medium (full attack) | No | **A** (P8-1, P5-2, P5-10, P2-1) |
| P6-1 | **High** | Anyone can publish a manifest in another publisher's name, with their own data cells and args | `contracts/csr-service-manifest/src/main.rs:291-301`, `:303-333` | [PoC](poc/P6-1.md) | High | No | **N** (P6-2, P6-3, P6-4, P6-5, P6-6, P6-7, P6-8, P6-9); **U** (P6-10, P3-10) |
| P6-2 | **High** | A registered runner can freeze a job's refund and demand a ransom, by adding a type script to the refund output | `contracts/csr-job-lock/src/main.rs:285-297` | [PoC](poc/P6-2.md) | High | No | **N** (P6-1, P6-3, P6-4, P6-5, P6-6, P6-7, P6-8, P6-9) |
| P1-2 | Medium | `cells_query` with an invalid `hash_type` panics and aborts the whole batch, including other services' jobs | `runner/src/keeper.rs:82-91`, `:475-477`, `runner/src/chain.rs:1997` | [PoC](poc/P1-2.md) (panic) | High | No | **H** (P1-1, P1-3, P1-16) |
| P1-3 | Medium | Unlimited, repeated node requests for skeleton inputs outside all sandbox limits | `runner/src/chain.rs:1922-1939`, `runner/src/runtime/host.rs:359-363` | [PoC](poc/P1-3.md) (call count) | High | No | **H** (P1-1, P1-2, P1-16); see P1-10 |
| P1-4 | Medium | `run-local` manifests can read any file and take over another service's storage and signing identity | `runner/src/runtime/manifest.rs:57-70`, `:86-107`, `runner/src/service.rs:104-120` | [PoC](poc/P1-4.md) (file read, storage) | High | Cond. | **Q** (P5-13) |
| P1-5 | Medium | Tiny entries bypass the storage quota; each `kv_put` scans every service's files | `runner/src/storage/mod.rs:130-140`, `:234-240` | [PoC](poc/P1-5.md) (accounting, delay) | High | Cond. | **J** (P1-6, P1-7, P1-8, P1-14, P1-15) |
| P1-6 | Medium | Unlocked storage: a `delete_on_consume` rule can be lost although the call returned 0 | `runner/src/storage/mod.rs:261-296`, `:435-440`, `:88-96`, `runner/src/run.rs:685-714` | [PoC](poc/P1-6.md) (lost rule) | High | Cond. | **J** (P1-5, P1-7, P1-8, P1-14, P1-15) |
| P2-2 | Medium | A password change does not affect the running server, and its next config save undoes the change | `runner/src/password.rs:70-74`, `runner/src/web/settings.rs:71-94`, `runner/src/registry.rs:272`, `runner/src/web/auth.rs:396` | [PoC](poc/P2-2.md) | High | Yes | **F** (P3-4, P3-6, P3-7) |
| P2-3 | Medium | **OPEN, unconfirmed on Windows:** a local user can prepare the data folder before installation and keep access to the keys, or choose them | `scripts/install.ps1:371-377`, `:479-480`, `:488-500`, `:672-674`, `runner/src/identity.rs:67-84` | [Test steps](poc/P2-3.md), **not executed** | Medium | Cond. | see Pass 7 |
| P3-1 | Medium | "Add & approve" in the catalog works without a dashboard password | `runner/src/web/auth.rs:46-58`, `runner/src/web/routes.rs:36`, `:203-240` | [PoC](poc/P3-1.md) | High | No | see P3-5 |
| P3-2 | Medium | Parallel logins bypass the login limit (the note from pass 2) | `runner/src/web/auth.rs:388`, `:401-407` | [PoC](poc/P3-2.md) | High | Yes | **E** (P3-3) |
| P3-3 | Medium | Aborted logins remove the limit on parallel Argon2 hashes: gigabytes of memory without a login | `runner/src/web/auth.rs:379`, `:401-407` | [PoC](poc/P3-3.md), also under a 256 MiB limit | High | Yes | **E** (P3-2) |
| P3-4 | Medium | The session cookie alone is enough for every action, and browsers also send it to other ports of the same host | `runner/src/web/auth.rs:87-93`, `:361-377` | [PoC](poc/P3-4.md) (server part) | High (server), Medium (full attack) | Yes | **F** (P2-2, P3-6, P3-7) |
| P4-1 | Medium | Monitor answers have no size limit: a small answer uses up the runner's memory, again after each restart | `runner/src/monitor/mod.rs:165-183`, `runner/src/ping/outbound.rs:97-100`, `:270`, `runner/src/attest.rs:260` | [PoC](poc/P4-1.md), also under a 256 MiB limit | High (kill), Medium (restart loop) | Yes | **C** (P8-8); see P9-1 |
| P4-2 | Medium | Behind a reverse proxy, ten junk requests a minute block the monitor's challenges | `runner/src/ping/inbound.rs:40-52`, `:167-174` | [PoC](poc/P4-2.md) (shared address) | High (limit), Medium (effect on the ranking) | Cond. | **D** (P4-8) |
| P4-3 | Medium | The ping listener has no timeouts and no connection limit, and can use up the runner's file limit (P3-8 on a public port) | `runner/src/run.rs:747-762`, `runner/src/ping/inbound.rs:167-199` | [PoC](poc/P4-3.md) (with a limit of 1,024 files) | High | Cond. | **B** (P3-8) |
| P5-2 | Medium | `csr service publish --update` can lock the publisher's CKB behind a type script chosen by the RPC | `runner/src/publish.rs:71-90`, `:361-402`, `:431-441`, `runner/src/chain.rs:335-371` | [PoC](poc/P5-2.md) (full command, VM) | High (signing, scripts), Medium (full attack) | No | **A** (P5-1, P8-1, P5-10, P2-1) |
| P5-3 | Medium | Jobs that can never be settled run three times for free, and impossible jobs go first | `runner/src/jobs.rs:116-118`, `:286-319`, `runner/src/keeper.rs:291-317`, `:507-580`, `runner/src/chain.rs:1772-1779`, `:1857-1865` | [PoC](poc/P5-3.md) (full ticks) | High | No | **I** (P5-6, P6-4, P6-8, P5-9) |
| P5-4 | Medium | The skeleton guard does not protect registrations of the old deployment | `runner/src/chain.rs:1941-1950`, `:2123-2146` | [PoC](poc/P5-4.md) (guard, signing, VM) | High (guard, A8 scripts), Medium (full attack) | No | see same signing step as A |
| P5-5 | Medium | Stored run results are loaded on each batch check and can exceed the service's memory limit, also after a restart | `runner/src/db.rs:656-675`, `:688-696`, `:726-740`, `runner/src/keeper.rs:293`, `:523-525`, `runner/src/web/routes.rs:250-258` | [PoC](poc/P5-5.md) (database, memory) | High (memory), Medium (crash loop) | No | **S** (P1-17) |
| P6-3 | Medium | Anyone-can-pay (ACP) locks count as authorisation: expired jobs and operator-owned registrations can be taken without a signature | `contracts/csr-job-lock/src/main.rs:252-256`, `contracts/csr-registry/src/main.rs:155-162`, `:249-251`, `:365-368`, `contracts/csr-dual-lock/src/main.rs:63` | [PoC](poc/P6-3.md) (real ACP binary; job and owner paths) | High | No | **N** (P6-1, P6-2, P6-4, P6-5, P6-6, P6-7, P6-8, P6-9); see P6-1, P6-2 |
| P6-4 | Medium | The job funding check can be bypassed by an update into the job lock; unfunded jobs with high tips then go first | `contracts/csr-job-type/src/main.rs:67-79`, `:93` | [PoC](poc/P6-4.md) (contract part) | High (contract), Medium (runner impact) | No | **I** (P5-3, P5-6, P6-8, P5-9); **N** (P6-1, P6-2, P6-3, P6-5, P6-6, P6-7, P6-8, P6-9); see P5-3 |
| P6-5 | Medium | One clock update can disable a whole deployment for good | `contracts/csr-config-type/src/main.rs:98-100`, `contracts/csr-registry/src/attest.rs` (`check_attestation`) | [PoC](poc/P6-5.md) | High | No | **N** (P6-1, P6-2, P6-3, P6-4, P6-6, P6-7, P6-8, P6-9) |
| P8-1 | Medium | A process on the node's RPC port can make CSR sign away the wallet as a fee | `runner/src/chain.rs:154-170`, `:1013-1088`, `runner/src/run.rs:136-228`, `runner/src/config.rs:473-481` | [PoC](poc/P8-1.md) (signed transaction) | High (signing), Medium (full attack) | Yes | **A** (P5-1, P5-2, P5-10, P2-1) |
| P8-2 | Medium | A node whose tip is a year old counts as Synced | `runner/src/node/r2.rs:35-36`, `:141`, `:179-181`, `:211-241` | [PoC](poc/P8-2.md) (decision) | High (decision), Medium (real node) | Yes | **O** (P8-3, P8-6, P8-7, P8-9) |
| P9-1 | Medium | The built-in trust list and certificate check accept emSign intermediates whose private keys are publicly known | `Cargo.lock:189`, `:277`, `runner/Cargo.toml` (`reqwest`), `runner/src/network.rs:60-67`, `runner/src/update.rs:143-162` | Advisories, dependency source; attack **not executed** | High (affected versions are used), Medium (full attack) | Yes | see P4-1, P4-6, P4-7, P2-6 and P2-9 (more possible attackers) |
| P1-7 | Low | One unreadable `rules.bin` stops `delete_on_consume` for all services | `runner/src/storage/mod.rs:416`, `:450`, `:472` | [PoC](poc/P1-7.md) | High | Cond. | **J** (P1-5, P1-6, P1-8, P1-14, P1-15) |
| P1-8 | Low | A value stored after its out point was consumed is never deleted | `runner/src/storage/mod.rs:435-440`, `runner/src/runtime/host.rs:425-438` | [PoC](poc/P1-8.md) | High | Cond. | **J** (P1-5, P1-6, P1-7, P1-14, P1-15) |
| P1-9 | Low | Host work is done before it is charged, or is not charged | `runner/src/runtime/host.rs:270-283`, `:380-383`, `:485-488` | [PoC](poc/P1-9.md) | High | Cond. | **T** (P1-10) |
| P1-10 | Low | The wall-time limit cannot interrupt a host call | `runner/src/runtime/mod.rs:146-158`, `runner/src/chain.rs:926-938` | Code | High | No | **T** (P1-9) |
| P1-11 | Low | Revoking a service does not stop its started batch, including signing and sending | `runner/src/keeper.rs:218`, `:246-249`, `:430-472`, `:507-589` | Code | High | No | see P3-10 |
| P1-12 | Low | Rules that can never apply cause node requests on every new tip, without limit in time | `runner/src/run.rs:232-246`, `runner/src/chain.rs:2084-2110` | Code | Medium | Cond. | **K** (P1-13, P8-4) |
| P1-13 | Low | Secrets are deleted without waiting for confirmations, so a reorg can destroy one whose cell is live again | `runner/src/chain.rs:2084-2110`, `runner/src/run.rs:707-712` | Code | Medium | Cond. | **K** (P1-12, P8-4); see P5-11 |
| P1-14 | Low | A crash during a write can leave a `.tmp` copy that `kv_delete` and `delete_on_consume` miss | `runner/src/storage/mod.rs:88-96`, `:130-140`, `:246-251` | Code | Medium | Cond. | **J** (P1-5, P1-6, P1-7, P1-8, P1-15) |
| P2-4 | Low | Wallet sends leave no pending marker, so a later transaction can replace a payment reported as sent | `runner/src/web/operator.rs:102-117`, `runner/src/main.rs:792-804`, `runner/src/wallet.rs:24-38`, `runner/src/chain.rs:1034-1046` | [PoC](poc/P2-4.md) (real node, CLI) | High (CLI), Medium (other paths) | Yes | **G** (P5-7) |
| P2-5 | Low | Copies of the node's P2P key stay in memory after it is "erased" | `runner/src/identity.rs:172-176`, `:268-273`, `:292-314`, `:378-383` | [PoC](poc/P2-5.md) (release profile) | High | Yes | **R** (P2-8) |
| P2-6 | Low | The signature for `/v1/attest` never expires and does not cover the stake | `runner/src/attest.rs:241-254`, `runner/src/ping/protocol.rs:41-43` | Code and spec | High (request), Low (effect on the monitor) | Cond. | **M** (P2-9, P4-4, P4-5) |
| P2-7 | Low | Windows: `set-password` shows the password while it is typed and looks for `stty` through `PATH` | `runner/src/password.rs:37-53` | Code, **not executed** | Medium | Yes | see Pass 7 |
| P3-5 | Low | The Host check is off for some loopback addresses, and it follows the saved setting instead of the open port | `runner/src/web/auth.rs:61-72`, `:316-319`, `runner/src/config.rs:483-490` | [PoC](poc/P3-5.md) (headers) | High (server), Medium (full attack) | Cond. | **P** (P4-10, P8-6) |
| P3-6 | Low | Anyone who can reach the dashboard can block all logins | `runner/src/web/auth.rs:30-34`, `:123-146`, `:181-207`, `:388` | [PoC](poc/P3-6.md) | High | Yes | **F** (P2-2, P3-4, P3-7); see E |
| P3-7 | Low | Another website can log the operator out; there is no logout, and old sessions stay valid | `runner/src/web/auth.rs:29`, `:361-377`, `runner/src/web/settings.rs:112-136` | [PoC](poc/P3-7.md) (server part) | High (server), Medium (browser) | Yes | **F** (P2-2, P3-4, P3-6) |
| P3-8 | Low | Unfinished requests are never closed, and connections are not limited | `runner/src/run.rs:723-726` | [PoC](poc/P3-8.md) (open connections) | High (connections), Medium (effect) | Yes | **B** (P4-3) |
| P4-4 | Low | A challenge does not name its runner, so anyone who gets one can create false dashboard messages on others | `runner/src/ping/protocol.rs:37-39`, `runner/src/ping/inbound.rs:81-110`, `:184`, `runner/src/app.rs:78-88` | [PoC](poc/P4-4.md) | High (dashboard), Low (effect on the monitor) | Cond. | **M** (P2-6, P2-9, P4-5) |
| P4-5 | Low | A check-in does not name its monitor, so one monitor can pass it on to another | `runner/src/ping/protocol.rs:46-48`, `runner/src/ping/outbound.rs:59-115` | [PoC](poc/P4-5.md) (runner side) | High (messages), Low (effect on the ranking) | Cond. | **M** (P2-6, P2-9, P4-4) |
| P4-6 | Low | A monitor can make the node connect to local and private addresses | `runner/src/identity.rs:421-439`, `runner/src/monitor/mod.rs:396-442` | [PoC](poc/P4-6.md) (RPC call) | High (call), Medium (connection) | Yes | see P9-1 |
| P4-7 | Low | A monitor can write false log lines and remove the log history | `runner/src/ping/outbound.rs:243-244`, `:270-276`, `runner/src/monitor/mod.rs:206-207`, `:264-267`, `runner/src/logs.rs:57-63` | [PoC](poc/P4-7.md) | High | Yes | see P9-1 |
| P4-8 | Low | Rejected requests are stored, and each one makes the next one slower | `runner/src/ping/inbound.rs:40-52` | [PoC](poc/P4-8.md) | High (cost), Medium (effect) | Cond. | **D** (P4-2) |
| P5-6 | Low | A job can run just before it expires and be refunded before settlement (the note from pass 6) | `runner/src/jobs.rs:298`, `runner/src/keeper.rs:211-250`, `:599-616` | [PoC](poc/P5-6.md) (keeper part), CKB source | High (runner), Medium (race) | No | **I** (P5-3, P6-4, P6-8, P5-9) |
| P5-7 | Low | One replaced settlement drops all later ones in its batch | `runner/src/keeper.rs:507-617`, `:645-665`, `runner/src/chain.rs:1867-1883` | [PoC](poc/P5-7.md) (keeper part) | High (runner), Medium (replacement) | No | **G** (P2-4); **L** (P5-8, P5-11, P8-5) |
| P5-8 | Low | Any dead input or dep marks a live job as `Lost` for good | `runner/src/keeper.rs:42-44`, `:599-616`, `:669-675` | [PoC](poc/P5-8.md) (full ticks) | High (runner), Medium (how often) | No | **L** (P5-7, P5-11, P8-5); see P2-4 |
| P5-9 | Low | Job creators can cause many node requests | `runner/src/chain.rs:1695-1738`, `runner/src/keeper.rs:217`, `:271-288`, `:482-504` | [PoC](poc/P5-9.md) (request counts) | High (counts), Medium (effect) | No | **I** (P5-3, P5-6, P6-4, P6-8); see P1-3, P8-8 |
| P5-10 | Low | A registration refresh signs a payout lock that the RPC chose | `runner/src/chain.rs:698-726`, `:1497-1552` | [PoC](poc/P5-10.md) (signed transaction) | High (signing), Medium (chain) | No | **A** (P5-1, P8-1, P5-2, P2-1) |
| P5-11 | Low | `Settled` is final after one confirmation | `runner/src/keeper.rs:42-44`, `:632-644`, `runner/src/db.rs:795-813` | Code | High (code), Medium (effect) | No | **L** (P5-7, P5-8, P8-5) |
| P6-6 | Low | A stake consent never expires and can be reused for a new owner or a new registration | `contracts/csr-registry/src/consent.rs:56-78`, `contracts/csr-registry/src/main.rs:365-383`, `:428` | [PoC](poc/P6-6.md) | High | No | **N** (P6-1, P6-2, P6-3, P6-4, P6-5, P6-7, P6-8, P6-9) |
| P6-7 | Low | Jobs under two job-lock versions can share one tip (F-CON-003 is only partly fixed) | `contracts/csr-job-lock/src/main.rs:178-182`, `:238`, `:267` | [PoC](poc/P6-7.md) | High | No | **N** (P6-1, P6-2, P6-3, P6-4, P6-5, P6-6, P6-8, P6-9) |
| P6-8 | Low | Large `Every` jobs can be created but not settled | `contracts/csr-job-lock/src/main.rs:28`, `:206`, `:246`, `contracts/csr-job-type/src/main.rs:50-65` | [PoC](poc/P6-8.md) | High (behaviour), Medium (cause) | No | **I** (P5-3, P5-6, P6-4, P5-9); **N** (P6-1, P6-2, P6-3, P6-4, P6-5, P6-6, P6-7, P6-9) |
| P8-3 | Low | Seven fixed answers pass as a full node; only the chain's name is checked | `runner/src/node/r2.rs:110-168`, `:197-210`, `runner/src/node/mod.rs:153-197`, `runner/src/chain.rs:869-879` | [PoC](poc/P8-3.md) | High (local check), Low (effect on the monitor) | Yes | **O** (P8-2, P8-6, P8-7, P8-9) |
| P8-4 | Low | The consumed-cell watch deletes secrets whatever the node's chain or sync state | `runner/src/run.rs:232-267`, `:699-714`, `runner/src/chain.rs:2084-2110` | [PoC](poc/P8-4.md) (deletion) | High (missing check), Medium (attack) | Cond. | **K** (P1-12, P1-13); see A (verified transactions) |
| P8-5 | Low | A syncing node turns waiting jobs into Lost for good | `runner/src/keeper.rs:42-44`, `:198-254`, `:291-304`, `:321-347`, `:847-856`, `runner/src/run.rs:607-618` | [PoC](poc/P8-5.md) (change to Lost) | High | No | **L** (P5-7, P5-8, P5-11) |
| P8-6 | Low | After an RPC URL change, the old node's state covers the new node's data until a restart | `runner/src/web/settings.rs:87-94`, `runner/src/run.rs:344`, `:451`, `runner/src/catalog.rs:410`, `:432-437`, `runner/src/ping/inbound.rs:91-133` | [PoC](poc/P8-6.md) | High | Yes | **O** (P8-2, P8-3, P8-7, P8-9); **P** (P3-5, P4-10) |
| P8-7 | Low | A slow node keeps its old Synced state during a poll; the keeper can also use an old hold result | `runner/src/node/rpc.rs:6`, `runner/src/run.rs:451-472`, `:569`, `:607-618` | [PoC](poc/P8-7.md) (slow poll) | High (poll), Medium (hold) | Yes | **O** (P8-2, P8-3, P8-6, P8-9) |
| P8-8 | Low | RPC answers have no size limit | `runner/src/node/rpc.rs:53-85` | [PoC](poc/P8-8.md) (memory) | High (memory), Medium (restart) | Yes | **C** (P4-1) |
| P1-15 | Info | Services running in parallel can slightly exceed the total quota | `runner/src/storage/mod.rs:234-242` | Code | High | No | **J** (P1-5, P1-6, P1-7, P1-8, P1-14) |
| P1-16 | Info | The sum of skeleton output capacities is unchecked and can wrap in release builds | `runner/src/chain.rs:1754-1766` | Code | Medium | No | **H** (P1-1, P1-2, P1-3); see A |
| P1-17 | Info | Results and debug lines are stored as plain text | `runner/src/keeper.rs:523-537`, `:709-711`, `runner/src/db.rs:656-675` | Code | High | No | **S** (P5-5) |
| P2-8 | Info | The P2P key is also read when nothing is signed, which the security model rules out | `runner/src/run.rs:355-356`, `runner/src/node/mod.rs:37-39`, `docs/security-model.md:10-13` | Code | High | Yes | **R** (P2-5) |
| P2-9 | Info | A node-identity proof does not name the monitor it is for | `runner/src/identity.rs:395-397`, `runner/src/ping/outbound.rs:204-235` | Code | High (message), Low (effect) | Yes | **M** (P2-6, P4-4, P4-5) |
| P3-9 | Info | A Type ID with a multi-byte character causes a panic | `runner/src/registry.rs:170` | [PoC](poc/P3-9.md) | High | No | see P3-1 |
| P3-10 | Info | "Add & approve" does not send the service ID shown; only the contract keeps the code the same | `runner/assets/app.js:959`, `runner/src/web/routes.rs:217-231` | Code, contract | High | No | **U** (P6-1, P6-10) |
| P4-9 | Info | The challenge time check wraps for extreme values | `runner/src/ping/protocol.rs:57-65` | [PoC](poc/P4-9.md) | High | Yes | see M (same release) |
| P4-10 | Info | Turning inbound mode off leaves the listener open and answering until a restart | `runner/src/run.rs:738-763`, `runner/src/ping/inbound.rs:55-82` | Code, docs | High | Cond. | **P** (P3-5, P8-6) |
| P4-11 | Info | Update downloads are limited, but together they can come close to the memory limit | `runner/src/update.rs:29-30`, `:354-356` | Code | High (limits), Medium (effect) | Yes | see C, Pass 7 |
| P5-12 | Info | Interrupted runs do not count as attempts | `runner/src/db.rs:782-792`, `runner/src/run.rs:525-529` | Code | High | No | see P2-4, P1-1 |
| P5-13 | Info | The mainnet lock does not cover `csr service run-local` or approvals | `runner/src/service.rs:82-133`, `runner/src/main.rs` (`RunLocal`), `runner/src/registry.rs` (`act`) | Code | High | Yes | **Q** (P1-4) |
| P6-9 | Info | The config type does not fix the config cell's lock | `contracts/csr-config-type/src/main.rs:81-103` | Code | High | No | **N** (P6-1, P6-2, P6-3, P6-4, P6-5, P6-6, P6-7, P6-8) |
| P6-10 | Info | Publisher binding proves ownership of one copy of the code, not authorship | `contracts/csr-service-manifest/src/main.rs:291-296` | Code | High | No | **U** (P6-1, P3-10) |
| P6-11 | Info | Two statements in the specs do not match the contracts | `spec/service-manifest.md:69`, `spec/job-cell-standard.md:226` | Code | High | No | see P6-2 (refund layout) |
| P8-9 | Info | Ranking and attestation requests do not need a synced node locally | `runner/src/ping/inbound.rs:91-162`, `runner/src/ping/outbound.rs:62-125`, `runner/src/attest.rs:220-265` | Code, spec | High (code), Low (effect) | Yes | **O** (P8-2, P8-3, P8-6, P8-7) |

## Shared fixes

A shared fix can need more than one change. The pass reports have the details and tests.

| Fix | Findings | What to change |
|---|---|---|
| **A: pre-signing check** | P5-1, P8-1, P5-2, P5-10, P2-1 | One function for **every** signed transaction, including `publish`. Rebuild each creating transaction locally and compare its hash with the out point. Check the real capacity, lock, type and data, then the finished outputs and an absolute fee limit. **Also needed:** exact cell search (P2-1), a locally built manifest type and checked system deps (P5-2), and checks of the refresh fields and attestation (P5-10). |
| **B: server setup** | P3-8, P4-3 | Use one server setup with header and body timeouts and connection limits. Keep separate limits for the dashboard and the ping port, and limit event streams. |
| **C: size-limited reader** | P4-1, P8-8 | Use one reader that checks `Content-Length` and counts bytes, also for error answers. Set limits per request type. P4-1 also needs small types and limits on lists and text. P8-8 also needs the extra copy of `result` removed. P4-11 already has a size-limited reader, but needs lower limits. |
| **D: ping rate limit** | P4-2, P4-8 | Count valid challenges per monitor key, separately from junk requests. Use records of a fixed size and a hard limit on addresses. |
| **E: login attempts** | P3-2, P3-3 | Reserve the attempt before the wait, and keep the Argon2 slot until the hash ends. Both changes are needed. |
| **F: sessions and password** | P2-2, P3-4, P3-6, P3-7 | Save config changes safely between processes, and end sessions after a password change. Add logout, a second secret and a new password check for funds. Do not store anonymous sessions. P3-6 also needs new lockout rules, designed together with E. |
| **G: wallet journal** | P2-4, P5-7 | Store the transaction and reserve its inputs before sending, for the CLI and the daemon. This also covers the missing markers described in P5-12. |
| **H: check skeletons first** | P1-1, P1-2, P1-3, P1-16 | Check enum values, sizes, item counts, repeated inputs and sums before any request or signature. P1-2 needs the enum check in the `cells_query` path. Also limit a panic to one run, and set one time limit. |
| **I: check jobs before they run** | P5-3, P5-6, P6-4, P6-8, P5-9 | Check the fee, refund lock, capacity, size and expiry margin before the run. P5-3 also needs fair ranking, P5-9 also needs request limits, and P6-4 and P6-8 also need fix N. |
| **J: storage locks and limits** | P1-5, P1-6, P1-7, P1-8, P1-14, P1-15 | Add locks between threads and processes first. Then fix the quota, the handling of damaged files, late writes and `.tmp` cleanup. |
| **K: deletion after a spend** | P1-12, P1-13, P8-4 | Use one design for confirmations, node checks, limited requests and a final check before deletion. A fake RPC can still invent blocks, as P8-4 explains. |
| **L: final run states** | P5-7, P5-8, P5-11, P8-5 | Set `Lost` or `Settled` only after enough evidence. Keep the result, so that a settlement can be built again without a new run. Do not change job states while the node is not Synced. |
| **M: next protocol version** | P2-6, P2-9, P4-4, P4-5 | Plan one update with the monitor. Sign the intended monitor, runner, network and mode, and add the missing stake, time and nonce where needed. Set an end date for the old version. |
| **N: contract release** | P6-1 to P6-9 | Plan one redeploy, but fix and test each finding separately. Decide on the lock rule in P6-9 first. Existing cells keep the old code, so P6-7 also needs a migration rule. Off-chain fixes can come earlier. |
| **O: node state** | P8-2, P8-3, P8-6, P8-7, P8-9 | Use one current node state, linked to one RPC client. Check its age, the tip's age and the genesis hash. Only checks in the monitor can protect the ranking from a changed runner. |
| **P: running and saved settings** | P3-5, P4-10, P8-6 | Keep the settings in use separate from saved settings until the restart. P3-5 also needs one loopback rule. P4-10 also needs to refuse inbound requests when they are off. |
| **Q: `run-local`** | P1-4, P5-13 | Use temporary keys and storage, and refuse mainnet by default. P1-4 also needs file limits and the real service ID. P5-13 also needs new approvals at the mainnet unlock. |
| **R: P2P key reads** | P2-5, P2-8 | Keep fewer key copies, and read the key only when needed. Correct the security model. |
| **S: stored results** | P5-5, P1-17 | Keep results out of events and list queries. Set size limits, and document that results are plain text. |
| **T: work in host calls** | P1-9, P1-10 | Charge for the real work, and set a deadline for node calls. Local file work needs size limits. |
| **U: publisher and approval display** | P6-1, P6-10, P3-10 | Do not show the lock as proof of authorship. Send the displayed service ID and manifest out point with the approval. P6-1 still needs its contract fix (N). |

## Findings that affect mainnet today

This section covers the released v0.7.0 code with the mainnet runtime locked. I checked the lock, the wallet path and the `run-local`
path in the code. I did not contact mainnet or run anything there. The effects of mixed setups come from the pass reports.

**Yes (27 findings).** Their own conditions still apply:
- **Wallet:** P2-1, P2-4 and P8-1. `connect_wallet` works on mainnet, and it does not use the runtime lock. For P8-1, an attacker
  must control the RPC port. Job, registration and renewal paths are locked there.
- **Keys, password and dashboard:** P2-2, P2-5, P2-7 (Windows), P2-8, P3-2, P3-3, P3-4, P3-6, P3-7 and P3-8.
  P3-2, P3-3 and P3-6 need a password to be set. P3-4 needs a logged-in operator.
- **Monitor, TLS and update:** P2-9, P4-1, P4-6, P4-7, P4-9, P4-11 and **P9-1**. P4-1 also affects the default outbound mode of the
  installers.
- **Node checks:** P8-2, P8-3, P8-6, P8-7, P8-8 and P8-9. The catalog, job and attestation effects do not apply on mainnet today.
- **Mainnet lock:** P5-13. `run-local` uses the mainnet service key, and approvals can be saved before the unlock.

**Conditional (19 findings):**
- **Windows installation:** P2-3 (**open and unconfirmed**). Its data folder is used for both networks.
- **Inbound or both mode:** P4-2, P4-3, P4-4, P4-8 and P4-10. P4-2 also needs a shared client address, for example behind a
  proxy. P4-10 needs a running listener that was later turned off in the settings.
- **Several monitors:** P4-5. **Unusual loopback address, or a saved address change before the restart:** P3-5. On mainnet, the
  combination of P3-5 with P3-1 does not apply.
- **Monitor behaviour:** P2-6. The runner's own attest command is locked, but the runner still sends binding signatures. Whether
  the mainnet monitor accepts them at `/v1/attest` is **not verified**.
- **Only after `run-local` with the mainnet config:** P1-4 to P1-9, P1-12 to P1-14 and P8-4. `run-local` uses mainnet storage, and
  the daemon's deletion watch also runs when the runtime is off. Without stored rules, the watch has nothing to delete.
  `run-local` has no node connection, so the crashes and requests in P1-1 to P1-3 do not apply to it.

**Not affected today:** the other 35 findings. They need the job runtime, the catalog, registration, `publish` or the testnet
contracts. P5-1 becomes critical for mainnet at the unlock: **fix it, P1-1 to P1-3, and the other job and contract findings before
you unlock the mainnet runtime.** **Pass 7 can add findings that affect mainnet, because the installers and updates are
used on mainnet too.**

## New finding from the tool reports

### P9-1: The TLS setup accepts compromised emSign intermediates (Medium)

**Location.** `Cargo.lock:189` (`rustls-webpki` 0.103.15) and `:277` (`webpki-roots` 1.0.9). In `runner/Cargo.toml`, `reqwest`
uses `rustls-tls`. The two HTTP clients that use it for TLS are in `runner/src/network.rs:60-67` and `runner/src/update.rs:143-162`.

**Attacker and preconditions.** Someone who can change or redirect the runner's network traffic, for example through DNS or
routing. They also need one of the emSign intermediate keys. RUSTSEC-2026-0381 and RUSTSEC-2026-0382 say that these private keys
are "now well known". They do not need to control the monitor.

**Scenario (not executed).**
1. The attacker redirects a connection to the monitor or to GitHub.
2. They use an intermediate key to issue a certificate for that host name. From the advisories, CSR may accept its chain.
3. As a false **monitor**, they can use P4-1 (memory), P4-6 (`add_node`) and P4-7 (logs), subject to each finding's conditions.
   They can also show false ranking data and collect binding signatures and identity proofs (P2-6, P2-9). **So P4-1 no longer
   needs a malicious monitor.**
4. As a false **GitHub**, they can hide updates or send large downloads (P4-11). **I found no way to install a changed program
   through this:** the separate release signature must still match. They also cannot sign challenges or attestations with the
   configured monitor's key.

**Why existing checks do not stop it.** The trust list in the dependency source contains `emSign ECC Root CA - G3` with
`name_constraints: None`. A search of the verifier's source found no emSign check. CSR has no certificate pinning, and turning off
redirects and proxies does not change which certificates it trusts. Pass 4 tested a self-signed certificate, which is a different
case. Host name checks do not help if the attacker can issue a certificate for that name.

**Why Medium.** The attacker needs a position on the network. The proven effects of the linked findings are lost availability,
false log entries and `add_node` calls. I found no loss of keys or funds. The separate release signature protects the update.

**Fix.** Update **both** packages: `rustls-webpki` to at least 0.103.16 (in the 0.103 series) and `webpki-roots` to at least 1.0.10.
Build with `--locked`, run the tool checks again, and release new programs. A new lock file alone does not fix installed
programs. Add a test that refuses a chain through a blocked intermediate, if you can get safe test certificates. Pinning the
monitor can add protection, but needs a plan for key changes. Fix C is still needed.

**PoC.** There is no runnable PoC. I did not have the intermediate certificates or keys, and the network was off.
[poc/P9-1.md](poc/P9-1.md) has the commands for the version and trust list check, and their output.

**Confidence.** High that the build uses the affected versions. Medium for the full attack, because I did not test a chain.

## Tool results

[summary-tools.md](summary-tools.md) lists **all 499 items**, each with a class and a one-line reason. These are raw tool
messages, so the same advisory can appear more than once:

| Report | Real | False positive | Low value | Total |
|---|---:|---:|---:|---:|
| `cargo-audit.txt` | 2 | 5 | 2 | 9 |
| `cargo-audit-contracts.txt` | 0 | 6 | 1 | 7 |
| `cargo-deny.txt` | 2 | 2 | 21 | 25 |
| `semgrep.txt` | 0 | 14 | 0 | 14 |
| `psscriptanalyzer.txt` | 0 | 5 | 79 | 84 |
| `clippy.txt` | 0 | 25 | 335 | 360 |
| **All** | **4** | **57** | **438** | **499** |

- **The 4 real items are the same two advisories, each reported by two tools.** Both are part of P9-1.
- **"False positive" also includes advisories that are correct for the package, but cannot be reached in this build.** Update these
  packages when possible, and check again if the features or the toolchain change.
- **SQLite** is low value, not a false positive: the bundled version is affected, but the attacker must write the database files.
  If P2-3 is confirmed, check this again on Windows.
- **Clippy:** no new security finding. Some messages point to lines near P1-16, P3-3 or P5-3, but do not report those problems.
- **PowerShell and Semgrep do not replace Pass 7.** For example, no tool reported P2-3.

## Suggested order of fixes

1. **Mainnet first:** the P2-1 part of A can ship early. Finish A for P8-1 as well. Update the TLS packages (P9-1), and add C, E and B.
   Then fix the sessions (F) and the stale tip (P8-2).
2. **In parallel, finish Pass 7 and run the P2-3 test in a disposable Windows VM.** Do this before the independent audit.
3. **Testnet:** finish A for P5-1, P5-2 and P5-10. Then fix P3-1 and **check the existing approvals**. Fix H, I, P5-4 and S, and
   ask operators to remove old A8 registrations.
4. **Contracts:** plan N early, starting with P6-1 and P6-2. The dashboard part of U does not have to wait for the redeploy.
5. **Data and runs:** J before K, and design G together with L. Also fix `run-local` (Q). Until then, do not use it for manifests
   from others.
6. **Then:** D (**earlier if you use inbound mode**), O, P, M, R and T, then the remaining separate findings.
7. **Before the mainnet unlock:** check every "No" and "Cond." finding again, with the mainnet contracts and settings.

## Areas not reviewed, and why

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

## Confidence

The findings table gives the confidence for each finding. It is about whether the problem exists, not how likely an attack is.
Where there are two levels, the text says what each covers. **P2-3 has medium confidence from the code, but is not confirmed on Windows.**
The mainnet column comes from the code and the reports, not from a mainnet test.
