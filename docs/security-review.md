# Security review of CSR 0.7.0: summary

This page summarises the security review of CSR **v0.7.0** (commit `78a411b`) and the status of the fixes in release
**0.7.1**. The detailed report, [docs/security-review-2026-12.md](security-review-2026-12.md), describes every finding
that 0.7.1 fixes or mitigates. Findings that are still open are not described until they are fixed. What the security
tests check, and how to run them: [docs/security-testing.md](security-testing.md).

> **This is not a paid, independent audit.** It is a structured, AI-assisted review done by the maintainer. CSR is an
> open-source project without a budget for a commercial audit; see [How CSR is secured](#how-csr-is-secured) for what
> is done instead, and for the limits of that approach.

## Scope and method

The review ran in nine passes over the runner, the contracts and the tools around them:

| Pass | Area | Status |
|---|---|---|
| 1 | Service sandbox, host interface and service storage | done |
| 2 | Keys, node identity and runner wallet | done |
| 3 | Local dashboard and its API | done |
| 4 | Ping listener and monitor client | done |
| 5 | Chain access, jobs, settlement and service catalog | done |
| 6 | On-chain contracts | done |
| 7 | Installers and update process | **not completed** |
| 8 | Full-node checks | done |
| 9 | Summary and automated tool reports | done |

- Each pass read the code in full, and every finding needed **evidence**: a proof-of-concept test that reproduces it, or a
  clear code path. Ideas without evidence were dropped.
- Automated tools on the reviewed commit: `cargo audit`, `cargo deny`, `cargo clippy`, `semgrep` and PSScriptAnalyzer;
  all 499 items from these tools were classified. GitHub CodeQL and secret scanning were enabled during the review;
  their alerts on newer commits were checked one by one before the release (see the detailed report).
- Everything ran offline in scratch copies, against mock nodes and a private development chain; no public network was used.
- Pass 7 could not be completed and remains open for the next review. The installers were changed only where other passes
  found a problem.

## Results

| Severity | Findings |
|---|---|
| High | 5 |
| Medium | 24 |
| Low | 36 |
| Info | 16 |
| **Total** | **81** |

- No escape from the service sandbox was found, and no way for an on-chain service to read the node key, the runner
  wallet key or another service's data.
- **Mainnet today:** CSR runs on mainnet as a node dashboard and ranking client only; the Service Runtime is locked there.
  Most findings, including four of the five High ones, need the Service Runtime or the testnet contracts. Some affect
  every install and are fixed in 0.7.1.
- The contract findings concern the **testnet** contracts. CSR has no contracts on mainnet yet.

## Fix status

- **0.7.1** contains fixes for the findings, grouped into: transaction signing, runner wallet, dashboard login and
  sessions, service sandbox and storage, job handling and settlement, node checks, ping listener and monitor client,
  installers, and the testnet contracts. Dependency updates include the TLS certificate libraries. The contract fixes
  take effect only after a testnet redeploy, which is planned together with the 0.7.1 release.
- **Verification:** after the fixes, the 57 proof-of-concepts that are code tests were run again against the fixed
  code and against 0.7.0 as a control (two findings have no code proof-of-concept: a Windows installer issue and a
  dependency advisory). All 57 reproduce on 0.7.0. On the fixed code, 50 no longer worked. Of the other seven, two
  belong to findings planned for 0.7.2, four are partly fixed or accepted limits, and one was a remaining bug. It was fixed afterwards, and its proof-of-concept and those of two further
  follow-up changes were run again; the others were not re-run after the follow-up changes.
- **Tests:** the fixes were given regression tests, and all suites pass. Not every test covers the whole attack
  scenario, and the Windows-specific fixes have not been tested on Windows yet. A mutation check removed nine selected
  protections on purpose: in the first round, none of the nine removals was noticed by any test, and six of them let
  an attack work again; after new tests, all but one removal is noticed.
  One finding is handled by a deployment rule instead of a contract check.
- **Open after 0.7.1:** a few Low and Info findings and the remaining scan candidates (planned for 0.7.2), Pass 7,
  confirmation of the Windows-specific fixes on a real Windows machine, one remaining test gap from the mutation check,
  and the second review with another AI model (see below). Until the testnet contracts are redeployed, the contract findings remain
  open on testnet.

An additional automated scan with the Claude Security plugin was run on the fixed code. Its High and Medium candidates
were checked one by one with tests, and 56 of them were **fixed or hardened** in 0.7.1: 46 fixed (a test showed the
problem on the unchanged code) and 10 hardened (a missing check or bound, without a shown attack). The Low-rated
candidates are planned for 0.7.2.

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

## What operators should do now

- Update to 0.7.1 by running the installer again (Linux: `sudo bash install.sh`; Windows: `install.cmd` from the new
  zip). The update from the dashboard alone replaces only the program, not the installer and update-helper fixes.
  The upgrade notes are in [CHANGELOG.md](../CHANGELOG.md).
- Keep the dashboard on `127.0.0.1` (the default) and set a strong dashboard password.
- Keep only small amounts in the runner wallet.
- Do not run third-party service manifests with `csr service run-local`.

## Timeline

| Date | Event |
|---|---|
| Nov 2026 | Community questions about the Windows beta; security hardening in 0.7.0 |
| 29 Nov – 30 Nov 2026 | Review passes 1–9 of v0.7.0 |
| 30 Nov – 1 Dec 2026 | Fixes implemented and verified |
| 1 Dec – 6 Dec 2026 | Claude Security plugin scan of the fixed code; candidates checked with tests and fixed |
| 7 Dec 2026 | 0.7.1: fixes released; detailed report published as `docs/security-review-2026-12.md` |

Found something? Please report it privately: see [SECURITY.md](../SECURITY.md).
