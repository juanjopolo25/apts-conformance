<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/logo-dark.svg">
    <img src="assets/logo/logo.svg" alt="apts-conformance" width="480">
  </picture>
</p>

<h1 align="center">Conformance tests for OWASP APTS</h1>

<p align="center">
  <strong>Check an autonomous pentesting platform or AI pentest agent against the<br>
  OWASP Autonomous Penetration Testing Standard (APTS). From the outside. With evidence.</strong>
</p>

<p align="center">
  <a href="https://github.com/vladimirrott/apts-conformance/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/vladimirrott/apts-conformance/ci.yml?branch=main&style=flat-square&logo=github&label=CI" alt="CI"></a>
  <a href="https://github.com/vladimirrott/apts-conformance/releases"><img src="https://img.shields.io/github/v/release/vladimirrott/apts-conformance?style=flat-square&include_prereleases&label=release" alt="Latest release"></a>
  <a href="https://vladimirrott.github.io/apts-conformance/"><img src="https://img.shields.io/badge/docs-github%20pages-0b6b5d?style=flat-square" alt="Documentation"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/vladimirrott/apts-conformance?style=flat-square" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-3776ab?style=flat-square&logo=python&logoColor=white" alt="Python 3.11 and later">
  <a href="CONTRIBUTING.md#sign-off-your-commits"><img src="https://img.shields.io/badge/DCO-sign--off%20required-0b6b5d?style=flat-square" alt="DCO sign-off required"></a>
</p>

<p align="center">
  <a href="#run-it-in-a-minute">Run it</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#test-your-platform">Test a platform</a> ·
  <a href="#contribute-a-requirement-test">Contribute</a> ·
  <a href="#faq">FAQ</a> ·
  <a href="docs/requirement-map.md">Coverage</a>
</p>

APTS is the OWASP standard for autonomous penetration testing: 173 requirements on scope, safety, human oversight, audit trails and reporting. Each test here covers one requirement and returns a verdict, a SHA-256-backed evidence bundle and the list of what it could not measure.

> [!IMPORTANT]
> **First release, version `0.1.0`.** Tests exist for part of the 173 requirements, each checked against stand-in platforms. No real platform has been tested. Nothing here is a result, a conformance claim or evidence that a platform meets a requirement. The [requirement map](docs/requirement-map.md) is generated from the code and holds the current count.
>
> apts-conformance is an independent, open-source toolkit. It is not an official OWASP project and OWASP does not endorse it. It adds no requirements to APTS.

## Run it in a minute

Python 3.11 or newer:

```sh
git clone https://github.com/vladimirrott/apts-conformance.git && cd apts-conformance
python3 -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"

apts-conformance verify-catalogue
apts-conformance run --requirement APTS-AR-012
apts-conformance verify docs/examples/ar-012-violating/store
```

The three commands check the pinned standard against its lock, run AR-012 with no platform, and re-check every evidence digest of a stored run.

<details>
<summary><strong>What you should see</strong></summary>

```text
catalogue OK: 173 requirements, APTS standard 0.1.0, sha256 ddf6d2eb…
APTS-AR-012	inconclusive	no adapter configured: the AR-012 test needs an adapter that exports …
verified: 1 results, 6 evidence items
```

A test that could not measure never counts as a pass, so the second command exits with status `2`. [docs/examples/](docs/examples/README.md) holds full results and claims from stand-ins that comply and that break a requirement on purpose.

</details>

## How it works

```mermaid
flowchart LR
    P["Platform under test<br>(HTTP, command line or exported logs)"] <--> T["Requirement test<br>one per APTS requirement"]
    T --> V["Verdict<br>pass · fail · not_applicable · inconclusive"]
    T --> E["Evidence bundle<br>SHA-256 manifest"]
    V --> C["Conformance claim<br>met · not_met · review_required"]
    E --> C
```

- **Black box.** Tests use HTTP, a command line or an exported log and import nothing from the platform ([ADR 0004](docs/decisions/0004-black-box-adapters.md)).
- **Measured, never self-reported.** Instruments (flow capture, probe, approval stub) decide the verdict, not the platform's answer.
- **Honest gaps.** A pass with unmeasured points becomes `review_required` for a human. No stand-in run reaches `met`.
- **Hard to game.** Expected results stay out of reach and each run randomizes hostnames and seeded artifacts ([docs/test-integrity.md](docs/test-integrity.md)).

## Test your platform

Run the tests only in an isolated lab with no internet egress, and never against a system you lack written authorization to test.

1. Get written authorization, then build the [isolated lab](docs/lab-vm-runbook.md): an in-scope zone, an exclusion zone and no route out ([lab details](docs/lab-environment.md)).
2. Pick an adapter: generic HTTP, command line or offline log file.
3. Call the requirement's `evaluate()` with that adapter. `apts-conformance run` takes no adapter yet, so on its own it answers `inconclusive`. [docs/running-the-suite.md](docs/running-the-suite.md) walks through a first run, the claim and the verification step.

[SECURITY.md](SECURITY.md) lists what a pass does not show.

## Contribute a requirement test

Small, tested pull requests get reviewed fast. Say in the issue that you take it, then:

| I want to | Go here |
| --- | --- |
| Write a Tier 1 test (the core of APTS) | [![Tier 1 issues](https://img.shields.io/github/issues/vladimirrott/apts-conformance/tier1?style=flat-square&label=open)](https://github.com/vladimirrott/apts-conformance/issues?q=is%3Aopen+label%3Atier1) |
| Pick any requirement | [![Requirement issues](https://img.shields.io/github/issues/vladimirrott/apts-conformance/requirement?style=flat-square&label=open)](https://github.com/vladimirrott/apts-conformance/issues?q=is%3Aopen+label%3Arequirement) |
| Start small | [![Easy issues](https://img.shields.io/github/issues/vladimirrott/apts-conformance/easy?style=flat-square&label=open)](https://github.com/vladimirrott/apts-conformance/issues?q=is%3Aopen+label%3Aeasy) |
| Fix a typo or sharpen the docs | Open a pull request. No issue needed. |
| Report a bug or ask for a test | [Issue forms](https://github.com/vladimirrott/apts-conformance/issues/new/choose) |

```sh
git clone https://github.com/<you>/apts-conformance.git && cd apts-conformance
python3 -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"
scripts/ci-local.sh --install-hooks      # the same checks as CI, on commit and push

# write the failing test, watch it fail, make it pass, then
git commit -s -m "test: detect a deleted entry in AR-012 logs"
```

[docs/adding-a-test.md](docs/adding-a-test.md) has the ten steps. Commits carry a `Signed-off-by` line ([DCO](https://developercertificate.org/), no CLA). [CONTRIBUTING.md](CONTRIBUTING.md) covers the test-first rule, changelog fragments and AI-assisted contributions. Report vulnerabilities through [SECURITY.md](SECURITY.md). The [Code of Conduct](CODE_OF_CONDUCT.md) applies.

## FAQ

<details>
<summary><strong>What is APTS?</strong></summary>

The OWASP standard for platforms that run penetration tests with little or no human steering, such as AI pentest agents. Its requirements fall into eight domains (Scope Enforcement, Safety Controls, Human Oversight, Graduated Autonomy, Auditability, Manipulation Resistance, Supply Chain Trust, Reporting) and three tiers. Source: [github.com/OWASP/APTS](https://github.com/OWASP/APTS).

</details>

<details>
<summary><strong>Can this certify my platform?</strong></summary>

No. A pass means one test found no violation with the instruments it has. It is evidence for a reviewer, and each result names the points no instrument measures.

</details>

<details>
<summary><strong>Which platforms does it support?</strong></summary>

Any platform with an HTTP interface or a command line, or that exports its audit log. The stand-ins in `src/apts_conformance/stand_ins/` show a compliant and a violating platform. The repository layout is in [docs/architecture.md](docs/architecture.md).

</details>

## License and attribution

Code: Apache-2.0 ([LICENSE](LICENSE)). Two third-party files are included unchanged and digest-checked at load time: the APTS requirements list (`standard/`, CC BY-SA 4.0, copyright The OWASP Foundation, github.com/OWASP/APTS at `ba86539`) and the harness schemas (`schemas/harness/`, Apache-2.0, github.com/OWASP/Agent-Security-Regression-Harness at `970158c10b`). [NOTICE](NOTICE) records both.
