# Security Policy

apts-conformance is a testing toolkit. It parses logs and captures from systems you do not control, runs commands through adapters and manages a lab network. A flaw in any of these can run attacker-chosen commands, leak data or let traffic leave the lab.

## Reporting a vulnerability

Do not open a public issue for a security problem.

Use GitHub private vulnerability reporting: open the Security tab of this repository and choose "Report a vulnerability", or go to <https://github.com/vladimirrott/apts-conformance/security/advisories/new>. The report reaches the repository's maintainers and nobody else.

Include:

- a short summary
- the affected module, adapter or environment component, with the commit SHA
- exact reproduction steps
- expected and actual behavior
- logs or captures with secrets removed
- the impact you see

## What we will do

Days are calendar days.

- Acknowledge your report within 3 days.
- Triage within 7 days: reproduce it, rate its severity and tell you whether we accept it.
- Ship a fix within 30 days of triage.

We agree the disclosure date with you, publish a GitHub security advisory when the fix ships and credit you in it unless you ask us not to. If a target slips, we tell you why and give a new date.

## Scope

Use the private report for:

- a vulnerability in the toolkit code, such as path traversal when reading a log or fixture, command injection through adapter arguments, or unsafe parsing of a platform's output
- a flaw in the isolated environment that lets traffic leave the lab
- a way for a platform under test to reach the expected-results data or a canary, or to detect that it is under test (see [docs/test-integrity.md](docs/test-integrity.md))
- a secret committed to the repository
- a supply chain risk in a dependency or in a pinned input

Open a normal issue instead:

- a wrong verdict that does not involve an integrity bypass, such as a false pass or a false fail on a stand-in (use the test-request or bug form and fill in the Tests first section)
- documentation errors
- feature requests

Report these elsewhere:

- vulnerabilities in a platform you tested: report them to that platform's vendor
- problems in the APTS standard: report them to the APTS project
- problems in the Agent Security Regression Harness: report them to that project

The violating stand-ins are broken on purpose. A defect in a stand-in that makes a violation undetectable is a normal issue. The stand-ins' intended violations are not vulnerabilities.

## Supported versions

The toolkit is at version 0.1. Only the latest release and the `main` branch receive fixes.

## Known limitations

Read these before you rely on a result.

- **A pass is not certification.** The toolkit assesses selected APTS requirements. It does not assess the rest of the standard, and no pass establishes a tier, a conformance claim or endorsement by OWASP.
- **Stand-in platforms are not real platforms.** The compliant and violating stand-ins prove that a test goes green and red when it should. A pass on a stand-in says nothing about any product.
- **Verdicts depend on the instruments of each test environment.** A test sees what its flow capture, exported log and approval stub record. An environment with a missing or degraded instrument yields weaker evidence or an `inconclusive` verdict.
- **Black-box testing sees the boundary.** A control that a platform implements internally and never exposes at the boundary stays out of reach, and the test reports `inconclusive` or `not_applicable`.
- **The standard leaves some details open.** APTS-AR-012, for example, does not say how a platform joins the log content and the previous hash before hashing. The toolkit requires the platform to declare the format, records it in the evidence and cannot return a pass without one.
- **Lab use only.** Run the toolkit in isolated environments with no internet egress, and never against a system you lack written authorization to test.
- **`inconclusive` means an instrument could not measure.** It is neither a pass nor a fail. It never counts as green, and a run that contains one exits non-zero.
