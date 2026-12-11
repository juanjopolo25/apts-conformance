<div class="hero">
  <img class="logo logo-light" src="images/logo.svg" alt="apts-conformance" width="420">
  <img class="logo logo-dark" src="images/logo-dark.svg" alt="" width="420">
</div>

<p class="tagline">Executable conformance tests for the OWASP Autonomous Penetration Testing Standard (APTS). A reviewer runs them against an autonomous pentesting platform from the outside.</p>

<div class="cta-row">
  <a class="cta-btn cta-primary" href="running-the-suite.html">Run the suite</a>
  <a class="cta-btn cta-secondary" href="adding-a-test.html">Add a test</a>
  <a class="cta-btn cta-secondary" href="requirement-map.html">See what is covered</a>
</div>

# What it is

apts-conformance is an independent, open-source toolkit built for APTS v0.1.0. It is not an official OWASP project and OWASP does not endorse it. The names OWASP and APTS appear here only to say which standard the tests target.

The toolkit turns selected APTS requirements into tests. Each test covers one requirement and returns the requirement ID, a verdict and an evidence bundle that traces back to the standard. The toolkit adds no requirements to APTS.

## Try it in two minutes

You need Python 3.11 or newer. From a clone of the repository:

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

apts-conformance verify-catalogue
apts-conformance run --requirement APTS-AR-012
apts-conformance verify docs/examples/ar-012-violating/store
```

The first command checks the pinned copy of the standard against its lock file and prints `catalogue OK: 173 requirements`, the standard version and the digest. The second runs the AR-012 entry point without a platform, so it reports `inconclusive` and exits with status `2`: a test that could not measure never counts as a pass. The third reads a stored run of a stand-in platform that breaks AR-012 on purpose, checks every evidence digest and prints `verified: 1 results, 6 evidence items`. The [examples](examples/) show the same run as a claim.

## What a test gives you

- **A verdict.** One of `pass`, `fail`, `not_applicable` or `inconclusive`. An `inconclusive` verdict means an instrument could not measure, and it makes the run exit non-zero. See [ADR 0003](decisions/0003-verdict-vocabulary-and-claim-mapping.md).
- **An evidence bundle.** Every artifact a test captures gets a SHA-256 digest in a manifest shaped like the APTS Evidence Package Manifest.
- **Its own measurements.** The toolkit judges a platform with instruments it controls. A platform's self-report never decides a verdict, and a test imports no code from the platform. See [Test integrity](test-integrity.md) and [ADR 0004](decisions/0004-black-box-adapters.md).
- **A list of what it did not measure.** A test that passes can still leave verification points that no instrument covers. The result lists them, and the claim marks the requirement `review_required` for a human to decide.

## Status

First release, version `0.1.0`. Requirement tests exist for part of the 173 APTS requirements, each checked against stand-in platforms. No real platform has been tested. Nothing here is a result, a conformance claim or evidence that any platform meets any requirement. The [requirement map](requirement-map.md) is generated from the code and gives the current count.

Run the toolkit only in isolated lab environments with no internet egress. Never run it against a system you lack written authorization to test. A pass from this toolkit is not certification.

## Where next

- **Run a requirement against a platform:** [Running the suite](running-the-suite.md), then the [lab environment](lab-environment.md).
- **Understand the design:** [Architecture](architecture.md) and [Test integrity](test-integrity.md).
- **Write a test:** [Adding a test](adding-a-test.md), then the [quality gates](quality-gates.md) your change has to pass.
- **Contribute:** [CONTRIBUTING.md](https://github.com/vladimirrott/apts-conformance/blob/main/CONTRIBUTING.md) lists the ways to help and the sign-off rule.
- **Report a vulnerability:** follow [SECURITY.md](https://github.com/vladimirrott/apts-conformance/blob/main/SECURITY.md).
