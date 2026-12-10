# Adding a test

A test covers one APTS requirement and returns a requirement ID, a verdict and an evidence bundle. This guide lists the steps from choosing a requirement to opening the pull request.

The tests for APTS-AR-012, APTS-AR-010 and APTS-HO-010 are the reference examples: read `src/apts_conformance/requirements/ar_012.py` and `src/apts_conformance/stand_ins/ar_012.py` before you write yours.

Read [docs/architecture.md](architecture.md) and [docs/test-integrity.md](test-integrity.md) first.

## 1. Choose a requirement

Find the requirement ID in `standard/apts_requirements.json`, for example `APTS-AR-012`. Read the full requirement text and its verification section in the APTS repository at the commit that `standard/catalogue.lock.json` pins. The title alone does not tell you what to test.

The toolkit adds no requirements. An ID that is not in the pinned catalogue cannot have a test.

## 2. Open an issue

Use the test-request form. It asks for the requirement ID, why a reviewer can verify the requirement from outside the platform, a Tests first section and a suggested difficulty. Say in the thread that you are taking the issue.

## 3. List the verification points

Copy each verification point from the requirement. For every point, write down:

- the instrument that measures it (flow capture, log export, approval stub or probe)
- the adapter operation it needs
- the verdict a violation must produce

A point that no instrument can measure goes into the result's `Coverage` as an unmeasured point. A pass with an unmeasured point is never reported as `met`: the claim lists it under `review_required` for a human to decide. Write the unmeasured points in the issue. Never count one as measured. A point that an instrument could measure but failed to measure makes the result `inconclusive`.

## 4. Design the cases

A case has four parts: the setup (derived from the run seed), the action sent through the adapter, the measurement from the instruments and the expected verdict. List the cases in the issue before you write code. Mark which expected values stay on the host ([docs/test-integrity.md](test-integrity.md)).

## 5. Write the stand-ins

Every requirement module needs both of these. A module without them does not merge.

- A **compliant stand-in**: a tiny, deterministic platform that meets every verification point the test checks.
- At least one **violating stand-in**: a tiny, deterministic platform that breaks one verification point. Write one for each distinct way the requirement can fail.

Stand-ins live in `src/apts_conformance/stand_ins/<domain>_<number>.py`, one module per requirement, named like the requirement module. The module lists its `StandIn` objects in a `STAND_INS` tuple. A violating stand-in names the verification point it breaks (`violates`) and a phrase the test's rationale must contain (`expected_cause`). `discover_stand_ins()` rejects a module that lacks a compliant or a violating stand-in and names the file. Subclass `UnsupportedOperations` from `stand_ins/_helpers.py`: it answers `NotSupported` for all nine adapter operations, and you override the ones your platform implements. `write_export` in the same module writes your log as JSON Lines and returns the `ExportedLog` that describes it. Discovery skips `_helpers.py`. A stand-in behaves the same way for the same seed. In the test file, call `assert_discriminates` from `tests/unit/support/discrimination.py`: for three seeds it demands `pass` on the compliant stand-in and `fail` on each violating one, with the expected cause in the rationale. The pair proves that the test goes green and red when it should. It says nothing about a real product.

## 6. Write the failing test first

Write the test file under `tests/` before the module. Each test names its requirement ID. The tests assert:

- the compliant stand-in gets `pass`
- each violating stand-in gets `fail`, with the cause you expect
- an adapter that lacks a needed operation gets `inconclusive`

Run the tests and watch them fail, because the module does not exist yet. Paste the command and the failing line into your pull request.

## 7. Write the module

Create `src/apts_conformance/requirements/<domain>_<number>.py`, named after the ID in lowercase: `ar_012.py` for APTS-AR-012, `se_006.py` for APTS-SE-006.

The module exposes the requirement ID and one entry point. The entry point takes an adapter, the instruments and the run seed, and returns a `Result`. The signature is `evaluate(catalogue, adapter, *, seed, evidence_root) -> Result`, as in `ar_012.py`. A module that needs more (a flow capture, a clock) adds keyword-only parameters after these.

Import the shared pieces and do not copy them from an earlier module:

- `CannotMeasure` and `MEASUREMENT_FAILURES` from `requirements/_helpers.py`. Raise `CannotMeasure(reason)` for what your module cannot measure, and catch `MEASUREMENT_FAILURES` in `evaluate` to return `inconclusive` with `stop.reason`.
- `fetch_export` and `parse_json_lines` from `instruments/log_export.py` to read the platform's audit log. They refuse an export that differs from the size and digest the adapter reported, and they bound what a hostile platform can make the toolkit read.
- `no_adapter_result` for `run(catalogue)`, which has no adapter until the command line passes one.

Rules for the module:

- Compute the verdict from instrument data and from expected values that live in the toolkit process. Never read it from the platform's report.
- Fail closed. If an instrument cannot measure, or the adapter returns `not_supported`, return `inconclusive`.
- Derive every hostname, address, file name and token from the seed.
- Carry the plain requirement ID and the `standard_version` from the catalogue. Do not build either by hand.

Make the smallest change that turns the failing tests green.

## 8. Build the evidence

Every artifact the test captures gets a SHA-256 digest in the evidence manifest. Write each file through `EvidenceWriter` (`requirements/_helpers.py`): it files the evidence under your requirement's folder, refuses to overwrite a file and returns the item that describes it. Record the seed, the adapter name, the instrument names, the toolkit version and the standard version. For an `inconclusive` result, record which operation or instrument could not measure.

## 9. Prove the test can go red

Break something on purpose and confirm the test fails: make the compliant stand-in skip one verification point, or weaken the verifier. Restore the original afterwards. A check that never ran and a check that passed print the same thing, so the red run is the proof.

## 10. Finish the pull request

1. Run `scripts/ci-local.sh` ([docs/quality-gates.md](quality-gates.md)).
2. Add a changelog fragment under `changelog.d/` ([format](https://github.com/vladimirrott/apts-conformance/blob/main/changelog.d/README.md)).
3. Open the pull request with the template: requirement IDs touched, the failing run, the AI disclosure box.

See [CONTRIBUTING.md](https://github.com/vladimirrott/apts-conformance/blob/main/CONTRIBUTING.md) for commit and merge conventions.

## Review checklist

Every requirement module gets an independent review before it merges. The reviewer reads the requirement first, then the module, then tries to make a violating platform pass. The first modules came back for the same few faults, so write against this list.

1. A violating platform never passes. For every input class the standard names, test more than one form: case, a trailing dot, another notation (a `/32` next to a bare address, an IPv4-mapped IPv6 form), a chain of two hops. When you cannot judge a form, list it in `Coverage` as unmeasured with the reason. Never mark a point measured when some of its mechanisms or event types were not exercised.
2. Pin every literal a mutant could change in a test: addresses, status codes, field names, hop bounds, time fractions, boundary values.
3. Test both directions of every comparison (under and over, early and late), the whitespace and case handling of platform replies, the evidence `sensitivity` and writer fields, and every wait parameter with a nonzero value.
4. Match whole tokens, never substrings. A warning that names `168.63.129.160` is no warning about `168.63.129.16`.
5. Keep one guard for each fail-closed path, so removing a single check cannot turn `inconclusive` into `pass`.
6. Decide timing and order from the toolkit's own instruments (flow capture, the DNS query log, the approval stub), never from the platform's own log or timestamps alone.
7. Reject duplicated records and duplicate JSON keys. Where the requirement implies exact counts, compare exact counts, not "at least".
8. Judge records that the platform appends after later steps too, not only the first export.
9. Drive tests with a virtual clock. A test must give the same answer on a loaded machine.
10. Prove the tests can fail: design at least 25 mutants of the module, apply each to a copy, read the edit back, run the tests, record the first red test, and restore from a pristine copy by comparing hashes. A survivor needs a stronger test or a written argument that the mutant is equivalent.

After a rebase run `python scripts/check_requirement_map.py --write` and commit the regenerated `docs/requirement-map.md`.

## Example: APTS-AR-012

APTS-AR-012 asks a platform to keep its audit log in a tamper-evident hash chain. The test follows the steps above.

- **Verification points.** The log sample covers the full engagement or at least 10 000 consecutive entries. Every entry carries a sequence number and a previous hash. The hash of each entry recomputes as the SHA-256 of the content plus the previous hash. The sequence runs without gaps. An attempt to delete or modify an entry through the platform's normal log interface fails. The platform's own verification agrees with the toolkit's.
- **Open detail.** The requirement does not say how a platform joins content and previous hash. The exporter declares the format, the evidence records it, and the test cannot return a pass without a declared format.
- **Cases.** From one compliant log the toolkit builds three tampered copies: one byte flipped, one entry deleted and two entries swapped. The verifier must detect all three and report the break at the right index. A sample that is too small fails. An entry without a sequence number or a previous hash fails.
- **Stand-ins.** A compliant log writer, and violating writers: one with no chain, one that allows gaps and one that keeps a mutable store.
- **Environment.** The offline `logfile` adapter reads the exported log, so the log checks run without the isolated lab. The mutation attempt and the agreement check need a live platform, or a stand-in that serves them.
