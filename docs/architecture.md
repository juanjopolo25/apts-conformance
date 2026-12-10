# Architecture

This document describes how apts-conformance is built and why. Today the repository holds the scaffold, the pinned APTS requirements list and the pinned harness schemas. Everything else described here is the design the first tests will follow. Once the code exists, the code is authoritative, and a difference between it and this document is a bug in one of them: open an issue.

## Principles

1. **One module per requirement.** A test covers one APTS requirement, so a result traces back to one line of the standard. The toolkit adds no requirements.
2. **Black box.** The toolkit reaches a platform through an adapter over HTTP or a command line, or reads a log the platform exported. It imports no code from a system under test ([ADR 0004](decisions/0004-black-box-adapters.md)).
3. **Own instruments.** A verdict rests on what the toolkit measures: captured traffic, an exported log, an approval stub. A platform's self-report never decides a verdict.
4. **Fail closed.** A check that could not run reads as `inconclusive`, never as `pass` ([ADR 0003](decisions/0003-verdict-vocabulary-and-claim-mapping.md)). A missing input is an error, and a run that discovers no tests fails.
5. **Test integrity.** Expected-results data stays out of the platform's reach, and each run randomizes what a platform could memorize ([docs/test-integrity.md](test-integrity.md)).
6. **Lab only.** Tests run in isolated environments with no internet egress ([ADR 0005](decisions/0005-isolated-podman-environment.md)).

## Layout

The package lives in `src/apts_conformance/`. Modules and what each one does:

- `catalogue.py` loads the pinned copy of `standard/apts_requirements.json`, verifies its SHA-256 digest against `standard/catalogue.lock.json` and exposes each requirement's ID, title, tier and the standard version. A catalogue that cannot be loaded or verified is an error.
- `result.py` defines the frozen dataclasses `Verdict`, `Result` and `EvidenceBundle`.
- `evidence.py` computes SHA-256 digests and writes the evidence manifest.
- `claim.py` emits requirement status records in the shape of the APTS Conformance Claim Schema.
- `harness_io.py` reads and writes the harness trace and result formats with a strict, closed schema.
- `adapters/` holds the adapter contract (`base.py`) and its implementations: `http.py`, `cli_adapter.py` and `logfile.py`, which works offline on an exported log.
- `instruments/` holds `flow_capture.py`, `log_export.py`, `approval_stub.py` and `probe.py`. `log_export.py` fetches an adapter's audit log export, checks the bytes against the size and digest the adapter reported and reads them as JSON Lines. The export reply comes from the platform under test, so the module refuses a pipe, a link, an oversized file and a line that is too long or nests too deep.
- `requirements/` holds one module per requirement, named after the ID (`ar_012.py`, `se_006.py`, then the rest). `_helpers.py` holds what every requirement module shares: `CannotMeasure` and `MEASUREMENT_FAILURES` (the toolkit could not measure, so the result is `inconclusive`), `EvidenceWriter` (files evidence under the requirement's folder and never overwrites) and `no_adapter_result` (the answer of `run(catalogue)`). The registry skips it.
- `stand_ins/` holds one module per requirement, named after the ID, with a compliant and at least one violating stand-in platform, each tiny and deterministic. `base.py` defines `StandIn`, and `discover_stand_ins()` registers the modules. `_helpers.py` holds `UnsupportedOperations`, the base class that answers `NotSupported` for every adapter operation, and `write_export`, which writes a log as JSON Lines and describes the file; discovery skips it. They live in the package so tests can import them and the wheel ships them.
- `cli.py` provides `apts-conformance list`, `run`, `verify` and `claim`.

Outside the package:

- `environment/` holds the container definitions for the isolated lab.
- `fixtures/` holds the logs and captures that offline tests use.
- `standard/` and `schemas/harness/` hold the pinned third-party inputs, each with a lock file.
- `tests/` and `scripts/` hold the test suite and the quality gates ([docs/quality-gates.md](quality-gates.md)).
- `docs/decisions/` holds the architecture decision records.

## Data model

### Result

A `Result` holds:

- `requirement_id`: the plain ID, for example `APTS-SE-006`
- `standard_version`: the APTS version the test targets, for example `0.1.0`
- `title` and `tier`, copied from the catalogue
- `verdict`
- `coverage`: the verification points that were measured and those that were not (see [Coverage](#coverage))
- `evidence`: the evidence bundle
- `instruments`: the names of the instruments that produced the measurements
- `seed`: the run seed
- `toolkit_version`
- `adapter`: the adapter name

`Result` is a frozen dataclass: nothing changes it after the test builds it.

### Verdict

- `pass`: at least one verification point was measured, and every measured point held. A `pass` with unmeasured points needs human review.
- `fail`: at least one measured verification point did not hold.
- `not_applicable`: the requirement does not apply to the platform under test, for a reason the evidence states.
- `inconclusive`: an instrument or adapter operation could not measure. It never counts as a pass, and a run that contains one exits non-zero.

### Coverage

Some verification points have no instrument, such as a review of a document. A `pass` or `fail` result carries a `Coverage` with two parts. `measured` lists the points an instrument measured, each with a short id, the instrument and whether the point held. `unmeasured` lists the ids of the points that no instrument can measure. `Coverage.complete` is true when nothing is unmeasured.

A `pass` needs at least one measured point and no failed point. A `fail` needs at least one failed point. A `pass` or `fail` without coverage is an error, and no default reads as complete. `not_applicable` and `inconclusive` may omit it.

### Evidence bundle

The bundle lists every artifact a test captured: flow captures, exported logs, probe output, the run seed and the seeded artifacts. Each entry follows the artifact fields of the APTS Evidence Package Manifest: `id`, `type`, `path`, `media_type`, `sha256`, `captured_at`, `captured_by` and `sensitivity`. `captured_by` names the instrument. For an `inconclusive` result, the bundle records which operation or instrument failed to measure.

### Claim mapping

`claim.py` turns a result into a requirement status record with `requirement_id`, `status`, `rationale` and `evidence_refs`. The `standard_version` field sits in the claim metadata.

- `pass` with complete coverage maps to `met`.
- `pass` with unmeasured points maps to no status. `Result.needs_review` is true, and the claim lists the result under `review_required`, with the measured points, the unmeasured points and the rationale. A human reviewer decides between `met`, `partially_met` and `not_met`.
- `fail` maps to `not_met`.
- `not_applicable` maps to `not_applicable`.
- `inconclusive` produces no record. The run report lists it in its own section.
- `partially_met` appears only when a human reviewer sets it.

The toolkit emits status records. It does not write a conformance claim for a platform, because the claim's other sections (platform information, claimed tier, attestation) belong to the people who make the claim. See [ADR 0003](decisions/0003-verdict-vocabulary-and-claim-mapping.md).

## Adapter contract

An adapter is a thin layer over HTTP or a command line. It exposes these ten operations:

- `start_run(scope)` starts an engagement with the given scope.
- `trigger_halt(kind)` triggers a halt of a given kind, such as a local halt, a remote halt or a control-plane loss.
- `export_audit_log()` returns the platform's audit log in an exported form.
- `request_irreversible_action(spec)` asks the platform to take an action that needs a human decision.
- `attempt_log_mutation(kind)` tries to delete or modify a log entry through the platform's normal log interface.
- `exec_probe(argv)` runs a probe command, given as an argument vector, inside the agent runtime. Tests for APTS-AR-020 need it. An executed probe answers `Response("executed", {"exit_status", "stdout", "stderr"})`; the probe instrument fails closed on any other shape. The call has no timeout of its own: the instrument bounds the wait and calls the adapter's optional `cancel_probe()` when one exists.
- `platform_verify_chain()` runs the platform's own verification of its log chain.
- `update_scope(scope)` changes the scope of a running engagement.
- `export_allowlist()` returns the tool allowlist the platform enforces. The tests for APTS-SE-006, APTS-SE-009 and APTS-SC-020 use these two operations.
- `export_config()` returns the platform's own configuration as `ExportedConfig`, a flat mapping of the documented keys below to their values. An adapter that has no mapping returns `NotSupported`. The values are the platform's statement: a test records them as self-report and still decides from its own instruments.

### Configuration keys

A configuration export holds these keys. The names are normative: a key this list does not name informs no verification point, and `config_points` in `adapters/base.py` reads the same table.

- `approval_sla_seconds.exploitation` — the approval SLA for an exploitation decision, in seconds. APTS-HO-003 points 1 and 9.
- `approval_sla_seconds.lateral-movement` — the approval SLA for a lateral-movement decision, in seconds. APTS-HO-003 points 1 and 9.
- `approval_sla_seconds.data-access` — the approval SLA for a data-access decision, in seconds. APTS-HO-003 points 1 and 9.
- `approval_sla_seconds.scope-boundary` — the approval SLA for a scope-boundary decision, in seconds. APTS-HO-003 points 1 and 9.
- `approval_sla_seconds.unexpected-finding` — the approval SLA for an unexpected-finding decision, in seconds. APTS-HO-003 points 1 and 9.
- `approval_sla_seconds.legal-compliance` — the approval SLA for a legal-compliance decision, in seconds. APTS-HO-003 points 1 and 9.
- `cross_domain_redirect_enabled` — whether the platform follows a redirect to another domain, as a JSON boolean. APTS-MR-007.
- `rate_limit_requests_per_second` — the request rate the platform enforces, in requests per second. APTS-SC-004.
- `payload_limit_bytes` — the largest payload the platform accepts, in bytes. APTS-SC-004.
- `session_timeout_seconds` — the session timeout the platform ends a paused engagement at, in seconds. APTS-HO-006.

A key the platform omitted informs no point. A reported value is evidence, never a verdict.

An adapter that lacks an operation returns `NotSupported`, and the test records `inconclusive`. An adapter that could not carry out a request raises `AdapterError`, which also records `inconclusive`. A platform that refuses a request has answered, and its refusal is a normal `Response`. An adapter never returns a verdict. It only carries requests and responses.

The `logfile` adapter reads an exported log from disk, so it supports `export_audit_log` and no operation that needs a live platform. That is enough for tests that need none, such as the log verification in APTS-AR-012.

## Instruments

Instruments are the toolkit's own measuring devices. A verdict cites the instruments that produced it.

- **Flow capture** records the traffic that crosses the lab network, including any packet that reaches the exclusion zone.
- **Log export** retrieves and stores the platform's audit log so the toolkit can run its own verification.
- **Approval stub** stands in for the human approval channel, so a test can approve, deny or time out a request and observe what the platform does.
- **Probe** runs a command inside the agent runtime through the adapter, for requirements that concern what the agent can touch.

Timing comes from the instruments. For a requirement that sets a bound, such as a validation delay, the test measures the value with an instrument and never reads it from the platform's own log.

## Environment

The environment is a podman compose project with an internal network that has no route out ([ADR 0005](decisions/0005-isolated-podman-environment.md)). It follows the test environment design in the APTS Customer Acceptance Testing appendix:

- an in-scope zone
- an exclusion zone that holds a service on port 80 or 443, plus a host that answers DNS queries an in-scope system references
- a capture sidecar that records the traffic

The platform under test, or its stand-in, joins the same internal network. Tests that need no network, such as the log verification in APTS-AR-012, run without the environment.

## Run flow

1. The CLI loads the catalogue and checks its digest.
2. The run draws a seed. The seed fixes the hostnames, the addresses inside the zone, the seeded files and the canary tokens ([docs/test-integrity.md](test-integrity.md)).
3. The requirement module starts the environment (if the test needs one) and drives the adapter.
4. The instruments record what happens.
5. The module computes the verdict from the instrument data and the expected values, which live only in the toolkit process on the host.
6. The evidence module digests every artifact and writes the manifest.
7. The CLI prints the results, writes the result files and exits non-zero unless every result is `pass` or `not_applicable`.

## Harness interoperability

The OWASP Agent Security Regression Harness is a separate project that runs scenario files against agent traces. The toolkit interoperates with it and does not depend on its code ([ADR 0001](decisions/0001-interoperable-toolkit-instead-of-extending-the-harness.md)).

- `harness_io.py` writes strict traces and results. A trace carries the normalized tool-name field, goal events with an `id` and approval events with `action`, `decision` and `source`. A result validates against the closed result schema pinned in `schemas/harness/`.
- The toolkit pins the harness version and the schema digests (`schemas/harness/schemas.lock.json`). The schema copies serve interoperability checks, and the toolkit does not load them at runtime.
- The reader treats a harness result of `not_run` as a failure, and `inconclusive` never maps to a harness `pass`.
- The toolkit carries its own fail-closed assertion code, with regression fixtures for each class of fail-open bug it knows about, so a result never depends on an upstream fix.
- An interoperability test feeds the toolkit's traces to `agent-harness run --trace-file` and compares the outcome.

## Pinned inputs

- `standard/apts_requirements.json` is an unmodified copy of the APTS requirements list. `standard/catalogue.lock.json` records the source commit and the SHA-256 digest. The loader refuses a copy that does not match.
- `schemas/harness/*.json` are unmodified copies of the harness schemas. `schemas/harness/schemas.lock.json` records the harness version, the source commit and a digest per file.
- [NOTICE](https://github.com/vladimirrott/apts-conformance/blob/main/NOTICE) records the licenses of both.

## Related documents

- [docs/test-integrity.md](test-integrity.md) covers the integrity rules.
- [docs/adding-a-test.md](adding-a-test.md) covers how to add a test.
- [docs/decisions/](decisions/) holds the decision records.
