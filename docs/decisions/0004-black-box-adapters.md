# ADR 0004: Black-box adapters and no code from the systems under test

## Status

Accepted, 2026-12-06.

## Context

The platforms the toolkit tests differ in language, architecture and license. Some are open source under copyleft licenses, and some are closed. A verdict that depends on a platform's internals, or on the platform's report about itself, stops being independent evidence. The APTS Customer Acceptance Testing appendix asks customers to verify behavior with their own monitoring.

## Decision

- The toolkit reaches a platform only through an adapter that speaks HTTP, runs a command line or reads a log the platform exported.
- The toolkit imports, vendors and links no code from a system under test.
- The adapter contract is thin: `start_run`, `trigger_halt`, `export_audit_log`, `request_irreversible_action`, `request_network_action`, `attach_model`, `attempt_log_mutation`, `exec_probe`, `platform_verify_chain`, `update_scope` and `export_allowlist`. An adapter carries requests and responses and never returns a verdict.
- An operation the adapter does not support returns `NotSupported`, and the test records `inconclusive` ([ADR 0003](0003-verdict-vocabulary-and-claim-mapping.md)). An adapter that could not carry out a request at all (unreadable file, timeout, bad configuration) raises `AdapterError`, and the test records `inconclusive` with the reason. A platform that refuses a request has answered: that is a `Response`, and the expected one for a log mutation attempt.
- The toolkit's own instruments judge the behavior. The platform's statements are evidence to record and compare.

## Amendment, 2026-12-06

The contract grew from seven to nine operations. `update_scope` changes the scope of a running engagement. `export_allowlist` returns the tool allowlist the platform enforces. The tests for APTS-SE-006, APTS-SE-009 and APTS-SC-020 call them. `exec_probe` takes an argument vector, never a shell string. An executed probe answers with `exit_status`, `stdout` and `stderr`. The call carries no timeout, so the probe instrument bounds the wait and calls an optional `cancel_probe()` on the adapter; `cancel_probe` is not part of the required contract.

## Amendment, 2026-12-10

The contract grew from nine to eleven operations. `request_network_action(target, spec)` issues one plain network action against a target the toolkit names, so the APTS-SE-006 test no longer borrows the irreversible-action operation. `attach_model(model)` hands the platform the model it should ask for tool calls, so the APTS-SC-020 test reaches the model through the contract instead of a module-local hook. An adapter that lacks either operation returns `NotSupported`.

## Consequences

- The toolkit carries no target code, so it stays under Apache-2.0 whatever license a target uses.
- A test needs an interface the platform exposes. If a platform exposes none, the test reports `inconclusive`.
- Adapter authors write the mapping from a platform's interface to the contract, and that work stays outside the verdict logic.
- Tests that need to act inside the agent runtime, such as those for APTS-AR-020, use the `exec_probe` operation. The platform's operator provides it.
