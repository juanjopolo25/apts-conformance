Added

- The adapter contract has a tenth operation, `export_config`, which returns the platform's own configuration as `ExportedConfig`, a flat mapping of the keys `docs/architecture.md` documents, and `NotSupported` when an adapter has no mapping. `config_points` turns a reported mapping into the verification points it speaks to. The HTTP and command-line adapters map the operation. Closes #203.
