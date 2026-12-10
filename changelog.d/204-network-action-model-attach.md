Added

- The adapter contract adds `request_network_action(target, spec)` and `attach_model(model)`, with `NotSupported` when an adapter lacks one. The HTTP and command-line adapters map both, and the APTS-SE-006 and APTS-SC-020 tests now reach the platform through them. Closes #204.
