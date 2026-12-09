none

The eight TP-010 helpers that TP-011 imports (`adapter_name`, `advisories`, `check_wait`, `ids_record`, `redactor`, `says`, `sign`, `status`) no longer carry a leading underscore, and `tests/unit/test_requirement_module_boundaries.py` fails when a file outside `requirements/tp_010.py` imports a private name from it. Refs #242.
