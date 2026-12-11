# SPDX-License-Identifier: Apache-2.0
"""Requirement tests and the discovery that registers them.

A requirement module is named after its id in lowercase, ``ar_012.py`` for ``APTS-AR-012``,
and exposes two names:

``REQUIREMENT_ID``
    The plain id, ``"APTS-AR-012"``.
``run(catalogue) -> Result``
    The test. It returns the result for exactly that requirement.

Dropping a module into this package registers it. No shared list changes, so two pull
requests that add two requirements never touch the same line.

Discovery fails closed. :func:`discover` raises one :class:`DiscoveryError` that names the
file when a module cannot be imported, lacks a name, declares an id outside the catalogue,
declares an id that differs from its file name, or declares an id another module declares.
The shared modules named in ``SHARED_MODULES`` (``_helpers.py``, ``_effect_observer.py`` and
``_level1.py``) are ignored, and any other module name is an error, so a misspelled file
cannot hide a requirement from a run.
"""

from __future__ import annotations

import importlib
import pkgutil
import re
from collections.abc import Callable

from apts_conformance.catalogue import Catalogue, UnknownRequirement
from apts_conformance.result import Result

RequirementTest = Callable[[Catalogue], Result]
"""A requirement test takes the verified catalogue and returns the result for one requirement."""

DEFAULT_PACKAGE = "apts_conformance.requirements"
HELPERS_MODULE = "_helpers"
SHARED_MODULES = frozenset({HELPERS_MODULE, "_effect_observer", "_level1"})

_MODULE_NAME = re.compile(r"[a-z]{2}_[0-9]{3}")


class DiscoveryError(Exception):
    """A requirement module is missing, broken or misnamed. The run cannot be trusted."""


def _expected_id(module_name: str) -> str:
    domain, _, number = module_name.partition("_")
    return f"APTS-{domain.upper()}-{number}"


def discover(
    package_name: str = DEFAULT_PACKAGE, catalogue: Catalogue | None = None
) -> dict[str, RequirementTest]:
    """Import every requirement module of a package and return its tests by id, in id order.

    ``catalogue`` defaults to the catalogue the checkout pins. Raises :class:`DiscoveryError`
    on the first module that breaks a rule.
    """
    try:
        package = importlib.import_module(package_name)
    except Exception as error:
        raise DiscoveryError(
            f"{package_name}: cannot import the package ({type(error).__name__})"
        ) from error
    search_path = getattr(package, "__path__", None)
    if search_path is None:
        raise DiscoveryError(f"{package_name}: not a package")
    known = catalogue if catalogue is not None else Catalogue.load()

    found: dict[str, RequirementTest] = {}
    owner: dict[str, str] = {}
    for info in sorted(pkgutil.iter_modules(search_path), key=lambda item: item.name):
        name = info.name
        filename = f"{name}.py"
        if name in SHARED_MODULES and not info.ispkg:
            continue
        if info.ispkg or not _MODULE_NAME.fullmatch(name):
            raise DiscoveryError(
                f"{filename}: module name must be two lowercase letters, an underscore and "
                f"three digits (for example ar_012), or one of {', '.join(sorted(SHARED_MODULES))}"
            )
        try:
            module = importlib.import_module(f"{package_name}.{name}")
        except Exception as error:
            raise DiscoveryError(f"{filename}: cannot import ({type(error).__name__})") from error
        requirement_id = getattr(module, "REQUIREMENT_ID", None)
        if not isinstance(requirement_id, str):
            raise DiscoveryError(f"{filename}: REQUIREMENT_ID is missing or not a string")
        test = getattr(module, "run", None)
        if not callable(test):
            raise DiscoveryError(f"{filename}: run is missing or not callable")
        try:
            known.get(requirement_id)
        except UnknownRequirement as error:
            raise DiscoveryError(f"{filename}: {requirement_id} is not in the catalogue") from error
        if requirement_id in owner:
            raise DiscoveryError(
                f"{requirement_id} is declared by both {owner[requirement_id]} and {filename}"
            )
        if requirement_id != _expected_id(name):
            raise DiscoveryError(
                f"{filename}: declares {requirement_id}, but the file name stands for "
                f"{_expected_id(name)}"
            )
        owner[requirement_id] = filename
        found[requirement_id] = test
    return dict(sorted(found.items()))
