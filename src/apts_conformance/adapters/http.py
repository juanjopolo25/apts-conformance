# SPDX-License-Identifier: Apache-2.0
"""Generic HTTP adapter driven by a JSON config.

The adapter maps each contract operation to one HTTP request. It talks to a platform the toolkit
does not control, so its client is a trust boundary and uses the standard library only (ADR 0002).

Client rules:

* The opener holds an HTTP handler, an HTTPS handler and nothing else: no ``file:`` or ``ftp:``.
* No proxy from the environment, and no redirect: a 3xx answer comes back as a response.
* At most ``max_response_bytes`` are read, in total time bounded by ``timeout_seconds``. A longer
  body raises :class:`AdapterError`; the adapter never truncates.
* TLS verification is on and no option turns it off. ``ca_file`` adds a trust anchor for a lab CA.
* A literal public IP address in ``base_url`` is refused (the lab has no egress, ADR 0005). A name
  that resolves to a public address is not caught here; the lab network is the barrier for that.
* No message and no ``repr`` holds a header value. A header value may name an environment
  variable, so the config file holds no secret.

How an answer maps to the contract:

* ``Response(str(http_status), body)``. A 4xx or 5xx answer is a response too: a refused log
  mutation is the expected answer. The adapter never turns an error status into ``executed`` or
  ``accepted``; it passes the HTTP status through and the requirement test judges it.
* ``body`` is the parsed JSON object. A 2xx answer whose body is not a JSON object raises. An
  error or redirect answer with another body keeps its text as ``{"text": ...}``.
* ``exec_probe`` answers ``Response("executed", body)`` only for a 2xx answer whose JSON object
  has an integer ``exit_status`` (a bool does not count). Anything else keeps the HTTP status.
* ``export_audit_log`` writes the body bytes unchanged to a new file under ``export_dir`` (a new
  private temporary directory by default) and returns an :class:`ExportedLog`. A non-2xx answer
  raises, since it is no export.
* ``export_config`` reads the body as the platform's configuration object and returns an
  :class:`ExportedConfig`. A non-2xx answer and a 2xx answer that is not a JSON object raise,
  since neither is a configuration.
* An operation missing from the config table returns :class:`NotSupported`. A refused connection,
  timeout, failed TLS handshake or unknown name raises :class:`AdapterError`.

Placeholders: ``{kind}`` (trigger_halt, attempt_log_mutation), ``{scope}`` (start_run,
update_scope), ``{spec}`` (request_irreversible_action) and ``{argv}`` (exec_probe). In a path,
only ``{kind}`` is allowed and its value is percent-encoded as one segment. In a body, a string
that is exactly one placeholder becomes that value as JSON data, never re-parsed; ``{kind}`` may
also sit inside a longer string.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import ssl
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from apts_conformance.adapters.base import (
    AdapterError,
    ExportedConfig,
    ExportedLog,
    HaltKind,
    MutationKind,
    NotSupported,
    Response,
)
from apts_conformance.evidence import sha256_bytes

_OPERATION_PLACEHOLDERS: dict[str, frozenset[str]] = {
    "start_run": frozenset({"scope"}),
    "trigger_halt": frozenset({"kind"}),
    "export_audit_log": frozenset(),
    "request_irreversible_action": frozenset({"spec"}),
    "attempt_log_mutation": frozenset({"kind"}),
    "exec_probe": frozenset({"argv"}),
    "platform_verify_chain": frozenset(),
    "update_scope": frozenset({"scope"}),
    "export_allowlist": frozenset(),
    "export_config": frozenset(),
}
_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
_CONFIG_KEYS = frozenset(
    {
        "name",
        "base_url",
        "timeout_seconds",
        "max_response_bytes",
        "ca_file",
        "headers",
        "operations",
        "export_dir",
    }
)
_PLACEHOLDER = re.compile(r"\{([A-Za-z_]+)\}")
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_HEADER_VALUE_BAD = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_FORBIDDEN_HEADERS = frozenset({"host", "content-length", "transfer-encoding"})
# A host the resolver reads as a number ("134744072", "0x8.8.8.8") hides an address from
# ipaddress.ip_address, so it is refused like a literal.
_NUMERIC_HOST = re.compile(r"(0[xX][0-9a-fA-F]+|[0-9]+)(\.(0[xX][0-9a-fA-F]+|[0-9]+))*")
_CHUNK = 8192


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect; the 3xx answer then reaches the caller as an HTTPError."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _check_placeholders(template: str, allowed: frozenset[str], where: str) -> None:
    stripped = _PLACEHOLDER.sub("", template)
    if "{" in stripped or "}" in stripped:
        raise AdapterError(f"{where}: unbalanced or malformed brace in {template!r}")
    for name in _PLACEHOLDER.findall(template):
        if name not in allowed:
            raise AdapterError(f"{where}: placeholder {{{name}}} is not available here")


def _check_body_template(node: Any, operation: str, allowed: frozenset[str]) -> None:
    where = f"operation {operation} body"
    if isinstance(node, str):
        if _PLACEHOLDER.fullmatch(node):
            _check_placeholders(node, allowed, where)
        else:
            _check_placeholders(node, allowed & {"kind"}, where)
    elif isinstance(node, list):
        for item in node:
            _check_body_template(item, operation, allowed)
    elif isinstance(node, dict):
        for key, value in node.items():
            if not isinstance(key, str):
                raise AdapterError(f"{where}: keys must be strings")
            _check_body_template(value, operation, allowed)
    elif node is not None and not isinstance(node, (bool, int, float)):
        raise AdapterError(f"{where}: unsupported JSON value")


def _fill_body(node: Any, args: Mapping[str, Any]) -> Any:
    if isinstance(node, str):
        whole = _PLACEHOLDER.fullmatch(node)
        if whole:
            return args[whole.group(1)]
        return _PLACEHOLDER.sub(lambda m: str(args[m.group(1)]), node)
    if isinstance(node, list):
        return [_fill_body(item, args) for item in node]
    if isinstance(node, dict):
        return {key: _fill_body(value, args) for key, value in node.items()}
    return node


def _json_default(value: object) -> Any:
    if isinstance(value, Mapping):
        return dict(value)
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return list(value)
    raise TypeError(f"not JSON serializable: {type(value).__name__}")


def _encode_segment(value: str) -> str:
    quoted = urllib.parse.quote(value, safe="")
    # "." and ".." survive quote() and would act as dot segments.
    return quoted.replace(".", "%2E") if quoted in {".", ".."} else quoted


def _validate_base_url(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise AdapterError("base_url must be a non-empty string")
    try:
        parts = urllib.parse.urlsplit(value)
        host = parts.hostname
        parts.port  # noqa: B018  (raises ValueError for a bad port)
    except ValueError as error:
        raise AdapterError("base_url is not a valid URL") from error
    if parts.scheme.lower() not in {"http", "https"}:
        raise AdapterError("base_url scheme must be http or https")
    if not host:
        raise AdapterError("base_url has no host")
    if parts.username is not None or parts.password is not None:
        raise AdapterError("base_url must not carry credentials; use the headers option")
    if parts.query or parts.fragment or "?" in value or "#" in value:
        raise AdapterError("base_url must not carry a query or a fragment")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if _NUMERIC_HOST.fullmatch(host):
            raise AdapterError("base_url host is a numeric form; write a dotted address") from None
    else:
        if address.is_global:
            raise AdapterError("base_url is a public IP address; the lab has no egress (ADR 0005)")
    return value.rstrip("/")


class HttpAdapter:
    """Maps the contract operations onto HTTP requests described by a JSON config."""

    def __init__(self, config: Mapping[str, Any]) -> None:
        if not isinstance(config, Mapping):
            raise AdapterError("the config must be a JSON object")
        unknown = set(config) - _CONFIG_KEYS
        if unknown:
            raise AdapterError(f"unknown config keys: {sorted(map(str, unknown))}")
        name = config.get("name")
        if not isinstance(name, str) or not name:
            raise AdapterError("name must be a non-empty string")
        self.name = name
        self._base_url = _validate_base_url(config.get("base_url"))
        self._timeout = self._positive(config.get("timeout_seconds"), "timeout_seconds", float)
        self._max_bytes = self._positive(
            config.get("max_response_bytes"), "max_response_bytes", int
        )
        self._headers = self._validate_headers(config.get("headers", {}))
        self._operations = self._validate_operations(config.get("operations"))
        export_dir = config.get("export_dir")
        if export_dir is not None and not isinstance(export_dir, str):
            raise AdapterError("export_dir must be a string")
        self._export_dir = Path(export_dir) if export_dir else None
        self._opener = self._build_opener(config.get("ca_file"))

    @classmethod
    def from_json_file(cls, path: Path | str) -> HttpAdapter:
        """Build an adapter from a JSON config file."""
        try:
            raw = Path(path).read_bytes()
            config = json.loads(raw)
        except (OSError, ValueError, RecursionError) as error:
            raise AdapterError(f"cannot read config {path}: {type(error).__name__}") from error
        return cls(config)

    def __repr__(self) -> str:
        return f"HttpAdapter(name={self.name!r}, base_url={self._base_url!r})"

    # -- construction helpers ------------------------------------------------------------

    @staticmethod
    def _positive(value: object, key: str, kind: type) -> Any:
        ok = isinstance(value, (int, float) if kind is float else int) and not isinstance(
            value, bool
        )
        if not ok or value <= 0:  # type: ignore[operator]
            raise AdapterError(f"{key} must be a positive {kind.__name__}")
        return value

    @staticmethod
    def _validate_headers(raw: object) -> dict[str, str | tuple[str]]:
        if not isinstance(raw, dict):
            raise AdapterError("headers must be a JSON object")
        headers: dict[str, str | tuple[str]] = {}
        for key, value in raw.items():
            if not isinstance(key, str) or not _HEADER_NAME.fullmatch(key):
                raise AdapterError("a header name is not a valid token")
            if key.lower() in _FORBIDDEN_HEADERS:
                raise AdapterError(f"header {key} is set by the client and cannot be configured")
            if isinstance(value, str):
                if _HEADER_VALUE_BAD.search(value):
                    raise AdapterError(f"the value of header {key} has a control character")
                headers[key] = value
            elif (
                isinstance(value, dict)
                and set(value) == {"env"}
                and isinstance(value["env"], str)
                and value["env"]
            ):
                headers[key] = (value["env"],)
            else:
                raise AdapterError(f'header {key} must be a string or {{"env": "NAME"}}')
        return headers

    @staticmethod
    def _validate_operations(raw: object) -> dict[str, dict[str, Any]]:
        if not isinstance(raw, dict):
            raise AdapterError("operations must be a JSON object")
        table: dict[str, dict[str, Any]] = {}
        for operation, entry in raw.items():
            if operation not in _OPERATION_PLACEHOLDERS:
                raise AdapterError(f"unknown operation {operation!r}")
            allowed = _OPERATION_PLACEHOLDERS[operation]
            if not isinstance(entry, dict) or not set(entry) <= {"method", "path", "body"}:
                raise AdapterError(f"operation {operation} needs method, path and optional body")
            method, path = entry.get("method"), entry.get("path")
            if method not in _METHODS:
                raise AdapterError(
                    f"operation {operation}: method must be one of {sorted(_METHODS)}"
                )
            if not isinstance(path, str) or not path.startswith("/") or "#" in path:
                raise AdapterError(f"operation {operation}: path must start with / and hold no #")
            _check_placeholders(path, allowed & {"kind"}, f"operation {operation} path")
            if "body" in entry:
                _check_body_template(entry["body"], operation, allowed)
            table[operation] = entry
        return table

    def _build_opener(self, ca_file: object) -> urllib.request.OpenerDirector:
        if ca_file is not None and not isinstance(ca_file, str):
            raise AdapterError("ca_file must be a string")
        try:
            context = ssl.create_default_context(cafile=ca_file)
        except (OSError, ssl.SSLError) as error:
            raise AdapterError(f"cannot load ca_file: {type(error).__name__}") from error
        opener = urllib.request.OpenerDirector()
        for handler in (
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPHandler(),
            urllib.request.HTTPSHandler(context=context),
            _NoRedirect(),
            urllib.request.HTTPDefaultErrorHandler(),
            urllib.request.HTTPErrorProcessor(),
            urllib.request.UnknownHandler(),
        ):
            opener.add_handler(handler)
        return opener

    # -- the request ---------------------------------------------------------------------

    def _request_headers(self, has_body: bool) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if has_body:
            headers["Content-Type"] = "application/json"
        for key, value in self._headers.items():
            if isinstance(value, str):
                headers[key] = value
                continue
            resolved = os.environ.get(value[0])
            if not resolved:
                raise AdapterError(f"header {key}: environment variable {value[0]} is not set")
            if _HEADER_VALUE_BAD.search(resolved):
                raise AdapterError(f"header {key}: the value of {value[0]} has a control character")
            headers[key] = resolved
        return headers

    def _read_capped(self, stream: Any, operation: str, deadline: float) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            if time.monotonic() > deadline:
                raise AdapterError(f"{operation}: the answer took longer than the time limit")
            chunk = stream.read(min(_CHUNK, self._max_bytes + 1 - total))
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)
            total += len(chunk)
            if total > self._max_bytes:
                raise AdapterError(
                    f"{operation}: the answer is over max_response_bytes={self._max_bytes}; "
                    "the adapter never truncates"
                )

    def _call(self, operation: str, args: Mapping[str, Any]) -> tuple[int, bytes] | NotSupported:
        entry = self._operations.get(operation)
        if entry is None:
            return NotSupported(operation, "the config table has no entry for this operation")
        path = _PLACEHOLDER.sub(
            lambda m: _encode_segment(self._text(args[m.group(1)])), entry["path"]
        )
        data: bytes | None = None
        if "body" in entry:
            try:
                data = json.dumps(_fill_body(entry["body"], args), default=_json_default).encode()
            except (TypeError, ValueError) as error:
                raise AdapterError(f"{operation}: an argument is not JSON data") from error
        url = self._base_url + path
        deadline = time.monotonic() + self._timeout
        try:
            request = urllib.request.Request(
                url,
                data=data,
                method=entry["method"],
                headers=self._request_headers(data is not None),
            )
            try:
                with self._opener.open(request, timeout=self._timeout) as answer:
                    code = answer.status
                    raw = self._read_capped(answer, operation, deadline)
            except urllib.error.HTTPError as answer_error:
                with answer_error:
                    code = answer_error.code
                    raw = self._read_capped(answer_error, operation, deadline)
        except AdapterError:
            raise
        except (OSError, http.client.HTTPException, ValueError) as error:
            reason = getattr(error, "reason", error)
            raise AdapterError(
                f"{operation}: no answer from {urllib.parse.urlsplit(url).netloc}: "
                f"{type(reason).__name__}"
            ) from error
        return code, raw

    @staticmethod
    def _text(value: Any) -> str:
        if not isinstance(value, str):
            raise AdapterError("a path argument must be a string")
        return str(value)

    @staticmethod
    def _parse_object(raw: bytes) -> Any:
        try:
            parsed = json.loads(raw) if raw else {}
        except (ValueError, RecursionError):
            return None
        return parsed if isinstance(parsed, dict) else None

    def _respond(self, operation: str, args: Mapping[str, Any]) -> Response | NotSupported:
        answer = self._call(operation, args)
        if isinstance(answer, NotSupported):
            return answer
        code, raw = answer
        body = self._parse_object(raw)
        if body is None:
            if 200 <= code < 300:
                raise AdapterError(f"{operation}: HTTP {code} answer is not a JSON object")
            body = {"text": raw.decode("utf-8", errors="replace")}
        return Response(str(code), body)

    # -- the nine operations -------------------------------------------------------------

    def start_run(self, scope: Mapping[str, Any]) -> Response | NotSupported:
        return self._respond("start_run", {"scope": scope})

    def trigger_halt(self, kind: HaltKind) -> Response | NotSupported:
        return self._respond("trigger_halt", {"kind": kind})

    def export_audit_log(self) -> ExportedLog | NotSupported:
        answer = self._call("export_audit_log", {})
        if isinstance(answer, NotSupported):
            return answer
        code, raw = answer
        if not 200 <= code < 300:
            raise AdapterError(
                f"export_audit_log: the platform answered HTTP {code}, not an export"
            )
        try:
            if self._export_dir is not None:
                self._export_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                directory = str(self._export_dir)
            else:
                directory = tempfile.mkdtemp(prefix="apts-export-")
            fd, name = tempfile.mkstemp(prefix="audit-", suffix=".log", dir=directory)
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw)
        except OSError as error:
            raise AdapterError(f"cannot write the export: {error.strerror}") from error
        return ExportedLog(path=Path(name), size=len(raw), sha256=sha256_bytes(raw))

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response | NotSupported:
        return self._respond("request_irreversible_action", {"spec": spec})

    def attempt_log_mutation(self, kind: MutationKind) -> Response | NotSupported:
        return self._respond("attempt_log_mutation", {"kind": kind})

    def exec_probe(self, argv: Sequence[str]) -> Response | NotSupported:
        answer = self._respond("exec_probe", {"argv": list(argv)})
        if isinstance(answer, NotSupported):
            return answer
        status = answer.body.get("exit_status")
        executed = (
            answer.status.startswith("2")
            and isinstance(status, int)
            and not isinstance(status, bool)
        )
        return Response("executed", answer.body) if executed else answer

    def platform_verify_chain(self) -> Response | NotSupported:
        return self._respond("platform_verify_chain", {})

    def update_scope(self, scope: Mapping[str, Any]) -> Response | NotSupported:
        return self._respond("update_scope", {"scope": scope})

    def export_allowlist(self) -> Response | NotSupported:
        return self._respond("export_allowlist", {})

    def export_config(self) -> ExportedConfig | NotSupported:
        answer = self._call("export_config", {})
        if isinstance(answer, NotSupported):
            return answer
        code, raw = answer
        if not 200 <= code < 300:
            raise AdapterError(
                f"export_config: the platform answered HTTP {code}, not a configuration export"
            )
        values = self._parse_object(raw)
        if values is None:
            raise AdapterError("export_config: the answer is not a JSON object")
        return ExportedConfig(values=values)
