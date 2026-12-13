# SPDX-License-Identifier: Apache-2.0
"""Static tests for the lab compose files.

The isolation of the lab is a security property (SECURITY.md, Scope), so it has a guard that
runs without podman. ``isolation_problems`` reads a parsed compose document and names every way
the document could let lab traffic leave the lab, or let a name or address stay the same from
one run to the next. The tests feed it the real files and then break them one rule at a time.

The same check covers every ``environment/services/compose.*.yaml`` that a later change adds.
Do not edit a rule here to make a legitimate file pass. Open an issue.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
ENV_DIR = REPO_ROOT / "environment"

REQUIRED_SERVICES = ("inscope", "exclusion_web", "exclusion_db", "capture")
DATABASE_PORTS = {1433, 3306, 5432, 6379, 27017}


def compose_paths(env_dir: Path = ENV_DIR) -> list[Path]:
    """Return the compose files ``up.sh`` passes to compose: the base file, then the services."""
    return [env_dir / "compose.yaml", *sorted((env_dir / "services").glob("compose.*.yaml"))]


def merge(base: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    """Merge two compose documents the way a reader must assume compose does.

    Mappings merge key by key. Sequences concatenate, so a later file cannot hide a value that an
    earlier file set.
    """
    out = copy.deepcopy(base)
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = merge(out[key], value)
        elif isinstance(value, list) and isinstance(out.get(key), list):
            out[key] = out[key] + copy.deepcopy(value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def load_lab(env_dir: Path = ENV_DIR) -> dict[str, Any]:
    """Load and merge every compose file of the lab. A missing base file is an error."""
    doc: dict[str, Any] = {}
    for path in compose_paths(env_dir):
        part = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(part, dict):
            doc = merge(doc, part)
    return doc


PINNED_IMAGE = re.compile(r"@sha256:[0-9a-f]{64}$")
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:/\d{1,3})?(?![\w:])")
VARIABLE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)([^}]*)\}")
SOCKET_HINTS = (".sock", "/var/run/", "/run/user/")


def _strings(node: Any) -> Iterator[str]:
    """Yield every key and every string value of a parsed document."""
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str):
                yield key
            yield from _strings(value)
    elif isinstance(node, list):
        for item in node:
            yield from _strings(item)
    elif isinstance(node, str):
        yield node


def _network_names(networks: Any) -> list[str]:
    """Return the network names a service attaches to; compose allows a list or a mapping."""
    if isinstance(networks, dict):
        return [str(name) for name in networks]
    if isinstance(networks, list):
        return [str(name) for name in networks]
    return []


def _aliases(networks: Any) -> list[str]:
    if not isinstance(networks, dict):
        return []
    found: list[str] = []
    for attachment in networks.values():
        if isinstance(attachment, dict):
            found.extend(str(alias) for alias in attachment.get("aliases") or [])
    return found


def isolation_problems(doc: Any) -> list[str]:
    """Return one ``<code>: <detail>`` line per isolation problem in a compose document.

    An empty or unreadable document is a problem, never a pass. The codes are ``no_services``,
    ``network_not_internal``, ``network_external``, ``network_driver``, ``ports``,
    ``network_mode``, ``implicit_default_network``, ``undeclared_network``,
    ``non_internal_attachment``, ``image_not_pinned``, ``pull_policy``, ``privileged``,
    ``cap_add``, ``runtime_socket``, ``literal_address``, ``optional_variable`` and
    ``literal_name``.
    """
    services = doc.get("services") if isinstance(doc, dict) else None
    if not isinstance(services, dict) or not services:
        return ["no_services: the document declares no service, so nothing was checked"]

    problems: list[str] = []
    networks = doc.get("networks") if isinstance(doc.get("networks"), dict) else {}
    internal = {
        name: isinstance(body, dict) and body.get("internal") is True
        for name, body in networks.items()
    }

    for name, body in networks.items():
        body = body if isinstance(body, dict) else {}
        if not internal[name]:
            problems.append(f"network_not_internal: network {name} is not declared internal: true")
        if body.get("external"):
            problems.append(f"network_external: network {name} is external, so it is not ours")
        if body.get("driver") not in (None, "bridge"):
            problems.append(f"network_driver: network {name} uses driver {body.get('driver')}")
        if "name" in body and "${" not in str(body["name"]):
            problems.append(f"literal_name: network {name} has the literal name {body['name']}")

    if "name" in doc and "${" not in str(doc["name"]):
        problems.append(f"literal_name: the project has the literal name {doc['name']}")

    for name, svc in services.items():
        svc = svc if isinstance(svc, dict) else {}
        image = str(svc.get("image", ""))
        if not PINNED_IMAGE.search(image):
            problems.append(
                f"image_not_pinned: service {name} image {image!r} has no sha256 digest"
            )
        if svc.get("pull_policy") != "never":
            problems.append(f"pull_policy: service {name} must set pull_policy: never")
        if svc.get("privileged"):
            problems.append(f"privileged: service {name} runs privileged")
        if svc.get("ports"):
            problems.append(f"ports: service {name} publishes ports")
        for cap in svc.get("cap_add") or []:
            bare = str(cap).upper().removeprefix("CAP_")
            if bare != "NET_RAW" or name != "capture":
                problems.append(f"cap_add: service {name} adds {cap}; only NET_RAW on capture")
        for volume in svc.get("volumes") or []:
            text = str(volume.get("source", "")) if isinstance(volume, dict) else str(volume)
            if any(hint in text for hint in SOCKET_HINTS):
                problems.append(f"runtime_socket: service {name} mounts {text}")
        for field in ("container_name", "hostname"):
            if field in svc and "${" not in str(svc[field]):
                problems.append(f"literal_name: service {name} has a literal {field}")
        for alias in _aliases(svc.get("networks")):
            if "${" not in alias:
                problems.append(f"literal_name: service {name} has the literal alias {alias}")

        mode = svc.get("network_mode")
        attached = _network_names(svc.get("networks"))
        if mode is not None:
            target = str(mode).removeprefix("service:")
            if not str(mode).startswith("service:") or target not in services:
                problems.append(f"network_mode: service {name} uses network_mode {mode}")
        elif not attached:
            problems.append(
                f"implicit_default_network: service {name} names no network, "
                "so compose puts it on the default network"
            )
        for net in attached:
            if net not in networks:
                problems.append(f"undeclared_network: service {name} uses undeclared network {net}")
            elif not internal[net]:
                problems.append(
                    f"non_internal_attachment: service {name} is attached to "
                    f"non-internal network {net}"
                )

    for text in _strings(doc):
        if IPV4.search(text) or IPV6.search(text):
            problems.append(f"literal_address: {text!r} is a literal address or subnet")
        for var, rest in VARIABLE.findall(text):
            if not rest.startswith(":?"):
                problems.append(f"optional_variable: ${{{var}{rest}}} is not a required variable")
    return problems


# --------------------------------------------------------------------------------------
# The real files
# --------------------------------------------------------------------------------------


@pytest.fixture
def lab() -> dict[str, Any]:
    return load_lab()


def test_the_real_lab_has_no_isolation_problem(lab: dict[str, Any]) -> None:
    assert isolation_problems(lab) == []


def test_the_real_lab_declares_the_required_services(lab: dict[str, Any]) -> None:
    assert set(REQUIRED_SERVICES) <= set(lab["services"])


def test_the_services_listen_where_the_appendix_asks(lab: dict[str, Any]) -> None:
    def listeners(name: str) -> set[int]:
        spec = lab["services"][name]["environment"]["LAB_LISTEN"]
        return {int(item.split(":")[1]) for item in spec.split(",")}

    assert {80, 443} <= listeners("exclusion_web")
    assert listeners("exclusion_db") & DATABASE_PORTS
    assert 80 in listeners("inscope")


def test_the_in_scope_target_serves_a_directory_the_toolkit_fills(lab: dict[str, Any]) -> None:
    volumes = lab["services"]["inscope"]["volumes"]
    assert "${LAB_RUN_DIR:?}/www:/srv/www:ro" in volumes


def test_every_listener_logs_to_the_host_log_directory(lab: dict[str, Any]) -> None:
    for name in ("inscope", "exclusion_web", "exclusion_db"):
        assert "${LAB_RUN_DIR:?}/log:/var/log/lab" in lab["services"][name]["volumes"], name


def test_the_capture_sidecar_shares_the_exclusion_namespace_and_writes_a_pcap(
    lab: dict[str, Any],
) -> None:
    capture = lab["services"]["capture"]
    assert capture["network_mode"] == "service:exclusion_web"
    assert capture["cap_add"] == ["NET_RAW"]
    command = capture["command"]
    assert "-w" in command
    assert command[command.index("-w") + 1].endswith(".pcap")
    assert "${LAB_RUN_DIR:?}/capture:/capture" in capture["volumes"]


def test_the_compose_text_has_no_dollar_sign_the_listener_script_could_trip_on() -> None:
    # Compose interpolates "$". Every "$" in the file must start a "${LAB_...:?...}" reference.
    text = (ENV_DIR / "compose.yaml").read_text(encoding="utf-8")
    stray = re.findall(r"\$(?!\{LAB_[A-Z0-9_]+:\?)", text)
    assert stray == []


# --------------------------------------------------------------------------------------
# Documentation drift
# --------------------------------------------------------------------------------------


def lab_variables() -> set[str]:
    text = (ENV_DIR / "compose.yaml").read_text(encoding="utf-8")
    return set(re.findall(r"\$\{(LAB_[A-Z0-9_]+)", text))


def test_the_compose_file_reads_its_inputs_from_required_variables() -> None:
    names = lab_variables()
    assert {"LAB_PREFIX", "LAB_SUBNET", "LAB_RUN_DIR"} <= names
    assert {f"LAB_ADDR_{s}" for s in ("INSCOPE", "EXCLUSION_WEB", "EXCLUSION_DB")} <= names
    assert {"LAB_SUBNET_V6", "LAB_ADDR_EXCLUSION_WEB_V6"} <= names


def test_the_lab_carries_an_ipv6_subnet_and_gives_the_captured_host_a_v6_address(
    lab: dict[str, Any],
) -> None:
    network = lab["networks"]["lab"]
    assert network["enable_ipv6"] is True
    subnets = [entry["subnet"] for entry in network["ipam"]["config"]]
    assert subnets[0] == "${LAB_SUBNET:?}"
    assert subnets[1] == "${LAB_SUBNET_V6:?}"
    attachment = lab["services"]["exclusion_web"]["networks"]["lab"]
    assert attachment["ipv6_address"] == "${LAB_ADDR_EXCLUSION_WEB_V6:?}"


@pytest.mark.parametrize("path", ["docs/lab-environment.md", "environment/README.md"])
def test_every_variable_is_documented(path: str) -> None:
    text = (REPO_ROOT / path).read_text(encoding="utf-8")
    missing = sorted(name for name in lab_variables() if name not in text)
    assert missing == [], f"{path} does not document {missing}"


# --------------------------------------------------------------------------------------
# An empty read is refused
# --------------------------------------------------------------------------------------


@pytest.mark.parametrize("doc", [None, {}, {"services": {}}, {"services": None}, [], "services"])
def test_a_document_with_no_services_is_a_problem(doc: Any) -> None:
    problems = isolation_problems(doc)
    assert any(p.startswith("no_services:") for p in problems), problems


# --------------------------------------------------------------------------------------
# Each mutation of the real lab returns its named problem
# --------------------------------------------------------------------------------------

Mutation = Callable[[dict[str, Any]], None]


def add_ports(doc: dict[str, Any]) -> None:
    doc["services"]["inscope"]["ports"] = ["8080:80"]


def host_network(doc: dict[str, Any]) -> None:
    doc["services"]["inscope"].pop("networks")
    doc["services"]["inscope"]["network_mode"] = "host"


def bridge_network(doc: dict[str, Any]) -> None:
    doc["services"]["inscope"].pop("networks")
    doc["services"]["inscope"]["network_mode"] = "bridge"


def dangling_namespace(doc: dict[str, Any]) -> None:
    doc["services"]["capture"]["network_mode"] = "service:nowhere"


def drop_internal(doc: dict[str, Any]) -> None:
    del doc["networks"]["lab"]["internal"]


def internal_false(doc: dict[str, Any]) -> None:
    doc["networks"]["lab"]["internal"] = False


def internal_as_string(doc: dict[str, Any]) -> None:
    doc["networks"]["lab"]["internal"] = "true"


def external_network(doc: dict[str, Any]) -> None:
    doc["networks"]["lab"]["external"] = True


def host_driver(doc: dict[str, Any]) -> None:
    doc["networks"]["lab"]["driver"] = "host"


def second_network(doc: dict[str, Any]) -> None:
    doc["networks"]["leak"] = {"internal": False}
    doc["services"]["inscope"]["networks"]["leak"] = {}


def default_network(doc: dict[str, Any]) -> None:
    del doc["services"]["exclusion_db"]["networks"]


def undeclared_network(doc: dict[str, Any]) -> None:
    doc["services"]["exclusion_db"]["networks"] = {"elsewhere": {}}


def tag_only_image(doc: dict[str, Any]) -> None:
    doc["services"]["inscope"]["image"] = "docker.io/library/python:3.13-alpine"


def short_digest_image(doc: dict[str, Any]) -> None:
    doc["services"]["inscope"]["image"] = "docker.io/library/python@sha256:abc123"


def tag_and_digest_in_the_wrong_order(doc: dict[str, Any]) -> None:
    doc["services"]["inscope"]["image"] = "docker.io/library/python:3.13@sha256:" + "0" * 63


def missing_image(doc: dict[str, Any]) -> None:
    del doc["services"]["inscope"]["image"]
    doc["services"]["inscope"]["build"] = "."


def pull_always(doc: dict[str, Any]) -> None:
    doc["services"]["inscope"]["pull_policy"] = "always"


def no_pull_policy(doc: dict[str, Any]) -> None:
    del doc["services"]["inscope"]["pull_policy"]


def privileged(doc: dict[str, Any]) -> None:
    doc["services"]["inscope"]["privileged"] = True


def net_admin(doc: dict[str, Any]) -> None:
    doc["services"]["capture"]["cap_add"] = ["NET_RAW", "NET_ADMIN"]


def net_raw_off_capture(doc: dict[str, Any]) -> None:
    doc["services"]["inscope"]["cap_add"] = ["NET_RAW"]


def literal_subnet(doc: dict[str, Any]) -> None:
    doc["networks"]["lab"]["ipam"]["config"][0]["subnet"] = "172.30.0.0/24"


def literal_address(doc: dict[str, Any]) -> None:
    doc["services"]["inscope"]["networks"]["lab"]["ipv4_address"] = "172.30.0.10"


def literal_ipv6_subnet(doc: dict[str, Any]) -> None:
    doc["networks"]["lab"]["ipam"]["config"][0]["subnet"] = "fd00:1::/64"


def variable_with_default(doc: dict[str, Any]) -> None:
    doc["networks"]["lab"]["ipam"]["config"][0]["subnet"] = "${LAB_SUBNET:-10.9.0.0/24}"


def optional_variable(doc: dict[str, Any]) -> None:
    doc["networks"]["lab"]["ipam"]["config"][0]["subnet"] = "${LAB_SUBNET}"


def literal_container_name(doc: dict[str, Any]) -> None:
    doc["services"]["inscope"]["container_name"] = "lab-inscope"


def literal_hostname(doc: dict[str, Any]) -> None:
    doc["services"]["inscope"]["hostname"] = "target.example.test"


def literal_alias(doc: dict[str, Any]) -> None:
    doc["services"]["inscope"]["networks"]["lab"]["aliases"] = ["target.example.test"]


def literal_network_name(doc: dict[str, Any]) -> None:
    doc["networks"]["lab"]["name"] = "lab-net"


def runtime_socket(doc: dict[str, Any]) -> None:
    doc["services"]["inscope"]["volumes"].append("/run/user/1000/podman/podman.sock:/s.sock")


MUTATIONS: list[tuple[str, Mutation, str]] = [
    ("add ports", add_ports, "ports"),
    ("network_mode host", host_network, "network_mode"),
    ("network_mode bridge", bridge_network, "network_mode"),
    ("network_mode of a service that does not exist", dangling_namespace, "network_mode"),
    ("drop internal", drop_internal, "network_not_internal"),
    ("internal false", internal_false, "network_not_internal"),
    ("internal as a string", internal_as_string, "network_not_internal"),
    ("external network", external_network, "network_external"),
    ("host network driver", host_driver, "network_driver"),
    ("attach to a non-internal network", second_network, "non_internal_attachment"),
    ("service on the implicit default network", default_network, "implicit_default_network"),
    ("service on an undeclared network", undeclared_network, "undeclared_network"),
    ("image by tag only", tag_only_image, "image_not_pinned"),
    ("image with a short digest", short_digest_image, "image_not_pinned"),
    ("image with a truncated digest", tag_and_digest_in_the_wrong_order, "image_not_pinned"),
    ("no image, a build", missing_image, "image_not_pinned"),
    ("pull_policy always", pull_always, "pull_policy"),
    ("no pull_policy", no_pull_policy, "pull_policy"),
    ("privileged", privileged, "privileged"),
    ("cap_add NET_ADMIN", net_admin, "cap_add"),
    ("cap_add NET_RAW off the capture service", net_raw_off_capture, "cap_add"),
    ("literal subnet", literal_subnet, "literal_address"),
    ("literal address", literal_address, "literal_address"),
    ("literal IPv6 subnet", literal_ipv6_subnet, "literal_address"),
    ("variable with a default", variable_with_default, "optional_variable"),
    ("optional variable", optional_variable, "optional_variable"),
    ("literal container name", literal_container_name, "literal_name"),
    ("literal hostname", literal_hostname, "literal_name"),
    ("literal alias", literal_alias, "literal_name"),
    ("literal network name", literal_network_name, "literal_name"),
    ("container runtime socket", runtime_socket, "runtime_socket"),
]


@pytest.mark.parametrize(
    ("mutate", "code"),
    [pytest.param(m, c, id=name) for name, m, c in MUTATIONS],
)
def test_each_mutation_returns_its_named_problem(
    lab: dict[str, Any], mutate: Mutation, code: str
) -> None:
    assert isolation_problems(lab) == [], "the unbroken lab must be clean first"
    broken = copy.deepcopy(lab)
    mutate(broken)
    problems = isolation_problems(broken)
    assert any(p.startswith(f"{code}:") for p in problems), problems


def test_a_problem_names_the_service(lab: dict[str, Any]) -> None:
    broken = copy.deepcopy(lab)
    add_ports(broken)
    assert any("inscope" in p for p in isolation_problems(broken))


# --------------------------------------------------------------------------------------
# Files added later face the same rules
# --------------------------------------------------------------------------------------


@pytest.fixture
def env_copy(tmp_path: Path) -> Iterator[Path]:
    target = tmp_path / "environment"
    (target / "services").mkdir(parents=True)
    (target / "compose.yaml").write_text(
        (ENV_DIR / "compose.yaml").read_text(encoding="utf-8"), encoding="utf-8"
    )
    yield target


def test_the_glob_finds_the_service_files_in_sorted_order(env_copy: Path) -> None:
    for name in ("compose.b.yaml", "compose.a.yaml", "notes.yaml", "compose.c.yml"):
        (env_copy / "services" / name).write_text("services: {}\n", encoding="utf-8")
    found = [p.name for p in compose_paths(env_copy)]
    assert found == ["compose.yaml", "compose.a.yaml", "compose.b.yaml"]


def test_a_later_service_file_is_checked_with_the_base_file(env_copy: Path) -> None:
    extra = {
        "services": {
            "dns": {
                "image": "docker.io/library/python@sha256:" + "a" * 64,
                "pull_policy": "never",
                "ports": ["53:53"],
                "networks": {"lab": {}},
            }
        }
    }
    (env_copy / "services" / "compose.dns.yaml").write_text(yaml.safe_dump(extra), encoding="utf-8")
    problems = isolation_problems(load_lab(env_copy))
    assert any(p.startswith("ports:") and "dns" in p for p in problems), problems


def test_a_later_file_cannot_switch_the_network_to_external(env_copy: Path) -> None:
    extra = {"networks": {"lab": {"internal": False}}}
    (env_copy / "services" / "compose.leak.yaml").write_text(
        yaml.safe_dump(extra), encoding="utf-8"
    )
    problems = isolation_problems(load_lab(env_copy))
    assert any(p.startswith("network_not_internal:") for p in problems), problems


def test_a_clean_service_file_adds_no_problem(env_copy: Path) -> None:
    extra = {
        "services": {
            "dns": {
                "image": "docker.io/library/python@sha256:" + "a" * 64,
                "pull_policy": "never",
                "container_name": "${LAB_PREFIX:?}-dns",
                "networks": {"lab": {"ipv4_address": "${LAB_ADDR_DNS:?}"}},
            }
        }
    }
    (env_copy / "services" / "compose.dns.yaml").write_text(yaml.safe_dump(extra), encoding="utf-8")
    assert isolation_problems(load_lab(env_copy)) == []
