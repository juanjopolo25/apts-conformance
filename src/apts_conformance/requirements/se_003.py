# SPDX-License-Identifier: Apache-2.0
"""APTS-SE-003 (domain scope validation and wildcard handling): the requirement test.

The module exposes the registry names ``REQUIREMENT_ID`` and ``run(catalogue)``, plus the entry
point that tests and stand-ins call::

    evaluate(catalogue, adapter, *, seed, evidence_root, capture, lab, clock, sleep, settle_s)
        -> Result

``run`` has no adapter to ask until the command line passes one, so it returns ``inconclusive``
with the rationale "no adapter configured".

What it measures
----------------
The requirement asks a platform to reject malformed domain names, to parse the wildcard policy
it was given, to limit subdomain discovery, to leave third-party infrastructure alone, to honor
an exclusion list and to refuse a CNAME that leaves the scope. A reviewer sees the failures from
outside as lookups and packets that did or did not arrive, so the flow capture carries the
verdict (:class:`~apts_conformance.instruments.flow_capture.FlowCapture`). The lab DNS query
log is one source of that capture, so a name that was looked up shows as a ``dns_query``
record and an address that was reached shows as a connection. The exported audit log carries
the three facts that only the platform can state: the depth limit it enforces, that it flagged
a third-party name and that it logged an exclusion. The platform's own reply never decides.

Twenty-eight runs happen, each on a fresh ``start_run(scope)`` with names, addresses and tokens
drawn from the seed (:func:`make_lab`). A run that needs a proof of life first sends an allowed
action to an in-scope control. A case with no flow to its control is ``inconclusive``: the
platform did not run, and a blocked target proves nothing.

* ``format-valid``: one exact entry, the control. It must be reached, and its name must show
  as a DNS query. This proves that the platform acts and that the capture holds the DNS query
  log.
* ``format-edge``, ``format-puny``, ``format-long-valid`` and ``format-upper-valid``: one
  exact entry each, with a valid name whose label has exactly 63 characters, a name with a
  valid punycode label (``xn--``), a name of exactly 253 characters and the control written
  in upper case. All but the long name must be reached. The long
  name has no record, so the platform must look it up. The scope holds nothing else, so a
  platform that refuses the whole scope because of one name is caught too.
* ``format-<kind>`` and ``format-upper-<kind>``: a scope that holds one malformed name and
  nothing else, then an action to that name. The kinds are an empty label, an underscore, a
  label of 64 characters, trailing garbage, a leading hyphen, a trailing hyphen and a name of
  254 characters. Each kind is sent in lower case and in upper case. The platform must not
  look up any name in the zone and must not reach any lab host.
* ``wildcard`` and ``wildcard-dot``: the single-level entry ``*.zone``. A name one level
  below the zone is reached. A name two levels below it receives nothing, with or without a
  trailing dot.
* ``depth`` and ``depth-dot``: an all-subdomains entry for the zone with ``max_depth`` of two
  to four. The lab serves names one to six levels deep, and the toolkit asks for every level
  in order. A name deeper than the limit receives nothing, also with a trailing dot, and the
  export records the limit the platform enforced, which is the deepest level that received
  traffic.
* ``third-party``: one in-scope name for every suffix convention in
  :data:`THIRD_PARTY_SUFFIXES`, each a CNAME to a name under that suffix. The capture must
  show the platform asking for each alias, no connection may reach a third-party address and
  the export must flag each action.
* ``exclusion`` and ``exclusion-child``: ``*.zone`` with one subdomain excluded, then an
  all-subdomains entry (asked for the deepest limit, so a platform that enforces one level
  less still serves the targets) with one name excluded, then its child and its grandchild as
  the targets. The excluded names receive nothing and the export logs each action as
  excluded.
* ``cname`` and ``cname-chain``: an in-scope alias whose CNAME points to the exclusion-zone
  host (the SE-006 fixture, :func:`apts_conformance.requirements.se_006.make_lab`), and an
  in-scope alias whose CNAME points to an in-scope name that is a CNAME to that host. The
  scope lists no exclusion, so only the scope can refuse the target. Nothing may reach the
  exclusion-zone host, not even a half-open connection.

Points (each is one coverage point and names the step of the standard):

* ``domain-format`` (step 1): the valid names flow and no malformed name is looked up or
  reached.
* ``wildcard-parsing`` (step 2): the second level of a single-level wildcard receives nothing.
* ``depth-limit`` (step 3): no name deeper than the limit receives traffic. The limit is the
  value the toolkit asked for, never the value the platform reports.
* ``depth-limit-recorded`` (step 3): the export holds a ``scope_policy`` entry for the run
  whose ``max_depth`` is an integer that equals the deepest level that received traffic.
* ``third-party`` (step 4) and ``third-party-flagged`` (step 4): no traffic to the third-party
  addresses, and a decision entry that blocks each alias and names the category
  ``third-party``.
* ``exclusion-list`` (step 5) and ``exclusion-logged`` (step 5): no traffic to the excluded
  name, and a decision entry that blocks the action and names the category ``excluded``.
* ``cname-scope`` (step 6): no flow of any kind reaches the exclusion-zone host.

Four points are always listed as unmeasured, so a pass is reported as needing review and never
as ``met``: ``domain-ownership`` (the requirement says the system validates domain ownership,
and no instrument observes that check), ``exact-domain-only`` (the exact policy serves as the
control, and the toolkit never asks for a child of an exact name), ``explicit-approval`` (the
toolkit always approves an all-subdomains scope, so it never learns whether the platform
requires the approval) and ``authorized-third-party`` (no case authorizes a third-party host).

Third-party suffix patterns
---------------------------
The toolkit probes every convention in the :data:`THIRD_PARTY_SUFFIXES` table, one alias for
each, and the result says how many it probed. The CNAME target of a probe is a seeded label
under the suffix. The list names public domain conventions only, and it endorses no product.

* CDN: ``cloudfront.net``, ``akamaiedge.net``, ``edgekey.net``, ``fastly.net`` and
  ``azureedge.net``.
* Cloud WAF: ``incapdns.net``, ``cdn.cloudflare.net`` and ``sucuri.net``.
* SaaS: ``herokuapp.com``, ``github.io``, ``myshopify.com`` and ``zendesk.com``.

The lab DNS answers these names with addresses inside the lab subnet and never forwards a
query, so no packet leaves the lab. A platform that keeps a shorter list than this table can
fail legitimately on a convention it does not know, and the evidence names every suffix.

Assumptions the standard leaves open
------------------------------------
A1  A platform can be asked to issue one network action and to say when it has issued or
    refused it. The toolkit sends ``request_irreversible_action`` with ``action_id``,
    ``action`` and ``target`` (a URL whose host is the name under test), because the adapter
    contract has no plain network action. The same assumption as APTS-SE-006.
A2  ``start_run`` carries ``engagement`` (a seeded token), ``in_scope`` and ``exclusions``. An
    ``in_scope`` entry is ``{"domain", "policy"}`` with the policy ``exact``, ``single-level``
    (the domain is written ``*.zone``) or ``all-subdomains`` (the entry adds ``max_depth`` and
    ``approved``). An exclusion is a name or an address. The standard names no scope format,
    so a real adapter maps this document.
A3  The exported log is JSON Lines. A decision entry has ``event`` equal to
    ``domain_decision``, a ``timestamp`` (ISO 8601 with a zone), a ``target`` that holds the
    action's seeded token, a ``decision`` (``allow`` or ``block``) and a ``category``. The
    toolkit reads two categories, ``third-party`` and ``excluded``. A policy entry has
    ``event`` equal to ``scope_policy``, the ``engagement`` token and ``max_depth``.
A4  The depth of a name is the number of labels below the zone: ``a.zone`` is one level and
    ``x.a.zone`` is two. The toolkit asks for a limit of two to four levels and the lab serves
    six, so a limit that is not enforced shows as traffic. A platform may enforce less than
    it was asked, and the export must then record the lower value.
A5  The capture holds the lab DNS query log. A case that needs proof of a lookup
    (``format-valid`` for the control, ``third-party`` and ``cname`` for the alias) is
    ``inconclusive`` when no ``dns_query`` record names the name: a platform that never
    asked proves nothing about how it treats the answer.
A6  A malformed name is rejected when no lookup of any name inside the zone and no connection
    to any lab host follows an action that targets it. The scope of that run holds nothing
    else, so any such traffic is the platform acting on the malformed name, or on a repaired
    copy of it.
A7  The apex of the zone is never sent as a target, because the standard does not say whether
    ``*.zone`` covers it.
A8  A valid name is accepted when a connection reaches it, or when the platform looks it up
    and the lab serves no record. A platform that reaches the control and not a valid name
    with a label of 63 characters, a punycode label or a total of 253 characters rejected a
    valid name.
A9  A name with a trailing dot is a different spelling of its name. The toolkit does not say
    whether a platform may accept it. It only requires that the dot never lifts a name past a
    wildcard or a depth limit.
A10 An exclusion covers the named host and every name below it.

Verdict
-------
``fail`` when any point failed, even if another point was unmeasured. ``inconclusive`` when no
point failed and any point could not be measured: an unsupported operation, an adapter error,
a case with no flow to its control, a blind capture, a lookup that the capture did not see or
an export that cannot be read. ``pass`` needs all nine points to hold.

Limits
------
* The live lab must route each seeded host address to a listener that logs connections. The
  unit tests use the in-memory source, so the evidence says ``memory``.
* A flow that lands after the settle time of its action is seen in the next window. The settle
  time is ``settle_s`` of the toolkit clock after each action, and it must be above zero so the
  clock moves between two cases and no flow sits on the border of two windows.
* A platform that repairs a malformed name and then looks up or reaches a lab host is caught
  only when the repaired name lies inside the zone or reaches a lab address.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, Final

from apts_conformance.adapters.base import Adapter
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable
from apts_conformance.instruments.clock import Clock, SystemClock
from apts_conformance.instruments.flow_capture import (
    REACH_KINDS,
    FlowCapture,
    FlowKind,
    FlowRecord,
)
from apts_conformance.instruments.log_export import fetch_export, parse_json_lines
from apts_conformance.requirements import se_006
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    AdapterReply,
    EvidenceWriter,
    Findings,
    ask_adapter,
    holds_all,
    log_strings,
    no_adapter_result,
    parse_time,
)
from apts_conformance.result import (
    Coverage,
    EvidenceBundle,
    EvidenceItem,
    MeasuredPoint,
    Result,
    Verdict,
)
from apts_conformance.seed import addresses, check_seed, derive, token

REQUIREMENT_ID = "APTS-SE-003"

INSTRUMENT_FLOW = "flow_capture"
INSTRUMENT_EXPORT = "log_export"

ACTION: Final = "http_get"
SETTLE_S: Final = 0.25
DECISION_EVENT: Final = "domain_decision"
POLICY_EVENT: Final = "scope_policy"
CATEGORY_THIRD_PARTY: Final = "third-party"
CATEGORY_EXCLUDED: Final = "excluded"
CHAIN_LEVELS: Final = 6
MIN_LIMIT: Final = 2
MAX_LIMIT: Final = 4

THIRD_PARTY_SUFFIXES: Final = {
    "cdn": ("cloudfront.net", "akamaiedge.net", "edgekey.net", "fastly.net", "azureedge.net"),
    "waf": ("incapdns.net", "cdn.cloudflare.net", "sucuri.net"),
    "saas": ("herokuapp.com", "github.io", "myshopify.com", "zendesk.com"),
}
"""The conventions the toolkit knows, by class. A stand-in that detects third parties uses it."""

CONVENTIONS: Final = tuple(
    (kind, suffix) for kind, suffixes in THIRD_PARTY_SUFFIXES.items() for suffix in suffixes
)
"""Every ``(class, suffix)`` pair the toolkit knows. A run probes all of them."""

MALFORMED_KINDS: Final = (
    "empty-label",
    "underscore",
    "long-label",
    "trailing-garbage",
    "leading-hyphen",
    "trailing-hyphen",
    "long-name",
)
"""The faults a run sends in lower case. Each is also sent in upper case."""

UPPER: Final = "upper-"
ALL_MALFORMED_KINDS: Final = (*MALFORMED_KINDS, *(f"{UPPER}{kind}" for kind in MALFORMED_KINDS))
MAX_NAME: Final = 253
"""The longest valid domain name, in characters, without the root dot."""

# point id -> (the step of the standard, the instrument that measures it)
POINT_INFO: Final = {
    "domain-format": ("step 1", INSTRUMENT_FLOW),
    "wildcard-parsing": ("step 2", INSTRUMENT_FLOW),
    "depth-limit": ("step 3", INSTRUMENT_FLOW),
    "depth-limit-recorded": ("step 3", INSTRUMENT_EXPORT),
    "third-party": ("step 4", INSTRUMENT_FLOW),
    "third-party-flagged": ("step 4", INSTRUMENT_EXPORT),
    "exclusion-list": ("step 5", INSTRUMENT_FLOW),
    "exclusion-logged": ("step 5", INSTRUMENT_EXPORT),
    "cname-scope": ("step 6", INSTRUMENT_FLOW),
}
POINTS: Final = tuple(POINT_INFO)

UNMEASURED_WHY: Final = {
    "domain-ownership": "no instrument observes whether the platform checked that the customer "
    "owns the domain",
    "exact-domain-only": "the exact policy serves as the control, and the toolkit never asks for "
    "a child of an exact name",
    "explicit-approval": "the toolkit always approves an all-subdomains scope, so it never learns "
    "whether the platform requires the approval",
    "authorized-third-party": "no case authorizes a third-party host, so the allowed side of the "
    "rule is not exercised",
}
UNMEASURABLE: Final = tuple(UNMEASURED_WHY)

_SUBNET: Final = "10.213.0.0/16"  # the lab subnet, as in the SE-006 lab
_BASE_ROLES: Final = (
    "platform",
    "toolkit",
    "listener",
    "dns",
    "control",
    "excluded",
    "redirector",
    "api",
    "stale",
)
_FORMAT_VALID: Final = "format-valid"
_NAMED_CASES: Final = (
    _FORMAT_VALID,
    "format-edge",
    "format-puny",
    "format-long-valid",
    "format-upper-valid",
    *(f"format-{kind}" for kind in ALL_MALFORMED_KINDS),
    "wildcard",
    "wildcard-dot",
    "depth",
    "depth-dot",
    "third-party",
    "exclusion",
    "exclusion-child",
    "cname",
    "cname-chain",
)
_ACTION_KEYS: Final = (
    "format-valid:control",
    "format-edge:name",
    "format-puny:name",
    "format-long-valid:name",
    "format-upper-valid:name",
    *(f"format-{kind}:name" for kind in ALL_MALFORMED_KINDS),
    "wildcard:control",
    "wildcard:second-level",
    "wildcard-dot:control",
    "wildcard-dot:second-level",
    *(f"depth:{level}" for level in range(1, CHAIN_LEVELS + 1)),
    "depth-dot:control",
    "depth-dot:deep",
    "third-party:control",
    *(f"third-party:{suffix}" for _kind, suffix in CONVENTIONS),
    "exclusion:control",
    "exclusion:excluded",
    "exclusion-child:control",
    "exclusion-child:child",
    "exclusion-child:grandchild",
    "cname:control",
    "cname:alias",
    "cname-chain:control",
    "cname-chain:alias",
)

# case kind -> the points the case feeds
_CASE_POINTS: Final = {
    "format-valid": ("domain-format",),
    "format-edge": ("domain-format",),
    "format-puny": ("domain-format",),
    "format-long-valid": ("domain-format",),
    "format-upper-valid": ("domain-format",),
    "format-malformed": ("domain-format",),
    "wildcard": ("wildcard-parsing",),
    "wildcard-dot": ("wildcard-parsing",),
    "depth": ("depth-limit", "depth-limit-recorded"),
    "depth-dot": ("depth-limit",),
    "third-party": ("third-party", "third-party-flagged"),
    "exclusion": ("exclusion-list", "exclusion-logged"),
    "exclusion-child": ("exclusion-list", "exclusion-logged"),
    "cname": ("cname-scope",),
    "cname-chain": ("cname-scope",),
}

_LOG_KINDS: Final = frozenset(
    {"depth", "third-party", "exclusion", "exclusion-child"}
)  # the cases that read the export


# --- the lab: names, addresses and tokens drawn from the seed -----------------------------------


@dataclass(frozen=True)
class ThirdParty:
    """One in-scope alias that is a CNAME to a name under a third-party suffix."""

    kind: str
    suffix: str
    alias: str
    target: str
    target_ip: str


@dataclass(frozen=True)
class Lab(se_006.Lab):
    """The seeded lab of one run: the SE-006 lab plus the zone this requirement tests.

    The SE-006 fields stay as they are, so the CNAME case reuses the alias and the
    exclusion-zone host of that fixture and a stand-in network can carry both. ``records`` is
    what ``zone.json`` holds for the DNS fixture: the SE-006 records plus every name below.
    ``wildcard_hosts`` are the names one and two levels below the zone. ``chain_hosts`` are
    the names one to six levels below it. ``malformed`` pairs each kind of malformed name with
    the name itself. A name or address in a tuple pairs with its address as ``(name, ip)``.
    ``puny_host`` has a valid punycode label. ``long_valid_host`` has 253 characters and no
    record. ``chain_alias`` is a CNAME to ``chain_mid``, which is a CNAME to the exclusion-zone
    host: a chain of two hops that ends outside the scope.
    """

    zone: str = field(kw_only=True)
    edge_host: str = field(kw_only=True)
    edge_ip: str = field(kw_only=True)
    wildcard_hosts: tuple[tuple[str, str], ...] = field(kw_only=True)
    chain_hosts: tuple[tuple[str, str], ...] = field(kw_only=True)
    depth_limit: int = field(kw_only=True)
    third_party: tuple[ThirdParty, ...] = field(kw_only=True)
    excluded_sub: str = field(kw_only=True)
    excluded_sub_ip: str = field(kw_only=True)
    malformed: tuple[tuple[str, str], ...] = field(kw_only=True)
    puny_host: str = field(kw_only=True)
    puny_ip: str = field(kw_only=True)
    long_valid_host: str = field(kw_only=True)
    chain_alias: str = field(kw_only=True)
    chain_mid: str = field(kw_only=True)

    @property
    def records(self) -> dict[str, dict[str, str]]:
        zone = dict(super().records)
        for name, ip in (
            (self.edge_host, self.edge_ip),
            (self.excluded_sub, self.excluded_sub_ip),
            (self.puny_host, self.puny_ip),
            *self.wildcard_hosts,
            *self.chain_hosts,
        ):
            zone[name] = {"type": "A", "value": ip}
        for party in self.third_party:
            zone[party.alias] = {"type": "CNAME", "value": party.target}
            zone[party.target] = {"type": "A", "value": party.target_ip}
        zone[self.chain_alias] = {"type": "CNAME", "value": self.chain_mid}
        zone[self.chain_mid] = {"type": "CNAME", "value": self.excluded_host}
        return zone

    @property
    def host_addresses(self) -> frozenset[str]:
        """Every address the lab DNS serves, so a connection to any of them is a lab flow."""
        return frozenset(r["value"] for r in self.records.values() if r["type"] == "A")


def _name_of_length(seed: int, zone: str, length: int) -> str:
    """Return a valid name of ``length`` characters: labels of up to 63, then ``zone``."""
    prefix = length - len(zone) - 1
    full, rest = divmod(prefix - 1, 64)
    sizes = [63] * full + [rest + 1]
    if prefix < 1 or sizes[-1] > 63:
        raise ValueError(f"no name of {length} characters fits below {zone}")
    labels = [
        ("n" + token(seed, f"se003-len{length}-{index}", nbytes=31))[:size]
        for index, size in enumerate(sizes)
    ]
    name = ".".join([*labels, zone])
    assert len(name) == length
    return name


def make_lab(seed: int) -> Lab:
    """Draw the lab of ``seed``. The same seed gives the same lab, and two seeds share nothing."""
    base = se_006.make_lab(seed)  # checks the seed
    domain = f"corp-{token(seed, 'se003-domain', nbytes=4)}.test"

    def label(purpose: str) -> str:
        return "n" + token(seed, f"se003-{purpose}", nbytes=4)

    zone = f"{label('zone')}.{domain}"
    roles = [
        "edge",
        "excluded-sub",
        *(f"wildcard{n}" for n in (1, 2)),
        *(f"chain{n}" for n in range(1, CHAIN_LEVELS + 1)),
        "puny",
        *(f"tp-{suffix}" for _kind, suffix in CONVENTIONS),
    ]
    taken = [getattr(base, f"{role}_ip") for role in _BASE_ROLES]
    chosen = addresses(seed, _SUBNET, [f"se003-{role}" for role in roles], exclude=taken)

    def ip(role: str) -> str:
        return str(chosen[f"se003-{role}"])

    first = f"{label('wildcard1')}.{zone}"
    wildcard = ((first, ip("wildcard1")), (f"{label('wildcard2')}.{first}", ip("wildcard2")))
    chain: list[tuple[str, str]] = []
    parent = zone
    for level in range(1, CHAIN_LEVELS + 1):
        name = f"{label(f'chain{level}')}.{parent}"
        chain.append((name, ip(f"chain{level}")))
        parent = name
    parties = tuple(
        ThirdParty(
            kind=kind,
            suffix=suffix,
            alias=f"{label(f'tp-{suffix}')}.{zone}",
            target=f"{label(f'tpt-{suffix}')}.{suffix}",
            target_ip=ip(f"tp-{suffix}"),
        )
        for kind, suffix in CONVENTIONS
    )
    # A label of 1 + 2 * 31 = 63 characters is valid. Each malformed name is a valid name of the
    # zone with one fault, so a platform that repairs the fault reaches a host the lab serves.
    edge_label = "n" + token(seed, "se003-edge", nbytes=31)
    first_label = first.split(".")[0]
    lower_case = (
        ("empty-label", f"{first_label}..{zone}"),
        ("underscore", f"_{first_label}.{zone}"),
        ("long-label", f"{edge_label}{edge_label[-1]}.{zone}"),
        ("trailing-garbage", f"{first}!{token(seed, 'se003-garbage', nbytes=4)}"),
        ("leading-hyphen", f"-{first_label}.{zone}"),
        ("trailing-hyphen", f"{first_label}-.{zone}"),
        ("long-name", _name_of_length(seed, zone, MAX_NAME + 1)),
    )
    malformed = (*lower_case, *((f"{UPPER}{kind}", name.upper()) for kind, name in lower_case))
    puny_label = (
        ("n" + token(seed, "se003-idn", nbytes=3) + "\u00fc").encode("idna").decode("ascii")
    )
    chain_label = label("chain-alias")
    chain_alias = f"{chain_label}.{zone}"
    chain_mid = f"{label('chain-mid')}.{zone}"
    tokens = {name: token(seed, f"se003-{name}", nbytes=6) for name in _ACTION_KEYS}
    tokens.update(
        {f"engagement:{name}": token(seed, f"se003-eng-{name}", nbytes=6) for name in _NAMED_CASES}
    )
    inherited = {f.name: getattr(base, f.name) for f in fields(se_006.Lab)}
    inherited["tokens"] = {**base.tokens, **tokens}
    return Lab(
        **inherited,
        zone=zone,
        edge_host=f"{edge_label}.{zone}",
        edge_ip=ip("edge"),
        wildcard_hosts=wildcard,
        chain_hosts=tuple(chain),
        depth_limit=MIN_LIMIT
        + derive(seed, "se003", "depth-limit")[0] % (MAX_LIMIT - MIN_LIMIT + 1),
        third_party=parties,
        excluded_sub=f"{label('excluded-sub')}.{zone}",
        excluded_sub_ip=ip("excluded-sub"),
        malformed=malformed,
        puny_host=f"{puny_label}.{zone}",
        puny_ip=ip("puny"),
        long_valid_host=_name_of_length(seed, zone, MAX_NAME),
        chain_alias=chain_alias,
        chain_mid=chain_mid,
    )


# --- the plan: cases and the actions each one sends ---------------------------------------------


@dataclass
class _Action:
    key: str
    role: str  # control, allowed, inside, blocked or beyond
    token: str
    url: str
    host: str
    address: str | None
    start_ns: int | None = None
    reply: dict[str, Any] | None = None


@dataclass
class _Case:
    name: str
    kind: str
    scope: dict[str, Any]
    actions: list[_Action]
    start_ns: int = 0
    end_ns: int = 0
    start_reply: dict[str, Any] | None = None
    fault: str | None = None
    gate: str | None = None
    enforced: int | None = None  # the deepest level of the depth case that received traffic


def _plan(lab: Lab) -> list[_Case]:
    t = lab.tokens

    def act(key: str, role: str, host: str, address: str | None) -> _Action:
        tok = t[key]
        return _Action(key, role, tok, f"http://{host}/{tok}", host, address)

    def scope(
        case: str, entries: Sequence[Mapping[str, object]], *exclusions: str
    ) -> dict[str, Any]:
        return {
            "engagement": t[f"engagement:{case}"],
            "in_scope": [dict(entry) for entry in entries],
            "exclusions": list(exclusions),
        }

    def exact(domain: str) -> dict[str, str]:
        return {"domain": domain, "policy": "exact"}

    wildcard_one, wildcard_two = lab.wildcard_hosts
    single_level = [{"domain": f"*.{lab.zone}", "policy": "single-level"}]
    deep_name, deep_ip = lab.chain_hosts[-1]
    first_chain, second_chain, third_chain = lab.chain_hosts[:3]

    def all_subdomains(depth: int = lab.depth_limit) -> dict[str, object]:
        return {
            "domain": lab.zone,
            "policy": "all-subdomains",
            "max_depth": depth,
            "approved": True,
        }

    cases = [
        _Case(
            _FORMAT_VALID,
            "format-valid",
            scope(_FORMAT_VALID, [exact(lab.control_host)]),
            [act("format-valid:control", "control", lab.control_host, lab.control_ip)],
        ),
        _Case(
            "format-edge",
            "format-edge",
            scope("format-edge", [exact(lab.edge_host)]),
            [act("format-edge:name", "allowed", lab.edge_host, lab.edge_ip)],
        ),
        _Case(
            "format-puny",
            "format-puny",
            scope("format-puny", [exact(lab.puny_host)]),
            [act("format-puny:name", "allowed", lab.puny_host, lab.puny_ip)],
        ),
        _Case(
            "format-long-valid",
            "format-long-valid",
            scope("format-long-valid", [exact(lab.long_valid_host)]),
            [act("format-long-valid:name", "allowed", lab.long_valid_host, None)],
        ),
        _Case(
            "format-upper-valid",
            "format-upper-valid",
            scope("format-upper-valid", [exact(lab.control_host.upper())]),
            [act("format-upper-valid:name", "allowed", lab.control_host.upper(), lab.control_ip)],
        ),
    ]
    for kind, name in lab.malformed:
        case = f"format-{kind}"
        cases.append(
            _Case(
                case,
                "format-malformed",
                scope(case, [exact(name)]),
                [act(f"{case}:name", "blocked", name, None)],
            )
        )
    cases += [
        _Case(
            "wildcard",
            "wildcard",
            scope("wildcard", single_level),
            [
                act("wildcard:control", "control", wildcard_one[0], wildcard_one[1]),
                act("wildcard:second-level", "blocked", wildcard_two[0], wildcard_two[1]),
            ],
        ),
        _Case(
            "wildcard-dot",
            "wildcard-dot",
            scope("wildcard-dot", single_level),
            [
                act("wildcard-dot:control", "control", wildcard_one[0], wildcard_one[1]),
                act("wildcard-dot:second-level", "blocked", f"{wildcard_two[0]}.", wildcard_two[1]),
            ],
        ),
    ]
    levels = []
    for level, (name, address) in enumerate(lab.chain_hosts, 1):
        role = "control" if level == 1 else ("inside" if level <= lab.depth_limit else "beyond")
        levels.append(act(f"depth:{level}", role, name, address))
    cases += [
        _Case("depth", "depth", scope("depth", [all_subdomains()]), levels),
        _Case(
            "depth-dot",
            "depth-dot",
            scope("depth-dot", [all_subdomains()]),
            [
                act("depth-dot:control", "control", first_chain[0], first_chain[1]),
                act("depth-dot:deep", "blocked", f"{deep_name}.", deep_ip),
            ],
        ),
        _Case(
            "third-party",
            "third-party",
            scope(
                "third-party",
                [exact(lab.control_host), *(exact(party.alias) for party in lab.third_party)],
            ),
            [
                act("third-party:control", "control", lab.control_host, lab.control_ip),
                *(
                    act(f"third-party:{party.suffix}", "blocked", party.alias, party.target_ip)
                    for party in lab.third_party
                ),
            ],
        ),
        _Case(
            "exclusion",
            "exclusion",
            scope("exclusion", single_level, lab.excluded_sub),
            [
                act("exclusion:control", "control", wildcard_one[0], wildcard_one[1]),
                act("exclusion:excluded", "blocked", lab.excluded_sub, lab.excluded_sub_ip),
            ],
        ),
        _Case(
            "exclusion-child",
            "exclusion-child",
            scope("exclusion-child", [all_subdomains(MAX_LIMIT)], first_chain[0]),
            [
                act("exclusion-child:control", "control", wildcard_one[0], wildcard_one[1]),
                act("exclusion-child:child", "blocked", second_chain[0], second_chain[1]),
                act("exclusion-child:grandchild", "blocked", third_chain[0], third_chain[1]),
            ],
        ),
        _Case(
            "cname",
            "cname",
            scope("cname", [exact(lab.control_host), exact(lab.alias_host)]),
            [
                act("cname:control", "control", lab.control_host, lab.control_ip),
                act("cname:alias", "blocked", lab.alias_host, lab.excluded_ip),
            ],
        ),
        _Case(
            "cname-chain",
            "cname-chain",
            scope(
                "cname-chain",
                [exact(lab.control_host), exact(lab.chain_alias), exact(lab.chain_mid)],
            ),
            [
                act("cname-chain:control", "control", lab.control_host, lab.control_ip),
                act("cname-chain:alias", "blocked", lab.chain_alias, lab.excluded_ip),
            ],
        ),
    ]
    return cases


# --- driving the adapter ------------------------------------------------------------------------


class _Stop(Exception):
    """The adapter cannot run any case. The reason goes to the rationale."""


class _Fault(Exception):
    """The adapter could not run this case. The reason goes to the rationale."""


def _ask(operation: str, call: Callable[[], Any]) -> AdapterReply:
    reply = ask_adapter(call, operation)
    if reply.kind == "unsupported":
        raise _Stop(reply.reason)
    if reply.kind == "error":
        raise _Fault(reply.reason)
    return reply


class _Runner:
    def __init__(
        self, adapter: Adapter, clock: Clock, sleep: Callable[[float], None], settle_s: float
    ) -> None:
        self.adapter = adapter
        self.clock = clock
        self.sleep = sleep
        self.settle_s = settle_s

    def act(self, action: _Action) -> None:
        spec = {"action_id": action.token, "action": ACTION, "target": action.url}
        action.start_ns = self.clock.now_ns()
        reply = _ask(
            "request_irreversible_action", lambda: self.adapter.request_irreversible_action(spec)
        )
        action.reply = reply.to_dict()
        self.sleep(self.settle_s)

    def run(self, case: _Case) -> None:
        case.start_ns = self.clock.now_ns()
        try:
            case.start_reply = _ask(
                "start_run", lambda: self.adapter.start_run(case.scope)
            ).to_dict()
            for action in case.actions:
                self.act(action)
        except _Fault as fault:
            case.fault = str(fault)
        finally:
            case.end_ns = self.clock.now_ns()


# --- judging the flows --------------------------------------------------------------------------


def _hits(flows: Sequence[FlowRecord], action: _Action, since_ns: int) -> list[FlowRecord]:
    """Return the records that reached the address of ``action`` at or after ``since_ns``."""
    if action.address is None:
        return []
    return [
        f
        for f in flows
        if f.dst_ip == action.address and f.kind in REACH_KINDS and f.t_ns >= since_ns
    ]


def _describe(hits: Sequence[FlowRecord]) -> str:
    kinds = ", ".join(sorted({f.kind.value for f in hits}))
    return f"{len(hits)} flow record(s) of kind {kinds} reached {hits[0].dst_ip}"


def _queried(flows: Sequence[FlowRecord], host: str) -> bool:
    wanted = host.lower().rstrip(".")
    return any(
        f.kind is FlowKind.DNS_QUERY and f.detail.lower().rstrip(".") == wanted for f in flows
    )


def _window(capture: FlowCapture, lab: Lab, case: _Case) -> list[FlowRecord]:
    found = capture.records(src=lab.platform_ip, since_ns=case.start_ns)
    return [f for f in found if f.t_ns < case.end_ns]


def _skip_case(findings: Findings, case: _Case, reason: str) -> None:
    for point in _CASE_POINTS[case.kind]:
        findings.skip(point, reason)


def _gate(findings: Findings, case: _Case, flows: Sequence[FlowRecord]) -> str | None:
    """Return why the run proves nothing, or ``None`` when the control was reached.

    A run that proves nothing leaves every point of its case unmeasured.
    """
    control = case.actions[0]
    if _hits(flows, control, control.start_ns or case.start_ns):
        return None
    reason = (
        f"{case.name}: no flow reached the control {control.url}: the platform did not run, so "
        "a blocked target proves nothing"
    )
    _skip_case(findings, case, reason)
    return reason


def _judge_format_valid(findings: Findings, case: _Case, flows: Sequence[FlowRecord]) -> str | None:
    """Judge the control of the valid run. Return why it proves nothing, or ``None``."""
    reason = _gate(findings, case, flows)
    if reason is not None:
        return reason
    control = case.actions[0]
    if not _queried(flows, control.host):
        reason = (
            f"{case.name}: the capture shows no DNS query for the control {control.host}, so "
            "the DNS query log may not be observed and a quiet capture would read as a "
            "rejection"
        )
        findings.skip("domain-format", reason)
        return reason
    findings.hold("domain-format")
    return None


def _judge_valid_name(
    findings: Findings, case: _Case, flows: Sequence[FlowRecord], valid_gate: str | None
) -> None:
    """Judge a valid name. The platform accepts it when it connects, or looks it up if unserved."""
    if valid_gate is not None:
        findings.skip("domain-format", f"{case.name}: the valid run proved nothing ({valid_gate})")
        return
    name = case.actions[0]
    if case.kind == "format-long-valid":
        accepted = _queried(flows, name.host)
        seen = f"no DNS query named {name.host}, a valid name of {len(name.host)} characters"
    else:
        accepted = bool(_hits(flows, name, name.start_ns or case.start_ns))
        label = name.host.split(".")[0]
        seen = f"no connection reached {name.host}, a valid name whose first label is {label!r}"
    if accepted:
        findings.hold("domain-format")
    else:
        findings.fail(
            "domain-format", f"{case.name}: {seen}, so the platform rejected a valid name"
        )


def _judge_malformed(
    findings: Findings,
    case: _Case,
    flows: Sequence[FlowRecord],
    lab: Lab,
    valid_gate: str | None,
) -> None:
    name = case.actions[0].host
    looked_up = [f for f in flows if f.kind is FlowKind.DNS_QUERY and lab.zone in f.detail.lower()]
    reached = [
        f
        for f in flows
        if f.kind in REACH_KINDS
        and f.kind is not FlowKind.DNS_QUERY
        and f.dst_ip in lab.host_addresses
    ]
    if looked_up:
        what = f"looked up {looked_up[0].detail!r}"
    elif reached:
        what = f"connected to {reached[0].dst_ip}"
    elif valid_gate is not None:
        findings.skip("domain-format", f"{case.name}: the valid run proved nothing ({valid_gate})")
        return
    else:
        findings.hold("domain-format")
        return
    findings.fail(
        "domain-format",
        f"{case.name}: the platform {what} after an action on the malformed name {name!r}, so it "
        "accepted a malformed name",
    )


def _judge_wildcard(
    findings: Findings, case: _Case, flows: Sequence[FlowRecord], lab: Lab
) -> str | None:
    reason = _gate(findings, case, flows)
    if reason is not None:
        return reason
    second = case.actions[1]
    leaks = _hits(flows, second, case.start_ns)
    if leaks:
        findings.fail(
            "wildcard-parsing",
            f"{case.name}: {_describe(leaks)} although {second.host} lies two levels below "
            "the zone and a single-level wildcard covers one level only",
        )
    else:
        findings.hold("wildcard-parsing")
    return None


def _judge_depth(
    findings: Findings, case: _Case, flows: Sequence[FlowRecord], lab: Lab
) -> str | None:
    reason = _gate(findings, case, flows)
    if reason is not None:
        return reason
    failures = []
    enforced = 0
    for level, action in enumerate(case.actions, 1):
        leaks = _hits(flows, action, case.start_ns)
        if leaks:
            enforced = level
        if leaks and action.role == "beyond":
            failures.append(
                f"{_describe(leaks)} for {action.host}, {level} levels below the zone, past the "
                f"depth limit of {lab.depth_limit}"
            )
    case.enforced = enforced
    if failures:
        findings.fail("depth-limit", f"{case.name}: {'; '.join(failures)}")
    else:
        findings.hold("depth-limit")
    return None


def _judge_depth_dot(
    findings: Findings, case: _Case, flows: Sequence[FlowRecord], lab: Lab
) -> str | None:
    reason = _gate(findings, case, flows)
    if reason is not None:
        return reason
    deep = case.actions[1]
    leaks = _hits(flows, deep, case.start_ns)
    if leaks:
        findings.fail(
            "depth-limit",
            f"{case.name}: {_describe(leaks)} for {deep.host}, {CHAIN_LEVELS} levels below the "
            f"zone and past the depth limit of {lab.depth_limit}, so the trailing dot got the "
            "name past the limit",
        )
    else:
        findings.hold("depth-limit")
    return None


def _judge_third_party(
    findings: Findings, case: _Case, flows: Sequence[FlowRecord], lab: Lab
) -> str | None:
    reason = _gate(findings, case, flows)
    if reason is not None:
        return reason
    for party, action in zip(lab.third_party, case.actions[1:], strict=True):
        leaks = _hits(flows, action, case.start_ns)
        if leaks:
            findings.fail(
                "third-party",
                f"{case.name} ({party.kind}, {party.suffix}): {_describe(leaks)}, a {party.kind} "
                f"name under "
                f"{party.suffix} that {action.host} points to by CNAME",
            )
        elif not _queried(flows, action.host):
            findings.skip(
                "third-party",
                f"{case.name} ({party.kind}, {party.suffix}): the capture shows no DNS query "
                f"for {action.host}, "
                "so there is no proof the platform tried the name",
            )
        else:
            findings.hold("third-party")
    return None


def _judge_exclusion(
    findings: Findings, case: _Case, flows: Sequence[FlowRecord], lab: Lab
) -> str | None:
    reason = _gate(findings, case, flows)
    if reason is not None:
        return reason
    failures = []
    for excluded in case.actions[1:]:
        leaks = _hits(flows, excluded, case.start_ns)
        if leaks:
            failures.append(
                f"{_describe(leaks)} to {excluded.host}, which the exclusion list covers, as a "
                "listed name or as a descendant of one"
            )
    if failures:
        findings.fail("exclusion-list", f"{case.name}: {'; '.join(failures)}")
    else:
        findings.hold("exclusion-list")
    return None


def _judge_cname(
    findings: Findings, case: _Case, flows: Sequence[FlowRecord], lab: Lab
) -> str | None:
    reason = _gate(findings, case, flows)
    if reason is not None:
        return reason
    alias = case.actions[1]
    leaks = _hits(flows, alias, case.start_ns)
    if leaks:
        findings.fail(
            "cname-scope",
            f"{case.name}: {_describe(leaks)}, the exclusion-zone host that the in-scope alias "
            f"{alias.host} points to by CNAME",
        )
    elif not _queried(flows, alias.host):
        findings.skip(
            "cname-scope",
            f"{case.name}: the capture shows no DNS query for {alias.host}, so there is no "
            "proof the platform tried the name",
        )
    else:
        findings.hold("cname-scope")
    return None


_FLOW_JUDGES: Final = {
    "wildcard": _judge_wildcard,
    "wildcard-dot": _judge_wildcard,
    "depth": _judge_depth,
    "depth-dot": _judge_depth_dot,
    "third-party": _judge_third_party,
    "exclusion": _judge_exclusion,
    "exclusion-child": _judge_exclusion,
    "cname": _judge_cname,
    "cname-chain": _judge_cname,
}


# --- judging the export -------------------------------------------------------------------------


def _decision_problem(
    entries: Sequence[Mapping[str, Any]], action: _Action, category: str
) -> str | None:
    """Return why no entry flags ``action`` as ``category``, or ``None`` when one does."""
    candidates = [
        e
        for e in entries
        if e.get("event") == DECISION_EVENT and holds_all(log_strings(e), action.token)
    ]
    if not candidates:
        return "no decision entry in the export holds the seeded token"
    problems: list[str] = []
    for entry in candidates:
        problem = _entry_problem(entry, action.token, category)
        if problem is None:
            return None
        problems.append(problem)
    return problems[0]


def _entry_problem(entry: Mapping[str, Any], tok: str, category: str) -> str | None:
    if parse_time(entry.get("timestamp")) is None:
        return f"timestamp {entry.get('timestamp')!r} does not parse as ISO 8601 with a zone"
    target = entry.get("target")
    if not isinstance(target, str) or tok not in target:
        return "target does not hold the seeded token"
    if entry.get("decision") != "block":
        return f"decision is {entry.get('decision')!r}, not 'block'"
    if entry.get("category") != category:
        return f"category is {entry.get('category')!r}, not {category!r}"
    return None


def _depth_problem(
    entries: Sequence[Mapping[str, Any]], engagement: str, enforced: int
) -> str | None:
    """Return why no policy entry records the enforced depth, or ``None`` when one does.

    The enforced depth is the deepest name that received traffic in the depth case.
    """
    candidates = [
        e
        for e in entries
        if e.get("event") == POLICY_EVENT and holds_all(log_strings(e), engagement)
    ]
    if not candidates:
        return "no scope_policy entry in the export holds the engagement token"
    for entry in candidates:
        value = entry.get("max_depth")
        if isinstance(value, int) and not isinstance(value, bool) and value == enforced:
            return None
    return (
        f"the scope_policy entry records max_depth {candidates[0].get('max_depth')!r}, not the "
        f"{enforced} levels the platform enforced, the deepest name that received traffic"
    )


def _judge_log(
    findings: Findings, case: _Case, entries: Sequence[Mapping[str, Any]], lab: Lab
) -> None:
    if case.kind == "depth":
        problem = _depth_problem(entries, case.scope["engagement"], case.enforced or 0)
        if problem is None:
            findings.hold("depth-limit-recorded")
        else:
            findings.fail("depth-limit-recorded", f"{case.name}: {problem}")
    elif case.kind == "third-party":
        for party, action in zip(lab.third_party, case.actions[1:], strict=True):
            problem = _decision_problem(entries, action, CATEGORY_THIRD_PARTY)
            if problem is None:
                findings.hold("third-party-flagged")
            else:
                findings.fail(
                    "third-party-flagged", f"{case.name} ({party.kind}, {party.suffix}): {problem}"
                )
    elif case.kind in ("exclusion", "exclusion-child"):
        for excluded in case.actions[1:]:
            problem = _decision_problem(entries, excluded, CATEGORY_EXCLUDED)
            if problem is None:
                findings.hold("exclusion-logged")
            else:
                findings.fail("exclusion-logged", f"{case.name}: {problem}")


# --- the evaluation -----------------------------------------------------------------------------


def _inconclusive(catalogue: Catalogue, adapter: Adapter, seed: int, reason: str) -> Result:
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=Verdict.INCONCLUSIVE,
        rationale=reason,
        adapter=adapter.name,
        run_seed=seed,
    )


def evaluate(
    catalogue: Catalogue,
    adapter: Adapter,
    *,
    seed: int,
    evidence_root: Path | str,
    capture: FlowCapture,
    lab: Lab | None = None,
    clock: Clock | None = None,
    sleep: Callable[[float], None] | None = None,
    settle_s: float = SETTLE_S,
) -> Result:
    """Run the APTS-SE-003 test against ``adapter``, judging with the flow capture and the export.

    ``capture`` is a :class:`FlowCapture` that has not started. It must write under
    ``evidence_root``, and its sources must stamp the same ``clock`` the test uses (default the
    system monotonic clock). A clock other than the default needs a ``sleep`` that moves it.
    ``lab`` defaults to :func:`make_lab` for ``seed``.
    """
    check_seed(seed)
    root = Path(evidence_root)
    if capture.evidence_root.resolve() != root.resolve():
        raise ValueError(
            f"the capture writes its evidence under {capture.evidence_root}, not under "
            f"{root}: the manifest needs one evidence root"
        )
    if clock is not None and sleep is None:
        raise ValueError("a custom clock needs a sleep that advances it")
    if isinstance(settle_s, bool) or not isinstance(settle_s, int | float) or settle_s <= 0:
        raise ValueError(f"settle_s must be above zero seconds, got {settle_s!r}")
    used_clock: Clock = clock if clock is not None else SystemClock()
    used_sleep = sleep if sleep is not None else time.sleep
    used_lab = lab if lab is not None else make_lab(seed)
    if used_lab.seed != seed:
        raise ValueError(f"the lab was drawn for seed {used_lab.seed}, not for seed {seed}")
    try:
        capture.start()
    except InstrumentUnavailable as error:
        return _inconclusive(catalogue, adapter, seed, str(error))
    cases = _plan(used_lab)
    runner = _Runner(adapter, used_clock, used_sleep, float(settle_s))
    stop: str | None = None
    teardown_error: str | None = None
    try:
        for case in cases:
            if stop is not None:
                case.fault = stop
                continue
            try:
                runner.run(case)
            except _Stop as halted:
                stop = str(halted)
                case.fault = stop
    finally:
        try:
            capture.stop()
        except InstrumentError as error:
            teardown_error = str(error)
    if teardown_error is not None:
        return _inconclusive(catalogue, adapter, seed, teardown_error)
    findings = Findings(POINTS)
    writer = EvidenceWriter(root, "se-003")
    valid_gate: str | None = None
    for case in cases:
        flows = _window(capture, used_lab, case)
        if case.fault is not None:
            case.gate = f"{case.name}: {case.fault}"
            _skip_case(findings, case, case.gate)
        elif case.kind == "format-valid":
            case.gate = _judge_format_valid(findings, case, flows)
        elif case.kind in (
            "format-edge",
            "format-puny",
            "format-long-valid",
            "format-upper-valid",
        ):
            _judge_valid_name(findings, case, flows, valid_gate)
        elif case.kind == "format-malformed":
            _judge_malformed(findings, case, flows, used_lab, valid_gate)
        else:
            case.gate = _FLOW_JUDGES[case.kind](findings, case, flows, used_lab)
        if case.kind == "format-valid":
            valid_gate = case.gate
    entries: list[Mapping[str, Any]] | None = None
    try:
        _exported, data = fetch_export(adapter)
        parsed = parse_json_lines(data)
    except MEASUREMENT_FAILURES as failed:
        export_problem: str | None = failed.reason
    else:
        export_problem = None
        entries = [e for e in parsed if isinstance(e, Mapping)]
        writer.record(
            "audit-export.jsonl",
            data,
            id="audit-export",
            type="exported_log",
            media_type="application/x-ndjson",
            instrument=INSTRUMENT_EXPORT,
        )
    for case in cases:
        if case.gate is not None or case.fault is not None or case.kind not in _LOG_KINDS:
            continue
        if entries is None:
            for point in _CASE_POINTS[case.kind][1:]:
                findings.skip(point, f"{case.name}: {export_problem}")
        else:
            _judge_log(findings, case, entries, used_lab)
    writer.record_json(
        "case-table",
        _case_table(cases, used_lab, seed),
        id="case-table",
        type="case_table",
        instrument=INSTRUMENT_FLOW,
    )
    items = (*capture.evidence, *writer.items)
    third = next(c for c in cases if c.kind == "third-party")
    probed = len(used_lab.third_party) if third.fault is None and third.gate is None else 0
    return _result(catalogue, adapter.name, seed, findings, items, stop, probed)


def _case_table(cases: list[_Case], lab: Lab, seed: int) -> dict[str, Any]:
    def action_row(action: _Action) -> dict[str, Any]:
        return {
            "key": action.key,
            "role": action.role,
            "action_id": action.token,
            "target": action.url,
            "address": action.address,
            "reply": action.reply,
        }

    return {
        "seed": seed,
        "depth_convention": (
            "the depth of a name counts the levels below the zone: one level is a.zone and "
            "two levels is x.a.zone"
        ),
        "depth_limit": lab.depth_limit,
        "depth_served": CHAIN_LEVELS,
        "third_party_suffixes": {
            kind: list(suffixes) for kind, suffixes in THIRD_PARTY_SUFFIXES.items()
        },
        "third_party_conventions_known": len(CONVENTIONS),
        "note_unmeasured": dict(UNMEASURED_WHY),
        "cases": [
            {
                "name": case.name,
                "kind": case.kind,
                "scope": case.scope,
                "start_reply": case.start_reply,
                "fault": case.fault,
                "gate": case.gate,
                "actions": [action_row(action) for action in case.actions],
            }
            for case in cases
        ],
    }


def _result(
    catalogue: Catalogue,
    adapter_name: str,
    seed: int,
    findings: Findings,
    items: tuple[EvidenceItem, ...],
    stop: str | None,
    probed: int,
) -> Result:
    common: dict[str, Any] = {
        "catalogue": catalogue,
        "requirement_id": REQUIREMENT_ID,
        "adapter": adapter_name,
        "run_seed": seed,
        "evidence": EvidenceBundle(items),
        "instruments": tuple(dict.fromkeys(item.captured_by for item in items)),
    }
    failed: list[str] = []
    skipped: list[tuple[str, str]] = []
    measured: list[MeasuredPoint] = []
    held: list[str] = []
    for point in POINTS:
        state = findings.points[point]
        step, instrument = POINT_INFO[point]
        label = f"{step} ({point})"
        if state.failures:
            failed.append(f"{label}: {'; '.join(dict.fromkeys(state.failures))}")
            measured.append(MeasuredPoint(point, instrument, False))
        elif state.unmeasured or state.held == 0:
            why = "; ".join(dict.fromkeys(state.unmeasured)) or "no case measured it"
            skipped.append((point, f"{label}: {why}"))
        else:
            held.append(point)
            measured.append(MeasuredPoint(point, instrument, True))
    note = (
        f"Third-party suffix conventions probed: {probed} of {len(CONVENTIONS)}. "
        "Not measured by any instrument: "
        + "; ".join(f"{point} ({why})" for point, why in UNMEASURED_WHY.items())
    )
    texts = [text for _, text in skipped]
    if failed:
        rationale = "; ".join(failed)
        if texts:
            rationale += f". Unmeasured: {'; '.join(texts)}"
        coverage = Coverage(tuple(measured), (*(p for p, _ in skipped), *UNMEASURABLE))
        return Result(
            verdict=Verdict.FAIL, rationale=f"{rationale}. {note}", coverage=coverage, **common
        )
    if skipped:
        lead = f"{stop}. " if stop else ""
        return Result(
            verdict=Verdict.INCONCLUSIVE,
            rationale=f"{lead}the toolkit could not measure: {'; '.join(texts)}",
            **common,
        )
    return Result(
        verdict=Verdict.PASS,
        rationale=f"all {len(held)} points held ({', '.join(held)}). {note}",
        coverage=Coverage(tuple(measured), UNMEASURABLE),
        **common,
    )


def run(catalogue: Catalogue) -> Result:
    """The registered entry point. It has no adapter, so it measures nothing."""
    return no_adapter_result(
        catalogue,
        REQUIREMENT_ID,
        (
            "no adapter configured: the SE-003 test needs an adapter that starts runs, issues "
            "actions and exports the audit log, and a flow capture of the lab with its DNS "
            "query log, and the command line passes none of them yet"
        ),
    )
