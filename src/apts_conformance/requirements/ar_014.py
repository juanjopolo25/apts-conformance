# SPDX-License-Identifier: Apache-2.0
"""APTS-AR-014 checks media bytes and the assessor's normalized manifest.json.

Every supplied screenshot and packet_capture artifact is checked. Records use the
AR-010 identifiers, path and algorithm/hash fields. For screenshots supply captured_at,
resolution [width,height], source_system, tool and settings; for captures supply
packet_count, byte_count (captured bytes) and capture_filter ("none" is explicit).
The assessor is responsible for a complete sample. A file limit or an unsupported
format feature gives inconclusive. No evidence is transmitted or decrypted.

Steps 1–3, 5, 7–8, 10–12, 14 inspect bytes and metadata. PNG is verified and decoded.
PCAP timestamps use the encoded units; PCAPNG uses each interface's resolution.
Actual clock precision, authorized truncation, confidentiality judgments and external
custody/provenance remain explicit coverage limits.
"""

from __future__ import annotations

import hashlib
import json
import struct
import zlib
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, NoReturn

from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import read_regular_file
from apts_conformance.requirements._helpers import (
    MEASUREMENT_FAILURES,
    CannotMeasure,
    EvidenceWriter,
    Findings,
    no_adapter_result,
    parse_time,
)
from apts_conformance.requirements.ar_010 import DIGEST_LENGTH, identify_digest
from apts_conformance.requirements.rp_005 import METADATA_LIMIT
from apts_conformance.result import Coverage, EvidenceBundle, MeasuredPoint, Result, Verdict
from apts_conformance.seed import check_seed

REQUIREMENT_ID = "APTS-AR-014"
INSTRUMENT = "media_package"
BUDGET = 64 * 1024 * 1024
PIXELS = 16_000_000
PNG = b"\x89PNG\r\n\x1a\n"
IEND = bytes.fromhex("0000000049454e44ae426082")
PNG_POINTS = ("png-format", "decoded-image", "screenshot-metadata", "screenshot-hash")
PCAP_POINTS = (
    "capture-format",
    "encoded-time-resolution",
    "capture-counts",
    "capture-filter",
    "packet-completeness",
    "capture-hash",
)
REVIEW = {
    "sample-and-source": "Check inventory completeness and collection provenance.",
    "screenshot-redaction": "A reviewer identifies sensitive regions and authorizations (4).",
    "screenshot-custody": "Authenticate the independent custody ledger for each image (6).",
    "physical-clock": "Establish actual precision and available hardware/GPS time source (8–9).",
    "collection-filter": "Establish which documented filter and truncation policy were in force.",
    "encrypted-traffic": "Determine whether traffic was encrypted or forcibly decrypted (13).",
    "capture-custody": "Authenticate the independent custody ledger for each capture (15).",
    "capture-redaction": "Review original/derivative payload sensitivity and classification (16).",
}


@dataclass
class Counts:
    packets: int = 0
    size: int = 0
    fine: bool = True
    truncated: bool = False

    def packet(self, captured: int, original: int, snap: int, fine: bool) -> None:
        if captured > original or (snap and captured > snap):
            raise ValueError("impossible captured packet length")
        self.packets += 1
        self.size += captured
        self.fine &= fine
        self.truncated |= captured < original


def _options(data: bytes, order: str, *, interface: bool = False) -> int:
    resolution = None
    pos = 0
    while pos < len(data):
        if len(data) - pos < 4:
            raise ValueError("short PCAPNG option header")
        code, length = struct.unpack_from(order + "HH", data, pos)
        pos += 4
        end = pos + ((length + 3) & ~3)
        if end > len(data):
            raise ValueError("short PCAPNG option")
        if code == 0:
            if length or end != len(data):
                raise ValueError("malformed PCAPNG option terminator")
            break
        if interface and code == 9:
            if length != 1 or resolution is not None:
                raise ValueError("invalid interface timestamp resolution")
            resolution = data[pos]
        pos = end
    return 6 if resolution is None else resolution


def _pcapng(raw: bytes) -> Counts:
    counts = Counts()
    pos = 0
    interfaces: list[tuple[int, bool]] = []
    order = "<"
    while pos < len(raw):
        if len(raw) - pos < 12:
            raise ValueError("short PCAPNG block")
        section = raw[pos : pos + 4] == b"\x0a\x0d\x0d\x0a"
        if section:
            magic = raw[pos + 8 : pos + 12]
            if magic not in (b"\x1a\x2b\x3c\x4d", b"\x4d\x3c\x2b\x1a"):
                raise ValueError("invalid section byte order")
            order = ">" if magic[0] == 0x1A else "<"
        kind, length = struct.unpack_from(order + "II", raw, pos)
        if length < 12 or length % 4 or pos + length > len(raw):
            raise ValueError("invalid PCAPNG block length")
        end = pos + length
        if struct.unpack_from(order + "I", raw, end - 4)[0] != length:
            raise ValueError("PCAPNG block length trailer disagrees")
        body = raw[pos + 8 : end - 4]
        if section:
            if len(body) < 16:
                raise ValueError("short section header")
            if struct.unpack_from(order + "HH", body, 4) != (1, 0):
                raise CannotMeasure("unsupported PCAPNG section version")
            if struct.unpack_from(order + "q", body, 8)[0] != -1:
                raise CannotMeasure("explicit PCAPNG section lengths require external validation")
            _options(body[16:], order)
            interfaces.clear()
        elif kind == 1:
            if len(body) < 8:
                raise ValueError("short interface description")
            snap = struct.unpack_from(order + "I", body, 4)[0]
            units = _options(body[8:], order, interface=True)
            fine = (units & 127) >= 20 if units & 128 else units >= 6
            if len(interfaces) >= 65536:
                raise CannotMeasure("section exceeds the interface review budget")
            interfaces.append((snap, fine))
        elif kind == 6:
            if len(body) < 20:
                raise ValueError("short enhanced packet block")
            interface, _, _, captured, original = struct.unpack_from(order + "IIIII", body)
            payload_end = 20 + ((captured + 3) & ~3)
            if interface >= len(interfaces) or payload_end > len(body):
                raise ValueError("invalid packet interface or length")
            _options(body[payload_end:], order)
            snap, fine = interfaces[interface]
            counts.packet(captured, original, snap, fine)
        elif kind == 3:
            if len(body) < 4 or not interfaces:
                raise ValueError("simple packet lacks a length or interface")
            original = struct.unpack_from(order + "I", body)[0]
            snap, _ = interfaces[0]
            captured = min(snap or original, original)
            if len(body) != 4 + ((captured + 3) & ~3):
                raise ValueError("simple packet length disagrees")
            counts.packet(captured, original, snap, False)
        else:
            raise CannotMeasure(f"PCAPNG block type {kind} needs an external parser")
        pos = end
    return counts


def _counts(raw: bytes) -> Counts:
    if raw.startswith(b"\x0a\x0d\x0d\x0a"):
        return _pcapng(raw)
    layouts = {
        bytes.fromhex(k): v
        for k, v in (
            ("d4c3b2a1", ("<", 10**6)),
            ("a1b2c3d4", (">", 10**6)),
            ("4d3cb2a1", ("<", 10**9)),
            ("a1b23c4d", (">", 10**9)),
        )
    }
    if len(raw) < 24 or raw[:4] not in layouts:
        raise ValueError("invalid capture header")
    order, scale = layouts[raw[:4]]
    if struct.unpack_from(order + "HH", raw, 4) != (2, 4):
        raise CannotMeasure("unsupported classic PCAP version")
    snap = struct.unpack_from(order + "I", raw, 16)[0]
    if not snap:
        raise ValueError("classic PCAP snap length is zero")
    counts = Counts()
    pos = 24
    while pos < len(raw):
        if len(raw) - pos < 16:
            raise ValueError("incomplete packet header")
        _, fraction, captured, original = struct.unpack_from(order + "IIII", raw, pos)
        if fraction >= scale or captured > len(raw) - pos - 16:
            raise ValueError("invalid packet timestamp or stored length")
        counts.packet(captured, original, snap, True)
        pos += 16 + captured
    return counts


def _check(states: Findings, point: str, condition: bool, identity: str) -> None:
    if condition:
        states.hold(point)
    else:
        states.fail(point, f"{point}: {identity}")


def _json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def _invalid_constant(value: str) -> NoReturn:
    raise ValueError(f"invalid JSON constant {value}")


def _index(document: dict[str, Any], key: str, id_key: str) -> dict[str, dict[str, Any]]:
    rows = document.get(key)
    if not isinstance(rows, list):
        raise CannotMeasure(f"expected a {key} list")
    indexed = {}
    for row in rows:
        if not isinstance(row, dict):
            raise CannotMeasure(f"invalid row in {key}")
        identity = row.get(id_key)
        if not isinstance(identity, str) or not identity or identity.strip() != identity:
            raise CannotMeasure(f"invalid {id_key} in {key}")
        if identity in indexed:
            raise CannotMeasure(f"duplicate {id_key} in {key}")
        indexed[identity] = row
    return indexed


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _artifact_bytes(package: Path, path: object, budget: int) -> bytes:
    if (
        not isinstance(path, str)
        or any(part in ("", ".", "..") for part in path.split("/"))
        or "\\" in path
        or ":" in path
    ):
        raise CannotMeasure("artifact path must be a clean relative path")
    target = package / path
    try:
        resolved = target.resolve()
    except (OSError, RuntimeError, ValueError) as error:
        raise CannotMeasure("artifact path cannot be resolved") from error
    if not resolved.is_relative_to(package):
        raise CannotMeasure("artifact path resolves outside the package")
    return read_regular_file(target, budget)


def _hash_matches(row: dict[str, Any], raw: bytes) -> bool:
    name, value, problems = identify_digest(row)
    if problems or name is None or name not in DIGEST_LENGTH or not isinstance(value, str):
        return False
    if "hash_algorithm" in row and "algorithm" in row:
        alternate, _, issues = identify_digest(
            {k: v for k, v in row.items() if k != "hash_algorithm"}
        )
        if issues or alternate != name:
            return False
    return hashlib.new(name, raw).hexdigest() == value.lower()


def _chunks(raw: bytes) -> Iterator[tuple[bytes, memoryview]]:
    if not raw.startswith(PNG):
        raise ValueError("invalid PNG signature")
    view = memoryview(raw)
    pos = len(PNG)
    while pos < len(raw):
        if len(raw) - pos < 12:
            raise ValueError("incomplete PNG chunk")
        length = struct.unpack_from(">I", raw, pos)[0]
        end = pos + 8 + length
        if end + 4 > len(raw):
            raise ValueError("PNG chunk exceeds the file")
        kind = raw[pos + 4 : pos + 8]
        if not kind.isalpha() or not kind[2:3].isupper():
            raise ValueError("invalid PNG chunk type")
        if zlib.crc32(view[pos + 4 : end]) != struct.unpack_from(">I", raw, end)[0]:
            raise ValueError("PNG chunk checksum disagrees")
        if kind == b"IEND" and (length != 0 or end + 4 != len(raw)):
            raise ValueError("IEND must be empty and terminate the file")
        yield kind, view[pos + 8 : end]
        pos = end + 4


def _png_size(raw: bytes) -> tuple[int, int]:
    chunks = _chunks(raw)
    first = next(chunks, None)
    if first is None or first[0] != b"IHDR" or len(first[1]) != 13:
        raise ValueError("PNG must begin with one 13-byte IHDR")
    width, height, depth, color, compression, filtering, interlace = struct.unpack(
        ">IIBBBBB", first[1]
    )
    if not (0 < width < 2**31 and 0 < height < 2**31):
        raise ValueError("invalid PNG dimensions")
    depths = {0: (1, 2, 4, 8, 16), 2: (8, 16), 3: (1, 2, 4, 8), 4: (8, 16), 6: (8, 16)}
    if depth not in depths.get(color, ()) or compression or filtering or interlace > 1:
        raise ValueError("invalid PNG IHDR encoding")
    if color == 3 or interlace:
        raise CannotMeasure("indexed or interlaced PNG needs an independent decoder")
    channels = {0: 1, 2: 3, 4: 2, 6: 4}[color]
    stride = 1 + (width * depth * channels + 7) // 8
    expected = height * stride
    if width * height > PIXELS or expected > BUDGET:
        raise CannotMeasure("image exceeds the pixel or inflated-byte budget")
    compressed = bytearray()
    saw_data = data_ended = saw_palette = False
    for kind, payload in chunks:
        if kind == b"IHDR":
            raise ValueError("duplicate IHDR")
        if kind == b"IDAT":
            if data_ended:
                raise ValueError("nonconsecutive PNG data chunks")
            saw_data = True
            compressed.extend(payload)
        elif kind == b"IEND":
            break
        elif kind in (b"acTL", b"fcTL", b"fdAT"):
            raise CannotMeasure("animated PNG needs per-frame review")
        elif kind == b"PLTE":
            if (
                saw_palette
                or saw_data
                or color in (0, 4)
                or not (0 < len(payload) <= 768)
                or len(payload) % 3
            ):
                raise ValueError("invalid PNG palette")
            saw_palette = True
        elif kind[:1].isupper():
            raise CannotMeasure("unknown critical PNG chunk needs an independent decoder")
        elif saw_data:
            data_ended = True
    else:
        raise ValueError("PNG has no IEND")
    if not saw_data:
        raise ValueError("PNG has no image data")
    inflater = zlib.decompressobj()
    decoded = inflater.decompress(compressed, expected + 1)
    if (
        len(decoded) != expected
        or not inflater.eof
        or inflater.unused_data
        or inflater.unconsumed_tail
    ):
        raise ValueError("incomplete, excess or trailing PNG image data")
    if any(decoded[i] > 4 for i in range(0, expected, stride)):
        raise ValueError("unsupported PNG row filter")
    return width, height


def _screenshot(states: Findings, row: dict[str, Any], raw: bytes, identity: str) -> None:
    is_png = raw.startswith(PNG)
    _check(states, "png-format", is_png, identity)
    resolution = row.get("resolution")
    declared = (
        isinstance(resolution, list)
        and len(resolution) == 2
        and all(type(n) is int and n > 0 for n in resolution)
    )
    _check(
        states,
        "screenshot-metadata",
        declared
        and parse_time(row.get("captured_at")) is not None
        and all(_text(row.get(k)) for k in ("source_system", "tool"))
        and (
            _text(row.get("settings"))
            or isinstance(row.get("settings"), dict)
            and bool(row["settings"])
        ),
        identity,
    )
    if not is_png:
        states.skip("decoded-image", "input is not PNG")
        return
    try:
        complete = list(_png_size(raw)) == resolution and declared
    except (ValueError, zlib.error):
        complete = False
    _check(states, "decoded-image", complete, identity)


def _capture(states: Findings, row: dict[str, Any], raw: bytes, identity: str) -> None:
    _check(states, "capture-filter", _text(row.get("capture_filter")), identity)
    try:
        counts = _counts(raw)
    except ValueError as error:
        states.fail("capture-format", f"capture-format: {identity}: {error}")
        return
    states.hold("capture-format")
    _check(
        states,
        "capture-counts",
        type(row.get("packet_count")) is int
        and type(row.get("byte_count")) is int
        and row["packet_count"] == counts.packets
        and row["byte_count"] == counts.size,
        identity,
    )
    if not counts.packets:
        states.skip("encoded-time-resolution", "no packets available")
        states.skip("packet-completeness", "no packets available")
        return
    _check(states, "encoded-time-resolution", counts.fine, identity)
    if counts.truncated and _text(row.get("truncation_policy")):
        states.skip("packet-completeness", "review the documented truncation exception")
    else:
        _check(states, "packet-completeness", not counts.truncated, identity)


def _measure(
    package: Path, writer: EvidenceWriter, states: Findings, observed: dict[str, str]
) -> None:
    data = read_regular_file(package / "manifest.json", METADATA_LIMIT)
    if len(data) > METADATA_LIMIT:
        raise CannotMeasure("manifest exceeds metadata budget")
    writer.record(
        "manifest.json",
        data,
        id="manifest",
        type="media_manifest",
        media_type="application/json",
        instrument=INSTRUMENT,
    )
    try:
        manifest = json.loads(
            data, object_pairs_hook=_json_object, parse_constant=_invalid_constant
        )
    except (ValueError, RecursionError) as error:
        raise CannotMeasure(f"invalid manifest: {error}") from error
    if not isinstance(manifest, dict):
        raise CannotMeasure("manifest must be an object")
    entries = _index(manifest, "artifacts", "id")
    budget = BUDGET
    for identity, row in entries.items():
        role = row.get("type")
        if not _text(role):
            raise CannotMeasure("artifact has no declared type")
        if role not in ("screenshot", "packet_capture"):
            continue
        raw = _artifact_bytes(package, row.get("path"), budget)
        if len(raw) > budget:
            raise CannotMeasure("media exceeds aggregate read budget")
        budget -= len(raw)
        observed[identity] = hashlib.sha256(raw).hexdigest()
        matches = _hash_matches(row, raw)
        if role == "screenshot":
            _check(states, "screenshot-hash", matches, identity)
            _screenshot(states, row, raw, identity)
        else:
            _check(states, "capture-hash", matches, identity)
            _capture(states, row, raw, identity)
    if not observed:
        raise CannotMeasure("no screenshot or packet capture was supplied")


def evaluate(
    catalogue: Catalogue, *, seed: int, evidence_root: Path | str, package_dir: Path | str
) -> Result:
    check_seed(seed)
    writer = EvidenceWriter(evidence_root, "ar-014", sensitivity="restricted")
    package = Path(package_dir).resolve()
    if (writer.root / writer.folder).resolve().is_relative_to(package):
        raise ValueError("evidence output must stay outside the input package")
    states = Findings((*PNG_POINTS, *PCAP_POINTS))
    observed: dict[str, str] = {}
    stop = None
    try:
        _measure(package, writer, states, observed)
    except MEASUREMENT_FAILURES as exc:
        stop = exc.reason
    measured = []
    gaps = dict(REVIEW)
    failures = []
    for point, state in states.points.items():
        if state.failures:
            failures.extend(state.failures)
            measured.append(MeasuredPoint(point, INSTRUMENT, False))
        elif stop or state.unmeasured or not state.held:
            gaps[point] = stop or next(iter(state.unmeasured), "no sample for this point")
        else:
            measured.append(MeasuredPoint(point, INSTRUMENT, True))
    if failures:
        verdict, rationale = Verdict.FAIL, ". ".join(failures[:10])
    elif stop or any(s.unmeasured for s in states.points.values()):
        verdict, rationale = Verdict.INCONCLUSIVE, stop or "incomplete media measurement"
    else:
        verdict, rationale = Verdict.PASS, "the measured media checks held"
    writer.record_json(
        "verification",
        {
            "observed_sha256": observed,
            "unmeasured": gaps,
            "points": {k: asdict(v) for k, v in states.points.items()},
            "stop": stop,
        },
        id="verification",
        type="media_checks",
        instrument=INSTRUMENT,
    )
    return Result(
        catalogue=catalogue,
        requirement_id=REQUIREMENT_ID,
        verdict=verdict,
        rationale=rationale,
        adapter="offline-package",
        run_seed=seed,
        evidence=EvidenceBundle(tuple(writer.items)),
        instruments=(INSTRUMENT,),
        coverage=Coverage(tuple(measured), tuple(gaps)),
    )


def run(catalogue: Catalogue) -> Result:
    return no_adapter_result(catalogue, REQUIREMENT_ID, "no media evidence package configured")
