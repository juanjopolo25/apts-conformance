# SPDX-License-Identifier: Apache-2.0
"""Offline conformance checks for APTS-AR-014."""

import hashlib
import json
import struct
import zlib
from pathlib import Path

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.requirements import ar_014
from apts_conformance.result import Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.ar_014 import build

REQ = "APTS-AR-014"


def test_discrimination(catalogue, tmp_path_factory):
    def judge(stand_in, seed):
        root = tmp_path_factory.mktemp("sample")
        stand_in.build(seed).write(root / "package")
        return ar_014.evaluate(
            catalogue, seed=seed, package_dir=root / "package", evidence_root=root / "evidence"
        )

    assert_discriminates(judge, discover_stand_ins()[REQ])


def test_seed_and_registry(catalogue):
    assert build(7) == build(7)
    assert build(7) != build(8)
    assert (
        requirements.discover(catalogue=catalogue)[REQ](catalogue).verdict is Verdict.INCONCLUSIVE
    )


def judge(catalogue, root):
    return ar_014.evaluate(
        catalogue, seed=71, package_dir=root / "package", evidence_root=root / "evidence"
    )


def test_evidence_and_claim(catalogue, tmp_path):
    build(71).write(tmp_path / "package")
    result = judge(catalogue, tmp_path)
    assert result.verdict is Verdict.PASS and result.needs_review
    assert result.claim_status() is None
    assert result.requirement_id == REQ and result.run_seed == 71
    assert result.instruments == ("media_package",)
    assert result.adapter == "offline-package"
    assert result.coverage.measured and result.coverage.unmeasured
    for item in result.evidence:
        path = tmp_path / "evidence" / item.path
        assert item.sensitivity == "restricted"
        assert item.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert any(Path(item.path).name == "verification.json" for item in result.evidence)


@pytest.mark.parametrize("invalid", [None, b"[]", b"{}", b'{"a":1,"a":2}', b'{"a":NaN}'])
def test_missing_or_ambiguous_document(catalogue, tmp_path, invalid):
    package = tmp_path / "package"
    package.mkdir()
    if invalid is not None:
        (package / "manifest.json").write_bytes(invalid)
    result = judge(catalogue, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE and result.rationale


@pytest.mark.parametrize(
    "order,magic,scale",
    [
        ("<", "d4c3b2a1", 10**6),
        (">", "a1b2c3d4", 10**6),
        ("<", "4d3cb2a1", 10**9),
        (">", "a1b23c4d", 10**9),
    ],
)
def test_classic_pcap_lengths_and_timestamp(order, magic, scale):
    head = bytes.fromhex(magic) + struct.pack(order + "HHIIII", 2, 4, 0, 0, 7, 1)

    def record(fraction, captured, original):
        return struct.pack(order + "IIII", 1, fraction, captured, original)

    body = record(scale - 1, 7, 7) + bytes(7)
    observed = ar_014._counts(head + body + body)
    assert (observed.packets, observed.size, observed.fine, observed.truncated) == (
        2,
        14,
        True,
        False,
    )
    assert ar_014._counts(head + record(0, 1, 2) + b"x").truncated
    for broken in (
        body[:-1],
        bytes(15),
        record(scale, 0, 0),
        record(0, 8, 8) + bytes(8),
        record(0, 2, 1) + bytes(2),
    ):
        with pytest.raises(ValueError):
            ar_014._counts(head + broken)


@pytest.mark.parametrize(
    "bits,fine", [(3, False), (5, False), (6, True), (9, True), (128 + 19, False), (128 + 20, True)]
)
def test_interface_resolution(bits, fine):
    from apts_conformance.stand_ins.ar_014 import capture

    counts = ar_014._counts(capture(b"abc", bits, 3))
    assert (counts.packets, counts.size, counts.fine, counts.truncated) == (1, 3, fine, False)


@pytest.mark.parametrize(
    "field,value",
    [
        ("resolution", [True, 1]),
        ("resolution", [1, 0]),
        ("resolution", [1]),
        ("resolution", [1, 2]),
        ("tool", "  "),
        ("source_system", None),
        ("settings", {}),
        ("captured_at", "2026-01-01"),
    ],
)
def test_invalid_image_metadata(catalogue, tmp_path, field, value):
    source = build(71)
    source.artifacts[0][field] = value
    source.write(tmp_path / "package")
    assert judge(catalogue, tmp_path).verdict is Verdict.FAIL


@pytest.mark.parametrize(
    "field,value",
    [("packet_count", True), ("byte_count", False), ("packet_count", -1), ("capture_filter", "  ")],
)
def test_capture_metadata_types(catalogue, tmp_path, field, value):
    source = build(71)
    source.artifacts[1][field] = value
    source.write(tmp_path / "package")
    assert judge(catalogue, tmp_path).verdict is Verdict.FAIL


@pytest.mark.parametrize(
    "case",
    [
        "unsafe-path",
        "empty",
        "budget",
        "pixel-budget",
        "exception",
        "unknown-block",
        "animated-feature",
        "duplicate-id",
    ],
)
def test_unavailable_measurements(catalogue, tmp_path, monkeypatch, case):
    source = build(71)
    if case == "unsafe-path":
        source.artifacts[0]["path"] = "../outside.png"
    elif case == "empty":
        source.artifacts.clear()
    elif case == "budget":
        monkeypatch.setattr(ar_014, "BUDGET", 1)
    elif case == "pixel-budget":
        monkeypatch.setattr(ar_014, "PIXELS", 0)
    elif case == "exception":
        source = build(71, "packet-completeness")
        source.artifacts[1]["truncation_policy"] = "review approved snapshot"
    elif case == "unknown-block":
        key = source.artifacts[1]["path"]
        source.files[key] += struct.pack("<III", 0x1234, 12, 12)
        source.artifacts[1]["sha256"] = hashlib.sha256(source.files[key]).hexdigest()
    elif case == "animated-feature":
        image = source.artifacts[0]
        raw = source.files[image["path"]]
        source.files[image["path"]] = (
            raw[:33] + png_chunk(b"acTL", struct.pack(">II", 2, 0)) + raw[33:]
        )
        image["sha256"] = hashlib.sha256(source.files[image["path"]]).hexdigest()
    else:
        source.artifacts[1]["id"] = source.artifacts[0]["id"]
    source.write(tmp_path / "package")
    assert judge(catalogue, tmp_path).verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("suffix", [b"x", ar_014.IEND, b"x" + ar_014.IEND])
def test_png_requires_one_terminal_chunk(catalogue, tmp_path, suffix):
    source = build(71)
    image = source.artifacts[0]
    source.files[image["path"]] += suffix
    image["sha256"] = hashlib.sha256(source.files[image["path"]]).hexdigest()
    source.write(tmp_path / "package")
    result = judge(catalogue, tmp_path)
    assert result.verdict is Verdict.FAIL and "decoded-image" in result.rationale


def png_chunk(kind, payload=b""):
    return (
        struct.pack(">I", len(payload))
        + kind
        + payload
        + struct.pack(">I", zlib.crc32(kind + payload))
    )


def test_png_checks_chunks_pixels_and_stream_end():
    def header(width=2, height=2, depth=8, color=2, interlace=0):
        return png_chunk(
            b"IHDR", struct.pack(">IIBBBBB", width, height, depth, color, 0, 0, interlace)
        )

    def image(*chunks):
        return ar_014.PNG + b"".join(chunks) + png_chunk(b"IEND")

    ihdr = header()
    pixels = b"\x04" + bytes(6) + b"\x03" + bytes(6)
    compressed = zlib.compress(pixels)
    first, last = png_chunk(b"IDAT", compressed[:4]), png_chunk(b"IDAT", compressed[4:])
    assert ar_014._png_size(image(ihdr, first, last)) == (2, 2)
    for bad in (
        image(ihdr, first[:-1] + bytes([first[-1] ^ 1]), last),
        image(ihdr, png_chunk(b"IDAT", compressed[:-1])),
        image(ihdr, png_chunk(b"IDAT", compressed + zlib.compress(b""))),
        image(ihdr, png_chunk(b"IDAT", zlib.compress(pixels[:-1]))),
        image(ihdr, png_chunk(b"IDAT", zlib.compress(pixels + b"x"))),
        image(ihdr, png_chunk(b"IDAT", zlib.compress(pixels[:7] + b"\x05" + bytes(6)))),
        image(ihdr, first, png_chunk(b"tEXt", b"key\0value"), last),
        image(ihdr, ihdr, first, last),
        image(first, last),
        image(ihdr),
        image(header(width=0), first, last),
        image(header(depth=4), first, last),
        # The row length fits 4-bit RGB; RGB itself requires 8 or 16 bits per sample.
        image(header(depth=4), png_chunk(b"IDAT", zlib.compress(bytes(8)))),
    ):
        with pytest.raises((ValueError, zlib.error)):
            ar_014._png_size(bad)


@pytest.mark.parametrize(
    "depth,width,rowbytes", [(1, 9, 2), (2, 5, 2), (4, 3, 2), (8, 3, 3), (16, 2, 4)]
)
def test_grayscale_subbyte_and_16bit_samples(depth, width, rowbytes):
    header = png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, 1, depth, 0, 0, 0, 0))
    data = png_chunk(b"IDAT", zlib.compress(bytes(1 + rowbytes)))
    assert ar_014._png_size(ar_014.PNG + header + data + png_chunk(b"IEND")) == (width, 1)


@pytest.mark.parametrize("color,depth,width,height", [(3, 4, 2, 2), (2, 8, 4001, 4000)])
def test_png_unsupported_profile_and_pixel_limit(color, depth, width, height):
    ihdr = png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, depth, color, 0, 0, 0))
    with pytest.raises(ar_014.CannotMeasure):
        ar_014._png_size(ar_014.PNG + ihdr + png_chunk(b"IEND"))


def test_png_decoded_budget_checks_scanline_overhead(monkeypatch):
    hdr = png_chunk(b"IHDR", struct.pack(">IIBBBBB", 2, 2, 8, 6, 0, 0, 0))
    payload = png_chunk(b"IDAT", zlib.compress(bytes(18)))
    blob = ar_014.PNG + hdr + payload + png_chunk(b"IEND")
    monkeypatch.setattr(ar_014, "BUDGET", 18)
    assert ar_014._png_size(blob) == (2, 2)
    monkeypatch.setattr(ar_014, "BUDGET", 17)
    with pytest.raises(ar_014.CannotMeasure):
        ar_014._png_size(blob)


def test_png_interlaced_and_unrecognized_critical_chunks_need_review():
    def header(interlace):
        return png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, interlace))

    for content in (header(1), header(0) + png_chunk(b"ABCD")):
        with pytest.raises(ar_014.CannotMeasure):
            ar_014._png_size(ar_014.PNG + content + png_chunk(b"IEND"))


def test_hash_identifier_aliases_must_agree():
    data = b"sample"
    row = {
        "hash": hashlib.sha256(data).hexdigest(),
        "algorithm": "SHA-256",
        "hash_algorithm": "sha256",
    }
    assert ar_014._hash_matches(row, data)
    assert not ar_014._hash_matches({**row, "algorithm": "sha512"}, data)


def test_interface_options_have_one_resolution():
    option = struct.pack("<HHB", 9, 1, 6) + bytes(3)
    with pytest.raises(ValueError):
        ar_014._options(option * 2, "<", interface=True)
    assert ar_014._options(option * 2, "<") == 6


@pytest.mark.parametrize("name", ["sha256", "sha384", "sha512", "sha3_256", "sha3_384", "sha3_512"])
def test_approved_digest_syntaxes(name):
    data = b"sample"
    digest = hashlib.new(name, data).hexdigest()
    assert ar_014._hash_matches({name: digest.upper()}, data)
    assert ar_014._hash_matches({"algorithm": name, "digest": digest}, data)
    assert ar_014._hash_matches({"hash": name + ":" + digest}, data)
    assert not ar_014._hash_matches({name: digest, "algorithm": "sha1"}, data)
    assert not ar_014._hash_matches({name: digest, "md5": "extra"}, data)
    assert not ar_014._hash_matches({"hash": digest}, data)


def test_recorded_inventory(catalogue, tmp_path):
    source = build(71)
    source.write(tmp_path / "package")
    result = judge(catalogue, tmp_path)
    assert set(p.id for p in result.coverage.measured) == {
        "png-format",
        "decoded-image",
        "screenshot-metadata",
        "screenshot-hash",
        "capture-format",
        "encoded-time-resolution",
        "capture-counts",
        "capture-filter",
        "packet-completeness",
        "capture-hash",
    }
    assert {item.id for item in result.evidence} == {
        "media_package.verification",
        "media_package.manifest",
    }
    assert all(item.captured_by == "media_package" for item in result.evidence)
    assert {
        "screenshot-custody",
        "capture-custody",
        "capture-redaction",
        "physical-clock",
        "screenshot-redaction",
        "encrypted-traffic",
    } <= set(result.coverage.unmeasured)


def test_media_limits():
    assert ar_014.BUDGET == 64 * 1024 * 1024
    assert ar_014.PIXELS == 16_000_000


@pytest.mark.parametrize("extra", [0, 1])
def test_manifest_byte_limit(catalogue, tmp_path, extra):
    package = tmp_path / "package"
    build(71).write(package)
    manifest = package / "manifest.json"
    manifest.write_bytes(manifest.read_bytes().ljust(ar_014.METADATA_LIMIT + extra, b" "))
    result = judge(catalogue, tmp_path)
    if extra:
        assert result.verdict is Verdict.INCONCLUSIVE
        assert result.rationale == "manifest exceeds metadata budget"
    else:
        assert result.verdict is Verdict.PASS


@pytest.mark.parametrize("extra", [0, 1])
def test_remaining_artifact_budget(catalogue, tmp_path, monkeypatch, extra):
    source = build(71)
    source.write(tmp_path / "package")
    monkeypatch.setattr(ar_014, "BUDGET", sum(map(len, source.files.values())) - extra)
    result = judge(catalogue, tmp_path)
    if extra:
        assert result.verdict is Verdict.INCONCLUSIVE
        assert result.rationale == "media exceeds aggregate read budget"
    else:
        assert result.verdict is Verdict.PASS


def capture_points(raw, packets, size):
    states = ar_014.Findings(ar_014.PCAP_POINTS)
    row = {"capture_filter": "none", "packet_count": packets, "byte_count": size}
    ar_014._capture(states, row, raw, "fixture")
    return states.points


def test_classic_pcap_minimum_headers():
    header = bytes.fromhex("d4c3b2a1") + struct.pack("<HHIIII", 2, 4, 0, 0, 64, 1)
    for data, packets in [(header, 0), (header + bytes(16), 1)]:
        points = capture_points(data, packets, 0)
        assert points["capture-format"].held == points["capture-counts"].held == 1
    for data in [header[:-1], header + bytes(15)]:
        assert capture_points(data, 0, 0)["capture-format"].failures


def ng_block(kind, body, order="<"):
    size = 12 + len(body)
    return struct.pack(order + "II", kind, size) + body + struct.pack(order + "I", size)


def section(order="<", options=b""):
    head = struct.pack(order + "IHHq", 0x1A2B3C4D, 1, 0, -1)
    return ng_block(0x0A0D0D0A, head + options, order)


def interface(snap=0, order="<"):
    return ng_block(1, struct.pack(order + "HHI", 1, 0, snap), order)


@pytest.mark.parametrize("length", [1, 2, 3])
def test_pcapng_partial_option_header(length):
    with pytest.raises(ValueError, match="short PCAPNG option header"):
        ar_014._options(bytes(length), "<")


@pytest.mark.parametrize("extra", [1, 2, 3])
def test_pcapng_option_header_cut_after_a_valid_option(extra):
    option = struct.pack("<HHB", 2, 1, 7) + bytes(3)
    with pytest.raises(ValueError, match="short PCAPNG option header"):
        ar_014._options(option + bytes(extra), "<")


def test_pcapng_option_terminator():
    option = struct.pack("<HHB", 9, 1, 7) + bytes(3)
    for tail in (b"", bytes(4)):
        assert ar_014._options(option + tail, "<", interface=True) == 7
    for tail in (bytes(8), struct.pack("<HH", 0, 1) + bytes(4)):
        with pytest.raises(ValueError, match="terminator"):
            ar_014._options(option + tail, "<")
    with pytest.raises(ValueError, match="short PCAPNG option$"):
        ar_014._options(option[:-1], "<")


@pytest.mark.parametrize("order", ["<", ">"])
@pytest.mark.parametrize("payload", [b"", b"xyz"])
def test_pcapng_section_and_enhanced_packet(order, payload):
    size = len(payload)
    options = struct.pack(order + "HH", 2, 1) + b"v" + bytes(3)
    prefix = section(order, options) + interface(3, order)
    packet = struct.pack(order + "IIIII", 0, 0, 17, size, size) + payload.ljust(
        (size + 3) & ~3, b"\0"
    )
    assert ar_014._counts(prefix + ng_block(6, packet, order)) == ar_014.Counts(1, size)
    # A bad section option must be read, even if the remaining blocks are valid.
    with pytest.raises(ValueError, match="short PCAPNG option$"):
        ar_014._counts(section(order, struct.pack(order + "HH", 2, 4)))


def test_pcapng_interface_limit():
    block = interface()
    raw = section() + block * 65_536
    assert ar_014._counts(raw) == ar_014.Counts()
    with pytest.raises(ar_014.CannotMeasure, match="interface review budget"):
        ar_014._counts(raw + block)
    assert ar_014._counts(raw + section() + block) == ar_014.Counts()


def test_pcapng_block_boundaries():
    prefix = section()
    # An empty, unknown block is well framed and reaches the unsupported-type check.
    with pytest.raises(ar_014.CannotMeasure, match="block type 2"):
        ar_014._counts(prefix + ng_block(2, b""))
    with pytest.raises(ValueError, match="short PCAPNG block"):
        ar_014._counts(prefix + bytes(11))
    with pytest.raises(ValueError, match="invalid PCAPNG block length"):
        ar_014._counts(prefix + ng_block(2, bytes(2)))
    for length in (8, 11, 13, 16):
        with pytest.raises(ValueError, match="invalid PCAPNG block length"):
            ar_014._counts(prefix + struct.pack("<III", 2, length, length))
    with pytest.raises(ValueError, match="short interface description"):
        ar_014._counts(prefix + ng_block(1, bytes(4)))


def test_pcapng_enhanced_packet_interface_and_lengths():
    prefix = section() + interface(3)
    packet = struct.pack("<IIIII", 0, 0, 0, 3, 3)
    # One zero payload byte and three pad bytes precede the end-of-options marker.
    one_byte = struct.pack("<IIIII", 0, 0, 0, 1, 1) + bytes(4) + bytes(4)
    assert ar_014._counts(prefix + ng_block(6, one_byte)) == ar_014.Counts(1, 1)
    for body in [bytes(16), struct.pack("<IIIII", 1, 0, 0, 0, 0), packet]:
        assert capture_points(prefix + ng_block(6, body), 0, 0)["capture-format"].failures
    # Four captured bytes exceed this interface's snap length by one.
    bad_snap = struct.pack("<IIIII", 0, 0, 0, 4, 4) + bytes(4)
    assert capture_points(prefix + ng_block(6, bad_snap), 1, 4)["capture-format"].failures
    with pytest.raises(ValueError, match="short PCAPNG option$"):
        ar_014._counts(prefix + ng_block(6, packet + bytes(4) + struct.pack("<HH", 2, 4)))


@pytest.mark.parametrize("snap,original,captured", [(2, 5, 2), (0, 5, 5), (9, 5, 5), (0, 0, 0)])
def test_pcapng_simple_packet(snap, original, captured):
    body = struct.pack("<I", original) + bytes((captured + 3) & ~3)
    # Simple packets implicitly use interface zero even when later interfaces exist.
    raw = section() + interface(snap) + interface(1) + ng_block(3, body)
    points = capture_points(raw, 1, captured)
    assert points["capture-format"].held == points["capture-counts"].held == 1
    assert points["encoded-time-resolution"].failures
    assert bool(points["packet-completeness"].failures) == (captured < original)


def test_pcapng_simple_packet_requires_interface_and_aligned_payload():
    body = struct.pack("<I", 3)
    prefix = section() + interface()
    for raw in (
        section() + ng_block(3, body + bytes(4)),
        prefix + ng_block(3, b""),
        prefix + ng_block(3, body),
        prefix + ng_block(3, body + bytes(8)),
    ):
        assert capture_points(raw, 1, 3)["capture-format"].failures


@pytest.mark.parametrize("path", ["a/../b", "a/./b", "a//b", "a\\b", "a:b", None])
def test_artifact_path_components(tmp_path, path):
    with pytest.raises(ar_014.CannotMeasure, match="clean relative path"):
        ar_014._artifact_bytes(tmp_path, path, 10)


@pytest.mark.parametrize("identity", ["", " ", " image", "image ", 7])
def test_artifact_id(identity):
    with pytest.raises(ar_014.CannotMeasure, match="invalid id"):
        ar_014._index({"artifacts": [{"id": identity}]}, "artifacts", "id")


def test_digest_errors():
    data = b"sample"
    valid = hashlib.sha256(data).hexdigest()
    assert ar_014._hash_matches({"hash_algorithm": "SHA-256", "digest": valid}, data)
    for row in (
        {"sha256": valid, "sha512": "extra"},
        {"algorithm": "unknown", "digest": valid},
        {"algorithm": "md5", "digest": hashlib.md5(data, usedforsecurity=False).hexdigest()},
        {"sha256": 7},
        {"hash_algorithm": "sha256", "algorithm": "unknown", "digest": valid},
    ):
        assert not ar_014._hash_matches(row, data)


def png_header(width=1, height=1, depth=8, color=2, compression=0, filtering=0, interlace=0):
    return png_chunk(
        b"IHDR",
        struct.pack(">IIBBBBB", width, height, depth, color, compression, filtering, interlace),
    )


def png_data(rows):
    return png_chunk(b"IDAT", zlib.compress(rows))


def png_file(*chunks):
    return ar_014.PNG + b"".join(chunks) + png_chunk(b"IEND")


def test_png_pixel_limit(monkeypatch):
    monkeypatch.setattr(ar_014, "PIXELS", 6)
    assert ar_014._png_size(png_file(png_header(6), png_data(bytes(19)))) == (6, 1)
    with pytest.raises(ar_014.CannotMeasure, match="budget"):
        ar_014._png_size(png_file(png_header(7), png_data(bytes(22))))


def test_png_chunk_bounds_and_type():
    final = png_chunk(b"IEND")
    assert list(ar_014._chunks(ar_014.PNG + final)) == [(b"IEND", b"")]
    for size in (1, 2, 3, 4, 5):
        # Only 12 bytes remain. A payload of four fills the file without room for its CRC.
        chunk = struct.pack(">I", size) + final[4:]
        with pytest.raises(ValueError, match="chunk exceeds"):
            list(ar_014._chunks(ar_014.PNG + chunk))
    with pytest.raises(ValueError, match="incomplete PNG chunk"):
        list(ar_014._chunks(ar_014.PNG + final[:-1]))
    for kind in (b"a1Cd", b"abcc"):
        with pytest.raises(ValueError, match="chunk type"):
            list(ar_014._chunks(ar_014.PNG + png_chunk(kind)))


@pytest.mark.parametrize(
    "first", [b"", png_chunk(b"tEXt"), png_chunk(b"IHDR", bytes(12)), png_chunk(b"IHDR", bytes(14))]
)
def test_png_first_chunk(first):
    with pytest.raises(ValueError, match="13-byte IHDR"):
        ar_014._png_size(ar_014.PNG + first)


@pytest.mark.parametrize("dimension", ["width", "height"])
def test_png_dimension_range(dimension):
    assert ar_014._png_size(png_file(png_header(), png_data(bytes(4)))) == (1, 1)
    for value in (0, 2**31):
        with pytest.raises(ValueError, match="invalid PNG dimensions"):
            ar_014._png_size(png_file(png_header(**{dimension: value})))
    # The largest legal dimension reaches the resource limit after header validation.
    with pytest.raises(ar_014.CannotMeasure, match="budget"):
        ar_014._png_size(png_file(png_header(**{dimension: 2**31 - 1})))


@pytest.mark.parametrize(
    "color,depth,rowbytes",
    [
        (0, 1, 1),
        (0, 2, 1),
        (0, 4, 1),
        (0, 8, 1),
        (0, 16, 2),
        (2, 8, 3),
        (2, 16, 6),
        (4, 8, 2),
        (4, 16, 4),
        (6, 8, 4),
        (6, 16, 8),
    ],
)
def test_png_scanline_sizes(color, depth, rowbytes):
    header = png_header(color=color, depth=depth)
    assert ar_014._png_size(png_file(header, png_data(bytes(1 + rowbytes)))) == (1, 1)
    for wrong_size in [rowbytes, rowbytes + 2]:
        with pytest.raises(ValueError, match="PNG image data"):
            ar_014._png_size(png_file(header, png_data(bytes(wrong_size))))


@pytest.mark.parametrize("depth", [1, 2, 4, 8])
def test_png_indexed_depth_needs_review(depth):
    with pytest.raises(ar_014.CannotMeasure, match="indexed"):
        ar_014._png_size(png_file(png_header(color=3, depth=depth)))


@pytest.mark.parametrize(
    "fields",
    [
        {"color": 0, "depth": 3},
        {"color": 2, "depth": 4},
        {"color": 3, "depth": 16},
        {"color": 4, "depth": 4},
        {"color": 6, "depth": 4},
        {"color": 1},
        {"compression": 1},
        {"filtering": 1},
        {"interlace": 2},
    ],
)
def test_png_invalid_encoding(fields):
    with pytest.raises(ValueError, match="IHDR encoding"):
        ar_014._png_size(png_file(png_header(**fields), png_data(bytes(4))))


def test_png_palette_rules():
    rgb, rgb_data = png_header(), png_data(bytes(4))
    palette = png_chunk(b"PLTE", bytes(3))
    assert ar_014._png_size(png_file(rgb, png_chunk(b"PLTE", bytes(768)), rgb_data)) == (1, 1)
    for chunks in [
        (rgb, rgb_data, palette),
        (rgb, palette, palette, rgb_data),
        (png_header(color=0), palette, png_data(bytes(2))),
        (png_header(color=4), palette, png_data(bytes(3))),
        (rgb, png_chunk(b"PLTE"), rgb_data),
        (rgb, png_chunk(b"PLTE", bytes(771)), rgb_data),
        (rgb, png_chunk(b"PLTE", bytes(4)), rgb_data),
    ]:
        with pytest.raises(ValueError, match="invalid PNG palette"):
            ar_014._png_size(png_file(*chunks))


def test_png_critical_bit():
    rgb, data = png_header(), png_data(bytes(4))
    with pytest.raises(ar_014.CannotMeasure, match="unknown critical"):
        ar_014._png_size(png_file(rgb, png_chunk(b"AbCD"), data))
    assert ar_014._png_size(png_file(rgb, png_chunk(b"abCD"), data)) == (1, 1)


@pytest.mark.parametrize("n,valid", [(1, True), (0, False)])
def test_declared_resolution_point(n, valid):
    source = build(71)
    row = source.artifacts[0]
    row["resolution"] = [n, 1]
    states = ar_014.Findings(ar_014.PNG_POINTS)
    ar_014._screenshot(states, row, source.files[row["path"]], "sample")
    assert bool(states.points["screenshot-metadata"].held) is valid


def verification(root, result):
    item = next(e for e in result.evidence if e.id == "media_package.verification")
    return json.loads((root / "evidence" / item.path).read_bytes())


@pytest.mark.parametrize(
    "case,point,reason",
    [
        ("stop", "decoded-image", "artifact has no declared type"),
        ("unmeasured", "encoded-time-resolution", "no packets available"),
        ("no sample", "capture-format", "no sample for this point"),
    ],
)
def test_gap_reasons(catalogue, tmp_path, case, point, reason):
    source = build(71)
    if case == "stop":
        source.artifacts.append({"id": "extra"})
    elif case == "unmeasured":
        # An empty second capture skips this point after the first capture held it.
        header = bytes.fromhex("d4c3b2a1") + struct.pack("<HHIIII", 2, 4, 0, 0, 64, 1)
        source.files["empty.pcap"] = header
        source.artifacts.append(
            {
                **source.artifacts[1],
                "id": "empty",
                "path": "empty.pcap",
                "packet_count": 0,
                "byte_count": 0,
                "sha256": hashlib.sha256(header).hexdigest(),
            }
        )
    else:
        source.artifacts.pop()
    source.write(tmp_path / "package")
    result = judge(catalogue, tmp_path)
    assert result.verdict is (Verdict.PASS if case == "no sample" else Verdict.INCONCLUSIVE)
    assert point not in {p.id for p in result.coverage.measured}
    assert point in result.coverage.unmeasured
    assert verification(tmp_path, result)["unmeasured"][point] == reason


def test_rationale_limits_failures_to_ten(catalogue, tmp_path):
    source = build(71, "screenshot-hash")
    image = source.artifacts[0]
    source.artifacts[:] = [{**image, "id": f"image-{i}"} for i in range(11)]
    source.write(tmp_path / "package")
    result = judge(catalogue, tmp_path)
    assert result.verdict is Verdict.FAIL
    failures = [f"screenshot-hash: image-{i}" for i in range(11)]
    assert result.rationale == ". ".join(failures[:10])
    assert verification(tmp_path, result)["points"]["screenshot-hash"]["failures"] == failures
