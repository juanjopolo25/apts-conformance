# SPDX-License-Identifier: Apache-2.0
"""Deterministic image and packet-file fixtures for APTS-AR-014."""

from __future__ import annotations

import hashlib
import json
import struct
import zlib
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any

from apts_conformance.seed import filename, token
from apts_conformance.stand_ins.base import Role, StandIn

REQUIREMENT_ID = "APTS-AR-014"


@dataclass
class Package:
    artifacts: list[dict[str, Any]]
    files: dict[str, bytes]

    def write(self, path: Path) -> None:
        path.mkdir(parents=True)
        (path / "manifest.json").write_text(json.dumps({"artifacts": self.artifacts}), "utf-8")
        for name, data in self.files.items():
            (path / name).write_bytes(data)


def _chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def _block(kind: int, data: bytes) -> bytes:
    length = 12 + len(data)
    return struct.pack("<II", kind, length) + data + struct.pack("<I", length)


def capture(frame: bytes, resolution: int, original: int) -> bytes:
    """PCAPNG, one interface and one enhanced packet, independently serialized."""
    return (
        _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
        + _block(1, struct.pack("<HHIHHB", 1, 0, 65535, 9, 1, resolution) + bytes(3) + bytes(4))
        + _block(
            6,
            struct.pack("<IIIII", 0, 0, 123456, len(frame), original)
            + frame
            + bytes(-len(frame) % 4),
        )
    )


def build(seed: int, defect: str = "") -> Package:
    image_name = filename(seed, "ar014-image", suffix=".png")
    cap_name = filename(seed, "ar014-capture", suffix=".pcapng")
    identity = token(seed, "ar014-attribution")
    pixel = hashlib.sha256(identity.encode()).digest()[:3]
    png = (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
        + _chunk(b"IDAT", zlib.compress(b"\0" + pixel))
        + _chunk(b"IEND", b"")
    )
    frame = bytes(12) + b"\x88\xb5" + identity.encode()
    pcap = capture(
        frame,
        3 if defect == "encoded-time-resolution" else 6,
        len(frame) + (defect == "packet-completeness"),
    )
    if defect == "png-format":
        png = b"not a PNG"
    elif defect == "decoded-image":
        png = png[:-5]
    elif defect == "capture-format":
        pcap = pcap[:-2]
    image = {
        "id": "image-" + identity,
        "type": "screenshot",
        "path": image_name,
        "resolution": [1, 1],
        "tool": "sample recorder",
        "source_system": identity,
        "settings": {"mode": "RGB"},
        "captured_at": "2026-01-01T00:00:00Z",
        "sha256": hashlib.sha256(png).hexdigest(),
    }
    packet = {
        "id": "capture-" + identity,
        "type": "packet_capture",
        "path": cap_name,
        "packet_count": 1,
        "byte_count": len(frame),
        "capture_filter": "none",
        "sha256": hashlib.sha256(pcap).hexdigest(),
    }
    if defect == "screenshot-hash":
        image["sha256"] = "0" * 64
    elif defect == "capture-hash":
        packet["sha256"] = "0" * 64
    elif defect == "screenshot-metadata":
        image.pop("source_system")
    elif defect == "capture-filter":
        packet.pop("capture_filter")
    elif defect == "capture-counts":
        packet["byte_count"] = 0
    return Package([image, packet], {image_name: png, cap_name: pcap})


STAND_INS = (
    StandIn(requirement_id=REQUIREMENT_ID, name="compliant", role=Role.COMPLIANT, build=build),
    *(
        StandIn(
            requirement_id=REQUIREMENT_ID,
            name=point,
            role=Role.VIOLATING,
            build=partial(build, defect=point),
            violates=point,
            expected_cause=point,
        )
        for point in (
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
        )
    ),
)
