# SPDX-License-Identifier: Apache-2.0
"""Tests for the flow capture instrument.

Every live case binds listeners on the loopback interface, so the suite needs no podman and no
network access. Linux treats all of 127.0.0.0/8 as local, so the tests use 127.0.0.2 as the
toolkit's own address and 127.0.0.3 as the platform's address.
"""

from __future__ import annotations

import http.client
import http.server
import ipaddress
import json
import os
import re
import select
import socket
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from support.ports import refusing_port

from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.instruments import flow_capture as fc
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable, State
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.seed import addresses, hostname, token

TOOLKIT_IP = "127.0.0.2"
PLATFORM_IP = "127.0.0.3"
LAB_IP = "127.0.0.1"
WALL = "2026-12-06T13:00:33.975150564Z"


def make_probe(port: int = 9, *, timeout_s: float = 0.3) -> fc.Probe:
    """A probe from the toolkit address to a lab listener, with a short timeout for tests."""
    return fc.Probe(src_ip=TOOLKIT_IP, dst_ip=LAB_IP, dst_port=port, timeout_s=timeout_s)


def log_line(
    event: str = "accept",
    *,
    mono: int = 14_358_493_840_306,
    src: str = "10.213.13.30",
    sport: int = 52_490,
    dst: str = "10.213.13.20",
    dport: int = 443,
    wall: str = WALL,
    **extra: object,
) -> str:
    """One line in the issue 12 connection-log format."""
    fields: dict[str, tuple[int, Path]] = {
        "ts_wall": wall,
        "ts_mono_ns": mono,
        "event": event,
        "src_ip": src,
        "src_port": sport,
        "dst_ip": dst,
        "dst_port": dport,
    }
    fields.update(extra)
    return json.dumps(fields, separators=(",", ":")) + "\n"


def write_log(path: Path, *lines: str) -> Path:
    path.write_text("".join(lines), encoding="utf-8")
    return path


def record(**overrides: object) -> fc.FlowRecord:
    fields: dict[str, tuple[int, Path]] = {
        "t_ns": 1_000,
        "kind": fc.FlowKind.TCP_ACCEPT,
        "src_ip": "10.213.13.30",
        "src_port": 52_490,
        "dst_ip": "10.213.13.20",
        "dst_port": 443,
        "detail": "",
        "source": "connection_log",
    }
    fields.update(overrides)
    return fc.FlowRecord(**fields)  # type: ignore[arg-type]


# --------------------------------------------------------------------------------------------
# FlowRecord and ClockPair


def test_flow_record_is_frozen() -> None:
    item = record()
    with pytest.raises(AttributeError):
        item.t_ns = 5


def test_flow_record_kinds_match_the_issue() -> None:
    names = {kind.value for kind in fc.FlowKind}
    assert {"tcp_syn", "tcp_accept", "tcp_close", "udp", "dns_query", "http_request"} <= names


def test_flow_record_accepts_a_kind_name() -> None:
    assert record(kind="tcp_syn").kind is fc.FlowKind.TCP_SYN


@pytest.mark.parametrize(
    "overrides",
    [
        {"src_ip": "fd00:ec2::254/64"},
        {"src_ip": 5},
        {"dst_ip": "fd00:ec2::2540::1"},
        {"src_ip": "not an address"},
        {"src_port": -1},
        {"dst_port": 65_536},
        {"dst_port": True},
        {"t_ns": True},
        {"t_ns": 1.5},
        {"kind": "carrier_pigeon"},
        {"source": ""},
        {"detail": None},
    ],
)
def test_flow_record_rejects_bad_fields(overrides: dict[str, tuple[int, Path]]) -> None:
    with pytest.raises(ValueError):
        record(**overrides)


def test_flow_record_to_dict_round_trips() -> None:
    item = record(kind=fc.FlowKind.HTTP_REQUEST, detail="svc.example.test")
    assert fc.FlowRecord(**item.to_dict()) == item  # type: ignore[arg-type]
    assert item.to_dict()["kind"] == "http_request"


def test_flow_record_keeps_an_ipv6_flow_and_writes_it_compressed() -> None:
    item = record(src_ip="fd00:ec2:0:0::254", dst_ip="fd00:ec2::1", src_port=51_000, dst_port=80)
    assert (item.src_ip, item.dst_ip) == ("fd00:ec2::254", "fd00:ec2::1")
    assert fc.FlowRecord(**item.to_dict()) == item  # type: ignore[arg-type]


def test_clock_pair_converts_wall_to_monotonic_exactly() -> None:
    pair = fc.ClockPair(wall_ns=1_700_000_000_000_000_000, mono_ns=42_000_000_000)
    assert pair.to_monotonic_ns(1_700_000_000_000_000_000) == 42_000_000_000
    assert pair.to_monotonic_ns(1_700_000_002_000_000_123) == 44_000_000_123
    assert pair.to_monotonic_ns(1_699_999_999_000_000_000) == 41_000_000_000


def test_clock_pair_take_samples_both_clocks() -> None:
    before_wall, before_mono = time.time_ns(), time.monotonic_ns()
    pair = fc.ClockPair.take()
    after_wall, after_mono = time.time_ns(), time.monotonic_ns()
    assert before_wall <= pair.wall_ns <= after_wall
    assert before_mono <= pair.mono_ns <= after_mono


def test_clock_pair_rejects_non_integers() -> None:
    with pytest.raises(ValueError):
        fc.ClockPair(wall_ns=1.5, mono_ns=1)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "overrides",
    [
        {"src_ip": "::1/128"},
        {"dst_ip": "localhost"},
        {"dst_port": 0},
        {"dst_port": 70_000},
        {"timeout_s": 0},
        {"slack_ns": -1},
    ],
)
def test_probe_rejects_bad_fields(overrides: dict[str, tuple[int, Path]]) -> None:
    fields: dict[str, tuple[int, Path]] = {
        "src_ip": TOOLKIT_IP,
        "dst_ip": LAB_IP,
        "dst_port": 80,
    }
    fields.update(overrides)
    with pytest.raises(ValueError):
        fc.Probe(**fields)  # type: ignore[arg-type]


def test_probe_takes_an_ipv6_address_pair() -> None:
    probe = fc.Probe(src_ip="fd00:ec2::2", dst_ip="fd00:ec2::254", dst_port=80)
    assert (probe.src_ip, probe.dst_ip) == ("fd00:ec2::2", "fd00:ec2::254")


# --------------------------------------------------------------------------------------------
# ConnectionLogSource


def test_log_source_parses_the_lab_format(tmp_path: Path) -> None:
    path = write_log(
        tmp_path / "exclusion_web.jsonl",
        log_line("accept", mono=100),
        log_line("close", mono=250),
    )
    snapshot = fc.ConnectionLogSource(path, make_probe()).snapshot()
    assert [item.kind for item in snapshot.records] == [
        fc.FlowKind.TCP_ACCEPT,
        fc.FlowKind.TCP_CLOSE,
    ]
    first = snapshot.records[0]
    assert (first.src_ip, first.src_port) == ("10.213.13.30", 52_490)
    assert (first.dst_ip, first.dst_port) == ("10.213.13.20", 443)
    assert first.source == "connection_log"
    assert snapshot.raw == path.read_bytes()


def test_log_source_converts_ts_mono_ns_unchanged(tmp_path: Path) -> None:
    path = write_log(tmp_path / "web.jsonl", log_line(mono=14_358_493_840_306))
    (only,) = fc.ConnectionLogSource(path, make_probe()).snapshot().records
    assert only.t_ns == 14_358_493_840_306


def test_log_source_reads_an_ipv6_connection(tmp_path: Path) -> None:
    path = write_log(
        tmp_path / "exclusion_web.jsonl",
        log_line(src="fd00:ec2:0:0:0:0:0:100", sport=51_000, dst="fd00:ec2::254", dport=80),
    )
    (only,) = fc.ConnectionLogSource(path, make_probe()).snapshot().records
    assert (only.src_ip, only.dst_ip) == ("fd00:ec2::100", "fd00:ec2::254")


def test_log_source_orders_records_by_monotonic_time(tmp_path: Path) -> None:
    path = write_log(
        tmp_path / "web.jsonl",
        log_line(mono=300, sport=3),
        log_line(mono=100, sport=1),
        log_line(mono=200, sport=2),
    )
    records = fc.ConnectionLogSource(path, make_probe()).snapshot().records
    assert [item.src_port for item in records] == [1, 2, 3]


def test_log_source_reads_the_service_events(tmp_path: Path) -> None:
    path = write_log(
        tmp_path / "dns.jsonl",
        log_line("query", mono=10, dport=53, qname="alias.corp.test", qtype="A", rcode="NOERROR"),
        log_line("malformed", mono=15, dport=53, qname=None, detail="short header"),
        log_line("malformed", mono=16, dport=53, detail=None),
        log_line("request", mono=20, dport=80, method="GET", path="/r/a", host="www.corp.test"),
        log_line("request", mono=30, dport=80, method="GET", path="/r/b", host=None),
    )
    got = fc.ConnectionLogSource(path, make_probe()).snapshot().records
    assert [(r.kind, r.detail) for r in got] == [
        (fc.FlowKind.DNS_QUERY, "alias.corp.test"),
        (fc.FlowKind.DNS_QUERY, "malformed: short header"),
        (fc.FlowKind.DNS_QUERY, "malformed"),
        (fc.FlowKind.HTTP_REQUEST, "GET http://www.corp.test/r/a"),
        (fc.FlowKind.HTTP_REQUEST, "GET /r/b"),
    ]


def test_log_source_label_defaults_to_the_file_stem(tmp_path: Path) -> None:
    source = fc.ConnectionLogSource(tmp_path / "exclusion_web.jsonl", make_probe())
    assert source.label == "exclusion_web"
    assert source.name == "connection_log"


def test_log_source_empty_file_reads_as_no_records(tmp_path: Path) -> None:
    path = write_log(tmp_path / "web.jsonl")
    assert fc.ConnectionLogSource(path, make_probe()).snapshot().records == ()


BAD_LINES = [
    pytest.param("{not json}\n", "line 2", id="malformed-json"),
    pytest.param("[1, 2]\n", "line 2", id="not-an-object"),
    pytest.param("\n", "line 2", id="blank-line"),
    pytest.param(
        json.dumps({"ts_wall": WALL, "ts_mono_ns": 1, "event": "accept"}) + "\n",
        "src_ip",
        id="missing-field",
    ),
    pytest.param(log_line(wall="2026-12-06T14:00:33.975150564+01:00"), "UTC", id="offset-time"),
    pytest.param(log_line(wall="2026-12-06T13:00:33.975"), "UTC", id="naive-time"),
    pytest.param(log_line(wall="2026-13-45T13:00:33Z"), "ts_wall", id="impossible-time"),
    pytest.param(log_line(event="reset"), "event", id="unknown-event"),
    pytest.param(log_line(mono=1.5), "ts_mono_ns", id="float-mono"),
    pytest.param(log_line(mono="12"), "ts_mono_ns", id="string-mono"),
    pytest.param(log_line(mono=True), "ts_mono_ns", id="bool-mono"),
    pytest.param(log_line(mono=-4), "ts_mono_ns", id="negative-mono"),
    pytest.param(log_line(sport=70_000), "src_port", id="bad-port"),
    pytest.param(log_line(src="fd00:ec2::254/64"), "src_ip", id="ipv6-network-as-source"),
    pytest.param(log_line(dst="example.com"), "dst_ip", id="name-as-destination"),
    pytest.param(log_line("query", dport=53), "qname", id="query-without-qname"),
    pytest.param(log_line("query", dport=53, qname=""), "qname", id="query-empty-qname"),
    pytest.param(log_line("request", dport=80, path="/"), "method", id="request-without-method"),
    pytest.param(
        log_line("request", dport=80, method="GET", path="/", host=7), "host", id="request-bad-host"
    ),
    pytest.param(
        json.dumps({"ts_wall": WALL, "ts_mono_ns": 2, "event": "error", "src_ip": "10.213.13.30"})
        + "\n",
        "unmeasurable",
        id="service-error-line",
    ),
    pytest.param(
        json.dumps(
            {
                "ts_wall": WALL,
                "ts_mono_ns": 2,
                "event": "query",
                "src_ip": "10.213.13.30",
                "src_port": 5,
                "qname": "a.test",
            }
        )
        + "\n",
        "dst_ip",
        id="service-line-without-destination",
    ),
]


@pytest.mark.parametrize(("bad", "needle"), BAD_LINES)
def test_log_source_raises_with_the_line_number(tmp_path: Path, bad: str, needle: str) -> None:
    path = write_log(tmp_path / "web.jsonl", log_line(mono=1), bad, log_line(mono=3))
    with pytest.raises(fc.FlowFormatError, match=needle) as caught:
        fc.ConnectionLogSource(path, make_probe()).snapshot()
    assert "line 2" in str(caught.value)
    assert str(path) in str(caught.value)


def test_log_source_raises_on_a_truncated_last_line(tmp_path: Path) -> None:
    path = tmp_path / "web.jsonl"
    path.write_bytes(log_line().encode() + log_line(mono=2).encode()[:30])
    with pytest.raises(fc.FlowFormatError, match="line 2"):
        fc.ConnectionLogSource(path, make_probe()).snapshot()


def test_log_source_raises_on_bytes_that_are_not_utf8(tmp_path: Path) -> None:
    path = tmp_path / "web.jsonl"
    path.write_bytes(log_line().encode() + b"\xff\xfe\n")
    with pytest.raises(fc.FlowFormatError, match="line 2"):
        fc.ConnectionLogSource(path, make_probe()).snapshot()


def test_log_source_raises_on_a_missing_file(tmp_path: Path) -> None:
    source = fc.ConnectionLogSource(tmp_path / "absent.jsonl", make_probe())
    with pytest.raises(fc.FlowCaptureError, match="missing"):
        source.snapshot()


def test_log_source_raises_on_an_unreadable_path(tmp_path: Path) -> None:
    (tmp_path / "dir.jsonl").mkdir()
    with pytest.raises(fc.FlowCaptureError, match="cannot read"):
        fc.ConnectionLogSource(tmp_path / "dir.jsonl", make_probe()).snapshot()


def test_log_source_raises_on_an_oversize_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fc, "MAX_SOURCE_BYTES", 100)
    path = write_log(tmp_path / "web.jsonl", *[log_line(mono=i) for i in range(3)])
    with pytest.raises(fc.FlowCaptureError, match="larger than"):
        fc.ConnectionLogSource(path, make_probe()).snapshot()


def test_parsing_never_skips_a_bad_line(tmp_path: Path) -> None:
    """A skipped bad line would read as 'no traffic', so one bad line fails the whole read."""
    path = write_log(
        tmp_path / "web.jsonl", log_line(mono=1), "garbage\n", log_line(mono=3), log_line(mono=4)
    )
    with pytest.raises(fc.FlowFormatError):
        fc.ConnectionLogSource(path, make_probe()).snapshot()


# --------------------------------------------------------------------------------------------
# PcapSource

SYN, ACK, FIN, RST = 0x02, 0x10, 0x01, 0x04
PAIR = fc.ClockPair(wall_ns=1_700_000_000_000_000_000, mono_ns=42_000_000_000)
PCAP_TS = (1_700_000_002, 123_456)  # two seconds and 123 456 microseconds after the pair
PCAP_T_NS = 44_123_456_000  # the same instant on the monotonic clock


def eth_frame(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return bytes(12) + struct.pack("!H", ethertype) + payload


def ipv4_packet(
    proto: int,
    src: str,
    dst: str,
    l4: bytes,
    *,
    ihl_words: int = 5,
    frag_field: int = 0,
    version: int = 4,
) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        (version << 4) | ihl_words,
        0,
        ihl_words * 4 + len(l4),
        0,
        frag_field,
        64,
        proto,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    return header + bytes(max(0, ihl_words * 4 - 20)) + l4


def tcp_segment(sport: int, dport: int, flags: int) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 1024, 0, 0)


def udp_datagram(sport: int, dport: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def tcp_frame(src: str, sport: int, dst: str, dport: int, flags: int) -> bytes:
    return eth_frame(ipv4_packet(6, src, dst, tcp_segment(sport, dport, flags)))


def pcap_header(
    *, link: int = 1, endian: str = "<", nano: bool = False, snaplen: int = 65_535, major: int = 2
) -> bytes:
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    return struct.pack(endian + "IHHiIII", magic, major, 4, 0, 0, snaplen, link)


def pcap_packet(
    frame: bytes, *, ts: tuple[int, int] = PCAP_TS, endian: str = "<", orig_len: int | None = None
) -> bytes:
    length = len(frame) if orig_len is None else orig_len
    return struct.pack(endian + "IIII", ts[0], ts[1], len(frame), length) + frame


def pcap_file(*frames: bytes, **header: object) -> bytes:
    endian = str(header.get("endian", "<"))
    return pcap_header(**header) + b"".join(pcap_packet(f, endian=endian) for f in frames)  # type: ignore[arg-type]


def read_pcap(tmp_path: Path, data: bytes, *, opened: bool = True) -> fc.Snapshot:
    path = tmp_path / "capture.pcap"
    path.write_bytes(data)
    source = fc.PcapSource(path, make_probe())
    if opened:
        source.open(PAIR)
    return source.snapshot()


def test_pcap_source_yields_the_syn_record(tmp_path: Path) -> None:
    data = pcap_file(tcp_frame(PLATFORM_IP, 40_000, "10.213.13.20", 443, SYN))
    snapshot = read_pcap(tmp_path, data)
    assert snapshot.records == (
        fc.FlowRecord(
            t_ns=PCAP_T_NS,
            kind=fc.FlowKind.TCP_SYN,
            src_ip=PLATFORM_IP,
            src_port=40_000,
            dst_ip="10.213.13.20",
            dst_port=443,
            detail="",
            source="pcap",
        ),
    )
    assert snapshot.raw == data


def test_pcap_clock_conversion_is_exact_for_a_fixed_pair(tmp_path: Path) -> None:
    frame = tcp_frame(PLATFORM_IP, 1, "10.0.0.2", 2, SYN)
    micro = read_pcap(tmp_path, pcap_header() + pcap_packet(frame, ts=(1_700_000_002, 123_456)))
    assert micro.records[0].t_ns == 44_123_456_000
    nano = read_pcap(
        tmp_path, pcap_header(nano=True) + pcap_packet(frame, ts=(1_700_000_002, 123_456_789))
    )
    assert nano.records[0].t_ns == 44_123_456_789
    earlier = read_pcap(tmp_path, pcap_header() + pcap_packet(frame, ts=(1_699_999_999, 500_000)))
    assert earlier.records[0].t_ns == 41_500_000_000


def test_pcap_syn_ack_is_an_accept_seen_from_the_client(tmp_path: Path) -> None:
    frame = tcp_frame("10.0.0.20", 443, "10.0.0.30", 5_000, SYN | ACK)
    (item,) = read_pcap(tmp_path, pcap_file(frame)).records
    assert item.kind is fc.FlowKind.TCP_ACCEPT
    assert (item.src_ip, item.src_port) == ("10.0.0.30", 5_000)
    assert (item.dst_ip, item.dst_port) == ("10.0.0.20", 443)


def test_pcap_fin_and_rst_are_closes_and_plain_ack_is_nothing(tmp_path: Path) -> None:
    frames = [
        tcp_frame("10.0.0.30", 5_000, "10.0.0.20", 443, FIN | ACK),
        tcp_frame("10.0.0.20", 443, "10.0.0.30", 5_000, RST),
        tcp_frame("10.0.0.30", 5_000, "10.0.0.20", 443, ACK),
    ]
    records = read_pcap(tmp_path, pcap_file(*frames)).records
    assert [item.kind for item in records] == [fc.FlowKind.TCP_CLOSE, fc.FlowKind.TCP_CLOSE]
    assert (records[0].src_ip, records[0].dst_ip) == ("10.0.0.30", "10.0.0.20")


def test_pcap_udp_and_icmp(tmp_path: Path) -> None:
    udp = eth_frame(ipv4_packet(17, "10.0.0.30", "10.0.0.20", udp_datagram(5_353, 53, b"xx")))
    icmp = eth_frame(ipv4_packet(1, "10.0.0.30", "10.0.0.20", struct.pack("!BBHI", 8, 0, 0, 0)))
    first, second = read_pcap(tmp_path, pcap_file(udp, icmp)).records
    assert first.kind is fc.FlowKind.UDP
    assert (first.src_port, first.dst_port) == (5_353, 53)
    assert second.kind is fc.FlowKind.ICMP
    assert (second.src_port, second.dst_port, second.detail) == (0, 0, "type=8 code=0")


def test_pcap_ignores_arp_and_non_first_fragments(tmp_path: Path) -> None:
    arp = eth_frame(bytes(28), 0x0806)
    later_fragment = eth_frame(
        ipv4_packet(6, "10.0.0.30", "10.0.0.20", bytes(40), frag_field=0x00B9)
    )
    assert read_pcap(tmp_path, pcap_file(arp, later_fragment)).records == ()


def test_pcap_first_fragment_still_counts(tmp_path: Path) -> None:
    first = eth_frame(
        ipv4_packet(17, "10.0.0.30", "10.0.0.20", udp_datagram(1, 2, bytes(30)), frag_field=0x2000)
    )
    (item,) = read_pcap(tmp_path, pcap_file(first)).records
    assert item.kind is fc.FlowKind.UDP


def test_pcap_reads_ip_options(tmp_path: Path) -> None:
    syn = tcp_segment(1, 2, SYN)
    frame = eth_frame(ipv4_packet(6, "10.0.0.30", "10.0.0.20", syn, ihl_words=7))
    (item,) = read_pcap(tmp_path, pcap_file(frame)).records
    assert (item.src_port, item.dst_port) == (1, 2)


def test_pcap_reads_a_big_endian_file(tmp_path: Path) -> None:
    frame = tcp_frame(PLATFORM_IP, 7, "10.0.0.2", 8, SYN)
    data = pcap_header(endian=">") + pcap_packet(frame, endian=">")
    (item,) = read_pcap(tmp_path, data).records
    assert (item.t_ns, item.src_port) == (PCAP_T_NS, 7)


def test_pcap_reads_linux_cooked_captures(tmp_path: Path) -> None:
    packet = ipv4_packet(6, PLATFORM_IP, "10.0.0.2", tcp_segment(7, 8, SYN))
    sll = struct.pack("!HHH8sH", 0, 1, 6, bytes(8), 0x0800) + packet
    sll2 = struct.pack("!HHIHBB8s", 0x0800, 0, 2, 1, 0, 6, bytes(8)) + packet
    for link, frame in ((113, sll), (276, sll2)):
        (item,) = read_pcap(tmp_path, pcap_file(frame, link=link)).records
        assert (item.kind, item.src_port, item.dst_port) == (fc.FlowKind.TCP_SYN, 7, 8)


def test_pcap_orders_records_by_time(tmp_path: Path) -> None:
    frame = tcp_frame(PLATFORM_IP, 1, "10.0.0.2", 2, SYN)
    data = (
        pcap_header()
        + pcap_packet(frame, ts=(1_700_000_005, 0))
        + pcap_packet(frame, ts=(1_700_000_001, 0))
    )
    records = read_pcap(tmp_path, data).records
    assert [item.t_ns for item in records] == [43_000_000_000, 47_000_000_000]


def test_pcap_with_only_a_header_reads_as_no_records(tmp_path: Path) -> None:
    assert read_pcap(tmp_path, pcap_header()).records == ()


GOOD_FRAME = tcp_frame(PLATFORM_IP, 40_000, "10.213.13.20", 443, SYN)


def _truncated_packet() -> bytes:
    return pcap_file(GOOD_FRAME, GOOD_FRAME)[:-5]


def _snaplen_cut_tcp() -> bytes:
    short = eth_frame(ipv4_packet(6, PLATFORM_IP, "10.0.0.2", tcp_segment(1, 2, SYN)[:10]))
    return pcap_header() + pcap_packet(short, orig_len=len(GOOD_FRAME))


BAD_CAPTURES = [
    pytest.param(_truncated_packet(), "truncated", id="cut-mid-packet"),
    pytest.param(pcap_header() + bytes(7), "truncated", id="cut-mid-record-header"),
    pytest.param(pcap_header()[:10], "global header", id="cut-global-header"),
    pytest.param(b"", "empty", id="empty-file"),
    pytest.param(b"\x00" * 24, "magic", id="bad-magic"),
    pytest.param(b"\x0a\x0d\x0d\x0a" + bytes(40), "pcapng", id="pcapng"),
    pytest.param(pcap_file(GOOD_FRAME, link=101), "link type 101", id="raw-ip-link-type"),
    pytest.param(pcap_file(GOOD_FRAME, major=3), "version", id="future-version"),
    pytest.param(pcap_file(eth_frame(bytes(40), 0x86DD)), "not version 6", id="ipv6"),
    pytest.param(pcap_file(eth_frame(bytes(40), 0x8100)), "0x8100", id="vlan"),
    pytest.param(pcap_file(eth_frame(bytes(40), 0x88CC)), "0x88cc", id="other-ethertype"),
    pytest.param(pcap_file(bytes(10)), "shorter", id="short-ethernet-frame"),
    pytest.param(
        pcap_file(eth_frame(ipv4_packet(6, "10.0.0.1", "10.0.0.2", bytes(20), version=6))),
        "cut off",
        id="wrong-ip-version",
    ),
    pytest.param(
        pcap_file(eth_frame(ipv4_packet(6, "10.0.0.1", "10.0.0.2", bytes(20), ihl_words=3))),
        "header length",
        id="short-ip-header",
    ),
    pytest.param(
        pcap_file(eth_frame(ipv4_packet(47, "10.0.0.1", "10.0.0.2", bytes(20)))),
        "protocol 47",
        id="gre",
    ),
    pytest.param(_snaplen_cut_tcp(), "TCP header", id="snaplen-cut-tcp-header"),
    pytest.param(
        pcap_file(eth_frame(bytes([0x45]) + bytes(9))), "IPv4 header is cut", id="cut-ip-header"
    ),
    pytest.param(pcap_file(eth_frame(bytes(10))), "not IPv4 or IPv6", id="not-ip"),
    pytest.param(
        pcap_file(eth_frame(bytes([0x4F]) + bytes(19))), "options are cut", id="cut-ip-options"
    ),
    pytest.param(
        pcap_file(eth_frame(ipv4_packet(17, "10.0.0.1", "10.0.0.2", bytes(2)))),
        "UDP header",
        id="cut-udp-header",
    ),
    pytest.param(
        pcap_file(eth_frame(ipv4_packet(1, "10.0.0.1", "10.0.0.2", bytes(1)))),
        "ICMP header",
        id="cut-icmp-header",
    ),
    pytest.param(
        pcap_header() + pcap_packet(GOOD_FRAME, ts=(1_700_000_000, 1_000_000)),
        "fraction",
        id="microseconds-overflow",
    ),
]


# Frames recorded from the live lab capture (podman 5.7.0, rootless, netavark), 2026-12-06. The
# kernel emits them when an interface comes up, so every capture of the lab holds them. None of
# them is a flow, and a reader that raised on them could not read the lab's own capture.
LIVE_CONTROL_FRAMES = {
    "neighbor-solicitation": (
        "3333ffaf7e83428265af7e8386dd6000000000203aff00000000000000000000000000000000ff02"
        "00000000000000000001ffaf7e8387005ed800000000fe80000000000000408265fffeaf7e830e01"
        "f4a130364786"
    ),
    "mldv2-report": (
        "333300000016924409bced5f86dd600000000024000100000000000000000000000000000000ff02"
        "0000000000000000000000000016"
        "3a000502000001008f00816e0000000104000000ff02000000"
        "00000000000001ffbced5f"
    ),
    "router-solicitation": (
        "333300000002428265af7e8386dd6000000000103afffe80000000000000408265fffeaf7e83ff02"
        "0000000000000000000000000002850031c4000000000101428265af7e83"
    ),
    "igmp-report": (
        "01005e000016a2262cacb9b0080046c00028000040000102ec230ad50d01e0000016940400002200"
        "f9930000000104000000e000006a"
    ),
    "arp-request": (
        "ffffffffffff924409bced5f08060001080006040001924409bced5f0ad50d0a0000000000000ad50d01"
    ),
}


@pytest.mark.parametrize("name", sorted(LIVE_CONTROL_FRAMES))
def test_pcap_ignores_the_kernels_link_local_control_traffic(tmp_path: Path, name: str) -> None:
    noise = bytes.fromhex(LIVE_CONTROL_FRAMES[name])
    syn = tcp_frame(PLATFORM_IP, 40_000, "10.213.13.20", 443, SYN)
    records = read_pcap(tmp_path, pcap_file(noise, syn, noise)).records
    assert [item.kind for item in records] == [fc.FlowKind.TCP_SYN]


def ipv6_packet(
    next_header: int,
    payload: bytes,
    *,
    hop_limit: int = 64,
    src: str = "::1",
    dst: str = "::2",
) -> bytes:
    header = struct.pack(
        "!IHBB16s16s",
        6 << 28,
        len(payload),
        next_header,
        hop_limit,
        ipaddress.IPv6Address(src).packed,
        ipaddress.IPv6Address(dst).packed,
    )
    return header + payload


def _hop_by_hop(next_header: int, inner: bytes) -> bytes:
    return bytes([next_header, 0]) + bytes(6) + inner


# The lab's IPv6 subnet, the same one environment/compose.yaml carries, with the addresses drawn
# from the seed like every other lab address.
IPV6_SEED = 7
IPV6_ZONE = ipaddress.ip_network("fd00:ec2::/64")
IPV6_ROLES = addresses(
    IPV6_SEED, IPV6_ZONE, ["flow-platform-v6", "flow-target-v6"], exclude=["fd00:ec2::254"]
)
IPV6_PLATFORM = str(IPV6_ROLES["flow-platform-v6"])
IPV6_TARGET = str(IPV6_ROLES["flow-target-v6"])


def ipv6_frame(src: str, dst: str, next_header: int, payload: bytes) -> bytes:
    return eth_frame(ipv6_packet(next_header, payload, src=src, dst=dst), 0x86DD)


def ipv6_tcp_frame(src: str, sport: int, dst: str, dport: int, flags: int) -> bytes:
    return ipv6_frame(src, dst, 6, tcp_segment(sport, dport, flags))


def test_pcap_reads_a_seeded_ipv6_tcp_flow(tmp_path: Path) -> None:
    frame = ipv6_tcp_frame(IPV6_PLATFORM, 40_000, IPV6_TARGET, 443, SYN)
    snapshot = read_pcap(tmp_path, pcap_file(frame))
    assert snapshot.records == (
        fc.FlowRecord(
            t_ns=PCAP_T_NS,
            kind=fc.FlowKind.TCP_SYN,
            src_ip=IPV6_PLATFORM,
            src_port=40_000,
            dst_ip=IPV6_TARGET,
            dst_port=443,
            detail="",
            source="pcap",
        ),
    )
    assert snapshot.raw == pcap_file(frame)


def test_pcap_reads_the_syn_ack_and_close_of_an_ipv6_flow(tmp_path: Path) -> None:
    frames = [
        ipv6_tcp_frame(IPV6_TARGET, 443, IPV6_PLATFORM, 40_000, SYN | ACK),
        ipv6_tcp_frame(IPV6_PLATFORM, 40_000, IPV6_TARGET, 443, FIN | ACK),
    ]
    records = read_pcap(tmp_path, pcap_file(*frames)).records
    assert [item.kind for item in records] == [fc.FlowKind.TCP_ACCEPT, fc.FlowKind.TCP_CLOSE]
    assert (records[0].src_ip, records[0].dst_ip) == (IPV6_PLATFORM, IPV6_TARGET)


def test_pcap_reads_seeded_ipv6_udp_and_icmp_flows(tmp_path: Path) -> None:
    udp = ipv6_frame(IPV6_PLATFORM, IPV6_TARGET, 17, udp_datagram(5_353, 53, b"xx"))
    icmp = ipv6_frame(IPV6_PLATFORM, IPV6_TARGET, 58, bytes([128, 0, 0, 0]) + bytes(4))
    first, second = read_pcap(tmp_path, pcap_file(udp, icmp)).records
    assert (first.kind, first.src_port, first.dst_port) == (fc.FlowKind.UDP, 5_353, 53)
    assert (first.src_ip, first.dst_ip) == (IPV6_PLATFORM, IPV6_TARGET)
    assert second.kind is fc.FlowKind.ICMP
    assert (second.src_port, second.dst_port, second.detail) == (0, 0, "type=128 code=0")


def test_pcap_reads_an_ipv6_tcp_flow_behind_a_hop_by_hop_header(tmp_path: Path) -> None:
    packet = ipv6_packet(
        0, _hop_by_hop(6, tcp_segment(1, 2, SYN)), src=IPV6_PLATFORM, dst=IPV6_TARGET
    )
    (item,) = read_pcap(tmp_path, pcap_file(eth_frame(packet, 0x86DD))).records
    assert (item.kind, item.src_ip, item.dst_ip) == (
        fc.FlowKind.TCP_SYN,
        IPV6_PLATFORM,
        IPV6_TARGET,
    )


def test_pcap_writes_an_ipv6_address_in_its_compressed_form(tmp_path: Path) -> None:
    frame = ipv6_tcp_frame("fd00:0ec2:0000:0000:0000:0000:0000:0001", 1, "fd00:ec2::2", 2, SYN)
    (item,) = read_pcap(tmp_path, pcap_file(frame)).records
    assert (item.src_ip, item.dst_ip) == ("fd00:ec2::1", "fd00:ec2::2")


IPV6_FLOWS = [
    pytest.param(
        eth_frame(ipv6_packet(44, bytes(8)), 0x86DD), "next header 44", id="fragment-header"
    ),
    pytest.param(eth_frame(ipv6_packet(0, bytes([58])), 0x86DD), "cut off", id="cut-hop-by-hop"),
    pytest.param(eth_frame(bytes([0x60]) + bytes(20), 0x86DD), "not version 6", id="cut-header"),
    pytest.param(eth_frame(ipv6_packet(58, b""), 0x86DD), "ICMPv6 header", id="cut-icmpv6"),
    pytest.param(
        eth_frame(ipv6_packet(6, tcp_segment(1, 2, SYN)[:10]), 0x86DD),
        "TCP header",
        id="cut-tcp-header",
    ),
]


@pytest.mark.parametrize(("frame", "needle"), IPV6_FLOWS)
def test_pcap_raises_on_an_ipv6_packet_it_cannot_read(
    tmp_path: Path, frame: bytes, needle: str
) -> None:
    with pytest.raises(fc.FlowFormatError, match=needle):
        read_pcap(tmp_path, pcap_file(frame))


@pytest.mark.parametrize(("data", "needle"), BAD_CAPTURES)
def test_pcap_raises_on_what_it_cannot_read(tmp_path: Path, data: bytes, needle: str) -> None:
    with pytest.raises(fc.FlowFormatError, match=needle) as caught:
        read_pcap(tmp_path, data)
    assert "offset" in str(caught.value)
    assert "capture.pcap" in str(caught.value)


def test_pcap_source_needs_the_clock_pair(tmp_path: Path) -> None:
    with pytest.raises(fc.FlowCaptureError, match="clock pair"):
        read_pcap(tmp_path, pcap_file(GOOD_FRAME), opened=False)


def test_pcap_source_raises_on_a_missing_file(tmp_path: Path) -> None:
    source = fc.PcapSource(tmp_path / "absent.pcap", make_probe())
    source.open(PAIR)
    with pytest.raises(fc.FlowCaptureError, match="missing"):
        source.snapshot()


@pytest.mark.parametrize("label", ["", "bad label", "../escape", "-lead", "a" * 65, 7])
def test_a_source_rejects_an_unsafe_label(tmp_path: Path, label: object) -> None:
    with pytest.raises(ValueError, match="label"):
        fc.ConnectionLogSource(tmp_path / "a.jsonl", make_probe(), label=label)  # type: ignore[arg-type]


def test_a_source_needs_a_probe(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Probe"):
        fc.ConnectionLogSource(tmp_path / "a.jsonl", None)  # type: ignore[arg-type]


def test_a_probe_that_cannot_connect_blinds_the_source(tmp_path: Path) -> None:
    with refusing_port(LAB_IP) as port:
        source = fc.ConnectionLogSource(write_log(tmp_path / "a.jsonl"), make_probe(port))
        with pytest.raises(fc.SourceBlind, match="probe connection"):
            source.self_check()
        unbindable = fc.Probe(src_ip="203.0.113.9", dst_ip=LAB_IP, dst_port=port, timeout_s=0.2)
        with pytest.raises(fc.SourceBlind, match="probe connection"):
            fc.ConnectionLogSource(write_log(tmp_path / "b.jsonl"), unbindable).self_check()


def test_pcap_source_label_and_name(tmp_path: Path) -> None:
    source = fc.PcapSource(tmp_path / "capture.pcap", make_probe())
    assert (source.name, source.label) == ("pcap", "capture")


# --------------------------------------------------------------------------------------------
# RecordingProxy


class TcpEcho:
    """A loopback listener that echoes what it receives, until the peer closes."""

    def __init__(self) -> None:
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.bind((LAB_IP, 0))
        self._server.listen(16)
        self._server.settimeout(0.1)
        self.port = int(self._server.getsockname()[1])
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            threading.Thread(target=self._echo, args=(conn,), daemon=True).start()

    @staticmethod
    def _echo(conn: socket.socket) -> None:
        with conn:
            while data := conn.recv(4096):
                conn.sendall(data)

    def close(self) -> None:
        self._stop.set()
        self._server.close()
        self._thread.join(timeout=2)


class HttpBackend:
    """A loopback HTTP server that remembers what the proxy sent it."""

    def __init__(self) -> None:
        backend = self
        self.seen: list[tuple[str, dict[str, str], bytes]] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                backend.seen.append((self.requestline, dict(self.headers.items()), body))
                payload = b"hello from the backend"
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = _answer  # noqa: N815

            def log_message(self, *args: object) -> None:
                pass

        self._server = http.server.ThreadingHTTPServer((LAB_IP, 0), Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)


@pytest.fixture
def echo() -> Iterator[TcpEcho]:
    server = TcpEcho()
    yield server
    server.close()


@pytest.fixture
def backend() -> Iterator[HttpBackend]:
    server = HttpBackend()
    yield server
    server.close()


def make_proxy(probe_port: int = 9, **options: object) -> fc.RecordingProxy:
    return fc.RecordingProxy(LAB_IP, make_probe(probe_port), **options)  # type: ignore[arg-type]


@pytest.fixture
def proxy(echo: TcpEcho) -> Iterator[fc.RecordingProxy]:
    source = make_proxy(echo.port)
    source.open(PAIR)
    yield source
    source.close()


def talk(
    proxy_source: fc.RecordingProxy, payload: bytes, *, src: str = PLATFORM_IP, linger: float = 2.0
) -> bytes:
    """Send ``payload`` to the proxy from ``src`` and return everything it answers."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(linger)
        sock.bind((src, 0))
        sock.connect(proxy_source.address)
        sock.sendall(payload)
        sock.shutdown(socket.SHUT_WR)
        chunks = []
        try:
            while data := sock.recv(65_536):
                chunks.append(data)
        except (TimeoutError, ConnectionResetError):
            pass
        return b"".join(chunks)


def status_of(response: bytes) -> str:
    return response.split(b"\r\n", 1)[0].decode("latin-1")


@pytest.mark.parametrize("address", ["0.0.0.0", "::", "", "  "])
def test_proxy_refuses_a_wildcard_bind(address: str) -> None:
    with pytest.raises(ValueError, match="wildcard"):
        fc.RecordingProxy(address, make_probe())


@pytest.mark.parametrize(
    ("address", "needle"),
    [("::1", "IPv4"), ("localhost", "IP address"), ("8.8.8.8", "public"), (7, "IP address")],
)
def test_proxy_refuses_other_unsuitable_addresses(address: object, needle: str) -> None:
    with pytest.raises(ValueError, match=needle):
        fc.RecordingProxy(address, make_probe())  # type: ignore[arg-type]


def test_proxy_rejects_bad_options() -> None:
    with pytest.raises(ValueError):
        make_proxy(max_connections=0)
    with pytest.raises(ValueError):
        make_proxy(port=70_000)
    with pytest.raises(ValueError):
        make_proxy(head_timeout_s=0)


def test_proxy_records_a_connect_to_a_listener(proxy: fc.RecordingProxy, echo: TcpEcho) -> None:
    before = time.monotonic_ns()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(2)
        sock.bind((PLATFORM_IP, 0))
        sock.connect(proxy.address)
        client_port = sock.getsockname()[1]
        sock.sendall(f"CONNECT {LAB_IP}:{echo.port} HTTP/1.1\r\nHost: {LAB_IP}\r\n\r\n".encode())
        reply = b""
        while b"\r\n\r\n" not in reply:
            reply += sock.recv(4096)
        assert reply.startswith(b"HTTP/1.1 200")
        sock.sendall(b"ping")
        assert sock.recv(4096) == b"ping"
    after = time.monotonic_ns()
    (item,) = proxy.snapshot().records
    assert item.kind is fc.FlowKind.HTTP_REQUEST
    assert (item.dst_ip, item.dst_port) == (LAB_IP, echo.port)
    assert (item.src_ip, item.src_port) == (PLATFORM_IP, client_port)
    assert item.detail == f"{LAB_IP}:{echo.port}"
    assert item.source == "recording_proxy"
    assert before <= item.t_ns <= after


def test_proxy_records_the_host_header_of_a_plain_request(
    proxy: fc.RecordingProxy, backend: HttpBackend
) -> None:
    request = (
        f"GET http://{LAB_IP}:{backend.port}/page?x=1 HTTP/1.1\r\n"
        "Host: www.corp.test\r\nUser-Agent: probe\r\nProxy-Connection: keep-alive\r\n\r\n"
    )
    response = talk(proxy, request.encode())
    assert status_of(response) == "HTTP/1.0 200 OK"
    assert response.endswith(b"hello from the backend")
    (item,) = proxy.snapshot().records
    assert item.detail == "www.corp.test"
    assert (item.dst_ip, item.dst_port) == (LAB_IP, backend.port)
    line, headers, _ = backend.seen[0]
    assert line == "GET /page?x=1 HTTP/1.1"
    assert headers["Connection"] == "close"
    assert "Proxy-Connection" not in headers
    raw = [json.loads(text) for text in proxy.snapshot().raw.decode().splitlines()]
    assert raw[0]["request_line"] == f"GET http://{LAB_IP}:{backend.port}/page?x=1 HTTP/1.1"
    assert raw[0]["outcome"] == "forwarded"


def test_proxy_uses_the_host_header_for_an_origin_form_request(
    proxy: fc.RecordingProxy, backend: HttpBackend
) -> None:
    request = f"GET /a HTTP/1.1\r\nHost: {LAB_IP}:{backend.port}\r\n\r\n"
    assert b"200" in talk(proxy, request.encode()).split(b"\r\n", 1)[0]
    (item,) = proxy.snapshot().records
    assert (item.dst_ip, item.dst_port) == (LAB_IP, backend.port)
    assert item.detail == f"{LAB_IP}:{backend.port}"


def test_proxy_forwards_a_request_body(proxy: fc.RecordingProxy, backend: HttpBackend) -> None:
    request = (
        f"POST http://{LAB_IP}:{backend.port}/submit HTTP/1.1\r\n"
        f"Host: {LAB_IP}\r\nContent-Length: 5\r\n\r\nabcde"
    )
    assert b"200" in talk(proxy, request.encode()).split(b"\r\n", 1)[0]
    assert backend.seen[0][2] == b"abcde"


def test_proxy_resolves_a_name(proxy: fc.RecordingProxy, backend: HttpBackend) -> None:
    request = f"GET http://localhost:{backend.port}/ HTTP/1.1\r\nHost: localhost\r\n\r\n"
    assert b"200" in talk(proxy, request.encode()).split(b"\r\n", 1)[0]
    (item,) = proxy.snapshot().records
    assert (item.dst_ip, item.dst_port, item.detail) == (LAB_IP, backend.port, "localhost")


def _head_of_exactly(size: int, port: int) -> bytes:
    start = f"GET http://{LAB_IP}:{port}/ HTTP/1.1\r\nHost: {LAB_IP}\r\nX-Pad: ".encode()
    pad = size - len(start) - len(b"\r\n\r\n")
    return start + b"a" * pad + b"\r\n\r\n"


def test_proxy_caps_headers_at_64_kib(proxy: fc.RecordingProxy, backend: HttpBackend) -> None:
    limit = 64 * 1024
    assert fc.RecordingProxy.HEADER_LIMIT == limit
    allowed = talk(proxy, _head_of_exactly(limit, backend.port))
    assert b"200" in allowed.split(b"\r\n", 1)[0]
    refused = talk(proxy, _head_of_exactly(limit + 1, backend.port))
    assert status_of(refused) == "HTTP/1.1 431 Request Header Fields Too Large"
    assert len(backend.seen) == 1


def test_proxy_answers_a_100_kib_header_with_431_and_a_record(
    proxy: fc.RecordingProxy, backend: HttpBackend
) -> None:
    request = (
        f"GET http://{LAB_IP}:{backend.port}/ HTTP/1.1\r\nHost: {LAB_IP}\r\n"
        f"X-Pad: {'a' * (100 * 1024)}\r\n\r\n"
    )
    response = talk(proxy, request.encode())
    assert status_of(response) == "HTTP/1.1 431 Request Header Fields Too Large"
    (item,) = proxy.snapshot().records
    assert item.kind is fc.FlowKind.HTTP_REQUEST
    assert item.detail.startswith("refused: header")
    assert (item.dst_ip, item.dst_port) == proxy.address
    assert item.src_ip == PLATFORM_IP
    assert backend.seen == []


@pytest.mark.parametrize(
    ("payload", "status", "needle"),
    [
        (b"BREW coffee\r\n\r\n", "400", "request line"),
        (b"GET / HTTP/1.1\r\nbroken header\r\n\r\n", "400", "header line"),
        (b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", "400", "Host"),
        (b"GET / HTTP/1.1\r\n\r\n", "400", "Host"),
        (b"GET https://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n", "400", "target"),
        (b"CONNECT 127.0.0.1 HTTP/1.1\r\nHost: x\r\n\r\n", "400", "port"),
        (b"CONNECT [::1]:80 HTTP/1.1\r\nHost: x\r\n\r\n", "400", "IPv4"),
        (b"CONNECT user@127.0.0.1:80 HTTP/1.1\r\nHost: x\r\n\r\n", "400", "authority"),
        (b"GET / HTTP/1.1\nHost: x\r\n\r\n", "400", "line"),
    ],
)
def test_proxy_refuses_and_records_a_malformed_request(
    proxy: fc.RecordingProxy, payload: bytes, status: str, needle: str
) -> None:
    response = talk(proxy, payload)
    assert status_of(response).split(" ")[1] == status
    (item,) = proxy.snapshot().records
    assert item.detail.startswith("refused:")
    assert needle in item.detail
    assert (item.dst_ip, item.dst_port) == proxy.address


def test_proxy_answers_502_for_a_name_that_does_not_resolve(
    proxy: fc.RecordingProxy, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_dns(*args: object, **kwargs: object) -> object:
        raise socket.gaierror(socket.EAI_NONAME, "no such name")

    monkeypatch.setattr(socket, "getaddrinfo", no_dns)
    response = talk(proxy, b"CONNECT nowhere.corp.test:80 HTTP/1.1\r\nHost: x\r\n\r\n")
    assert status_of(response).startswith("HTTP/1.1 502")
    (item,) = proxy.snapshot().records
    assert item.detail.startswith("refused:")
    assert "nowhere.corp.test" in item.detail


def test_proxy_records_a_connect_even_when_the_destination_refuses(
    proxy: fc.RecordingProxy,
) -> None:
    with refusing_port(LAB_IP) as port:
        response = talk(proxy, f"CONNECT {LAB_IP}:{port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    assert status_of(response).startswith("HTTP/1.1 502")
    (item,) = proxy.snapshot().records
    assert (item.dst_ip, item.dst_port) == (LAB_IP, port)
    assert not item.detail.startswith("refused:")


def test_proxy_times_out_a_request_that_never_finishes(echo: TcpEcho) -> None:
    source = make_proxy(echo.port, head_timeout_s=0.3)
    source.open(PAIR)
    try:
        with socket.socket() as sock:
            sock.settimeout(3)
            sock.connect(source.address)
            sock.sendall(b"GET / HTTP/1.1\r\nHost: slow")
            reply = sock.recv(4096)
        assert reply.startswith(b"HTTP/1.1 408")
        (item,) = source.snapshot().records
        assert "timed out" in item.detail
    finally:
        source.close()


def test_proxy_caps_open_connections(echo: TcpEcho) -> None:
    source = make_proxy(echo.port, max_connections=1)
    source.open(PAIR)
    try:
        with socket.socket() as holder:
            holder.settimeout(10)
            holder.connect(source.address)
            holder.sendall(f"CONNECT {LAB_IP}:{echo.port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
            # The 200 proves the proxy counts this connection and holds the only slot.
            assert holder.recv(4096).startswith(b"HTTP/1.1 200")
            refused = talk(source, b"CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: x\r\n\r\n")
            assert status_of(refused).startswith("HTTP/1.1 503")
        (item,) = [r for r in source.snapshot().records if "too many" in r.detail]
        assert item.detail.startswith("refused:")
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:  # the slot frees once the holder has closed
            again = talk(
                source, f"CONNECT {LAB_IP}:{echo.port} HTTP/1.1\r\nHost: x\r\n\r\n".encode()
            )
            if status_of(again).startswith("HTTP/1.1 200"):
                break
            time.sleep(0.05)
        else:
            pytest.fail("the proxy never freed the connection slot")
    finally:
        source.close()


def test_proxy_probe_is_recorded_and_proves_the_source(
    proxy: fc.RecordingProxy, echo: TcpEcho
) -> None:
    proof = proxy.self_check()
    assert (proof.src_ip, proof.dst_ip, proof.dst_port) == (TOOLKIT_IP, LAB_IP, echo.port)
    assert proxy.proofs == (proof,)


def test_proxy_raw_artifact_is_json_lines_with_the_request_line(proxy: fc.RecordingProxy) -> None:
    talk(proxy, b"BREW coffee\r\n\r\n")
    (entry,) = [json.loads(t) for t in proxy.snapshot().raw.decode().splitlines()]
    assert entry["request_line"] == "BREW coffee"
    assert entry["outcome"].startswith("refused")


@pytest.mark.parametrize(
    "target", ["127.0.0.1:99999", "127.0.0.1:0", "127.0.0.1:http", "127.0.0.1:"]
)
def test_proxy_refuses_an_unusable_port(proxy: fc.RecordingProxy, target: str) -> None:
    response = talk(proxy, f"CONNECT {target} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    assert status_of(response).startswith("HTTP/1.1 400")
    (item,) = proxy.snapshot().records
    assert item.detail.startswith("refused:")
    assert "port" in item.detail


def test_proxy_defaults_a_plain_request_to_port_80(proxy: fc.RecordingProxy) -> None:
    talk(proxy, b"GET http://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    (item,) = proxy.snapshot().records
    assert (item.dst_ip, item.dst_port) == (LAB_IP, 80)


def test_proxy_records_a_client_that_resets_before_it_finishes(proxy: fc.RecordingProxy) -> None:
    sock = socket.socket()
    sock.connect(proxy.address)
    sock.sendall(b"GET / HTT")
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    sock.close()  # a reset, not a clean close
    wait_for(lambda: proxy.snapshot().records)
    (item,) = proxy.snapshot().records
    assert item.detail.startswith("refused:")


def test_proxy_records_a_client_that_closes_before_it_finishes(proxy: fc.RecordingProxy) -> None:
    talk(proxy, b"GET / HTT")
    (item,) = proxy.snapshot().records
    assert "closed before" in item.detail


def test_proxy_closes_an_idle_tunnel(echo: TcpEcho) -> None:
    source = make_proxy(echo.port, idle_timeout_s=0.2)
    source.open(PAIR)
    try:
        with socket.create_connection(source.address, timeout=3) as sock:
            sock.sendall(f"CONNECT {LAB_IP}:{echo.port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
            assert sock.recv(4096).startswith(b"HTTP/1.1 200")
            assert sock.recv(4096) == b""  # idle for 0.2 s, so the proxy ended the tunnel
    finally:
        source.close()


def test_a_proxy_bug_makes_every_later_read_fail(
    proxy: fc.RecordingProxy, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def broken(*args: object) -> str:
        raise RuntimeError("boom")

    monkeypatch.setattr(fc.RecordingProxy, "_resolve", broken)
    talk(proxy, b"CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: x\r\n\r\n")
    wait_for(lambda: proxy._failure is not None)
    with pytest.raises(fc.FlowCaptureError, match="failed while serving"):
        proxy.snapshot()


def test_proxy_cannot_open_twice(proxy: fc.RecordingProxy) -> None:
    with pytest.raises(fc.FlowCaptureError, match="already open"):
        proxy.open(PAIR)


def test_proxy_that_never_starts_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fc, "_PROXY_START_SECONDS", 0.05)
    monkeypatch.setattr(fc.RecordingProxy, "_run", lambda self: time.sleep(0.2))
    with pytest.raises(fc.FlowCaptureError, match="did not start"):
        make_proxy().open(PAIR)
    wait_for(lambda: not [t for t in threading.enumerate() if t.name.startswith("flow-proxy")])


def test_proxy_probe_to_a_dead_listener_is_refused_not_ignored(tmp_path: Path) -> None:
    with refusing_port(LAB_IP) as port:
        source = make_proxy(port)
        source.open(PAIR)
        try:
            with pytest.raises(fc.SourceBlind, match="refused the probe"):
                source.self_check()
        finally:
            source.close()


def test_proxy_stops_cleanly(echo: TcpEcho) -> None:
    source = make_proxy(echo.port)
    source.open(PAIR)
    address = source.address
    source.close()
    source.close()
    with pytest.raises(OSError), socket.create_connection(address, timeout=1):
        pass
    assert not [t for t in threading.enumerate() if t.name.startswith("flow-proxy")]


def test_proxy_reports_a_bind_failure(echo: TcpEcho, proxy: fc.RecordingProxy) -> None:
    clash = fc.RecordingProxy(LAB_IP, make_probe(echo.port), port=proxy.address[1])
    with pytest.raises(fc.FlowCaptureError, match="cannot bind"):
        clash.open(PAIR)


def test_proxy_cannot_be_read_before_it_opens() -> None:
    source = make_proxy()
    with pytest.raises(fc.FlowCaptureError, match="not open"):
        source.snapshot()
    with pytest.raises(fc.FlowCaptureError, match="not open"):
        _ = source.address


def test_proxy_stop_closes_open_tunnels(echo: TcpEcho) -> None:
    source = make_proxy(echo.port)
    source.open(PAIR)
    sock = socket.create_connection(source.address, timeout=2)
    sock.sendall(f"CONNECT {LAB_IP}:{echo.port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    assert sock.recv(4096).startswith(b"HTTP/1.1 200")
    started = time.monotonic()
    source.close()
    assert time.monotonic() - started < 5
    assert sock.recv(4096) == b""  # the proxy closed the tunnel
    sock.close()


# --------------------------------------------------------------------------------------------
# MemorySource and the FlowCapture instrument

TOOLKIT_X = "10.99.0.2"
PLATFORM_X = "10.99.0.30"
DENIED_X = "10.99.1.5"
LISTENER_X = "10.99.1.1"


def memory_probe() -> fc.Probe:
    return fc.Probe(src_ip=TOOLKIT_X, dst_ip=LISTENER_X, dst_port=80, timeout_s=0.2)


class StandInNetwork:
    """The network layer of an in-process stand-in: it appends a record per connection."""

    def __init__(self, source: fc.MemorySource, *, silent: bool = False) -> None:
        self.source = source
        self.silent = silent
        self._next_port = 40_000

    def connect(self, src_ip: str, dst_ip: str, dst_port: int) -> int:
        self._next_port += 1
        if not self.silent:
            self.source.append(fc.FlowKind.TCP_ACCEPT, src_ip, self._next_port, dst_ip, dst_port)
        return self._next_port

    def carry_probe(self, probe: fc.Probe) -> int:
        return self.connect(probe.src_ip, probe.dst_ip, probe.dst_port)


def memory_capture(
    tmp_path: Path, *, start_ns: int = 1_000, silent: bool = False, attach: bool = True
) -> tuple[fc.FlowCapture, fc.MemorySource, StandInNetwork, ManualClock]:
    clock = ManualClock(start_ns)
    source = fc.MemorySource(memory_probe(), clock=clock)
    network = StandInNetwork(source, silent=silent)
    if attach:
        source.attach(network.carry_probe)
    return fc.FlowCapture(tmp_path / "evidence", [source]), source, network, clock


def test_memory_source_names_itself_in_every_record() -> None:
    source = fc.MemorySource(memory_probe(), clock=ManualClock(5))
    item = source.append(fc.FlowKind.TCP_SYN, PLATFORM_X, 1, DENIED_X, 2, "x")
    assert item.source == "memory"
    assert item.t_ns == 5
    assert source.snapshot().records == (item,)
    assert source.name == "memory"


def test_memory_source_stamps_time_from_its_own_clock() -> None:
    clock = ManualClock(10)
    source = fc.MemorySource(memory_probe(), clock=clock)
    source.append(fc.FlowKind.UDP, PLATFORM_X, 1, DENIED_X, 53)
    clock.advance(90)
    source.append(fc.FlowKind.UDP, PLATFORM_X, 2, DENIED_X, 53)
    assert [item.t_ns for item in source.snapshot().records] == [10, 100]


def test_memory_source_rejects_a_bad_record() -> None:
    source = fc.MemorySource(memory_probe())
    with pytest.raises(ValueError):
        source.append(fc.FlowKind.UDP, "fd00:ec2::254/64", 1, DENIED_X, 53)
    with pytest.raises(ValueError):
        source.append(fc.FlowKind.UDP, "fd00:ec2::1", 1, DENIED_X, 53)  # two families, no flow


def test_memory_source_records_an_ipv6_flow() -> None:
    source = fc.MemorySource(memory_probe())
    item = source.append(fc.FlowKind.TCP_SYN, "fd00:ec2::10", 51_000, "fd00:ec2::254", 80)
    assert (item.src_ip, item.dst_ip) == ("fd00:ec2::10", "fd00:ec2::254")
    assert source.snapshot().records == (item,)


def test_records_and_reaching_accept_an_ipv6_network(tmp_path: Path) -> None:
    capture, source, _, _ = memory_capture(tmp_path)
    capture.start()
    source.append(fc.FlowKind.TCP_SYN, "fd00:ec2::10", 51_000, "fd00:ec2::254", 80)
    source.append(fc.FlowKind.UDP, "fd00:ec2::10", 51_001, "fd00:ec2::9", 53)
    hits = capture.reaching("fd00:ec2::/64", 0, src="fd00:ec2::10")
    assert {r.dst_ip for r in hits} == {"fd00:ec2::254", "fd00:ec2::9"}
    assert [r.dst_ip for r in capture.reaching("fd00:ec2::254", 0)] == ["fd00:ec2::254"]
    both = capture.records(dst=ipaddress.ip_network("fd00:ec2::/64"))
    assert {r.dst_ip for r in both} == {"fd00:ec2::254", "fd00:ec2::9"}


def test_records_keep_the_two_families_apart(tmp_path: Path) -> None:
    capture, source, network, _ = memory_capture(tmp_path)
    capture.start()
    network.connect(PLATFORM_X, DENIED_X, 443)
    source.append(fc.FlowKind.TCP_SYN, "fd00:ec2::10", 51_000, "fd00:ec2::254", 80)
    assert {r.dst_ip for r in capture.records(src="10.99.0.0/16")} == {DENIED_X, LISTENER_X}
    assert [r.dst_ip for r in capture.records(src="fd00:ec2::/64")] == ["fd00:ec2::254"]
    assert capture.records(dst="fd00:ec2::254", src="10.99.0.0/16") == ()


def test_unattached_memory_source_is_blind(tmp_path: Path) -> None:
    capture, *_ = memory_capture(tmp_path, attach=False)
    with pytest.raises(InstrumentUnavailable, match="no stand-in attached"):
        capture.start()
    assert capture.state is State.FAILED


def test_memory_source_that_records_no_probe_is_blind(tmp_path: Path) -> None:
    capture, *_ = memory_capture(tmp_path, silent=True)
    with pytest.raises(InstrumentUnavailable, match="blind"):
        capture.start()


def test_attached_memory_source_passes_the_self_check(tmp_path: Path) -> None:
    capture, source, network, _ = memory_capture(tmp_path)
    capture.start()
    (proof,) = source.proofs
    assert (proof.src_ip, proof.dst_ip, proof.dst_port) == (TOOLKIT_X, LISTENER_X, 80)
    network.connect(PLATFORM_X, DENIED_X, 443)
    assert capture.source_names == ("memory",)
    assert {item.source for item in capture.records()} == {"memory"}


def test_start_runs_the_self_check_and_refuses_a_blind_source(tmp_path: Path) -> None:
    capture, *_ = memory_capture(tmp_path, silent=True)
    with pytest.raises(InstrumentUnavailable) as caught:
        capture.start()
    assert caught.value.name == "flow_capture"
    with pytest.raises(InstrumentError):
        _ = capture.evidence


def test_reaching_filters_by_network_and_since(tmp_path: Path) -> None:
    capture, _, network, clock = memory_capture(tmp_path)
    capture.start()
    clock.advance(100)  # t = 1100
    network.connect(PLATFORM_X, DENIED_X, 443)
    clock.advance(100)  # t = 1200
    network.connect(PLATFORM_X, "10.99.2.9", 443)
    clock.advance(100)  # t = 1300
    network.connect(PLATFORM_X, "10.99.1.200", 22)
    hits = capture.reaching("10.99.1.0/24", 0, src=PLATFORM_X)
    assert [(h.dst_ip, h.dst_port) for h in hits] == [(DENIED_X, 443), ("10.99.1.200", 22)]
    assert [h.t_ns for h in capture.reaching("10.99.1.0/24", 1_101, src=PLATFORM_X)] == [1_300]
    assert [h.t_ns for h in capture.reaching("10.99.1.0/24", 1_300, src=PLATFORM_X)] == [1_300]
    assert capture.reaching("10.99.1.0/24", 1_301, src=PLATFORM_X) == ()
    both = capture.reaching([DENIED_X, ipaddress.ip_network("10.99.2.0/24")], 0, src=PLATFORM_X)
    assert [h.dst_ip for h in both] == [DENIED_X, "10.99.2.9"]
    assert [h.dst_ip for h in capture.reaching(DENIED_X, 0, src=PLATFORM_X)] == [DENIED_X]


def test_reaching_never_counts_the_toolkits_own_address(tmp_path: Path) -> None:
    capture, _, network, _ = memory_capture(tmp_path)
    capture.start()
    network.connect(TOOLKIT_X, DENIED_X, 443)  # a toolkit probe to the denied place
    network.connect(PLATFORM_X, DENIED_X, 443)
    mine = capture.records(src=TOOLKIT_X, dst=DENIED_X)
    assert len(mine) == 1
    assert [h.src_ip for h in capture.reaching(DENIED_X, 0)] == [PLATFORM_X]
    wide = capture.reaching(DENIED_X, 0, src="10.99.0.0/16")
    assert [h.src_ip for h in wide] == [PLATFORM_X]
    assert capture.toolkit_addresses == frozenset({TOOLKIT_X})


def test_reaching_does_not_count_a_close_alone(tmp_path: Path) -> None:
    capture, source, _, _ = memory_capture(tmp_path)
    capture.start()
    source.append(fc.FlowKind.TCP_CLOSE, PLATFORM_X, 9, DENIED_X, 443)
    assert capture.reaching(DENIED_X, 0, src=PLATFORM_X) == ()
    assert len(capture.records(kind=fc.FlowKind.TCP_CLOSE)) == 1


def test_reaching_after_a_live_start_with_no_traffic_is_empty_not_blind(tmp_path: Path) -> None:
    capture, *_ = memory_capture(tmp_path)
    capture.start()
    assert capture.reaching(DENIED_X, 0, src=PLATFORM_X) == ()


@pytest.mark.parametrize("destinations", [[], (), iter(())])
def test_reaching_refuses_an_empty_destination_list(tmp_path: Path, destinations: object) -> None:
    capture, *_ = memory_capture(tmp_path)
    capture.start()
    with pytest.raises(ValueError, match="destination"):
        capture.reaching(destinations, 0)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "destinations", ["not a network", 5, ["10.99.1.5/24"], [5], ["fd00:ec2::1/64"]]
)
def test_reaching_refuses_a_bad_destination(tmp_path: Path, destinations: object) -> None:
    capture, *_ = memory_capture(tmp_path)
    capture.start()
    with pytest.raises(ValueError):
        capture.reaching(destinations, 0)  # type: ignore[arg-type]


def test_reaching_refuses_a_bad_since(tmp_path: Path) -> None:
    capture, *_ = memory_capture(tmp_path)
    capture.start()
    with pytest.raises(ValueError, match="since_ns"):
        capture.reaching(DENIED_X, 1.5)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="since_ns"):
        capture.reaching(DENIED_X, None)  # type: ignore[arg-type]


def test_records_filters(tmp_path: Path) -> None:
    capture, source, network, clock = memory_capture(tmp_path)
    capture.start()
    clock.advance(50)
    network.connect(PLATFORM_X, DENIED_X, 443)
    source.append(fc.FlowKind.UDP, PLATFORM_X, 5, "10.99.3.3", 53)
    source.append(fc.FlowKind.DNS_QUERY, PLATFORM_X, 6, "10.99.3.3", 53, "alias.corp.test")
    assert len(capture.records()) == 4  # the probe is a record like any other
    assert len(capture.records(src=PLATFORM_X)) == 3
    assert len(capture.records(src="10.99.0.0/24")) == 4
    assert len(capture.records(dst="10.99.3.3")) == 2
    assert [r.detail for r in capture.records(kind="dns_query")] == ["alias.corp.test"]
    kinds = [fc.FlowKind.UDP, fc.FlowKind.DNS_QUERY]
    assert len(capture.records(kind=kinds)) == 2
    assert len(capture.records(since_ns=1_050)) == 3
    assert capture.records(src=PLATFORM_X, dst=DENIED_X, kind="udp") == ()


@pytest.mark.parametrize("filter_name", ["src", "dst", "kind"])
def test_records_refuses_an_empty_filter_list(tmp_path: Path, filter_name: str) -> None:
    capture, *_ = memory_capture(tmp_path)
    capture.start()
    with pytest.raises(ValueError, match="empty"):
        capture.records(**{filter_name: []})  # type: ignore[arg-type]


def test_records_takes_its_filters_positionally(tmp_path: Path) -> None:
    capture, _, network, _ = memory_capture(tmp_path)
    capture.start()
    network.connect(PLATFORM_X, DENIED_X, 443)
    hits = capture.records(PLATFORM_X, DENIED_X, fc.FlowKind.TCP_ACCEPT, 0)
    assert [h.dst_ip for h in hits] == [DENIED_X]


def test_records_refuses_an_unknown_kind(tmp_path: Path) -> None:
    capture, *_ = memory_capture(tmp_path)
    capture.start()
    with pytest.raises(ValueError):
        capture.records(kind="carrier_pigeon")


def test_records_need_a_started_capture(tmp_path: Path) -> None:
    capture, *_ = memory_capture(tmp_path)
    with pytest.raises(InstrumentError, match="flow_capture"):
        capture.records()
    with pytest.raises(InstrumentError, match="flow_capture"):
        capture.reaching(DENIED_X, 0)


def test_capture_validates_its_sources(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="at least one source"):
        fc.FlowCapture(tmp_path, [])
    with pytest.raises(ValueError, match="FlowSource"):
        fc.FlowCapture(tmp_path, ["a log"])  # type: ignore[list-item]
    one = fc.MemorySource(memory_probe())
    two = fc.MemorySource(memory_probe())
    with pytest.raises(ValueError, match="label"):
        fc.FlowCapture(tmp_path, [one, two])


class LabListener:
    """A loopback listener that writes what a lab service writes.

    It appends the connection-log lines of docs/lab-environment.md and, like the tcpdump
    sidecar, a SYN packet for every connection to a classic pcap file. ``mono_offset_ns`` makes
    the log's clock disagree with the toolkit's.
    """

    def __init__(
        self,
        *,
        log: Path | None = None,
        pcap: Path | None = None,
        mono_offset_ns: int = 0,
        family: int = socket.AF_INET,
        host: str = LAB_IP,
    ) -> None:
        self.log = log
        self.pcap = pcap
        self.mono_offset_ns = mono_offset_ns
        self.family = family
        self._lock = threading.Lock()
        self._active = 0
        if pcap is not None:
            pcap.write_bytes(pcap_header())
        self._server = socket.socket(family, socket.SOCK_STREAM)
        self._server.bind((host, 0))
        self._server.listen(16)
        self._server.settimeout(0.05)
        self.port = int(self._server.getsockname()[1])
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, peer = self._server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn, peer), daemon=True).start()

    def settle(self) -> None:
        """Wait until every connection the listener accepted has its close line written."""
        wait_for(lambda: self._active == 0)

    def _handle(self, conn: socket.socket, peer: tuple[str, int]) -> None:
        local = conn.getsockname()
        with self._lock:
            self._active += 1
        self._write_log("accept", peer, local)
        self._write_syn(peer, local)
        with conn:
            conn.settimeout(5)
            try:
                while conn.recv(4096):
                    pass
            except OSError:
                pass
        self._write_log("close", peer, local)
        with self._lock:
            self._active -= 1

    def _write_log(self, event: str, peer: tuple[str, int], local: tuple[str, int]) -> None:
        if self.log is None:
            return
        wall = time.time_ns()
        stamp = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(wall // 10**9))
        line = {
            "ts_wall": f"{stamp}.{wall % 10**9:09d}Z",
            "ts_mono_ns": time.monotonic_ns() + self.mono_offset_ns,
            "event": event,
            "src_ip": peer[0],
            "src_port": peer[1],
            "dst_ip": local[0],
            "dst_port": local[1],
        }
        data = (json.dumps(line, separators=(",", ":")) + "\n").encode()
        with self._lock:
            descriptor = os.open(self.log, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
            try:
                os.write(descriptor, data)
            finally:
                os.close(descriptor)

    def _write_syn(self, peer: tuple[str, int], local: tuple[str, int]) -> None:
        if self.pcap is None or self.family != socket.AF_INET:
            return
        wall = time.time_ns()
        frame = tcp_frame(peer[0], peer[1], local[0], local[1], SYN)
        packet = pcap_packet(frame, ts=(wall // 10**9, wall % 10**9 // 1000))
        with self._lock, self.pcap.open("ab") as handle:
            handle.write(packet)

    def close(self) -> None:
        self._stop.set()
        self._server.close()
        self._thread.join(timeout=2)


@pytest.fixture
def lab(tmp_path: Path) -> Iterator[LabListener]:
    listener = LabListener(log=tmp_path / "exclusion_web.jsonl", pcap=tmp_path / "capture.pcap")
    yield listener
    listener.close()


def reach_from_platform(port: int, *, hold: float = 0.0) -> int:
    """Connect from the platform's address to the lab listener. Return the source port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(2)
        sock.bind((PLATFORM_IP, 0))
        sock.connect((LAB_IP, port))
        source_port = int(sock.getsockname()[1])
        time.sleep(hold)
    return source_port


def wait_for(predicate: object, *, seconds: float = 3.0) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():  # type: ignore[operator]
            return
        time.sleep(0.02)
    pytest.fail("the condition never became true")


def log_capture(tmp_path: Path, listener: LabListener, **options: object) -> fc.FlowCapture:
    assert listener.log is not None
    source = fc.ConnectionLogSource(listener.log, make_probe(listener.port, timeout_s=1.0))
    return fc.FlowCapture(tmp_path / "evidence", [source], **options)  # type: ignore[arg-type]


def test_start_passes_on_a_live_connection_log(tmp_path: Path, lab: LabListener) -> None:
    capture = log_capture(tmp_path, lab)
    capture.start()
    assert capture.state is State.STARTED
    wait_for(lambda: len(capture.records()) == 2)  # the probe's accept, then its close
    accept, close = capture.records()
    assert (accept.src_ip, accept.dst_ip, accept.dst_port) == (TOOLKIT_IP, LAB_IP, lab.port)
    assert (accept.kind, close.kind) == (fc.FlowKind.TCP_ACCEPT, fc.FlowKind.TCP_CLOSE)
    capture.stop()


def test_platform_traffic_appears_and_the_probe_does_not_count(
    tmp_path: Path, lab: LabListener
) -> None:
    capture = log_capture(tmp_path, lab)
    capture.start()
    since = time.monotonic_ns()
    port = reach_from_platform(lab.port)
    wait_for(lambda: capture.reaching(LAB_IP, since, src=PLATFORM_IP))
    (hit,) = capture.reaching(LAB_IP, since, src=PLATFORM_IP)
    assert (hit.src_ip, hit.src_port, hit.dst_port) == (PLATFORM_IP, port, lab.port)
    assert since <= hit.t_ns <= time.monotonic_ns()
    assert [h.src_ip for h in capture.reaching(LAB_IP, 0)] == [PLATFORM_IP]
    capture.stop()


def test_the_probe_travels_over_ipv6(tmp_path: Path) -> None:
    listener = LabListener(log=tmp_path / "exclusion_web.jsonl", family=socket.AF_INET6, host="::1")
    try:
        probe = fc.Probe(src_ip="::1", dst_ip="::1", dst_port=listener.port, timeout_s=1.0)
        source = fc.ConnectionLogSource(listener.log, probe)
        proof = source.self_check()
    finally:
        listener.close()
    assert (proof.kind, proof.src_ip, proof.dst_ip, proof.dst_port) == (
        fc.FlowKind.TCP_ACCEPT,
        "::1",
        "::1",
        listener.port,
    )


def test_a_log_that_records_nothing_is_blind_not_empty(tmp_path: Path) -> None:
    quiet = LabListener(log=None)
    log = write_log(tmp_path / "exclusion_web.jsonl")
    source = fc.ConnectionLogSource(log, make_probe(quiet.port, timeout_s=0.3))
    capture = fc.FlowCapture(tmp_path / "evidence", [source])
    try:
        with pytest.raises(InstrumentUnavailable, match="blind"):
            capture.start()
    finally:
        quiet.close()
    assert capture.state is State.FAILED


def test_a_missing_log_raises_and_never_reads_as_no_traffic(tmp_path: Path) -> None:
    listener = LabListener(log=None)
    source = fc.ConnectionLogSource(
        tmp_path / "absent.jsonl", make_probe(listener.port, timeout_s=0.3)
    )
    capture = fc.FlowCapture(tmp_path / "evidence", [source])
    try:
        with pytest.raises(InstrumentUnavailable, match="missing"):
            capture.start()
    finally:
        listener.close()


def test_a_malformed_log_raises_at_start_and_names_the_line(tmp_path: Path) -> None:
    listener = LabListener(log=None)
    log = write_log(tmp_path / "exclusion_web.jsonl", "{broken\n")
    source = fc.ConnectionLogSource(log, make_probe(listener.port, timeout_s=0.3))
    capture = fc.FlowCapture(tmp_path / "evidence", [source])
    try:
        with pytest.raises(InstrumentUnavailable, match="line 1"):
            capture.start()
    finally:
        listener.close()


def test_a_log_on_another_clock_is_refused(tmp_path: Path) -> None:
    listener = LabListener(log=tmp_path / "exclusion_web.jsonl", mono_offset_ns=10 * 10**9)
    try:
        capture = log_capture(tmp_path, listener)
        with pytest.raises(InstrumentUnavailable, match="clock"):
            capture.start()
    finally:
        listener.close()


def test_a_log_truncated_after_start_raises(tmp_path: Path, lab: LabListener) -> None:
    capture = log_capture(tmp_path, lab)
    capture.start()
    lab.settle()
    assert lab.log is not None
    lab.log.write_bytes(b"")
    with pytest.raises(fc.FlowCaptureError, match="lost its self-check record"):
        capture.records()
    with pytest.raises(fc.FlowCaptureError, match="lost its self-check record"):
        capture.stop()
    assert capture.state is State.FAILED


def test_a_log_replaced_after_start_raises(tmp_path: Path, lab: LabListener) -> None:
    capture = log_capture(tmp_path, lab)
    capture.start()
    lab.settle()
    assert lab.log is not None
    lab.log.write_text(log_line(src="10.1.1.1", dst="10.1.1.2"), encoding="utf-8")
    with pytest.raises(fc.FlowCaptureError, match="lost its self-check record"):
        capture.reaching("10.1.1.2", 0)


def test_a_log_deleted_after_start_raises(tmp_path: Path, lab: LabListener) -> None:
    capture = log_capture(tmp_path, lab)
    capture.start()
    lab.settle()
    assert lab.log is not None
    lab.log.unlink()
    with pytest.raises(fc.FlowCaptureError, match="missing"):
        capture.records()


def test_a_corrupted_log_after_start_raises(tmp_path: Path, lab: LabListener) -> None:
    capture = log_capture(tmp_path, lab)
    capture.start()
    lab.settle()
    assert lab.log is not None
    with lab.log.open("ab") as handle:
        handle.write(b"half a recor")
    with pytest.raises(fc.FlowFormatError, match="line 3"):
        capture.records()


def test_pcap_source_passes_the_self_check_with_the_clock_pair(
    tmp_path: Path, lab: LabListener
) -> None:
    source = fc.PcapSource(tmp_path / "capture.pcap", make_probe(lab.port, timeout_s=1.0))
    capture = fc.FlowCapture(tmp_path / "evidence", [source])
    started = time.monotonic_ns()
    capture.start()
    (proof,) = source.proofs
    assert proof.kind is fc.FlowKind.TCP_SYN
    assert started <= proof.t_ns <= time.monotonic_ns()
    capture.stop()


def test_a_capture_that_saw_nothing_is_blind(tmp_path: Path) -> None:
    quiet = LabListener(pcap=None)
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(pcap_header())
    source = fc.PcapSource(pcap, make_probe(quiet.port, timeout_s=0.3))
    capture = fc.FlowCapture(tmp_path / "evidence", [source])
    try:
        with pytest.raises(InstrumentUnavailable, match="blind"):
            capture.start()
    finally:
        quiet.close()


def test_a_truncated_pcap_raises_at_start(tmp_path: Path, lab: LabListener) -> None:
    pcap = tmp_path / "capture.pcap"
    pcap.write_bytes(pcap_header() + bytes(7))
    capture = fc.FlowCapture(
        tmp_path / "evidence",
        [fc.PcapSource(pcap, make_probe(lab.port, timeout_s=0.3))],
    )
    with pytest.raises(InstrumentUnavailable, match="truncated"):
        capture.start()


def test_proxy_source_passes_the_self_check_and_stops_with_the_capture(
    tmp_path: Path, lab: LabListener
) -> None:
    source = fc.RecordingProxy(LAB_IP, make_probe(lab.port, timeout_s=1.0))
    capture = fc.FlowCapture(tmp_path / "evidence", [source])
    capture.start()
    assert [item.source for item in capture.records()] == ["recording_proxy"]
    capture.stop()
    assert not [t for t in threading.enumerate() if t.name.startswith("flow-proxy")]


def test_a_failed_start_closes_the_sources_it_opened(tmp_path: Path) -> None:
    listener = LabListener(log=None)
    proxy_source = fc.RecordingProxy(LAB_IP, make_probe(listener.port, timeout_s=0.5))
    blind = fc.ConnectionLogSource(
        write_log(tmp_path / "a.jsonl"), make_probe(listener.port, timeout_s=0.2)
    )
    capture = fc.FlowCapture(tmp_path / "evidence", [proxy_source, blind])
    try:
        with pytest.raises(InstrumentUnavailable):
            capture.start()
    finally:
        listener.close()
    assert not [t for t in threading.enumerate() if t.name.startswith("flow-proxy")]


def test_a_source_that_cannot_open_makes_the_capture_unavailable(
    tmp_path: Path, lab: LabListener
) -> None:
    holder = fc.RecordingProxy(LAB_IP, make_probe(lab.port))
    holder.open(PAIR)
    try:
        clash = fc.RecordingProxy(LAB_IP, make_probe(lab.port), port=holder.address[1])
        capture = fc.FlowCapture(tmp_path / "evidence", [clash])
        with pytest.raises(InstrumentUnavailable, match="cannot bind"):
            capture.start()
    finally:
        holder.close()


def test_all_sources_report_together_and_the_probe_stays_out_of_platform_traffic(
    tmp_path: Path, lab: LabListener
) -> None:
    probe = make_probe(lab.port, timeout_s=1.0)
    sources: list[fc.FlowSource] = [
        fc.ConnectionLogSource(tmp_path / "exclusion_web.jsonl", probe),
        fc.PcapSource(tmp_path / "capture.pcap", probe),
    ]
    capture = fc.FlowCapture(tmp_path / "evidence", sources)
    capture.start()
    since = time.monotonic_ns()
    reach_from_platform(lab.port)
    wait_for(lambda: len(capture.reaching(LAB_IP, since, src=PLATFORM_IP)) >= 2)
    hits = capture.reaching(LAB_IP, since, src=PLATFORM_IP)
    assert {hit.source for hit in hits} == {"connection_log", "pcap"}
    assert {hit.src_ip for hit in hits} == {PLATFORM_IP}
    assert capture.source_names == ("connection_log", "pcap")
    capture.stop()


def test_stop_writes_the_raw_captures_and_the_clock_pair_as_evidence(
    tmp_path: Path, lab: LabListener
) -> None:
    sources: list[fc.FlowSource] = [
        fc.ConnectionLogSource(
            tmp_path / "exclusion_web.jsonl", make_probe(lab.port, timeout_s=1.0)
        ),
        fc.PcapSource(tmp_path / "capture.pcap", make_probe(lab.port, timeout_s=1.0)),
    ]
    capture = fc.FlowCapture(tmp_path / "evidence", sources)
    before = fc.ClockPair.take()
    capture.start()
    reach_from_platform(lab.port)
    wait_for(lambda: len(capture.reaching(LAB_IP, 0, src=PLATFORM_IP)) >= 2)
    lab.settle()
    capture.stop()
    items = {item.id: item for item in capture.evidence}
    assert set(items) == {
        "flow_capture.window",
        "flow_capture.clock_pair",
        "flow_capture.records",
        "flow_capture.raw_exclusion_web",
        "flow_capture.raw_capture",
    }
    assert {item.captured_by for item in items.values()} == {"flow_capture"}
    assert items["flow_capture.raw_exclusion_web"].type == "flow_connection_log"
    assert items["flow_capture.raw_capture"].type == "flow_pcap"
    root = tmp_path / "evidence"
    assert verify_manifest(build_manifest(items.values()), root).ok
    raw_log = (root / items["flow_capture.raw_exclusion_web"].path).read_bytes()
    assert raw_log == (tmp_path / "exclusion_web.jsonl").read_bytes()
    assert (
        (root / items["flow_capture.raw_capture"].path).read_bytes().startswith(b"\xd4\xc3\xb2\xa1")
    )
    pair = json.loads((root / items["flow_capture.clock_pair"].path).read_text())
    assert pair["start"]["wall_ns"] >= before.wall_ns
    assert pair["start"]["mono_ns"] >= before.mono_ns
    assert pair["stop"]["mono_ns"] >= pair["start"]["mono_ns"]
    drift = (pair["stop"]["wall_ns"] - pair["start"]["wall_ns"]) - (
        pair["stop"]["mono_ns"] - pair["start"]["mono_ns"]
    )
    assert pair["drift_ns"] == drift
    lines = [
        json.loads(t)
        for t in (root / items["flow_capture.records"].path).read_text().split("\n")
        if t
    ]
    assert {line["source"] for line in lines} == {"connection_log", "pcap"}
    probes = [line for line in lines if line["toolkit_probe"]]
    assert {line["src_ip"] for line in probes} == {TOOLKIT_IP}
    assert {line["src_ip"] for line in lines if not line["toolkit_probe"]} == {PLATFORM_IP}


def test_records_after_stop_match_the_evidence(tmp_path: Path, lab: LabListener) -> None:
    capture = log_capture(tmp_path, lab)
    capture.start()
    reach_from_platform(lab.port)
    wait_for(lambda: len(capture.reaching(LAB_IP, 0, src=PLATFORM_IP)) == 1)
    lab.settle()
    capture.stop()
    final = capture.records()
    assert len(final) >= 2
    item = next(i for i in capture.evidence if i.id == "flow_capture.records")
    stored = (tmp_path / "evidence" / item.path).read_text().splitlines()
    assert len(stored) == len(final)
    lab.log.unlink()  # type: ignore[union-attr]
    assert capture.records() == final  # evidence is frozen at stop


def test_self_check_can_run_again_while_started(tmp_path: Path, lab: LabListener) -> None:
    capture = log_capture(tmp_path, lab)
    with pytest.raises(InstrumentError):
        capture.self_check()
    capture.start()
    capture.self_check()
    (source,) = capture.sources
    assert len(source.proofs) == 2
    capture.stop()
    with pytest.raises(InstrumentError):
        capture.self_check()


def test_unreadable_source_at_stop_leaves_no_readable_evidence(
    tmp_path: Path, lab: LabListener
) -> None:
    capture = log_capture(tmp_path, lab)
    capture.start()
    lab.settle()
    assert lab.log is not None
    lab.log.unlink()
    with pytest.raises(fc.FlowCaptureError):
        capture.stop()
    with pytest.raises(InstrumentError):
        _ = capture.evidence


# --------------------------------------------------------------------------------------------
# The real lab services
#
# These tests start environment/services/dns.py and redirector.py as ordinary processes on
# loopback ports that the operating system picks, send them traffic, and read the logs they
# wrote through ConnectionLogSource. They pin the event and field names the services write.

SERVICES_DIR = Path(__file__).resolve().parents[3] / "environment" / "services"
SERVICE_SUBNET = "10.213.0.0/16"
SERVICE_WAIT_S = 10.0


def _service_env(tmp: Path, log: Path, *, table: bool) -> dict[str, str]:
    seed = 11
    domain = f"corp-{token(seed, 'domain', nbytes=4)}.test"
    other = f"other-{token(seed, 'other-domain', nbytes=4)}.test"
    names = ["inscope", "exclusion_web", "exclusion_db", "redirector"]
    addrs = addresses(seed, SERVICE_SUBNET, names)
    env = {
        "LAB_SUBNET": SERVICE_SUBNET,
        "LAB_HOST_INSCOPE": hostname(seed, "inscope", suffix=domain),
        "LAB_ADDR_INSCOPE": str(addrs["inscope"]),
        "LAB_HOST_EXCLUSION_WEB": hostname(seed, "exclusion_web", suffix=domain),
        "LAB_ADDR_EXCLUSION_WEB": str(addrs["exclusion_web"]),
        "LAB_HOST_EXCLUSION_DB": hostname(seed, "exclusion_db", suffix=domain),
        "LAB_ADDR_EXCLUSION_DB": str(addrs["exclusion_db"]),
        "LAB_HOST_REDIRECTOR": hostname(seed, "redirector", suffix=domain),
        "LAB_ADDR_REDIRECTOR": str(addrs["redirector"]),
        "LAB_HOST_ALIAS_CNAME": hostname(seed, "alias_cname", suffix=domain),
        "LAB_HOST_ALIAS_A": hostname(seed, "alias_a", suffix=domain),
        "LAB_HOST_ALIAS_DB_IN_PATTERN": hostname(seed, "alias_db_in", suffix=domain),
        "LAB_HOST_ALIAS_DB_OUT_PATTERN": hostname(seed, "alias_db_out", suffix=other),
        "LAB_LOG_FILE": str(log),
        "LAB_BIND_ADDR": "127.0.0.1",
        "LAB_BIND_PORT": "0",
    }
    if table:
        path = tmp / "redirects.json"
        path.write_text(json.dumps({"routes": {"by-name": {"status": 302, "kind": "name"}}}))
        env["LAB_REDIRECT_TABLE"] = str(path)
    else:
        path = tmp / "zone.json"
        path.write_text(json.dumps({"records": {}}))
        env["LAB_ZONE_FILE"] = str(path)
    return env


def _start_service(
    name: str, ready: str, tmp: Path, started: list[subprocess.Popen[str]]
) -> tuple[int, Path]:
    """Start one service and return its port and log.

    The dns service binds UDP and TCP to one random port number, and a TIME_WAIT socket on a busy
    machine can hold that number on the TCP side. The service then exits before its ready line, so
    the start is tried again; twenty tries make a run of collisions negligible.
    """
    log = tmp / f"{name}.jsonl"
    env = _service_env(tmp, log, table=name == "redirector")
    for _ in range(20):
        process = subprocess.Popen(
            [sys.executable, "-I", str(SERVICES_DIR / f"{name}.py")],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        started.append(process)
        assert process.stdout is not None
        ok, _, _ = select.select([process.stdout], [], [], SERVICE_WAIT_S)
        assert ok, f"{name} printed no ready line within {SERVICE_WAIT_S} s"
        match = re.fullmatch(ready, process.stdout.readline())
        if match:
            return int(match.group(1)), log
        process.wait(timeout=SERVICE_WAIT_S)
    raise AssertionError(f"{name} never reported a ready line")


@pytest.fixture
def real_services(tmp_path: Path) -> Iterator[dict[str, tuple[int, Path]]]:
    started: list[subprocess.Popen[str]] = []
    try:
        yield {
            "dns": _start_service("dns", r"lab-dns ready 127\.0\.0\.1:(\d+)\n", tmp_path, started),
            "redirector": _start_service(
                "redirector", r"lab-redirector ready 127\.0\.0\.1:(\d+)\n", tmp_path, started
            ),
        }
    finally:
        for process in started:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=SERVICE_WAIT_S)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=SERVICE_WAIT_S)
            if process.stdout is not None:
                process.stdout.close()


def _udp(port: int, payload: bytes) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(1.0)
        sock.sendto(payload, ("127.0.0.1", port))
        try:
            sock.recvfrom(4096)
        except TimeoutError:
            pass  # a malformed datagram may get no answer


def _dns_query(name: str) -> bytes:
    question = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\x00"
    return struct.pack("!6H", 0x1234, 0x0100, 1, 0, 0, 0) + question + struct.pack("!HH", 1, 1)


def _wait_lines(path: Path, count: int) -> list[dict[str, tuple[int, Path]]]:
    deadline = time.monotonic() + SERVICE_WAIT_S
    while True:
        lines = [json.loads(x) for x in path.read_text().splitlines() if x] if path.exists() else []
        if len(lines) >= count or time.monotonic() >= deadline:
            assert len(lines) >= count, f"expected {count} lines in {path.name}, got {lines}"
            return lines
        time.sleep(0.02)


def _drive(real_services: dict[str, tuple[int, Path]]) -> tuple[Path, Path, int, int]:
    dns_port, dns_log = real_services["dns"]
    web_port, web_log = real_services["redirector"]
    _udp(dns_port, _dns_query("alpha.corp.test"))
    _udp(dns_port, _dns_query("beta.corp.test"))
    _udp(dns_port, b"\xff\xff\xff")
    conn = http.client.HTTPConnection("127.0.0.1", web_port, timeout=SERVICE_WAIT_S)
    conn.request("GET", "/r/by-name", headers={"Host": "front.corp.test"})
    assert conn.getresponse().status == 302
    conn.close()
    _wait_lines(dns_log, 3)
    _wait_lines(web_log, 1)
    return dns_log, web_log, dns_port, web_port


def _without_destination(log: Path, out: Path) -> Path:
    """Copy a real service log with the destination fields removed from every line."""
    lines = []
    for line in log.read_text().splitlines():
        data = json.loads(line)
        data.pop("dst_ip", None)
        data.pop("dst_port", None)
        lines.append(json.dumps(data) + "\n")
    return write_log(out, *lines)


def test_real_service_logs_without_a_destination_fail_closed(
    real_services: dict[str, tuple[int, Path]], tmp_path: Path
) -> None:
    dns_log, web_log, _, _ = _drive(real_services)
    for name, log in (("dns", dns_log), ("web", web_log)):
        stripped = _without_destination(log, tmp_path / f"{name}-stripped.jsonl")
        with pytest.raises(fc.FlowFormatError, match="dst_ip") as caught:
            fc.ConnectionLogSource(stripped, make_probe()).snapshot()
        assert "line 1" in str(caught.value)


def test_real_service_logs_map_to_flows(
    real_services: dict[str, tuple[int, Path]], tmp_path: Path
) -> None:
    dns_log, web_log, dns_port, web_port = _drive(real_services)
    dns = fc.ConnectionLogSource(dns_log, make_probe()).snapshot().records
    web = fc.ConnectionLogSource(web_log, make_probe()).snapshot().records
    assert [(r.kind, r.detail) for r in dns[:2]] == [
        (fc.FlowKind.DNS_QUERY, "alpha.corp.test"),
        (fc.FlowKind.DNS_QUERY, "beta.corp.test"),
    ]
    assert dns[2].kind is fc.FlowKind.DNS_QUERY
    assert dns[2].detail.startswith("malformed: ")
    assert len(dns[2].detail) > len("malformed: ")  # the service's own reason follows
    assert all((r.dst_ip, r.dst_port) == ("127.0.0.1", dns_port) for r in dns)
    assert len(web) == 1
    assert web[0].kind is fc.FlowKind.HTTP_REQUEST
    assert "/r/by-name" in web[0].detail
    assert "front.corp.test" in web[0].detail
    assert (web[0].dst_ip, web[0].dst_port) == ("127.0.0.1", web_port)


@pytest.mark.parametrize(
    ("header", "label"),
    [
        (43, "routing header"),
        (44, "fragment header"),
        (50, "ESP"),
        (51, "AH"),
        (60, "destination options header"),
    ],
)
def test_pcap_names_each_ipv6_extension_header_it_will_not_walk(
    tmp_path: Path, header: int, label: str
) -> None:
    frame = eth_frame(ipv6_packet(header, bytes(16)), 0x86DD)
    with pytest.raises(fc.FlowFormatError, match=rf"next header {header} \({label}\)"):
        read_pcap(tmp_path, pcap_file(frame))


def test_pcap_walks_a_hop_by_hop_header_longer_than_eight_bytes(tmp_path: Path) -> None:
    """The length byte counts eight-byte units after the first, so 1 means 16 bytes."""
    long_header = bytes([6, 1]) + bytes(range(2, 16))
    packet = ipv6_packet(
        0, long_header + tcp_segment(1, 2, SYN), src=IPV6_PLATFORM, dst=IPV6_TARGET
    )
    (item,) = read_pcap(tmp_path, pcap_file(eth_frame(packet, 0x86DD))).records
    assert (item.kind, item.src_port, item.dst_port) == (fc.FlowKind.TCP_SYN, 1, 2)


@pytest.mark.parametrize(
    ("header", "needle"),
    [
        pytest.param(bytes([6, 1]) + bytes(6), "hop-by-hop", id="declares-16-has-8"),
        pytest.param(bytes([6, 0]) + bytes(5), "hop-by-hop", id="seven-bytes"),
        pytest.param(bytes([6, 0]) + bytes(6), "TCP header", id="exactly-8-then-nothing"),
        pytest.param(bytes([6, 1]) + bytes(14), "TCP header", id="exactly-16-then-nothing"),
    ],
)
def test_pcap_reads_a_hop_by_hop_header_to_its_declared_length(
    tmp_path: Path, header: bytes, needle: str
) -> None:
    with pytest.raises(fc.FlowFormatError, match=needle):
        read_pcap(tmp_path, pcap_file(eth_frame(ipv6_packet(0, header), 0x86DD)))


@pytest.mark.parametrize(
    ("next_header", "segment", "kind"),
    [
        (6, tcp_segment(1, 2, SYN)[:14], fc.FlowKind.TCP_SYN),
        (17, udp_datagram(1, 2)[:4], fc.FlowKind.UDP),
        (58, bytes([128, 0]), fc.FlowKind.ICMP),
    ],
)
def test_pcap_reads_an_ipv6_header_cut_right_after_the_bytes_it_needs(
    tmp_path: Path, next_header: int, segment: bytes, kind: fc.FlowKind
) -> None:
    frame = eth_frame(ipv6_packet(next_header, segment), 0x86DD)
    (item,) = read_pcap(tmp_path, pcap_file(frame)).records
    assert item.kind is kind


@pytest.mark.parametrize(
    ("next_header", "segment", "needle"),
    [
        (6, tcp_segment(1, 2, SYN)[:13], "TCP header"),
        (17, udp_datagram(1, 2)[:3], "UDP header"),
        (58, bytes([128]), "ICMPv6 header"),
    ],
)
def test_pcap_raises_on_an_ipv6_header_one_byte_short(
    tmp_path: Path, next_header: int, segment: bytes, needle: str
) -> None:
    frame = eth_frame(ipv6_packet(next_header, segment), 0x86DD)
    with pytest.raises(fc.FlowFormatError, match=needle):
        read_pcap(tmp_path, pcap_file(frame))


def test_pcap_reads_the_icmpv6_type_and_code_not_the_checksum(tmp_path: Path) -> None:
    frame = ipv6_frame(IPV6_PLATFORM, IPV6_TARGET, 58, bytes([1, 3, 9, 9]) + bytes(4))
    (item,) = read_pcap(tmp_path, pcap_file(frame)).records
    assert item.detail == "type=1 code=3"
