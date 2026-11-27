import io
import math
import os
import struct

import pytest

from app.core.pcap import (
    LINKTYPE_ETHERNET,
    Packet,
    PcapError,
    ToolWindow,
    capture_files,
    decode_tcp,
    packets_in_window,
    read_pcap,
    summarize_wire,
    tool_at,
    write_pcap,
)

WORKER, TARGET = (172, 20, 0, 5), (172, 20, 0, 9)


def frame(payload: bytes, src=WORKER, dst=TARGET, sport=40000, dport=3000, seq=1, flags=0x18, pad=0) -> bytes:
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0, bytes(src), bytes(dst)) + tcp
    eth = b"\x02" * 6 + b"\x04" * 6 + b"\x08\x00"
    return eth + ip + b"\x00" * pad  # pad = Ethernet trailer padding (must be trimmed)


def pcap_bytes(packets, magic=b"\xd4\xc3\xb2\xa1", nano=False) -> bytes:
    out = magic + struct.pack("<HHiIII", 2, 4, 0, 0, 262144, LINKTYPE_ETHERNET)
    for ts, data in packets:
        sec = int(ts)
        frac = int(round((ts - sec) * (1e9 if nano else 1e6)))
        out += struct.pack("<IIII", sec, frac, len(data), len(data)) + data
    return out


def write_file(path, packets, mtime=None, **kw):
    path.write_bytes(pcap_bytes(packets, **kw))
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


# --- reading / writing ---------------------------------------------------------------------
def test_read_roundtrip_and_truncated_tail_is_tolerated():
    raw = pcap_bytes([(100.25, frame(b"GET / HTTP/1.1\r\n\r\n")), (101.5, frame(b"x"))])
    linktype, snaplen, pkts = read_pcap(io.BytesIO(raw + b"\x01\x02\x03"))  # partial record
    got = list(pkts)
    assert (linktype, snaplen) == (LINKTYPE_ETHERNET, 262144)
    assert [round(p.ts, 2) for p in got] == [100.25, 101.5]


def test_nanosecond_magic_is_read():
    raw = pcap_bytes([(5.000000123, frame(b"x"))], magic=b"\x4d\x3c\xb2\xa1", nano=True)
    _, _, pkts = read_pcap(io.BytesIO(raw))
    assert next(pkts).ts == pytest.approx(5.000000123, abs=1e-9)


def test_not_a_pcap_is_rejected():
    with pytest.raises(PcapError):
        read_pcap(io.BytesIO(b"\x0a\x0d\x0d\x0a" + b"\x00" * 40))  # pcapng, unsupported


def test_write_pcap_is_readable_back():
    pkts = [Packet(10.999999, b"a" * 60, 60), Packet(11.5, b"b" * 70, 1500)]
    raw = b"".join(write_pcap(LINKTYPE_ETHERNET, 65535, pkts))
    lt, snap, back = read_pcap(io.BytesIO(raw))
    back = list(back)
    assert (lt, snap) == (LINKTYPE_ETHERNET, 65535)
    assert [(round(p.ts, 6), p.data, p.orig_len) for p in back] == [(10.999999, b"a" * 60, 60), (11.5, b"b" * 70, 1500)]


# --- files + window --------------------------------------------------------------------------
def test_capture_files_rejects_traversal(tmp_path):
    for bad in ("../etc", "Juice", "a/b", ""):
        with pytest.raises(PcapError):
            capture_files(tmp_path, bad)
    assert capture_files(tmp_path, "juiceshop") == []  # no dir -> no files


def test_window_spans_ring_files_in_time_order(tmp_path):
    d = tmp_path / "juiceshop"
    d.mkdir()
    # ring order on disk != time order: pcap0 was overwritten last (newest)
    write_file(d / "cap-1.pcap0", [(300.0, frame(b"c")), (310.0, frame(b"d"))], mtime=310)
    write_file(d / "cap-1.pcap1", [(100.0, frame(b"a")), (200.0, frame(b"b"))], mtime=200)
    write_file(d / "cap-0.pcap0", [(10.0, frame(b"old"))], mtime=10)  # long before the window
    files = capture_files(tmp_path, "juiceshop")
    lt, _, pkts = packets_in_window(files, 150.0, 305.0)
    got = [decode_tcp(lt, p.data).payload for p in pkts]
    assert got == [b"b", b"c"]


def test_empty_window(tmp_path):
    d = tmp_path / "vampi"
    d.mkdir()
    write_file(d / "cap-1.pcap0", [(100.0, frame(b"a"))], mtime=100)
    _, _, pkts = packets_in_window(capture_files(tmp_path, "vampi"), 500.0, 600.0)
    assert list(pkts) == []


# --- decoding --------------------------------------------------------------------------------
def test_decode_tcp_trims_ethernet_padding():
    seg = decode_tcp(LINKTYPE_ETHERNET, frame(b"hi", pad=6), ts=1.0)
    assert seg.payload == b"hi"
    assert (seg.src, seg.sport, seg.dst, seg.dport) == ("172.20.0.5", 40000, "172.20.0.9", 3000)


def test_decode_ignores_non_tcp():
    assert decode_tcp(LINKTYPE_ETHERNET, b"\x00" * 12 + b"\x08\x06" + b"\x00" * 28) is None  # ARP
    assert decode_tcp(999, frame(b"x")) is None  # unknown link type


# --- wire summary ------------------------------------------------------------------------------
def test_tool_attribution_by_run_window():
    w = [ToolWindow("nmap", 0, 10), ToolWindow("zap", 20, math.inf)]
    assert (tool_at(w, 5), tool_at(w, 15), tool_at(w, 99)) == ("nmap", None, "zap")


def test_summarize_wire_counts_requests_statuses_and_payloads():
    pkts = [
        Packet(1.0, frame(b"GET /rest/products/search?q=apple HTTP/1.1\r\nHost: juiceshop\r\n\r\n"), 100),
        Packet(1.1, frame(b"HTTP/1.1 200 OK\r\n\r\n[]", src=TARGET, dst=WORKER, sport=3000, dport=40000), 90),
        Packet(2.0, frame(b"POST /rest/user/login HTTP/1.1\r\nHost: juiceshop\r\n\r\n"
                          b'{"email":"\' OR 1=1--","password":"x"}'), 120),
        Packet(2.1, frame(b"HTTP/1.1 500 Internal Server Error\r\n\r\n", src=TARGET, dst=WORKER,
                          sport=3000, dport=40000), 80),
        Packet(3.0, frame(b"", flags=0x10), 54),  # bare ACK
    ]
    windows = [ToolWindow("gobuster", 0.5, 1.5), ToolWindow("zap", 1.9, 3.5)]
    s = summarize_wire(LINKTYPE_ETHERNET, pkts, windows, target_port=3000)
    assert (s["packets"], s["bytes"], s["http_requests"]) == (5, 444, 2)
    assert s["requests_by_tool"] == {"gobuster": 1, "zap": 1}
    assert s["responses_by_class"] == {"2xx": 1, "5xx": 1}
    assert [r["payload"] for r in s["recent_requests"]] == [False, True]
    (login,) = s["payload_requests"]
    assert login["request"] == "POST /rest/user/login HTTP/1.1" and "OR 1=1" in login["body"]
    assert login["tool"] == "zap" and login["dst"] == "172.20.0.9:3000"
