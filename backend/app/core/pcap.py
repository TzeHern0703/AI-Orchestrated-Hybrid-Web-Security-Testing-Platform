"""Packet captures: slice a target's capture to one scan, and read HTTP off the wire.

The `sniffer-<target>` sidecars (tcpdump, sharing the TARGET's network namespace) write
rotating classic-pcap files to `<capture_dir>/<target>/cap-<start-epoch>.pcapN`. This
module only READS them: pure functions, stdlib only, no network I/O, so it is testable
on a fixture. The backend mounts the capture dir read-only.

Why the TARGET's namespace: ZAP attacks from its own container, not the worker, so the
only place that sees every tool's traffic is the victim's interface.
"""

import re
import struct
from collections import Counter, deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

LINKTYPE_ETHERNET = 1
LINKTYPE_LINUX_SLL = 113

# magic -> (struct endianness, timestamp fraction unit)
_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),  # nanosecond-resolution variant
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}
_SAFE_NAME = re.compile(r"[a-z0-9][a-z0-9_-]*")


class PcapError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Packet:
    ts: float  # epoch seconds
    data: bytes  # captured bytes (link layer and up)
    orig_len: int


@dataclass(frozen=True, slots=True)
class Segment:
    """A decoded TCP segment."""

    ts: float
    src: str
    sport: int
    dst: str
    dport: int
    seq: int
    flags: int
    payload: bytes


# --- reading / writing ----------------------------------------------------------------
def read_pcap(fh) -> tuple[int, int, Iterator[Packet]]:
    """Parse a classic pcap stream -> (linktype, snaplen, packets).

    Tolerates a truncated final record: tcpdump may be mid-write (we read live files).
    """
    gh = fh.read(24)
    if len(gh) < 24 or gh[:4] not in _MAGIC:
        raise PcapError("not a classic pcap file")
    endian, unit = _MAGIC[gh[:4]]
    snaplen, linktype = struct.unpack(endian + "II", gh[16:24])
    rec = struct.Struct(endian + "IIII")

    def packets() -> Iterator[Packet]:
        while True:
            hdr = fh.read(16)
            if len(hdr) < 16:
                return
            sec, frac, incl, orig = rec.unpack(hdr)
            data = fh.read(incl)
            if len(data) < incl:
                return  # partial record still being written
            yield Packet(sec + frac * unit, data, orig)

    return linktype, snaplen, packets()


def write_pcap(linktype: int, snaplen: int, packets: Iterable[Packet]) -> Iterator[bytes]:
    """Serialise packets as a classic little-endian microsecond pcap (Wireshark opens it)."""
    yield struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, linktype)
    for p in packets:
        sec = int(p.ts)
        usec = int(round((p.ts - sec) * 1e6))
        if usec >= 1_000_000:
            sec, usec = sec + 1, usec - 1_000_000
        yield struct.pack("<IIII", sec, usec, len(p.data), p.orig_len) + p.data


# --- per-target files + scan window -----------------------------------------------------
def capture_files(capture_dir: str | Path, target: str) -> list[Path]:
    """The ring files for a target. `target` must be a plain lab-target name."""
    if not _SAFE_NAME.fullmatch(target):
        raise PcapError(f"invalid target name {target!r}")
    d = Path(capture_dir) / target
    return sorted(p for p in d.glob("cap-*") if p.is_file()) if d.is_dir() else []


def _first_ts(path: Path) -> float | None:
    try:
        with path.open("rb") as fh:
            _, _, pkts = read_pcap(fh)
            first = next(pkts, None)
            return first.ts if first else None
    except (OSError, PcapError):
        return None


def packets_in_window(files: Iterable[Path], start: float, end: float) -> tuple[int, int, Iterator[Packet]]:
    """Packets with start <= ts <= end across a target's ring files, in time order.

    One tcpdump writes a target's files sequentially (a ring overwrites the oldest), so
    ordering files by their first packet gives a time-ordered stream with no global sort
    and no need to hold a multi-hundred-MB capture in memory.
    """
    usable: list[tuple[float, Path]] = []
    for p in files:
        try:
            if p.stat().st_mtime < start:  # last write predates the window
                continue
        except OSError:
            continue
        ts = _first_ts(p)
        if ts is not None and ts <= end:
            usable.append((ts, p))
    usable.sort()
    if not usable:
        return LINKTYPE_ETHERNET, 262144, iter(())
    with usable[0][1].open("rb") as fh:
        linktype, snaplen, _ = read_pcap(fh)

    def gen() -> Iterator[Packet]:
        for _, path in usable:
            try:
                with path.open("rb") as fh:
                    lt, _, pkts = read_pcap(fh)
                    if lt != linktype:
                        continue  # can't mix link types in one pcap
                    for pkt in pkts:
                        if start <= pkt.ts <= end:
                            yield pkt
            except (OSError, PcapError):
                continue  # a ring file rotated away mid-read

    return linktype, snaplen, gen()


# --- decoding ------------------------------------------------------------------------------
def decode_tcp(linktype: int, data: bytes, ts: float = 0.0) -> Segment | None:
    """Ethernet/SLL -> IPv4/IPv6 -> TCP. Returns None for anything else."""
    if linktype == LINKTYPE_ETHERNET:
        if len(data) < 14:
            return None
        etype, off = struct.unpack_from("!H", data, 12)[0], 14
        while etype in (0x8100, 0x88A8) and len(data) >= off + 4:  # VLAN tags
            etype, off = struct.unpack_from("!H", data, off + 2)[0], off + 4
    elif linktype == LINKTYPE_LINUX_SLL:
        if len(data) < 16:
            return None
        etype, off = struct.unpack_from("!H", data, 14)[0], 16
    else:
        return None

    if etype == 0x0800:  # IPv4
        if len(data) < off + 20:
            return None
        ihl = (data[off] & 0x0F) * 4
        total = struct.unpack_from("!H", data, off + 2)[0]
        if data[off + 9] != 6:
            return None
        src, dst = _ip4(data[off + 12:off + 16]), _ip4(data[off + 16:off + 20])
        l4, l4_end = off + ihl, off + total  # total length trims Ethernet padding
    elif etype == 0x86DD:  # IPv6 (no extension headers)
        if len(data) < off + 40 or data[off + 6] != 6:
            return None
        plen = struct.unpack_from("!H", data, off + 4)[0]
        src, dst = _ip6(data[off + 8:off + 24]), _ip6(data[off + 24:off + 40])
        l4, l4_end = off + 40, off + 40 + plen
    else:
        return None

    if len(data) < l4 + 20:
        return None
    sport, dport, seq = struct.unpack_from("!HHI", data, l4)
    doff = (data[l4 + 12] >> 4) * 4
    return Segment(ts, src, sport, dst, dport, seq, data[l4 + 13], data[l4 + doff:min(l4_end, len(data))])


def _ip4(b: bytes) -> str:
    return ".".join(map(str, b))


def _ip6(b: bytes) -> str:
    return ":".join(f"{(b[i] << 8) | b[i + 1]:x}" for i in range(0, 16, 2))


# --- HTTP on the wire --------------------------------------------------------------------
_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"PATCH ", b"HEAD ", b"OPTIONS ")
_STATUS = re.compile(rb"^HTTP/\d(?:\.\d)? (\d{3})")
# Marks requests that carry an injection-style payload (request line or body). A display
# hint only -- never used for detection or correlation.
_PAYLOAD = re.compile(
    r"%27|'|%22|\"\)|<script|%3cscript|\.\./|%2e%2e|\bunion\b|\bselect\b|sleep\(|\bor\b\s*\d|--|;\s*(ls|cat|id)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ToolWindow:
    tool: str
    start: float
    end: float  # +inf while still running


def tool_at(windows: list[ToolWindow], ts: float) -> str | None:
    """Tools run one at a time, so a packet's timestamp says which tool sent it."""
    for w in windows:
        if w.start <= ts <= w.end:
            return w.tool
    return None


def summarize_wire(
    linktype: int, packets: Iterable[Packet], windows: list[ToolWindow], target_port: int | None = None,
    limit: int = 200,
) -> dict:
    """What actually crossed the wire: packet/byte totals, HTTP requests (per tool) and
    response status classes, plus the most recent requests and payload-carrying requests.
    """
    n_pkts = n_bytes = n_req = 0
    by_tool: Counter[str] = Counter()
    statuses: Counter[str] = Counter()
    recent: deque[dict] = deque(maxlen=limit)
    payloads: deque[dict] = deque(maxlen=limit)
    first = last = None
    for pkt in packets:
        n_pkts += 1
        n_bytes += pkt.orig_len
        first = pkt.ts if first is None else first
        last = pkt.ts
        seg = decode_tcp(linktype, pkt.data, pkt.ts)
        if seg is None or not seg.payload:
            continue
        if seg.payload.startswith(_METHODS):
            head, _, body = seg.payload.partition(b"\r\n\r\n")
            line = head.split(b"\r\n", 1)[0][:2048].decode("latin-1")
            body_txt = body[:300].decode("latin-1", "replace")
            tool = tool_at(windows, seg.ts) or "unknown"
            n_req += 1
            by_tool[tool] += 1
            rec = {
                "ts": round(seg.ts, 6), "tool": tool, "src": f"{seg.src}:{seg.sport}",
                "dst": f"{seg.dst}:{seg.dport}", "request": line, "body": body_txt or None,
                "payload": bool(_PAYLOAD.search(line) or _PAYLOAD.search(body_txt)),
            }
            recent.append(rec)
            if rec["payload"]:
                payloads.append(rec)
        elif target_port is None or seg.sport == target_port:
            m = _STATUS.match(seg.payload)
            if m:
                statuses[m.group(1).decode()[0] + "xx"] += 1
    return {
        "packets": n_pkts, "bytes": n_bytes, "http_requests": n_req,
        "first_ts": first, "last_ts": last,
        "requests_by_tool": dict(by_tool), "responses_by_class": dict(statuses),
        "recent_requests": list(recent), "payload_requests": list(payloads),
    }
