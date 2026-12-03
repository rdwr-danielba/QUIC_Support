"""
QUIC Initial ClientHello scenario generator.

Takes a TLS ClientHello from a TCP/TLS PCAP and re-sends it inside QUIC v1
Initial packets using configurable datagram / packet / CRYPTO-frame layouts,
ordering, overlaps, retransmissions, non-CRYPTO frames, QUIC Retry, TLS HRR
and malformed variants. See README.md for scenario examples.
"""

import argparse
import random
import secrets
import socket
import time

from scapy.all import rdpcap, wrpcap, IP, IPv6, TCP, UDP, Raw

from quic_common import (
    MIN_INITIAL_DATAGRAM, QUIC_V1, derive_initial_keys, protect_initial,
    parse_long_header, unprotect_packet, parse_frames, verify_retry,
    frame_crypto, frame_padding, frame_ping, frame_ack, frame_connection_close,
    encode_varint,
)

MALFORMED_CHOICES = [
    "bad-auth",          # corrupt AEAD tag -> unauthenticated packet
    "truncated",         # last CRYPTO range never sent -> incomplete ClientHello
    "conflict",          # retransmit first range with different bytes
    "forbidden-frame",   # STREAM frame (0x08) inside Initial
    "bad-crypto-length", # CRYPTO Length larger than remaining payload
    "bad-tls-length",    # TLS handshake length larger than actual ClientHello
    "small-datagram",    # no padding: datagram < 1200 bytes
    "wrong-version",     # unsupported QUIC version in long header
    "huge-offset",       # CRYPTO offset near 2^62
    "bad-varint",        # truncated varint in CRYPTO frame header
]


# =========================================================================== PCAP
def extract_client_hello(pcap_file):
    packets = rdpcap(pcap_file)
    streams = {}

    for packet in packets:
        if TCP not in packet:
            continue
        tcp = packet[TCP]
        payload = bytes(tcp.payload)
        if not payload:
            continue
        if IP in packet:
            src, dst = packet[IP].src, packet[IP].dst
        elif IPv6 in packet:
            src, dst = packet[IPv6].src, packet[IPv6].dst
        else:
            continue
        streams.setdefault((src, tcp.sport, dst, tcp.dport), []).append((tcp.seq, payload))

    for key, segments in streams.items():
        segments.sort(key=lambda item: item[0])
        base_seq = segments[0][0]
        stream = bytearray()
        for seq, payload in segments:
            offset = seq - base_seq
            if offset > len(stream):
                continue
            overlap = len(stream) - offset
            if overlap < len(payload):
                stream.extend(payload[max(0, overlap):])

        handshake_data = bytearray()
        pos = 0
        while pos + 5 <= len(stream):
            content_type = stream[pos]
            if content_type not in (20, 21, 22, 23):
                pos += 1
                continue
            record_length = int.from_bytes(stream[pos + 3:pos + 5], "big")
            end = pos + 5 + record_length
            if end > len(stream):
                break
            if content_type == 22:
                handshake_data.extend(stream[pos + 5:end])
            pos = end

        pos = 0
        while pos + 4 <= len(handshake_data):
            msg_type = handshake_data[pos]
            msg_length = int.from_bytes(handshake_data[pos + 1:pos + 4], "big")
            end = pos + 4 + msg_length
            if end > len(handshake_data):
                break
            if msg_type == 1:
                client_hello = bytes(handshake_data[pos:end])
                print(f"Found ClientHello in stream: {key}")
                print(f"Original ClientHello length: {len(client_hello)} bytes")
                return client_hello
            pos = end

    raise ValueError("No complete TLS ClientHello found in the PCAP")


# =========================================================================== layout
def split_ranges(length, chunks=1, chunk_sizes=None):
    """Return list of (start, end) relative ranges covering [0, length)."""
    if chunk_sizes:
        sizes = [int(s) for s in chunk_sizes.split(",") if s.strip()]
        ranges, pos = [], 0
        for s in sizes:
            if pos >= length:
                break
            ranges.append((pos, min(pos + s, length)))
            pos = ranges[-1][1]
        if pos < length:
            ranges.append((pos, length))
        return ranges
    if chunks < 1 or chunks > length:
        raise ValueError(f"chunks must be between 1 and {length}")
    base, rem = divmod(length, chunks)
    ranges, pos = [], 0
    for i in range(chunks):
        size = base + (1 if i < rem else 0)
        ranges.append((pos, pos + size))
        pos += size
    return ranges


def apply_overlap(ranges, overlap):
    if overlap <= 0:
        return ranges
    return [ranges[0]] + [(max(0, s - overlap), e) for s, e in ranges[1:]]


def apply_order(items, order, rng):
    items = list(items)
    if order in (None, "", "in"):
        return items
    if order == "reverse":
        return items[::-1]
    if order == "shuffle":
        rng.shuffle(items)
        return items
    idx = [int(i) for i in order.split(",")]
    if sorted(idx) != list(range(len(items))):
        raise ValueError(f"--order must be a permutation of 0..{len(items) - 1}")
    return [items[i] for i in idx]


def make_extra_frames(spec, ack_largest=0):
    frames = []
    for name in [s.strip().lower() for s in (spec or "").split(",") if s.strip()]:
        if name == "padding":
            frames.append(frame_padding(8))
        elif name == "ping":
            frames.append(frame_ping())
        elif name == "ack":
            frames.append(frame_ack(ack_largest))
        elif name in ("close", "connection_close"):
            frames.append(frame_connection_close())
        else:
            raise ValueError(f"Unknown extra frame '{name}' (padding,ping,ack,close)")
    return frames


def packetize(crypto_frames, frames_per_packet, extra, position):
    """Group CRYPTO frames into packets and insert non-CRYPTO frames.

    position: before | between | after | all
    """
    packets = []
    fpp = max(1, frames_per_packet)
    for i in range(0, len(crypto_frames), fpp):
        group = crypto_frames[i:i + fpp]
        payload = []
        if extra and position in ("before", "all"):
            payload += extra
        for j, f in enumerate(group):
            if j > 0 and extra and position in ("between", "all"):
                payload += extra
            payload.append(f)
        if extra and position in ("after", "all"):
            payload += extra
        packets.append(payload)
    return packets


# =========================================================================== context
class InitialContext:
    """One client->server Initial protection / CRYPTO context."""

    def __init__(self, dcid=None, scid=None, token=b"", version=QUIC_V1, label="initial"):
        self.dcid = dcid or secrets.token_bytes(8)
        self.scid = scid or secrets.token_bytes(8)
        self.token = token
        self.version = version
        self.keys = derive_initial_keys(self.dcid, is_client=True)
        self.pn = 0
        self.label = label

    def describe(self):
        print(f"[{self.label}] DCID={self.dcid.hex()} SCID={self.scid.hex()} "
              f"token={self.token.hex() or '-'}")

    def _protect(self, plaintext):
        pkt = protect_initial(self.keys, self.dcid, self.scid, self.token,
                              self.pn, plaintext, version=self.version)
        self.pn += 1
        return pkt

    def build_datagrams(self, packets, packets_per_datagram=1, pad=True):
        """packets: list of list-of-frame-bytes. Returns list of datagrams."""
        datagrams = []
        ppd = max(1, packets_per_datagram)
        for i in range(0, len(packets), ppd):
            group = [b"".join(p) for p in packets[i:i + ppd]]
            head = [self._protect(pt) for pt in group[:-1]]
            last_pt = group[-1]
            pn_saved = self.pn
            padding = 0
            while True:
                self.pn = pn_saved
                last = self._protect(last_pt + b"\x00" * padding)
                total = sum(map(len, head)) + len(last)
                if not pad or total >= MIN_INITIAL_DATAGRAM:
                    break
                padding += MIN_INITIAL_DATAGRAM - total
            datagrams.append(b"".join(head) + last)
        return datagrams


# =========================================================================== scenario build
def build_phase(ctx, stream, base_offset, args, rng, chunks, chunk_sizes, order,
                malformed=None, label="CH"):
    """Build a list of (delay, datagram, description) for one CRYPTO byte range."""
    ranges = split_ranges(len(stream), chunks, chunk_sizes)
    ranges = apply_overlap(ranges, args.overlap)

    if malformed == "truncated" and len(ranges) > 1:
        ranges = ranges[:-1]

    segments = [(base_offset + s, stream[s:e]) for s, e in ranges]
    segments = apply_order(segments, order, rng)

    gap_idx = set(int(i) for i in args.gap.split(",")) if args.gap else set()
    main_segs = [s for i, s in enumerate(segments) if i not in gap_idx]
    late_segs = [s for i, s in enumerate(segments) if i in gap_idx]

    def crypto_frames_for(segs):
        frames = []
        for off, data in segs:
            if malformed == "huge-offset":
                off += (1 << 62) - 1 - (base_offset + len(stream))
            frames.append(frame_crypto(off, data))
        return frames

    extra = make_extra_frames(args.extra_frames)
    pad = malformed != "small-datagram"

    def build(segs, tag):
        cf = crypto_frames_for(segs)
        for off, data in segs:
            print(f"  [{label}/{tag}] CRYPTO offset={off} length={len(data)}")
        pkts = packetize(cf, args.frames_per_packet, extra, args.extra_position)
        if malformed == "forbidden-frame":
            pkts[0].insert(0, bytes([0x08]) + encode_varint(0) + b"X")
        if malformed == "bad-crypto-length":
            f = pkts[0][-1]
            pkts[0][-1] = bytes([0x06]) + encode_varint(base_offset) + encode_varint(0x3FFF)
        if malformed == "bad-varint":
            pkts[0].append(bytes([0x06, 0x80]))  # 4-byte varint truncated
        return ctx.build_datagrams(pkts, args.packets_per_datagram, pad=pad)

    events = []
    if main_segs:
        for d in build(main_segs, "main"):
            events.append((0.0, d, f"{label} main"))
    if late_segs:
        for k, d in enumerate(build(late_segs, "gap-fill")):
            events.append((args.gap_delay if k == 0 else 0.0, d, f"{label} gap-fill"))

    # Exact duplicates (new packet numbers, same boundaries)
    for n in range(args.duplicate):
        for k, d in enumerate(build(segments, f"dup{n + 1}")):
            events.append((args.retransmit_delay if k == 0 else 0.0, d, f"{label} duplicate"))

    # Retransmission with different frame boundaries
    if args.retransmit_chunks:
        rsegs = [(base_offset + s, stream[s:e])
                 for s, e in split_ranges(len(stream), args.retransmit_chunks)]
        rsegs = apply_order(rsegs, args.retransmit_order, rng)
        for k, d in enumerate(build(rsegs, "retx")):
            events.append((args.retransmit_delay if k == 0 else 0.0, d, f"{label} retransmit"))

    if malformed == "conflict":
        off, data = segments[0]
        bad = bytes(b ^ 0xFF for b in data)
        for k, d in enumerate(build([(off, bad)], "conflict")):
            events.append((args.retransmit_delay if k == 0 else 0.0, d, f"{label} conflict"))

    if malformed == "bad-auth" and events:
        delay, d, desc = events[0]
        d = bytearray(d)
        first_len = parse_long_header(d)["end"]
        d[first_len - 1] ^= 0xFF
        events[0] = (delay, bytes(d), desc + " (bad tag)")

    return events


# =========================================================================== IO
def send_events(sock, events, pcap_list, dst):
    for delay, d, desc in events:
        if delay > 0:
            time.sleep(delay)
        try:
            sock.send(d)
        except ConnectionRefusedError:
            print("  Warning: ICMP port unreachable")
        print(f"  sent {len(d):5d} bytes  ({desc})")
        if pcap_list is not None:
            pcap_list.append(IP(src="10.0.0.1", dst=dst[0]) /
                             UDP(sport=50000, dport=dst[1]) / Raw(d))


def recv_datagrams(sock, timeout):
    sock.settimeout(timeout)
    out = []
    end = time.time() + timeout
    while time.time() < end:
        try:
            out.append(sock.recv(65535))
        except (socket.timeout, ConnectionRefusedError, OSError):
            break
        sock.settimeout(max(0.05, end - time.time()))
    return out


def find_retry(datagrams, odcid):
    for d in datagrams:
        try:
            info = parse_long_header(d)
        except Exception:
            continue
        if info["type"] == 3:
            ok = verify_retry(d, odcid)
            print(f"Received Retry: new DCID={info['scid'].hex()} token={info['token'].hex()} "
                  f"integrity={'OK' if ok else 'BAD'}")
            return info
    return None


def find_hrr(datagrams, ctx):
    server_keys = derive_initial_keys(ctx.dcid, is_client=False)
    for d in datagrams:
        pos = 0
        while pos < len(d):
            try:
                info = parse_long_header(d, pos)
                if info["type"] != 0:
                    break
                _, pt = unprotect_packet(d, info, server_keys)
                for ftype, val in parse_frames(pt):
                    if ftype == "CRYPTO" and val[1][:1] == b"\x02":
                        rnd = val[1][6:38]
                        if rnd.hex().startswith("cf21ad74"):
                            print("Received TLS HelloRetryRequest from server")
                            return True
                pos = info["end"]
            except Exception:
                break
    return False


# =========================================================================== main
def build_args():
    p = argparse.ArgumentParser(description="Send an existing TLS ClientHello inside QUIC Initial "
                                            "using configurable test scenarios")
    p.add_argument("--ip", required=True, help="Destination IP")
    p.add_argument("--port", type=int, default=443, help="Destination UDP port")
    p.add_argument("--client-hello", help="Source TLS PCAP (ClientHello1)")
    p.add_argument("--client-hello-pcaps",
                   help="Comma-separated PCAPs, each with a ClientHello. Basic sending only: "
                        "single CRYPTO frame, single packet, single padded datagram")
    p.add_argument("--rates",
                   help="Comma-separated rates matching --client-hello-pcaps "
                        "(loop: runs/sec each, no loop: run count each). One value = same for all")
    p.add_argument("--randomSessions", type=lambda v: v.lower() in ("true", "1", "yes"), default=False,
                   help="Multi-PCAP mode: True = every send is a new session (random src port + new CIDs); "
                        "False = all sends share one session (same src port + same CIDs)")
    p.add_argument("--seed", type=int, default=None, help="Random seed for shuffle")

    g = p.add_argument_group("layout")
    g.add_argument("--crypto-chunks", type=int, default=1, help="Number of CRYPTO ranges (default 1)")
    g.add_argument("--chunk-sizes", help="Explicit CRYPTO range sizes, e.g. 400,600 (remainder appended)")
    g.add_argument("--frames-per-packet", type=int, default=0,
                   help="CRYPTO frames per Initial packet (0 = all in one packet)")
    g.add_argument("--packets-per-datagram", type=int, default=1,
                   help="Initial packets coalesced per UDP datagram (default 1)")
    g.add_argument("--order", default="in", help="in | reverse | shuffle | explicit list e.g. 2,0,1")
    g.add_argument("--trailing-bytes", type=int, default=0,
                   help="Append N bytes of extra handshake data after the ClientHello in the CRYPTO stream")
    g.add_argument("--extra-frames", default="", help="Non-CRYPTO frames: padding,ping,ack,close")
    g.add_argument("--extra-position", default="between", choices=["before", "between", "after", "all"])

    g = p.add_argument_group("gaps / overlaps / retransmission")
    g.add_argument("--gap", default="", help="Indexes (after ordering) of ranges withheld and sent later, e.g. 1")
    g.add_argument("--gap-delay", type=float, default=0.5, help="Delay before sending withheld ranges")
    g.add_argument("--overlap", type=int, default=0, help="Each range (except first) starts N bytes earlier")
    g.add_argument("--duplicate", type=int, default=0, help="Send N exact duplicate copies (new PNs)")
    g.add_argument("--retransmit-chunks", type=int, default=0,
                   help="Retransmit the whole range using N different CRYPTO boundaries")
    g.add_argument("--retransmit-order", default="in")
    g.add_argument("--retransmit-delay", type=float, default=0.2)

    g = p.add_argument_group("Retry / HRR")
    g.add_argument("--retry", action="store_true", help="Wait for a server Retry and resend in the new context")
    g.add_argument("--simulate-retry", action="store_true",
                   help="Do not wait for server; fabricate new DCID+token locally")
    g.add_argument("--retry-chunks", type=int, default=0, help="CRYPTO chunks after Retry (default: chunks+1)")
    g.add_argument("--retry-order", default="in")
    g.add_argument("--hrr", action="store_true", help="Send ClientHello2 after ClientHello1 at offset len(CH1)")
    g.add_argument("--client-hello2", help="PCAP with ClientHello2 (default: reuse ClientHello1 bytes)")
    g.add_argument("--hrr-chunks", type=int, default=1)
    g.add_argument("--hrr-order", default="in")
    g.add_argument("--wait-server", type=float, default=2.0, help="Seconds to wait for Retry/HRR response")

    g = p.add_argument_group("malformed")
    g.add_argument("--malformed", choices=MALFORMED_CHOICES)

    g = p.add_argument_group("output / repetition")
    g.add_argument("--pcap-out", help="Also write generated datagrams to this PCAP")
    g.add_argument("--isLoop", type=lambda v: v.lower() in ("true", "1", "yes"), default=False,
                   help="Repeat the scenario continuously at --rate runs/second")
    g.add_argument("--rate", type=float, default=1,
                   help="Loop: runs per second. No loop: number of runs (default 1)")
    return p.parse_args()


def run_once(args, sock, client_hello, ch2, rng, pcap_list):
    dst = (args.ip, args.port)
    ch = client_hello
    if args.malformed == "bad-tls-length":
        ln = int.from_bytes(ch[1:4], "big") + 100
        ch = ch[:1] + ln.to_bytes(3, "big") + ch[4:]
    stream = ch + secrets.token_bytes(args.trailing_bytes)
    if args.frames_per_packet <= 0:
        args.frames_per_packet = 10 ** 6

    version = 0x1A2A3A4A if args.malformed == "wrong-version" else QUIC_V1
    ctx = InitialContext(version=version, label="pre-retry" if args.retry or args.simulate_retry else "initial")
    ctx.describe()
    events = build_phase(ctx, stream, 0, args, rng, args.crypto_chunks, args.chunk_sizes,
                         args.order, args.malformed, "CH1")
    send_events(sock, events, pcap_list, dst)

    # ---------------- QUIC Retry
    if args.retry or args.simulate_retry:
        if args.simulate_retry:
            new_dcid, token = secrets.token_bytes(8), secrets.token_bytes(16)
            print("Simulated Retry")
        else:
            info = find_retry(recv_datagrams(sock, args.wait_server), ctx.dcid)
            if not info:
                print("No Retry received from server; aborting Retry phase")
                return
            new_dcid, token = info["scid"], info["token"]
        ctx = InitialContext(dcid=new_dcid, scid=ctx.scid, token=token, label="post-retry")
        ctx.describe()
        rchunks = args.retry_chunks or min(args.crypto_chunks + 1, len(stream))
        saved_gap, args.gap = args.gap, ""
        events = build_phase(ctx, stream, 0, args, rng, rchunks, None, args.retry_order, None, "CH-retry")
        args.gap = saved_gap
        send_events(sock, events, pcap_list, dst)

    # ---------------- TLS HelloRetryRequest
    if args.hrr:
        if find_hrr(recv_datagrams(sock, args.wait_server), ctx):
            pass
        else:
            print("No HRR observed from server (continuing; HRR assumed by test setup)")
        base = len(stream)
        print(f"Sending ClientHello2 ({len(ch2)} bytes) at CRYPTO offset {base}")
        saved = (args.gap, args.duplicate, args.retransmit_chunks, args.overlap)
        args.gap, args.duplicate, args.retransmit_chunks, args.overlap = "", 0, 0, 0
        events = build_phase(ctx, ch2, base, args, rng, args.hrr_chunks, None, args.hrr_order, None, "CH2")
        args.gap, args.duplicate, args.retransmit_chunks, args.overlap = saved
        send_events(sock, events, pcap_list, dst)


def parse_multi_sources(args):
    paths = [s.strip() for s in args.client_hello_pcaps.split(",") if s.strip()]
    if not paths:
        raise ValueError("--client-hello-pcaps is empty")
    rates = [float(r) for r in (args.rates or str(args.rate)).split(",") if r.strip()]
    if len(rates) == 1:
        rates *= len(paths)
    if len(rates) != len(paths):
        raise ValueError(f"--rates has {len(rates)} values but {len(paths)} PCAPs were given")
    if any(r <= 0 for r in rates):
        raise ValueError("All --rates values must be > 0")
    sources = []
    for path, rate in zip(paths, rates):
        print(f"Extracting ClientHello from {path}")
        sources.append({"name": path, "ch": extract_client_hello(path), "rate": rate, "runs": 0})
    return sources


def open_random_port_socket(dst, rng):
    """UDP socket bound to a random source port (retries if port is busy)."""
    for _ in range(50):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind(("", rng.randint(1024, 65535)))
            s.connect(dst)
            return s
        except OSError:
            s.close()
    raise RuntimeError("Could not bind a random source port")


def send_basic(sock, src, pcap_list, dst, ctx=None, rng=None):
    """Single CRYPTO frame, single Initial packet, single padded datagram.

    sock=None -> new session: random src port + new CIDs.
    ctx given -> shared session context (same CIDs, increasing PN).
    """
    own_sock = sock is None
    if own_sock:
        sock = open_random_port_socket(dst, rng or random)
    if ctx is None:
        ctx = InitialContext(label=src["name"])
    d = ctx.build_datagrams([[frame_crypto(0, src["ch"])]], 1, pad=True)[0]
    try:
        sock.send(d)
    except ConnectionRefusedError:
        pass
    sport = sock.getsockname()[1]
    if own_sock:
        sock.close()
    if pcap_list is not None:
        pcap_list.append(IP(src="10.0.0.1", dst=dst[0]) / UDP(sport=sport, dport=dst[1]) / Raw(d))
    src["runs"] += 1


def run_multi(args, sock, sources, pcap_list, rng=None):
    dst = (args.ip, args.port)
    if args.randomSessions:
        print("Sessions: random (new src port + CIDs per send)")
        send_sock, shared_ctx = None, None
    else:
        send_sock, shared_ctx = sock, InitialContext(label="shared")
        print(f"Sessions: single (src port {sock.getsockname()[1]})")
        shared_ctx.describe()

    def send(s):
        send_basic(send_sock, s, pcap_list, dst, shared_ctx, rng)
    if args.isLoop:
        now = time.perf_counter()
        for s in sources:
            s["interval"] = 1.0 / s["rate"]
            s["next"] = now
        print("Sending (Ctrl+C to stop): " +
              ", ".join(f"{s['name']}@{s['rate']}/s" for s in sources))
        try:
            while True:
                s = min(sources, key=lambda x: x["next"])
                wait = s["next"] - time.perf_counter()
                if wait > 0:
                    time.sleep(wait)
                send(s)
                s["next"] += s["interval"]
                # avoid burst catch-up if we fell far behind
                if time.perf_counter() - s["next"] > 1.0:
                    s["next"] = time.perf_counter()
        except KeyboardInterrupt:
            print("\nStopped.")
    else:
        remaining = {id(s): max(int(s["rate"]), 1) for s in sources}
        while any(remaining.values()):
            for s in sources:
                if remaining[id(s)]:
                    send(s)
                    remaining[id(s)] -= 1
    for s in sources:
        print(f"  {s['name']}: {s['runs']} sent")
    print("QUIC Initial transmission completed.")


def main():
    args = build_args()
    rng = random.Random(args.seed)

    if args.client_hello_pcaps:
        sources = parse_multi_sources(args)
        pcap_list = [] if args.pcap_out else None
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect((args.ip, args.port))
            run_multi(args, sock, sources, pcap_list, rng)
        finally:
            sock.close()
            if pcap_list:
                wrpcap(args.pcap_out, pcap_list)
                print(f"Wrote {len(pcap_list)} datagrams to {args.pcap_out}")
        return
    if not args.client_hello:
        raise SystemExit("Either --client-hello or --client-hello-pcaps is required")

    print(f"Extracting ClientHello from {args.client_hello}")
    client_hello = extract_client_hello(args.client_hello)
    ch2 = client_hello
    if args.hrr:
        if args.client_hello2:
            ch2 = extract_client_hello(args.client_hello2)
        else:
            print("Warning: no --client-hello2 given, ClientHello2 reuses ClientHello1 bytes")

    pcap_list = [] if args.pcap_out else None
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((args.ip, args.port))
        if args.isLoop:
            if args.rate <= 0:
                raise ValueError("--rate must be > 0 when --isLoop is True")
            interval, runs = 1.0 / args.rate, 0
            try:
                while True:
                    start = time.perf_counter()
                    run_once(args, sock, client_hello, ch2, rng, pcap_list)
                    runs += 1
                    time.sleep(max(0.0, interval - (time.perf_counter() - start)))
            except KeyboardInterrupt:
                print(f"\nStopped. Total runs: {runs}")
        else:
            count = max(int(args.rate), 1)
            for i in range(count):
                print(f"=== Run {i + 1}/{count} ===")
                run_once(args, sock, client_hello, ch2, rng, pcap_list)
            print("QUIC Initial transmission completed.")
    finally:
        sock.close()
        if pcap_list:
            wrpcap(args.pcap_out, pcap_list)
            print(f"Wrote {len(pcap_list)} datagrams to {args.pcap_out}")


if __name__ == "__main__":
    main()

