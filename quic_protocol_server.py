"""
QUIC test server.

Modes:
  aioquic : real aioquic HTTP/3 server (optionally with --retry).
  raw     : test server that decrypts client Initial packets, reassembles
            CRYPTO data per context, prints every completed ClientHello, and
            can send a QUIC Retry (--retry) and/or a TLS HelloRetryRequest (--hrr).
"""

import argparse
import asyncio
import hashlib
import secrets
import socket

from quic_common import (
    CryptoReassembler, build_retry, derive_initial_keys, frame_ack, frame_crypto,
    parse_frames, parse_long_header, protect_initial, unprotect_packet,
)

HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


# =========================================================================== aioquic
async def run_aioquic(ip, port, certificate, private_key, retry):
    from aioquic.asyncio import serve, QuicConnectionProtocol
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import ProtocolNegotiated

    class Http3ServerProtocol(QuicConnectionProtocol):
        """Minimal HTTP/3 handler: answers every request with 200 OK."""

        def __init__(self, *a, **kw):
            super().__init__(*a, **kw)
            self._http = None

        def quic_event_received(self, event):
            if isinstance(event, ProtocolNegotiated) and event.alpn_protocol in H3_ALPN:
                self._http = H3Connection(self._quic)
            if self._http is None:
                return
            for h3_event in self._http.handle_event(event):
                if isinstance(h3_event, HeadersReceived):
                    self._respond(h3_event)

        def _respond(self, event):
            hdrs = {k.decode(): v.decode() for k, v in event.headers}
            method, path = hdrs.get(":method", "?"), hdrs.get(":path", "/")
            print(f"HTTP/3 {method} {hdrs.get(':authority', '')}{path} (stream {event.stream_id})")
            body = f"Hello from QUIC test server\nmethod={method} path={path}\n".encode()
            self._http.send_headers(event.stream_id, [
                (b":status", b"200"),
                (b"server", b"quic-test-server"),
                (b"content-type", b"text/plain"),
                (b"content-length", str(len(body)).encode()),
            ])
            self._http.send_data(event.stream_id, b"" if method == "HEAD" else body, end_stream=True)
            self.transmit()

    configuration = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    configuration.load_cert_chain(certfile=certificate, keyfile=private_key)
    await serve(ip, port, configuration=configuration, retry=retry,
                create_protocol=Http3ServerProtocol)
    print(f"QUIC (aioquic) server listening on {ip}:{port}/UDP retry={retry}")
    await asyncio.Future()


# =========================================================================== raw
def build_hrr(client_hello, group):
    """Build a TLS 1.3 HelloRetryRequest echoing the ClientHello session id."""
    sid_len = client_hello[4 + 2 + 32]
    sid = client_hello[4 + 2 + 32 + 1:4 + 2 + 32 + 1 + sid_len]
    ext = (
        b"\x00\x2b\x00\x02\x03\x04"                       # supported_versions = TLS1.3
        + b"\x00\x33\x00\x02" + group.to_bytes(2, "big")  # key_share selected_group
    )
    body = (
        b"\x03\x03" + HRR_RANDOM + bytes([sid_len]) + sid
        + b"\x13\x01" + b"\x00"                           # TLS_AES_128_GCM_SHA256, no compression
        + len(ext).to_bytes(2, "big") + ext
    )
    return b"\x02" + len(body).to_bytes(3, "big") + body


class Context:
    def __init__(self, name, dcid, client_scid, retried):
        self.name = name
        self.dcid = dcid
        self.client_scid = client_scid
        self.retried = retried
        self.keys = derive_initial_keys(dcid, is_client=True)
        self.reasm = CryptoReassembler(name)
        self.client_hellos = 0
        self.hrr_sent = False
        self.server_pn = 0
        self.largest_pn = 0


def run_raw(ip, port, do_retry, do_hrr, hrr_group):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((ip, port))
    print(f"QUIC raw test server on {ip}:{port}/UDP retry={do_retry} hrr={do_hrr}")
    contexts = {}  # (addr, dcid) -> Context
    retry_tokens = {}  # new dcid -> (token, odcid)

    while True:
        data, addr = sock.recvfrom(65535)
        print(f"\n<- {len(data)} bytes from {addr[0]}:{addr[1]}"
              + ("  (WARNING: Initial datagram < 1200)" if len(data) < 1200 else ""))
        pos = 0
        while pos < len(data):
            if data[pos] == 0:
                break
            try:
                info = parse_long_header(data, pos)
            except Exception as e:
                print(f"   malformed header: {e}")
                break
            pos = info["end"]
            if info["version"] != 1:
                print(f"   unsupported version 0x{info['version']:08x}")
                continue
            if info["type"] != 0:
                print(f"   non-Initial long header type {info['type']} ignored")
                continue

            key = (addr, info["dcid"])
            ctx = contexts.get(key)
            if ctx is None:
                if info["dcid"] in retry_tokens:
                    token, odcid = retry_tokens[info["dcid"]]
                    if info["token"] != token:
                        print("   post-Retry packet with invalid token -> ignored")
                        continue
                    ctx = Context(f"post-retry {info['dcid'].hex()}", info["dcid"], info["scid"], True)
                elif do_retry and not info["token"]:
                    new_cid, token = secrets.token_bytes(8), secrets.token_bytes(16)
                    retry_tokens[new_cid] = (token, info["dcid"])
                    sock.sendto(build_retry(info["scid"], new_cid, token, info["dcid"]), addr)
                    print(f"   -> Retry sent (new DCID={new_cid.hex()})")
                    contexts[key] = None
                    continue
                else:
                    ctx = Context(f"initial {info['dcid'].hex()}", info["dcid"], info["scid"], False)
                contexts[key] = ctx
            if ctx is None:  # pre-Retry packets after Retry was already sent
                print("   pre-Retry packet (Retry already sent) -> ignored")
                continue

            try:
                pn, pt = unprotect_packet(data, info, ctx.keys)
            except Exception:
                print(f"   [{ctx.name}] AEAD authentication failed -> packet dropped")
                continue
            ctx.largest_pn = max(ctx.largest_pn, pn)
            try:
                frames = parse_frames(pt)
            except ValueError as e:
                print(f"   [{ctx.name}] PN={pn} frame error: {e} -> packet dropped")
                continue

            summary = []
            for ftype, val in frames:
                if ftype == "CRYPTO":
                    off, chunk = val
                    summary.append(f"CRYPTO[{off},{off + len(chunk)})")
                    ctx.reasm.add(off, chunk)
                else:
                    summary.append(ftype if val is None else f"{ftype}({val})")
            print(f"   [{ctx.name}] PN={pn} frames: {' '.join(summary)}")
            if ctx.reasm.conflicts:
                print(f"   [{ctx.name}] WARNING: {ctx.reasm.conflicts} conflicting bytes so far")

            for off, mtype, msg in ctx.reasm.pop_messages():
                if mtype == 1:
                    ctx.client_hellos += 1
                    print(f"   [{ctx.name}] ClientHello#{ctx.client_hellos} COMPLETE at offset {off}, "
                          f"{len(msg)} bytes, sha256={hashlib.sha256(msg).hexdigest()[:16]}")
                    if do_hrr and not ctx.hrr_sent:
                        hrr = build_hrr(msg, hrr_group)
                        keys = derive_initial_keys(ctx.dcid, is_client=False)
                        pt = frame_ack(ctx.largest_pn) + frame_crypto(0, hrr)
                        pkt = protect_initial(keys, ctx.client_scid, ctx.dcid, b"", ctx.server_pn, pt)
                        ctx.server_pn += 1
                        sock.sendto(pkt, addr)
                        ctx.hrr_sent = True
                        print(f"   -> HelloRetryRequest sent (group 0x{hrr_group:04x}); "
                              f"expect ClientHello2 at offset {off + len(msg)}")
                else:
                    print(f"   [{ctx.name}] handshake msg type {mtype} at offset {off}, {len(msg)} bytes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="QUIC Server")
    parser.add_argument("--ip", required=True, help="IP address to listen on")
    parser.add_argument("--port", type=int, default=443, help="Listening UDP port (default: 443)")
    parser.add_argument("--mode", choices=["aioquic", "raw"], default="aioquic",
                        help="aioquic = real server, raw = inspection/test server (default: aioquic)")
    parser.add_argument("--certificate", default="quic.crt", help="Certificate (aioquic mode)")
    parser.add_argument("--private-key", default="quic.key", help="Private key (aioquic mode)")
    parser.add_argument("--retry", action="store_true", help="Send QUIC Retry before accepting Initials")
    parser.add_argument("--hrr", action="store_true", help="(raw) Send TLS HelloRetryRequest after ClientHello1")
    parser.add_argument("--hrr-group", type=lambda v: int(v, 0), default=0x0018,
                        help="(raw) key_share group selected in HRR (default 0x0018 secp384r1)")
    args = parser.parse_args()

    if args.mode == "aioquic":
        if args.hrr:
            parser.error("--hrr is only supported in --mode raw")
        asyncio.run(run_aioquic(args.ip, args.port, args.certificate, args.private_key, args.retry))
    else:
        run_raw(args.ip, args.port, args.retry, args.hrr, args.hrr_group)

