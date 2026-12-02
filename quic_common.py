"""Shared QUIC v1 helpers (RFC 9000 / RFC 9001) used by the test client and server."""

import hashlib
import hmac

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

QUIC_V1 = 1
INITIAL_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
RETRY_KEY = bytes.fromhex("be0c690b9f66575a1d766b54e368c84e")
RETRY_NONCE = bytes.fromhex("461599d35d632bf2239825bb")
MIN_INITIAL_DATAGRAM = 1200

FRAME_PADDING = 0x00
FRAME_PING = 0x01
FRAME_ACK = 0x02
FRAME_ACK_ECN = 0x03
FRAME_CRYPTO = 0x06
FRAME_CONNECTION_CLOSE = 0x1C


# --------------------------------------------------------------------------- varint
def encode_varint(value):
    if value < 0x40:
        return bytes([value])
    if value < 0x4000:
        return (value | 0x4000).to_bytes(2, "big")
    if value < 0x40000000:
        return (value | 0x80000000).to_bytes(4, "big")
    if value < 0x4000000000000000:
        return (value | 0xC000000000000000).to_bytes(8, "big")
    raise ValueError("QUIC variable integer too large")


def decode_varint(buf, pos):
    if pos >= len(buf):
        raise ValueError("varint out of bounds")
    first = buf[pos]
    length = 1 << (first >> 6)
    if pos + length > len(buf):
        raise ValueError("truncated varint")
    value = first & 0x3F
    for i in range(1, length):
        value = (value << 8) | buf[pos + i]
    return value, pos + length


# --------------------------------------------------------------------------- keys
def hkdf_expand_label(secret, label, length):
    full_label = b"tls13 " + label
    info = length.to_bytes(2, "big") + bytes([len(full_label)]) + full_label + b"\x00"
    output, previous, counter = b"", b"", 1
    while len(output) < length:
        previous = hmac.new(secret, previous + info + bytes([counter]), hashlib.sha256).digest()
        output += previous
        counter += 1
    return output[:length]


def derive_initial_keys(dcid, is_client):
    """Return (key, iv, hp) for the Initial level derived from the client's original DCID."""
    initial_secret = hmac.new(INITIAL_SALT, dcid, hashlib.sha256).digest()
    secret = hkdf_expand_label(initial_secret, b"client in" if is_client else b"server in", 32)
    return (
        hkdf_expand_label(secret, b"quic key", 16),
        hkdf_expand_label(secret, b"quic iv", 12),
        hkdf_expand_label(secret, b"quic hp", 16),
    )


def _hp_mask(hp, sample):
    enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    return enc.update(sample) + enc.finalize()


def _nonce(iv, pn):
    n = bytearray(iv)
    for i, b in enumerate(pn.to_bytes(12, "big")):
        n[i] ^= b
    return bytes(n)


# --------------------------------------------------------------------------- packets
def protect_initial(keys, dcid, scid, token, pn, plaintext, version=QUIC_V1, pn_len=2):
    key, iv, hp = keys
    # Ensure enough ciphertext for the header-protection sample
    if len(plaintext) + pn_len < 4:
        plaintext = plaintext + b"\x00" * (4 - pn_len - len(plaintext))
    first = 0xC0 | (pn_len - 1)
    header = (
        bytes([first]) + version.to_bytes(4, "big")
        + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid
        + encode_varint(len(token)) + token
        + encode_varint(pn_len + len(plaintext) + 16)
    )
    pn_bytes = (pn & ((1 << (8 * pn_len)) - 1)).to_bytes(pn_len, "big")
    ciphertext = AESGCM(key).encrypt(_nonce(iv, pn), plaintext, header + pn_bytes)
    packet = bytearray(header + pn_bytes + ciphertext)
    pn_off = len(header)
    mask = _hp_mask(hp, bytes(packet[pn_off + 4:pn_off + 20]))
    packet[0] ^= mask[0] & 0x0F
    for i in range(pn_len):
        packet[pn_off + i] ^= mask[1 + i]
    return bytes(packet)


def parse_long_header(data, pos=0):
    """Parse a long header. Returns dict or raises ValueError."""
    start = pos
    first = data[pos]
    if not first & 0x80:
        raise ValueError("not a long header packet")
    version = int.from_bytes(data[pos + 1:pos + 5], "big")
    pos += 5
    dlen = data[pos]; pos += 1
    dcid = bytes(data[pos:pos + dlen]); pos += dlen
    slen = data[pos]; pos += 1
    scid = bytes(data[pos:pos + slen]); pos += slen
    ptype = (first & 0x30) >> 4
    info = dict(start=start, first=first, version=version, dcid=dcid, scid=scid, type=ptype)
    if ptype == 3:  # Retry: rest of datagram
        info["token"] = bytes(data[pos:len(data) - 16])
        info["tag"] = bytes(data[len(data) - 16:])
        info["end"] = len(data)
        return info
    token = b""
    if ptype == 0:
        tlen, pos = decode_varint(data, pos)
        token = bytes(data[pos:pos + tlen]); pos += tlen
    length, pos = decode_varint(data, pos)
    info.update(token=token, pn_offset=pos, end=pos + length)
    if info["end"] > len(data):
        raise ValueError("packet length exceeds datagram")
    return info


def unprotect_packet(data, info, keys):
    """Remove header protection and decrypt. Returns (pn, plaintext)."""
    key, iv, hp = keys
    pn_off = info["pn_offset"]
    pkt = bytearray(data[info["start"]:info["end"]])
    rel = pn_off - info["start"]
    mask = _hp_mask(hp, bytes(pkt[rel + 4:rel + 20]))
    pkt[0] ^= mask[0] & 0x0F
    pn_len = (pkt[0] & 0x03) + 1
    pn = 0
    for i in range(pn_len):
        pkt[rel + i] ^= mask[1 + i]
        pn = (pn << 8) | pkt[rel + i]
    aad = bytes(pkt[:rel + pn_len])
    plaintext = AESGCM(key).decrypt(_nonce(iv, pn), bytes(pkt[rel + pn_len:]), aad)
    return pn, plaintext


def retry_integrity_tag(odcid, retry_without_tag):
    pseudo = bytes([len(odcid)]) + odcid + retry_without_tag
    return AESGCM(RETRY_KEY).encrypt(RETRY_NONCE, b"", pseudo)


def build_retry(dcid, scid, token, odcid):
    body = (
        bytes([0xF0]) + QUIC_V1.to_bytes(4, "big")
        + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid + token
    )
    return body + retry_integrity_tag(odcid, body)


def verify_retry(datagram, odcid):
    return retry_integrity_tag(odcid, bytes(datagram[:-16])) == bytes(datagram[-16:])


# --------------------------------------------------------------------------- frames
def frame_crypto(offset, data):
    return bytes([FRAME_CRYPTO]) + encode_varint(offset) + encode_varint(len(data)) + data


def frame_padding(n=1):
    return b"\x00" * n


def frame_ping():
    return bytes([FRAME_PING])


def frame_ack(largest=0):
    # largest, delay=0, range count=0, first range=0
    return bytes([FRAME_ACK]) + encode_varint(largest) + b"\x00\x00\x00"


def frame_connection_close(error_code=0, reason=b""):
    return (bytes([FRAME_CONNECTION_CLOSE]) + encode_varint(error_code)
            + encode_varint(0) + encode_varint(len(reason)) + reason)


def parse_frames(plaintext):
    """Parse Initial-permitted frames. Returns list of (type, info). Raises ValueError."""
    frames, pos = [], 0
    while pos < len(plaintext):
        ftype, pos = decode_varint(plaintext, pos)
        if ftype == FRAME_PADDING:
            n = 1
            while pos < len(plaintext) and plaintext[pos] == 0:
                pos += 1; n += 1
            frames.append(("PADDING", n))
        elif ftype == FRAME_PING:
            frames.append(("PING", None))
        elif ftype in (FRAME_ACK, FRAME_ACK_ECN):
            largest, pos = decode_varint(plaintext, pos)
            _, pos = decode_varint(plaintext, pos)
            count, pos = decode_varint(plaintext, pos)
            _, pos = decode_varint(plaintext, pos)
            for _ in range(count * 2):
                _, pos = decode_varint(plaintext, pos)
            if ftype == FRAME_ACK_ECN:
                for _ in range(3):
                    _, pos = decode_varint(plaintext, pos)
            frames.append(("ACK", largest))
        elif ftype == FRAME_CRYPTO:
            off, pos = decode_varint(plaintext, pos)
            ln, pos = decode_varint(plaintext, pos)
            if pos + ln > len(plaintext):
                raise ValueError(f"CRYPTO length {ln} exceeds packet payload")
            frames.append(("CRYPTO", (off, bytes(plaintext[pos:pos + ln]))))
            pos += ln
        elif ftype == FRAME_CONNECTION_CLOSE:
            code, pos = decode_varint(plaintext, pos)
            _, pos = decode_varint(plaintext, pos)
            rl, pos = decode_varint(plaintext, pos)
            pos += rl
            frames.append(("CONNECTION_CLOSE", code))
        else:
            raise ValueError(f"frame type 0x{ftype:x} not permitted in Initial packets")
    return frames


# --------------------------------------------------------------------------- reassembly
class CryptoReassembler:
    """Offset-based CRYPTO reassembly for one (connection, level, direction, retry) context."""

    def __init__(self, name=""):
        self.name = name
        self.data = bytearray()
        self.have = bytearray()
        self.conflicts = 0
        self.next_msg = 0  # offset of next unreported TLS handshake message

    def add(self, offset, chunk):
        end = offset + len(chunk)
        if end > len(self.data):
            grow = end - len(self.data)
            self.data.extend(b"\x00" * grow)
            self.have.extend(b"\x00" * grow)
        for i, b in enumerate(chunk):
            p = offset + i
            if self.have[p]:
                if self.data[p] != b:
                    self.conflicts += 1  # keep first-received bytes
            else:
                self.data[p] = b
                self.have[p] = 1

    def contiguous(self):
        n = 0
        while n < len(self.have) and self.have[n]:
            n += 1
        return n

    def pop_messages(self):
        """Yield (offset, type, body_bytes_with_header) for newly completed handshake messages."""
        out, avail = [], self.contiguous()
        while self.next_msg + 4 <= avail:
            p = self.next_msg
            mlen = int.from_bytes(self.data[p + 1:p + 4], "big")
            if p + 4 + mlen > avail:
                break
            out.append((p, self.data[p], bytes(self.data[p:p + 4 + mlen])))
            self.next_msg = p + 4 + mlen
        return out

