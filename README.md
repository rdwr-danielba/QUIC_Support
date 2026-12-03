# QUIC Client–Server Setup

## 1. Overview

This setup takes an existing TLS ClientHello from a TCP/TLS PCAP and sends it inside QUIC v1 Initial packets, using configurable test scenarios (CRYPTO frame / packet / datagram splitting, ordering, gaps, duplicates, overlaps, retransmissions, PADDING/PING/ACK frames, malformed input, Retry and HRR).

The goal is to allow DefensePro to inspect the TLS ClientHello inside QUIC traffic. A complete QUIC handshake is not required.

**Lab configuration:**

| Parameter | Value |
|---|---|
| Server IP | `40.1.1.10` |
| Server UDP port | `4433` |
| Protocol | QUIC v1 (RFC 9000 / 9001) |
| Client input | `CH_TLS13.pcap` |

---

## 2. Files

| File | Client | Server | Description |
|---|:---:|:---:|---|
| `quic_common.py` | ✅ | ✅ | Shared QUIC helpers (keys, packet protection, frames, reassembly). **Required on both machines.** |
| `quic_protocol_client.py` | ✅ | | Scenario generator / sender |
| `quic_protocol_server.py` | | ✅ | Raw inspection server or aioquic server |
| `CH_TLS13.pcap` | ✅ | | PCAP containing a TLS 1.3 ClientHello over TCP |
| `requirements.txt` | optional | optional | Python dependencies |

Copy the files from Windows (example):

```bash
scp quic_common.py quic_protocol_client.py CH_TLS13.pcap requirements.txt user@<client-ip>:~/quic/
scp quic_common.py quic_protocol_server.py requirements.txt user@<server-ip>:~/quic/
```

All files of a machine must be in the same directory (`~/quic`).

---

## 3. Installation

### 3.1 Python libraries

| Library | Client | Server | Used for |
|---|:---:|:---:|---|
| `scapy` | ✅ | | Reading the input PCAP, writing `--pcap-out` |
| `cryptography` | ✅ | ✅ | QUIC Initial keys, AES-GCM, header protection |
| `aioquic` | | only for `--mode aioquic` | Real QUIC server |

### 3.2 Client

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-venv tcpdump tshark
python3 -m venv ~/quic-venv
source ~/quic-venv/bin/activate
python -m pip install --upgrade pip
python -m pip install scapy cryptography
```

Verify:

```bash
cd ~/quic
python3 quic_protocol_client.py --help
```

### 3.3 Server

```bash
sudo apt update
sudo apt install -y python3 python3-pip python3-venv tcpdump openssl
python3 -m venv ~/quic-venv
source ~/quic-venv/bin/activate
python -m pip install --upgrade pip
python -m pip install cryptography aioquic
```

Alternatively, on either machine: `python -m pip install -r requirements.txt`.

Allow UDP/4433 (if UFW is enabled):

```bash
sudo ufw allow 4433/udp
sudo ufw status
```

Make sure any external firewall also allows UDP/4433.

### 3.4 Certificate (only for `--mode aioquic`)

```bash
mkdir -p ~/quic-server && cd ~/quic-server
openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 365 \
  -keyout server.key -out server.crt \
  -subj "/CN=40.1.1.10" -addext "subjectAltName=IP:40.1.1.10"
chmod 600 server.key
```

The raw mode and the client do not need certificates.

---

## 4. Server

### 4.1 Modes

| Mode | Description |
|---|---|
| `--mode raw` | **Recommended for testing.** Decrypts client Initial packets, parses frames, reassembles CRYPTO data by offset per context, and prints every completed ClientHello with its SHA-256. Can send a QUIC Retry (`--retry`) and a TLS HelloRetryRequest (`--hrr`). |
| `--mode aioquic` (default) | Real aioquic QUIC server. Supports `--retry`. |

### 4.2 Server arguments

| Flag | Default | Description |
|---|---|---|
| `--ip` | Required | IP address to listen on |
| `--port` | `443` | UDP port |
| `--mode` | `aioquic` | `aioquic` or `raw` |
| `--certificate` | `quic.crt` | Certificate file (aioquic mode) |
| `--private-key` | `quic.key` | Private key file (aioquic mode) |
| `--retry` | off | Send QUIC Retry before accepting Initials |
| `--hrr` | off | (raw) Send TLS HelloRetryRequest after ClientHello1 |
| `--hrr-group` | `0x0018` | (raw) key_share group selected in the HRR |

### 4.3 Start in the background and get the PID

```bash
cd ~/quic
source ~/quic-venv/bin/activate
nohup python3 -u quic_protocol_server.py --ip 40.1.1.10 --port 4433 --mode raw \
  > quic_raw_server.log 2>&1 &
echo $! | tee quic_raw_server.pid
```

aioquic mode instead:

```bash
nohup python3 -u quic_protocol_server.py --ip 40.1.1.10 --port 4433 \
  --certificate ~/quic-server/server.crt --private-key ~/quic-server/server.key \
  > quic_server.log 2>&1 &
echo $! | tee quic_server.pid
```

### 4.4 Check, watch, stop

```bash
ps -fp $(cat quic_raw_server.pid)       # is it running
sudo ss -lunp | grep 4433               # is UDP/4433 listening
tail -f quic_raw_server.log             # live output
kill $(cat quic_raw_server.pid)         # stop (kill -9 if needed)
```

Only one server can use port 4433 at a time. Stop any old instance first: `pkill -f quic_protocol_server.py`.

Example raw-server output:

```text
<- 1250 bytes from 40.1.1.20:50000
   [initial 8f3a...] PN=0 frames: CRYPTO[0,400) PING ACK(0) CRYPTO[400,800) PADDING(390)
   [initial 8f3a...] ClientHello#1 COMPLETE at offset 0, 1180 bytes, sha256=3b1f9c0a12d4e5f6
```

---

## 5. Client

### 5.1 Client arguments

| Flag | Default | Description |
|---|---|---|
| `--ip` | Required | Destination IP |
| `--port` | `443` | Destination UDP port (use `4433` in this lab) |
| `--client-hello` | Required | PCAP containing ClientHello1 |
| `--seed` | none | Random seed for `shuffle` |
| **Layout** | | |
| `--crypto-chunks` | `1` | Number of CRYPTO ranges |
| `--chunk-sizes` | none | Explicit range sizes, e.g. `400,600` (remainder appended) |
| `--frames-per-packet` | `0` (all) | CRYPTO frames per Initial packet |
| `--packets-per-datagram` | `1` | Initial packets coalesced per UDP datagram |
| `--order` | `in` | `in`, `reverse`, `shuffle`, or explicit list e.g. `2,0,1` |
| `--trailing-bytes` | `0` | Extra handshake bytes after the ClientHello in the CRYPTO stream |
| `--extra-frames` | none | Non-CRYPTO frames: `padding,ping,ack,close` |
| `--extra-position` | `between` | `before`, `between`, `after`, `all` |
| **Gaps / overlaps / retransmission** | | |
| `--gap` | none | Range indexes (after ordering) withheld and sent later, e.g. `1` |
| `--gap-delay` | `0.5` | Seconds before sending withheld ranges |
| `--overlap` | `0` | Each range (except the first) starts N bytes earlier |
| `--duplicate` | `0` | Send N exact duplicates (new packet numbers) |
| `--retransmit-chunks` | `0` | Retransmit everything with N different CRYPTO boundaries |
| `--retransmit-order` | `in` | Order of the retransmitted ranges |
| `--retransmit-delay` | `0.2` | Seconds before duplicates / retransmissions |
| **Retry / HRR** | | |
| `--retry` | off | Wait for a server Retry and resend in the new context |
| `--simulate-retry` | off | Fabricate a Retry locally (no server needed) |
| `--retry-chunks` | chunks+1 | CRYPTO chunks after Retry |
| `--retry-order` | `in` | Order after Retry |
| `--hrr` | off | Send ClientHello2 at CRYPTO offset len(ClientHello1) |
| `--client-hello2` | CH1 bytes | PCAP containing ClientHello2 |
| `--hrr-chunks` / `--hrr-order` | `1` / `in` | ClientHello2 layout |
| `--wait-server` | `2.0` | Seconds to wait for Retry / HRR |
| **Malformed** | | |
| `--malformed` | none | `bad-auth`, `truncated`, `conflict`, `forbidden-frame`, `bad-crypto-length`, `bad-tls-length`, `small-datagram`, `wrong-version`, `huge-offset`, `bad-varint` |
| **Output / repetition** | | |
| `--pcap-out` | none | Also write the generated datagrams to a PCAP |
| `--isLoop` | `False` | Repeat continuously at `--rate` runs/second |
| `--rate` | `1` | Loop: runs/second. No loop: number of runs |

### 5.2 Input PCAP

The PCAP must contain a complete TLS ClientHello over TCP. Use a TLS 1.3 ClientHello offering TLS 1.3 cipher suites (`0x1301`, `0x1302`, `0x1303`). The TLS record header is removed; only the handshake message is placed in CRYPTO frames.

### 5.3 Multiple PCAPs with rate control

`--client-hello-pcaps` sends several ClientHellos, each at its own rate. This is **basic sending only**: every send is one CRYPTO frame in one Initial packet in one datagram padded to 1200 bytes. All scenario flags (layout, gaps, Retry/HRR, malformed) are ignored.

- `--rates` values map to the PCAPs in order. Write them without spaces (`100,90,80`) or quote them.
- With `--isLoop True`, each rate is sends per second for that PCAP. Press Ctrl+C to stop. A per-PCAP count is printed at the end.
- Without loop mode, each rate is the number of sends for that PCAP. The PCAPs take turns (round-robin).
- `--randomSessions True` uses a new random source port and new connection IDs for every send.
- `--randomSessions False` (default) sends everything from one source port with the same connection IDs.

```bash
# Continuous: FP_1 at 100/s, FP_2 at 90/s ... FP_5 at 60/s, each send a new session
python3 quic_protocol_client.py --ip 40.1.1.10 --port 4433 \
  --client-hello-pcaps FP_1.pcap,FP_2.pcap,FP_3.pcap,FP_4.pcap,FP_5.pcap \
  --rates 100,90,80,70,60 --isLoop True --randomSessions True

# Fixed count: FP_1 x10, FP_2 x5, FP_3 x2, all over a single session, saved to a PCAP
python3 quic_protocol_client.py --ip 40.1.1.10 --port 4433 \
  --client-hello-pcaps FP_1.pcap,FP_2.pcap,FP_3.pcap --rates 10,5,2 --pcap-out out.pcap

# Same rate (50/s) for all PCAPs
python3 quic_protocol_client.py --ip 40.1.1.10 --port 4433 \
  --client-hello-pcaps FP_1.pcap,FP_2.pcap --rates 50 --isLoop True
```

Note: with `--pcap-out` in loop mode, all datagrams are kept in memory until Ctrl+C. Avoid it for long runs at high rates.

---

## 6. Test Scenarios

Define a shortcut on the client:

```bash
cd ~/quic && source ~/quic-venv/bin/activate
C="python3 quic_protocol_client.py --ip 40.1.1.10 --port 4433 --client-hello CH_TLS13.pcap"
```

Unless stated otherwise, the expected result is: the raw server prints **one** `ClientHello#1 COMPLETE` with the **same sha256 as A1**, and DefensePro reports the ClientHello **once**.

### A. Baseline

| # | Case | Command |
|---|---|---|
| A1 | One CRYPTO frame (reference sha256) | `$C` |
| A2 | Several CRYPTO frames in one packet | `$C --crypto-chunks 3` |
| A3 | Explicit uneven boundaries | `$C --chunk-sizes 100,7,900` |
| A4 | Frame extends beyond the ClientHello end | `$C --crypto-chunks 2 --trailing-bytes 150` |

### B. Packets and datagrams

| # | Case | Command |
|---|---|---|
| B1 | One frame per packet, one packet per datagram | `$C --crypto-chunks 4 --frames-per-packet 1` |
| B2 | Two frames per packet | `$C --crypto-chunks 4 --frames-per-packet 2` |
| B3 | Coalesced packets (2 per datagram) | `$C --crypto-chunks 4 --frames-per-packet 1 --packets-per-datagram 2` |
| B4 | Mixed | `$C --crypto-chunks 6 --frames-per-packet 2 --packets-per-datagram 2` |

### C. Out of order

| # | Case | Command |
|---|---|---|
| C1 | Reverse | `$C --crypto-chunks 3 --frames-per-packet 1 --order reverse` |
| C2 | Explicit order | `$C --crypto-chunks 3 --frames-per-packet 1 --order 2,0,1` |
| C3 | Reordered inside one packet | `$C --crypto-chunks 3 --order 2,0,1` |
| C4 | Reproducible shuffle | `$C --crypto-chunks 5 --frames-per-packet 1 --order shuffle --seed 7` |

### D. Gaps completed later

| # | Case | Command |
|---|---|---|
| D1 | Middle range sent later | `$C --crypto-chunks 3 --frames-per-packet 1 --gap 1 --gap-delay 1` |
| D2 | First range (TLS header) sent last | `$C --crypto-chunks 3 --frames-per-packet 1 --gap 0 --gap-delay 1` |
| D3 | Gap combined with reorder | `$C --crypto-chunks 4 --frames-per-packet 1 --order reverse --gap 2 --gap-delay 0.5` |

### E. Duplicates, overlaps, retransmission

| # | Case | Command |
|---|---|---|
| E1 | Exact duplicates (new PNs) | `$C --crypto-chunks 3 --frames-per-packet 1 --duplicate 2` |
| E2 | Partial identical overlap | `$C --crypto-chunks 3 --frames-per-packet 1 --overlap 100` |
| E3 | Retransmit with different boundaries | `$C --crypto-chunks 2 --frames-per-packet 1 --retransmit-chunks 5` |
| E4 | Different boundaries, reversed | `$C --crypto-chunks 2 --frames-per-packet 1 --retransmit-chunks 4 --retransmit-order reverse` |
| E5 | Five separate connections | `$C --crypto-chunks 3 --duplicate 1 --rate 5` (expect **5** ClientHellos) |

### F. PADDING / PING / ACK frames

| # | Case | Command |
|---|---|---|
| F1 | Before CRYPTO frames | `$C --crypto-chunks 2 --extra-frames padding,ping,ack --extra-position before` |
| F2 | Between CRYPTO frames | `$C --crypto-chunks 3 --extra-frames ping,ack --extra-position between` |
| F3 | After CRYPTO frames | `$C --crypto-chunks 2 --extra-frames ack,padding --extra-position after` |
| F4 | Everywhere, across packets | `$C --crypto-chunks 4 --frames-per-packet 2 --extra-frames padding,ping,ack --extra-position all` |

A sha256 mismatch versus A1 means non-CRYPTO bytes leaked into the reassembled ClientHello.

### G. Conflicts and malformed input

| # | Case | Command | Expected |
|---|---|---|---|
| G1 | Conflicting retransmission | `$C --crypto-chunks 3 --frames-per-packet 1 --malformed conflict` | First bytes win, reported once, server warns about conflicts |
| G2 | Last range missing | `$C --crypto-chunks 3 --frames-per-packet 1 --malformed truncated` | Not reported (incomplete) |
| G3 | Bad AEAD tag | `$C --crypto-chunks 3 --frames-per-packet 1 --malformed bad-auth` | Packet dropped, incomplete |
| G4 | TLS length too large | `$C --malformed bad-tls-length` | Not reported |
| G5 | Datagram < 1200 bytes | `$C --malformed small-datagram` | Per product requirement |
| G6 | STREAM frame in Initial | `$C --crypto-chunks 2 --malformed forbidden-frame` | Packet rejected |
| G7 | CRYPTO Length > payload | `$C --malformed bad-crypto-length` | Packet rejected |
| G8 | Truncated varint | `$C --malformed bad-varint` | Packet rejected |
| G9 | Huge CRYPTO offset | `$C --malformed huge-offset` | No crash, not reported |
| G10 | Unknown QUIC version | `$C --malformed wrong-version` | Not parsed as QUIC v1 |

### H. Stress combination

```bash
$C --crypto-chunks 6 --frames-per-packet 2 --packets-per-datagram 2 --order shuffle --seed 3 \
   --gap 2 --gap-delay 0.5 --overlap 40 --duplicate 1 --retransmit-chunks 4 \
   --extra-frames padding,ping,ack --extra-position all
```

Expected: exactly one ClientHello with the A1 sha256.

### I. Retry and HRR (not yet supported by DefensePro)

| # | Case | Server | Client |
|---|---|---|---|
| I1 | QUIC Retry | `--mode raw --retry` | `$C --retry --crypto-chunks 2 --retry-chunks 3` |
| I2 | Simulated Retry | any | `$C --simulate-retry --crypto-chunks 2 --retry-chunks 3` |
| I3 | TLS HRR → ClientHello2 at offset len(CH1) | `--mode raw --hrr` | `$C --hrr --client-hello2 CH2.pcap --hrr-chunks 2 --hrr-order reverse` |

---

## 7. Capture and Verify

Client capture (replace `eth1` if needed, see `ip addr`):

```bash
sudo tcpdump -ni eth1 'host 40.1.1.10 and udp port 4433' -w QUIC.pcap
```

Server capture:

```bash
sudo tcpdump -ni any 'udp port 4433' -w server_QUIC.pcap
```

Inspect:

```bash
tshark -r QUIC.pcap -Y quic -V
tshark -r QUIC.pcap -Y 'quic.frame_type == 6'
tshark -r QUIC.pcap -Y 'tls.handshake.type == 1' -V
```

Or save exactly what the client sent with `--pcap-out generated.pcap`.

---

## 8. Technical Notes

- QUIC carries TLS handshake messages directly in CRYPTO frames, without the TLS record header.
- Initial keys are derived from the client's Destination Connection ID and the QUIC v1 salt `38762cf7f55934b34d179ae6a4c80cadccbb7f0a` (RFC 9001). Initial encryption does not provide confidentiality.
- Every client datagram carrying an Initial is padded to at least 1200 bytes (except `--malformed small-datagram`).
- Keep packets below the MTU: with large ClientHellos use `--frames-per-packet 1` or more chunks, otherwise IP fragmentation may occur.
- Each client run uses a new random connection ID, i.e. a new connection.
- With the aioquic server, `No common ALPN protocols` is expected when the ClientHello lacks `h3` ALPN / QUIC transport parameters. A successful handshake is not required for the DPI test.

---

## 9. Troubleshooting

| Problem | Check |
|---|---|
| `ModuleNotFoundError: quic_common` | Copy `quic_common.py` to the same directory as the script |
| `ModuleNotFoundError: scapy / cryptography / aioquic` | Activate the venv: `source ~/quic-venv/bin/activate`, then install (section 3) |
| `Address already in use` | Another server is on 4433: `pkill -f quic_protocol_server.py` |
| Server receives nothing | `sudo ss -lunp \| grep 4433`, `ip route get 40.1.1.10`, `sudo tcpdump -ni any 'udp port 4433'`, firewalls |
| `No complete TLS ClientHello found in the PCAP` | Input PCAP must contain a full TLS ClientHello over TCP |
| No supported cipher suite (aioquic) | Use a TLS 1.3 ClientHello |

---

**End of README**

