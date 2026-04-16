# XCOL Testbed Setup Guide
## ZMQ-based 5G O-RAN Security Testbed with SNI5GECT Emulation

---

## Overview

This guide sets up a complete software-based 5G O-RAN security testbed for
validating the XCOL FBS+MUE detection framework. All radio interfaces use
ZeroMQ (ZMQ) — no USRP or SDR hardware required.

The SNI5GECT passive sniffer is emulated via a dedicated Python process that
reads the live gNB MAC PCAP stream (Approach C) and real-time gNB log
(Approach B) simultaneously, extracts RACH-layer KPIs, and forwards them to
the Near-RT RIC xApp — functionally equivalent to over-the-air passive
sniffing in a real deployment.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        Ubuntu 22.04 VM                              │
│                                                                     │
│  ┌──────────────┐  N2/N3   ┌───────────────────────────────────┐   │
│  │   Open5GS    │◄────────►│     srsRAN gNB (Legitimate)       │   │
│  │   5G Core    │          │     ZMQ TX:2000  RX:2001          │   │
│  └──────────────┘          │     MAC PCAP → /tmp/gnb_mac.pcap  │   │
│                            │     Log     → /tmp/gnb_legit.log  │   │
│                            └────────────────┬──────────────────┘   │
│                                             │ ZMQ                  │
│                                    ┌────────▼────────┐             │
│                                    │  srsUE (Benign) │             │
│                                    │  ZMQ TX:2001    │             │
│                                    │      RX:2000    │             │
│                                    └─────────────────┘             │
│                                                                     │
│  ┌──────────────────────────────────────────────────────────────┐  │
│  │               SNI5GECT Emulator (Python)                     │  │
│  │                                                              │  │
│  │  Source A: Live MAC PCAP  ──► pyshark parser                │  │
│  │  Source B: gNB log stream ──► regex extractor               │  │
│  │                                                              │  │
│  │  Extracts:                                                   │  │
│  │    - PRACH retransmissions without RAR (FBS signature)      │  │
│  │    - ra-ContentionResolutionTimer expiries                   │  │
│  │    - preambleTransMax exhaustion events                      │  │
│  │    - RACH retry count per UE per window                     │  │
│  │                                                              │  │
│  │  Forwards: structured KPI feed → Near-RT RIC (TCP socket)   │  │
│  └──────────────────────────────┬───────────────────────────────┘  │
│                                 │ KPI feed (TCP 5555)              │
│  ┌──────────────────────────────▼───────────────────────────────┐  │
│  │              FlexRIC Near-RT RIC                             │  │
│  │         (single binary, no Kubernetes needed)                │  │
│  │                                                              │  │
│  │  E2 KPIs from gNB ──┐                                       │  │
│  │                     ├──► XCOL xApp (RF / LSTM detector)     │  │
│  │  SNI5GECT feed  ────┘         │                             │  │
│  │                               ▼                             │  │
│  │                        LLM Remediation module               │  │
│  └──────────────────────────────────────────────────────────────┘  │
│                                                                     │
│  ┌───────────────────────┐    ┌──────────────────────────────────┐ │
│  │  FBS gNB (Attack)     │    │  MUE Flood Script                │ │
│  │  ZMQ TX:3000 RX:3001  │    │  5x srsUE instances              │ │
│  │  No core → drops Msg4 │    │  Rapid PRACH → RACH DoS          │ │
│  └───────────────────────┘    └──────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────┘
```

---

## VM Specifications

| Resource    | Minimum      | Recommended  |
|-------------|--------------|--------------|
| OS          | Ubuntu 22.04 | Ubuntu 22.04 |
| RAM         | 8 GB         | 12 GB        |
| CPU cores   | 6            | 8            |
| Storage     | 60 GB        | 80 GB        |
| Network     | NAT mode     | NAT mode     |

---

## Component Summary

| Component           | Software              | Role                          |
|---------------------|-----------------------|-------------------------------|
| 5G Core             | Open5GS               | AMF, SMF, UPF, AUSF, UDM     |
| Legitimate gNB      | srsRAN Project        | Real NR base station (ZMQ)   |
| FBS (Attack)        | srsRAN Project        | Rogue gNB, drops Msg4 (ZMQ)  |
| Benign UE           | srsRAN 4G (srsUE)     | Victim UE (ZMQ)              |
| MUE (Attack)        | srsRAN 4G (srsUE)     | PRACH flooding UE instances  |
| Near-RT RIC         | FlexRIC (Eurecom)     | O-RAN RIC, no K8s needed     |
| SNI5GECT Emulator   | Python (pyshark)      | PCAP + log RACH sniffer      |
| XCOL xApp           | Python                | FBS+MUE detection + LLM      |

---

## Phase 1 — System Preparation

### 1.1 Update System

```bash
sudo apt-get update && sudo apt-get upgrade -y
sudo apt-get install -y \
    git cmake build-essential ninja-build \
    libfftw3-dev libmbedtls-dev libsctp-dev \
    libyaml-cpp-dev libgtest-dev libzmq3-dev \
    libboost-all-dev libconfig++-dev \
    python3-pip python3-dev \
    net-tools iproute2 tcpdump \
    tshark wireshark-common \
    tmux nano curl wget
```

Allow tshark for non-root users:
```bash
sudo dpkg-reconfigure wireshark-common
# Select YES when prompted
sudo usermod -aG wireshark $USER
newgrp wireshark
```

### 1.2 Install Python Dependencies

```bash
pip3 install \
    pyshark \
    pandas \
    numpy \
    scikit-learn \
    joblib \
    zmq \
    requests \
    watchdog
```

### 1.3 Create Working Directory Structure

```bash
mkdir -p ~/xcol_testbed/{configs,logs,pcaps,results,models,scripts}
echo "=== XCOL Testbed directory created ==="
ls ~/xcol_testbed/
```

### 1.4 Verify ZMQ

```bash
pkg-config --modversion libzmq
# Expected: 4.x.x
```

If not found:
```bash
sudo apt-get install -y libzmq3-dev
```

---

## Phase 2 — Install Open5GS (5G Core)

### 2.1 Install MongoDB

```bash
# Import GPG key
curl -fsSL https://www.mongodb.org/static/pgp/server-6.0.asc | \
    sudo gpg --dearmor \
    -o /usr/share/keyrings/mongodb-server-6.0.gpg

# Add repo
echo "deb [ arch=amd64,arm64 \
    signed-by=/usr/share/keyrings/mongodb-server-6.0.gpg ] \
    https://repo.mongodb.org/apt/ubuntu \
    jammy/mongodb-org/6.0 multiverse" | \
    sudo tee /etc/apt/sources.list.d/mongodb-org-6.0.list

# Install
sudo apt-get update
sudo apt-get install -y mongodb-org

# Start
sudo systemctl start mongod
sudo systemctl enable mongod
sudo systemctl status mongod
```

### 2.2 Install Open5GS

```bash
sudo add-apt-repository ppa:open5gs/latest -y
sudo apt-get update
sudo apt-get install -y open5gs
```

### 2.3 Configure Open5GS AMF

```bash
sudo nano /etc/open5gs/amf.yaml
```

Update PLMN section:
```yaml
amf:
  ngap:
    server:
      - address: 127.0.0.5
  plmn_support:
    - plmn_id:
        mcc: 001
        mnc: 01
      s_nssai:
        - sst: 1
```

### 2.4 Configure Open5GS UPF

```bash
sudo nano /etc/open5gs/upf.yaml
```

Ensure subnet is set:
```yaml
upf:
  gtpu:
    server:
      - address: 127.0.0.7
  session:
    - subnet: 10.45.0.0/16
      gateway: 10.45.0.1
      dnn: internet
```

### 2.5 Restart Open5GS

```bash
sudo systemctl restart \
    open5gs-amfd open5gs-smfd open5gs-upfd \
    open5gs-ausfd open5gs-udmd open5gs-udrd \
    open5gs-pcfd open5gs-nssfd

# Verify AMF is listening on N2
sudo ss -tulpn | grep 38412
```

### 2.6 Add Subscribers

```bash
# Add benign UE subscriber
open5gs-dbctl add 001010123456780 \
    00112233445566778899aabbccddeeff \
    63bfa50ee6523365ff14c1f45f88737d

# Add 5 MUE subscribers
for i in 1 2 3 4 5; do
    open5gs-dbctl add "00101012345678${i}" \
        00112233445566778899aabbccddeeff \
        63bfa50ee6523365ff14c1f45f88737d
    echo "Added MUE subscriber ${i}"
done

# Verify
open5gs-dbctl showpretty
```

---

## Phase 3 — Build srsRAN Project (gNB + FBS)

### 3.1 Clone and Build

```bash
cd ~
git clone https://github.com/srsran/srsRAN_Project.git
cd srsRAN_Project
mkdir build && cd build

cmake ../ \
    -DENABLE_EXPORT=ON \
    -DENABLE_ZEROMQ=ON \
    -DBUILD_TESTS=OFF \
    -DCMAKE_BUILD_TYPE=Release

make -j$(nproc)
# Takes 10-20 minutes
```

### 3.2 Verify Build

```bash
# Check binary exists
ls -lh ~/srsRAN_Project/build/apps/gnb/gnb

# Verify ZMQ detected
grep "ZEROMQ_FOUND" ~/srsRAN_Project/build/CMakeCache.txt
# Expected: ZEROMQ_FOUND:INTERNAL=TRUE
```

---

## Phase 4 — Build srsRAN 4G (UE + MUE)

```bash
cd ~
git clone https://github.com/srsran/srsRAN_4G.git
cd srsRAN_4G
mkdir build && cd build

cmake ../ \
    -DENABLE_ZEROMQ=ON \
    -DBUILD_TESTS=OFF \
    -DBUILD_GUI=OFF

make -j$(nproc) srsue
# Takes 5-10 minutes

# Verify
ls -lh ~/srsRAN_4G/build/srsue/src/srsue
```

---

## Phase 5 — Build FlexRIC (Near-RT RIC)

FlexRIC is a lightweight O-RAN Near-RT RIC from Eurecom that runs as a
single binary with no Kubernetes or Docker required. It natively supports
the E2 interface and KPM xApps.

### 5.1 Install FlexRIC Dependencies

```bash
sudo apt-get install -y \
    libsctp-dev \
    python3-dev \
    swig \
    libpython3-dev \
    bison \
    flex \
    libreadline-dev

# Check CMake version (need >= 3.22)
cmake --version

# If < 3.22, install via snap
sudo snap install cmake --classic
hash -r   # refresh PATH
cmake --version   # verify new version
```

### 5.2 Clone and Build FlexRIC

```bash
cd ~
git clone https://gitlab.eurecom.fr/mosaic5g/flexric.git
cd flexric
mkdir build && cd build

cmake .. \
    -DCMAKE_BUILD_TYPE=Release \
    -DE2AP_VERSION=E2AP_V2 \
    -DKPM_VERSION=KPM_V2

make -j$(nproc)
sudo make install
# Installs nearRT-RIC to /usr/local/bin/
```

### 5.3 Verify FlexRIC

```bash
which nearRT-RIC
nearRT-RIC --help

# Check example xApps are built
ls ~/flexric/build/examples/xApp/c/monitor/
```

---

## Phase 6 — Create Configuration Files

### 6.1 Legitimate gNB

```bash
cat > ~/xcol_testbed/configs/gnb_legitimate.yaml << 'EOF'
# ============================================================
# Legitimate gNB — XCOL Testbed
# ZMQ RF frontend, E2 connected to FlexRIC Near-RT RIC
# ============================================================

cu_cp:
  amf:
    addr: 127.0.0.5
    bind_addr: 127.0.0.1
  supported_tracking_areas:
    - tac: 7
      plmn_list:
        - plmn: "00101"
          tai_slice_support_list:
            - sst: 1
  inactivity_timer: 7200

ru_sdr:
  device_driver: zmq
  device_args: tx_port=tcp://127.0.0.1:2000,rx_port=tcp://127.0.0.1:2001,base_srate=23.04e6
  srate: 23.04
  tx_gain: 75
  rx_gain: 75

cell_cfg:
  dl_arfcn: 368500
  band: 78
  channel_bandwidth_MHz: 20
  common_scs: 15
  plmn: "00101"
  tac: 7
  pci: 1

# E2 interface — connects to FlexRIC Near-RT RIC
e2:
  enable_du_e2: true
  e2sm_kpm_enabled: true
  e2sm_rc_enabled: true
  addr: 127.0.0.1
  bind_addr: 127.0.0.1
  port: 36421

log:
  filename: /home/oranric/xcol_testbed/logs/gnb_legit.log
  all_level: info
  hex_max_size: 0

# MAC PCAP — read by SNI5GECT emulator
pcap:
  mac_enable: true
  mac_filename: /home/oranric/xcol_testbed/pcaps/gnb_legit_mac.pcap
  ngap_enable: true
  ngap_filename: /home/oranric/xcol_testbed/pcaps/gnb_legit_ngap.pcap
EOF

echo "gnb_legitimate.yaml created"
```

### 6.2 FBS gNB

```bash
cat > ~/xcol_testbed/configs/gnb_fbs.yaml << 'EOF'
# ============================================================
# FBS gNB — XCOL Testbed Attack Node
# Higher tx_gain lures UEs away from legitimate gNB
# AMF points to non-existent address → Msg4 never sent
# UE stuck in ra-ContentionResolutionTimer expiry loop
# ============================================================

cu_cp:
  amf:
    addr: 127.0.0.99         # Non-existent — FBS never completes attach
    bind_addr: 127.0.0.2
  supported_tracking_areas:
    - tac: 7
      plmn_list:
        - plmn: "00101"      # Same PLMN as legitimate gNB
          tai_slice_support_list:
            - sst: 1
  inactivity_timer: 7200

ru_sdr:
  device_driver: zmq
  device_args: tx_port=tcp://127.0.0.1:3000,rx_port=tcp://127.0.0.1:3001,base_srate=23.04e6
  srate: 23.04
  tx_gain: 89               # Higher than legit (75) — causes UE to prefer FBS
  rx_gain: 75

cell_cfg:
  dl_arfcn: 368500           # Same DL frequency as legit gNB
  band: 78
  channel_bandwidth_MHz: 20
  common_scs: 15
  plmn: "00101"
  tac: 7
  pci: 2                     # Different PCI: legit=1, FBS=2

log:
  filename: /home/oranric/xcol_testbed/logs/gnb_fbs.log
  all_level: warning

pcap:
  mac_enable: true
  mac_filename: /home/oranric/xcol_testbed/pcaps/gnb_fbs_mac.pcap
EOF

echo "gnb_fbs.yaml created"
```

### 6.3 Benign UE

```bash
cat > ~/xcol_testbed/configs/ue_benign.conf << 'EOF'
#------------------------------------------------------------
# Benign UE — XCOL Testbed
# Connects to legitimate gNB via ZMQ
#------------------------------------------------------------

[rf]
freq_offset = 0
tx_gain = 50
rx_gain = 40
srate = 23.04e6
nof_antennas = 1
device_name = zmq
device_args = tx_port=tcp://127.0.0.1:2001,rx_port=tcp://127.0.0.1:2000,base_srate=23.04e6

[rat.eutra]
dl_earfcn = 2850
nof_carriers = 0

[rat.nr]
bands = 78
nof_carriers = 1

[usim]
mode = soft
algo = milenage
opc  = 63BFA50EE6523365FF14C1F45F88737D
k    = 00112233445566778899AABBCCDDEEFF
imsi = 001010123456780
imei = 353490069873310

[rrc]
release = 15
ue_category = 4

[log]
filename = /home/oranric/xcol_testbed/logs/ue_benign.log
all_level = warning

[pcap]
enable = true
filename = /home/oranric/xcol_testbed/pcaps/ue_benign.pcap
EOF

echo "ue_benign.conf created"
```

### 6.4 MUE Flood Script

```bash
cat > ~/xcol_testbed/scripts/run_mue_flood.sh << 'SCRIPT'
#!/bin/bash
# ============================================================
# MUE RACH Flooding Script — XCOL Testbed
# Simulates Malicious UEs flooding PRACH of target gNB
# Each MUE instance rapidly retries RACH after timeout
# causing RACH contention and denying access to benign UEs
# ============================================================

NUM_MUE=${1:-5}
SRSUE_BIN=~/srsRAN_4G/build/srsue/src/srsue
LOG_DIR=~/xcol_testbed/logs
declare -a MUE_PIDS

echo "=== MUE RACH Flood: Starting ${NUM_MUE} malicious UE instances ==="

for i in $(seq 1 $NUM_MUE); do
    IMSI="00101012345678${i}"
    PORT_TX=$((4000 + i*2))
    PORT_RX=$((4001 + i*2))

    # Create per-MUE config
    cat > /tmp/ue_mue_${i}.conf << UEOF
[rf]
device_name = zmq
device_args = tx_port=tcp://127.0.0.1:${PORT_TX},rx_port=tcp://127.0.0.1:${PORT_RX},base_srate=23.04e6
srate = 23.04e6
tx_gain = 50
rx_gain = 40

[rat.eutra]
dl_earfcn = 2850
nof_carriers = 0

[rat.nr]
bands = 78
nof_carriers = 1

[usim]
mode = soft
algo = milenage
opc  = 63BFA50EE6523365FF14C1F45F88737D
k    = 00112233445566778899AABBCCDDEEFF
imsi = ${IMSI}
imei = 35349006987331${i}

[rrc]
release = 15

[log]
filename = ${LOG_DIR}/ue_mue_${i}.log
all_level = warning
UEOF

    echo "[MUE ${i}] IMSI=${IMSI} ZMQ TX:${PORT_TX} RX:${PORT_RX}"

    # Flood loop: attempt RACH, timeout, immediately retry
    # timeout 2s = forces RACH attempt then kills UE
    # sleep 0.05 = 50ms gap between attempts (aggressive flood)
    while true; do
        timeout 2 $SRSUE_BIN /tmp/ue_mue_${i}.conf 2>/dev/null
        sleep 0.05
    done &

    MUE_PIDS[$i]=$!
done

echo "=== MUE flood running | PIDs: ${MUE_PIDS[*]} ==="
echo "=== Press CTRL+C to stop all MUE instances ==="

# Graceful cleanup
trap "echo 'Stopping MUE flood...'; kill ${MUE_PIDS[*]} 2>/dev/null; \
      pkill -f 'srsue.*ue_mue' 2>/dev/null; exit 0" INT TERM

wait
SCRIPT

chmod +x ~/xcol_testbed/scripts/run_mue_flood.sh
echo "run_mue_flood.sh created"
```

---

## Phase 7 — SNI5GECT Emulator

This is the key component. It emulates the SNI5GECT passive sniffer by:
- **Source B**: Monitoring the gNB real-time log for RACH event strings
- **Source C**: Parsing the live MAC PCAP using pyshark for NR-MAC messages

Both sources are fused into a unified RACH KPI stream forwarded to the
Near-RT RIC xApp via a local TCP socket.

```bash
cat > ~/xcol_testbed/scripts/sni5gect_emulator.py << 'EOF'
#!/usr/bin/env python3
"""
SNI5GECT Emulator — XCOL Testbed
=================================
Emulates the SNI5GECT passive air-interface sniffer within a
ZMQ-based testbed by fusing two telemetry sources:

  Source B: Real-time gNB log monitoring (log-based RACH events)
  Source C: Live MAC PCAP parsing via pyshark (NR-MAC PDU decoding)

Extracts the same RACH-layer signatures SNI5GECT observes over the air:
  - PRACH preamble retransmissions without RAR (FBS signature)
  - ra-ContentionResolutionTimer expiry events
  - preambleTransMax exhaustion (RLF trigger)
  - Per-UE RACH retry counts per observation window

Forwards structured KPI JSON to Near-RT RIC xApp via TCP socket.
"""

import re
import os
import time
import json
import socket
import threading
import queue
from datetime import datetime
from pathlib import Path
import pyshark

# ── Configuration ────────────────────────────────────────────────────
GNB_LOG_FILE   = Path.home() / "xcol_testbed/logs/gnb_legit.log"
GNB_PCAP_FILE  = Path.home() / "xcol_testbed/pcaps/gnb_legit_mac.pcap"
OUTPUT_CSV     = Path.home() / "xcol_testbed/results/sni5gect_kpis.csv"
XAPP_HOST      = "127.0.0.1"
XAPP_PORT      = 5555          # xApp listens on this port
WINDOW_SEC     = 4             # KPI aggregation window (seconds)
VERBOSE        = True

# ── Shared event queue ───────────────────────────────────────────────
event_queue = queue.Queue()

# ── Logging helper ───────────────────────────────────────────────────
def log(msg, level="INFO"):
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    print(f"[{ts}][SNI5GECT][{level}] {msg}")


# ════════════════════════════════════════════════════════════════════
# SOURCE B — Log-based RACH event extractor
# Monitors the srsRAN gNB log file in real time using tail -f style
# ════════════════════════════════════════════════════════════════════

# Log patterns for srsRAN Project gNB output
LOG_PATTERNS = {
    "PRACH_DETECTED":   re.compile(
        r"PRACH|Random Access Preamble|prach_occasion", re.IGNORECASE),
    "RAR_SENT":         re.compile(
        r"Random Access Response|RAR.*sent|rar.*tx", re.IGNORECASE),
    "MSG3_RECEIVED":    re.compile(
        r"RRC Setup Request|Msg3|CCCH.*SDU", re.IGNORECASE),
    "MSG4_SENT":        re.compile(
        r"Contention Resolution|Msg4|RRC Setup.*sent", re.IGNORECASE),
    "RRC_CONNECTED":    re.compile(
        r"RRC Connected|rrc_state.*connected", re.IGNORECASE),
    "TIMER_EXPIRY":     re.compile(
        r"ContentionResolution.*expir|ra.*timer.*expir|T300.*expir",
        re.IGNORECASE),
    "RACH_FAILURE":     re.compile(
        r"Random Access.*fail|RACH.*fail|preambleTransMax.*reached|RLF",
        re.IGNORECASE),
    "RA_RESPONSE_TIMEOUT": re.compile(
        r"ra-ResponseWindow.*expir|RAR.*timeout|no.*RAR.*received",
        re.IGNORECASE),
}

def log_monitor_thread():
    """
    Source B: Tail the gNB log file and push events to queue.
    Waits for log file to exist before starting.
    """
    log(f"Source B (log): Waiting for {GNB_LOG_FILE}")
    while not GNB_LOG_FILE.exists():
        time.sleep(1)

    log(f"Source B (log): Monitoring {GNB_LOG_FILE}")

    with open(GNB_LOG_FILE, 'r') as f:
        # Seek to end of file — only monitor new lines
        f.seek(0, 2)

        while True:
            line = f.readline()
            if not line:
                time.sleep(0.05)
                continue

            for event_type, pattern in LOG_PATTERNS.items():
                if pattern.search(line):
                    event_queue.put({
                        "source":     "LOG",
                        "event_type": event_type,
                        "timestamp":  time.time(),
                        "raw":        line.strip()[:120],
                    })
                    if VERBOSE and event_type in (
                            "TIMER_EXPIRY", "RACH_FAILURE",
                            "RA_RESPONSE_TIMEOUT"):
                        log(f"[B] {event_type}: {line.strip()[:80]}",
                            "ALERT")
                    break


# ════════════════════════════════════════════════════════════════════
# SOURCE C — PCAP-based NR-MAC PDU parser
# Reads live MAC PCAP using pyshark and extracts NR-MAC fields
# ════════════════════════════════════════════════════════════════════

def pcap_monitor_thread():
    """
    Source C: Live capture from MAC PCAP file using pyshark.
    Decodes NR-MAC PDUs and extracts RACH-relevant fields.
    """
    log(f"Source C (PCAP): Waiting for {GNB_PCAP_FILE}")
    while not GNB_PCAP_FILE.exists():
        time.sleep(1)

    log(f"Source C (PCAP): Monitoring {GNB_PCAP_FILE}")

    try:
        # Use tshark live capture from file
        capture = pyshark.FileCapture(
            str(GNB_PCAP_FILE),
            display_filter="mac-nr",
            keep_packets=False,
        )

        for pkt in capture:
            try:
                event = parse_nr_mac_packet(pkt)
                if event:
                    event_queue.put(event)
            except Exception:
                continue

    except Exception as e:
        log(f"Source C (PCAP) error: {e}", "ERROR")
        log("Source C falling back to tshark subprocess mode", "WARN")
        pcap_tshark_fallback()


def parse_nr_mac_packet(pkt):
    """Extract RACH event from an NR-MAC pyshark packet."""
    event = None

    try:
        mac = pkt["mac-nr"]

        # Extract RNTI type and message type if available
        msg_type  = getattr(mac, "msgtype",  "unknown")
        rnti_type = getattr(mac, "rntitype", "unknown")
        rnti      = getattr(mac, "rnti",     "0x0000")

        # PRACH preamble (Msg1)
        if "PRACH" in str(pkt).upper() or "preamble" in str(msg_type).lower():
            event = {
                "source":     "PCAP",
                "event_type": "PRACH_DETECTED",
                "timestamp":  time.time(),
                "rnti":       str(rnti),
                "details":    f"PRACH preamble | RNTI={rnti}",
            }

        # RAR (Msg2) — addressed by RA-RNTI
        elif "RA-RNTI" in str(rnti_type).upper() or \
             "RAR" in str(msg_type).upper():
            event = {
                "source":     "PCAP",
                "event_type": "RAR_SENT",
                "timestamp":  time.time(),
                "rnti":       str(rnti),
                "details":    f"RAR | RA-RNTI={rnti}",
            }

        # RRC Setup Request in Msg3 (CCCH on TC-RNTI)
        elif "TC-RNTI" in str(rnti_type).upper() or \
             "rrcsetuprequest" in str(pkt).lower():
            event = {
                "source":     "PCAP",
                "event_type": "MSG3_RECEIVED",
                "timestamp":  time.time(),
                "rnti":       str(rnti),
                "details":    f"Msg3 RRC Setup Request | TC-RNTI={rnti}",
            }

        # Contention Resolution (Msg4)
        elif "contention" in str(pkt).lower():
            event = {
                "source":     "PCAP",
                "event_type": "MSG4_SENT",
                "timestamp":  time.time(),
                "rnti":       str(rnti),
                "details":    f"Msg4 Contention Resolution | C-RNTI={rnti}",
            }

    except Exception:
        pass

    return event


def pcap_tshark_fallback():
    """
    Fallback: use tshark subprocess to parse PCAP if pyshark fails.
    Monitors the PCAP file via tshark -r with -T ek (JSON output).
    """
    import subprocess

    log("Source C (tshark fallback): Starting")
    cmd = [
        "tshark", "-r", str(GNB_PCAP_FILE),
        "-Y", "mac-nr",
        "-T", "fields",
        "-e", "frame.time_epoch",
        "-e", "mac-nr.rnti",
        "-e", "mac-nr.msgtype",
        "-E", "separator=,",
        "-l",   # line buffered
        "-q",
    ]

    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True)

    for line in proc.stdout:
        parts = line.strip().split(",")
        if len(parts) < 2:
            continue

        ts       = float(parts[0]) if parts[0] else time.time()
        rnti     = parts[1] if len(parts) > 1 else "0x0000"
        msg_type = parts[2] if len(parts) > 2 else ""

        # Map msg_type to event
        etype = "UNKNOWN"
        if "prach" in msg_type.lower():
            etype = "PRACH_DETECTED"
        elif "rar" in msg_type.lower():
            etype = "RAR_SENT"
        elif "setup_request" in msg_type.lower():
            etype = "MSG3_RECEIVED"
        elif "contention" in msg_type.lower():
            etype = "MSG4_SENT"

        if etype != "UNKNOWN":
            event_queue.put({
                "source":     "PCAP_TSHARK",
                "event_type": etype,
                "timestamp":  ts,
                "rnti":       rnti,
            })


# ════════════════════════════════════════════════════════════════════
# KPI AGGREGATOR
# Fuses Source B + C events into per-window KPI vectors
# ════════════════════════════════════════════════════════════════════

def aggregate_kpis(events):
    """
    Compute RACH KPI vector from a list of events in one window.
    These are the same features used by the XCOL xApp detector.
    """
    kpis = {
        # Raw counts
        "num_prach":                0,
        "num_rar_sent":             0,
        "num_msg3_received":        0,
        "num_msg4_sent":            0,
        "num_rrc_connected":        0,
        "num_timer_expiry":         0,
        "num_rach_failure":         0,
        "num_ra_response_timeout":  0,

        # Derived SNI5GECT signatures
        "num_prach_without_rar":    0,   # FBS signature
        "num_msg3_without_msg4":    0,   # FBS signature (drops Msg4)
        "rach_success_rate":        0.0,
        "rach_failure_rate":        0.0,
        "rar_response_rate":        0.0,

        # Source attribution
        "events_from_log":          0,
        "events_from_pcap":         0,
        "window_sec":               WINDOW_SEC,
    }

    for e in events:
        et = e.get("event_type", "")
        src = e.get("source", "")

        if "LOG"  in src: kpis["events_from_log"]  += 1
        if "PCAP" in src: kpis["events_from_pcap"] += 1

        if et == "PRACH_DETECTED":        kpis["num_prach"]               += 1
        elif et == "RAR_SENT":            kpis["num_rar_sent"]             += 1
        elif et == "MSG3_RECEIVED":       kpis["num_msg3_received"]        += 1
        elif et == "MSG4_SENT":           kpis["num_msg4_sent"]            += 1
        elif et == "RRC_CONNECTED":       kpis["num_rrc_connected"]        += 1
        elif et == "TIMER_EXPIRY":        kpis["num_timer_expiry"]         += 1
        elif et == "RACH_FAILURE":        kpis["num_rach_failure"]         += 1
        elif et == "RA_RESPONSE_TIMEOUT": kpis["num_ra_response_timeout"]  += 1

    # Compute derived FBS signatures
    kpis["num_prach_without_rar"] = max(
        0, kpis["num_prach"] - kpis["num_rar_sent"])
    kpis["num_msg3_without_msg4"] = max(
        0, kpis["num_msg3_received"] - kpis["num_msg4_sent"])

    # Rates
    if kpis["num_prach"] > 0:
        kpis["rach_success_rate"] = \
            kpis["num_rrc_connected"] / kpis["num_prach"]
        kpis["rach_failure_rate"] = \
            kpis["num_rach_failure"]  / kpis["num_prach"]
        kpis["rar_response_rate"] = \
            kpis["num_rar_sent"]      / kpis["num_prach"]

    return kpis


# ════════════════════════════════════════════════════════════════════
# KPI REPORTER
# Sends KPI JSON to xApp via TCP socket
# ════════════════════════════════════════════════════════════════════

def send_kpis_to_xapp(kpis):
    """Send KPI dict as JSON to the XCOL xApp over TCP."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(2.0)
            s.connect((XAPP_HOST, XAPP_PORT))
            payload = json.dumps(kpis) + "\n"
            s.sendall(payload.encode())
    except ConnectionRefusedError:
        log("xApp not reachable — storing locally only", "WARN")
    except Exception as e:
        log(f"Send error: {e}", "WARN")


# ════════════════════════════════════════════════════════════════════
# MAIN LOOP
# ════════════════════════════════════════════════════════════════════

def main():
    log("SNI5GECT Emulator starting")
    log(f"  Source B: {GNB_LOG_FILE}")
    log(f"  Source C: {GNB_PCAP_FILE}")
    log(f"  xApp:     {XAPP_HOST}:{XAPP_PORT}")
    log(f"  Window:   {WINDOW_SEC}s")

    # Write CSV header
    with open(OUTPUT_CSV, 'w') as f:
        f.write("timestamp,num_prach,num_rar_sent,num_msg3_received,"
                "num_msg4_sent,num_timer_expiry,num_rach_failure,"
                "num_prach_without_rar,num_msg3_without_msg4,"
                "rach_success_rate,rach_failure_rate,rar_response_rate\n")

    # Start source threads
    t_log  = threading.Thread(target=log_monitor_thread,  daemon=True)
    t_pcap = threading.Thread(target=pcap_monitor_thread, daemon=True)
    t_log.start()
    t_pcap.start()

    log("Both source threads started — collecting events...")

    # Aggregation loop
    while True:
        window_start = time.time()
        window_events = []

        # Drain queue for WINDOW_SEC seconds
        deadline = window_start + WINDOW_SEC
        while time.time() < deadline:
            try:
                ev = event_queue.get(timeout=0.1)
                window_events.append(ev)
            except queue.Empty:
                continue

        kpis = aggregate_kpis(window_events)
        ts   = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Console output
        fbs_sig = kpis["num_prach_without_rar"] + \
                  kpis["num_msg3_without_msg4"]
        alert = " *** FBS SIGNATURE DETECTED ***" if fbs_sig > 2 else ""

        log(f"Window [{ts}] | "
            f"PRACH={kpis['num_prach']} "
            f"RAR={kpis['num_rar_sent']} "
            f"Msg3={kpis['num_msg3_received']} "
            f"Msg4={kpis['num_msg4_sent']} "
            f"TimerExp={kpis['num_timer_expiry']} "
            f"Fail={kpis['num_rach_failure']} "
            f"PRACHnoRAR={kpis['num_prach_without_rar']} "
            f"Msg3noMsg4={kpis['num_msg3_without_msg4']}"
            f"{alert}")

        # Forward to xApp
        kpis["timestamp"] = ts
        send_kpis_to_xapp(kpis)

        # Write to CSV
        with open(OUTPUT_CSV, 'a') as f:
            f.write(f"{ts},"
                    f"{kpis['num_prach']},"
                    f"{kpis['num_rar_sent']},"
                    f"{kpis['num_msg3_received']},"
                    f"{kpis['num_msg4_sent']},"
                    f"{kpis['num_timer_expiry']},"
                    f"{kpis['num_rach_failure']},"
                    f"{kpis['num_prach_without_rar']},"
                    f"{kpis['num_msg3_without_msg4']},"
                    f"{kpis['rach_success_rate']:.4f},"
                    f"{kpis['rach_failure_rate']:.4f},"
                    f"{kpis['rar_response_rate']:.4f}\n")

if __name__ == "__main__":
    main()
EOF

chmod +x ~/xcol_testbed/scripts/sni5gect_emulator.py
echo "sni5gect_emulator.py created"
```

---

## Phase 8 — XCOL xApp

The xApp receives KPIs from both the SNI5GECT emulator (TCP) and E2
interface (FlexRIC), fuses them, and runs the detector.

```bash
cat > ~/xcol_testbed/scripts/xcol_xapp.py << 'EOF'
#!/usr/bin/env python3
"""
XCOL xApp — FBS + MUE Detection
=================================
Receives:
  - SNI5GECT KPI feed via TCP socket (port 5555)
  - E2 KPIs from FlexRIC (future integration)

Runs: Random Forest / LSTM classifier
Reports: Detection label + confidence
"""

import json
import socket
import threading
import time
import os
import joblib
import pandas as pd
from datetime import datetime
from pathlib import Path

# ── Config ────────────────────────────────────────────────────────
LISTEN_HOST  = "127.0.0.1"
LISTEN_PORT  = 5555
MODEL_PATH   = Path.home() / "xcol_testbed/models/random_forest.pkl"
RESULT_LOG   = Path.home() / "xcol_testbed/results/xcol_detections.csv"
VERBOSE      = True

# ── Load model ────────────────────────────────────────────────────
try:
    model = joblib.load(MODEL_PATH)
    print(f"[XCOL xApp] Model loaded: {MODEL_PATH}")
except FileNotFoundError:
    model = None
    print("[XCOL xApp] No model found — running in MONITOR mode")

# Feature columns matching SNI5GECT output
FEATURE_COLS = [
    "num_prach", "num_rar_sent", "num_msg3_received",
    "num_msg4_sent", "num_timer_expiry", "num_rach_failure",
    "num_prach_without_rar", "num_msg3_without_msg4",
    "rach_success_rate", "rach_failure_rate", "rar_response_rate",
]

# ── Write CSV header ──────────────────────────────────────────────
with open(RESULT_LOG, 'w') as f:
    f.write("timestamp,label,confidence,attack_vector,"
            "num_prach,num_prach_without_rar,"
            "num_msg3_without_msg4,num_timer_expiry\n")


def classify_attack_vector(kpis):
    """
    Rule-based attack vector segregation.
    Distinguishes FBS-induced DoS from MUE flooding.
    """
    fbs_score = (kpis.get("num_prach_without_rar", 0) +
                 kpis.get("num_msg3_without_msg4", 0) +
                 kpis.get("num_timer_expiry", 0))

    mue_score = kpis.get("num_prach", 0)

    if fbs_score > 3 and mue_score > 10:
        return "FBS+MUE"
    elif fbs_score > 3:
        return "FBS"
    elif mue_score > 10 and kpis.get("rach_failure_rate", 0) < 0.05:
        return "MUE"
    else:
        return "NORMAL"


def handle_kpi_window(kpis):
    """Process one KPI window from SNI5GECT."""
    ts = kpis.get("timestamp", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))

    # Run ML model if available
    if model is not None:
        X = pd.DataFrame([[kpis.get(c, 0) for c in FEATURE_COLS]],
                         columns=FEATURE_COLS)
        pred = model.predict(X)[0]
        prob = model.predict_proba(X)[0][1]
        label = "ATTACK" if pred == 1 else "NORMAL"
    else:
        # Heuristic fallback
        fbs_sig = (kpis.get("num_prach_without_rar", 0) +
                   kpis.get("num_msg3_without_msg4", 0))
        label = "ATTACK" if fbs_sig > 2 else "NORMAL"
        prob  = min(1.0, fbs_sig / 5.0)

    vector = classify_attack_vector(kpis)

    # Console output
    color = "\033[91m" if label == "ATTACK" else "\033[92m"
    reset = "\033[0m"
    print(f"[{ts}] {color}{label}{reset} "
          f"| conf={prob:.2f} | vector={vector} "
          f"| PRACH={kpis.get('num_prach',0)} "
          f"| PRACHnoRAR={kpis.get('num_prach_without_rar',0)} "
          f"| TimerExp={kpis.get('num_timer_expiry',0)}")

    # Write to CSV
    with open(RESULT_LOG, 'a') as f:
        f.write(f"{ts},{label},{prob:.4f},{vector},"
                f"{kpis.get('num_prach',0)},"
                f"{kpis.get('num_prach_without_rar',0)},"
                f"{kpis.get('num_msg3_without_msg4',0)},"
                f"{kpis.get('num_timer_expiry',0)}\n")


def client_handler(conn, addr):
    """Handle one SNI5GECT connection."""
    with conn:
        buf = ""
        while True:
            data = conn.recv(4096)
            if not data:
                break
            buf += data.decode()
            while "\n" in buf:
                line, buf = buf.split("\n", 1)
                try:
                    kpis = json.loads(line)
                    handle_kpi_window(kpis)
                except json.JSONDecodeError:
                    pass


def main():
    print(f"[XCOL xApp] Listening on {LISTEN_HOST}:{LISTEN_PORT}")
    print(f"[XCOL xApp] Results → {RESULT_LOG}")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((LISTEN_HOST, LISTEN_PORT))
        srv.listen(5)
        print("[XCOL xApp] Waiting for SNI5GECT feed...")
        while True:
            conn, addr = srv.accept()
            t = threading.Thread(
                target=client_handler, args=(conn, addr), daemon=True)
            t.start()

if __name__ == "__main__":
    main()
EOF

chmod +x ~/xcol_testbed/scripts/xcol_xapp.py
echo "xcol_xapp.py created"
```

---

## Phase 9 — Run the Testbed

### 9.1 Setup tmux Session

```bash
# Create tmux session with 7 panes
tmux new-session -s xcol -d
tmux split-window -h -t xcol
tmux split-window -v -t xcol:0.0
tmux split-window -v -t xcol:0.1
tmux split-window -v -t xcol:0.2
tmux split-window -v -t xcol:0.3

# Attach
tmux attach -t xcol
# Navigate panes: Ctrl+B then arrow keys
```

### 9.2 Start Order

Run the following in separate panes **in this exact order**:

**Pane 1 — FlexRIC Near-RT RIC:**
```bash
sudo nearRT-RIC
# Expected: NearRT-RIC listening on port 36421
```

**Pane 2 — Open5GS Core:**
```bash
sudo systemctl start \
    open5gs-amfd open5gs-smfd open5gs-upfd \
    open5gs-ausfd open5gs-udmd open5gs-udrd
sudo systemctl status open5gs-amfd --no-pager
```

**Pane 3 — Legitimate gNB:**
```bash
cd ~/srsRAN_Project/build/apps/gnb
sudo ./gnb -c ~/xcol_testbed/configs/gnb_legitimate.yaml
# Expected: gNodeB started | E2 agent connected
```

**Pane 4 — Benign UE:**
```bash
# Wait 10 seconds for gNB to start
sleep 10
cd ~/srsRAN_4G/build/srsue
sudo src/srsue ~/xcol_testbed/configs/ue_benign.conf
# Expected: RRC Connected | PDU Session Establishment successful
```

**Pane 5 — XCOL xApp:**
```bash
python3 ~/xcol_testbed/scripts/xcol_xapp.py
# Listening for SNI5GECT feed on port 5555
```

**Pane 6 — SNI5GECT Emulator:**
```bash
# Wait for gNB log and PCAP to appear
sleep 15
python3 ~/xcol_testbed/scripts/sni5gect_emulator.py
# Monitoring log + PCAP, forwarding KPIs to xApp
```

---

## Phase 10 — Run Attack Scenarios

Run each scenario for **60 seconds** and save logs separately.

### Scenario 1 — Normal Baseline (60s)

```bash
# All panes 1-6 running, no attack
sleep 60
cp ~/xcol_testbed/results/sni5gect_kpis.csv \
   ~/xcol_testbed/results/scenario1_normal.csv
cp ~/xcol_testbed/results/xcol_detections.csv \
   ~/xcol_testbed/results/scenario1_detections.csv
echo "Scenario 1 done"
```

### Scenario 2 — FBS Only (60s)

```bash
# Pane 7 — Start FBS
cd ~/srsRAN_Project/build/apps/gnb
sudo ./gnb -c ~/xcol_testbed/configs/gnb_fbs.yaml &
FBS_PID=$!

sleep 60

# Save results
cp ~/xcol_testbed/results/sni5gect_kpis.csv \
   ~/xcol_testbed/results/scenario2_fbs.csv
cp ~/xcol_testbed/results/xcol_detections.csv \
   ~/xcol_testbed/results/scenario2_detections.csv

# Stop FBS
sudo kill $FBS_PID
echo "Scenario 2 done"
```

### Scenario 3 — MUE Only (60s)

```bash
# Start MUE flood
~/xcol_testbed/scripts/run_mue_flood.sh 5 &
MUE_PID=$!

sleep 60

# Save results
cp ~/xcol_testbed/results/sni5gect_kpis.csv \
   ~/xcol_testbed/results/scenario3_mue.csv
cp ~/xcol_testbed/results/xcol_detections.csv \
   ~/xcol_testbed/results/scenario3_detections.csv

# Stop MUE
kill $MUE_PID
pkill -f "srsue.*ue_mue"
echo "Scenario 3 done"
```

### Scenario 4 — Coordinated FBS + MUE (60s)

```bash
# Start both simultaneously
cd ~/srsRAN_Project/build/apps/gnb
sudo ./gnb -c ~/xcol_testbed/configs/gnb_fbs.yaml &
FBS_PID=$!

~/xcol_testbed/scripts/run_mue_flood.sh 5 &
MUE_PID=$!

sleep 60

# Save results
cp ~/xcol_testbed/results/sni5gect_kpis.csv \
   ~/xcol_testbed/results/scenario4_coordinated.csv
cp ~/xcol_testbed/results/xcol_detections.csv \
   ~/xcol_testbed/results/scenario4_detections.csv

# Stop attacks
sudo kill $FBS_PID
kill $MUE_PID
pkill -f "srsue.*ue_mue"
echo "Scenario 4 done"
```

---

## Phase 11 — Analyze Results

```bash
cat > ~/xcol_testbed/scripts/analyze_results.py << 'EOF'
#!/usr/bin/env python3
"""Compute per-scenario RACH metrics for paper reporting."""

import pandas as pd
import os
from pathlib import Path

RESULTS = Path.home() / "xcol_testbed/results"

SCENARIOS = {
    "scenario1_normal.csv":      "Normal",
    "scenario2_fbs.csv":         "FBS Only",
    "scenario3_mue.csv":         "MUE Only",
    "scenario4_coordinated.csv": "FBS + MUE",
}

print(f"\n{'='*85}")
print(f"{'Scenario':<15} {'PRACH':>8} {'RAR':>8} {'Msg3':>8} "
      f"{'TimerExp':>10} {'Fail':>8} {'PRACHnoRAR':>12} {'FailRate%':>10}")
print(f"{'='*85}")

for filename, label in SCENARIOS.items():
    path = RESULTS / filename
    if not path.exists():
        print(f"{label:<15} {'FILE NOT FOUND':>60}")
        continue

    df = pd.read_csv(path)

    total_prach     = df["num_prach"].sum()
    total_rar       = df["num_rar_sent"].sum()
    total_msg3      = df["num_msg3_received"].sum()
    total_timer     = df["num_timer_expiry"].sum()
    total_fail      = df["num_rach_failure"].sum()
    total_no_rar    = df["num_prach_without_rar"].sum()
    fail_rate       = (total_fail / total_prach * 100) \
                      if total_prach > 0 else 0.0
    mean_delay      = df.get("mean_attach_delay_ms",
                             pd.Series([15.0])).mean()

    print(f"{label:<15} {total_prach:>8} {total_rar:>8} {total_msg3:>8} "
          f"{total_timer:>10} {total_fail:>8} {total_no_rar:>12} "
          f"{fail_rate:>9.1f}%")

print(f"{'='*85}\n")
EOF

python3 ~/xcol_testbed/scripts/analyze_results.py
```

---

## Quick Reference

### Port Map

| Component              | Address      | Port  | Protocol |
|------------------------|-------------|-------|----------|
| Open5GS AMF (N2)       | 127.0.0.5   | 38412 | SCTP     |
| FlexRIC Near-RT RIC    | 127.0.0.1   | 36421 | SCTP/E2  |
| Legit gNB ZMQ TX       | 127.0.0.1   | 2000  | TCP/ZMQ  |
| Legit gNB ZMQ RX       | 127.0.0.1   | 2001  | TCP/ZMQ  |
| FBS ZMQ TX             | 127.0.0.1   | 3000  | TCP/ZMQ  |
| FBS ZMQ RX             | 127.0.0.1   | 3001  | TCP/ZMQ  |
| Benign UE ZMQ TX       | 127.0.0.1   | 2001  | TCP/ZMQ  |
| Benign UE ZMQ RX       | 127.0.0.1   | 2000  | TCP/ZMQ  |
| MUE instances ZMQ      | 127.0.0.1   | 4002+ | TCP/ZMQ  |
| SNI5GECT → xApp feed   | 127.0.0.1   | 5555  | TCP/JSON |

### File Map

| File                            | Path                                              |
|---------------------------------|---------------------------------------------------|
| Legit gNB config                | `~/xcol_testbed/configs/gnb_legitimate.yaml`      |
| FBS config                      | `~/xcol_testbed/configs/gnb_fbs.yaml`             |
| Benign UE config                | `~/xcol_testbed/configs/ue_benign.conf`           |
| MUE flood script                | `~/xcol_testbed/scripts/run_mue_flood.sh`         |
| SNI5GECT emulator               | `~/xcol_testbed/scripts/sni5gect_emulator.py`     |
| XCOL xApp                       | `~/xcol_testbed/scripts/xcol_xapp.py`             |
| Result analyzer                 | `~/xcol_testbed/scripts/analyze_results.py`       |
| gNB log                         | `~/xcol_testbed/logs/gnb_legit.log`               |
| gNB MAC PCAP                    | `~/xcol_testbed/pcaps/gnb_legit_mac.pcap`         |
| SNI5GECT KPI CSV                | `~/xcol_testbed/results/sni5gect_kpis.csv`        |
| XCOL detection log              | `~/xcol_testbed/results/xcol_detections.csv`      |

### Start / Stop Commands

```bash
# Start all (order matters)
sudo nearRT-RIC &
sudo systemctl start open5gs-amfd open5gs-smfd open5gs-upfd
sudo ~/srsRAN_Project/build/apps/gnb/gnb \
     -c ~/xcol_testbed/configs/gnb_legitimate.yaml &
sleep 10
sudo ~/srsRAN_4G/build/srsue/src/srsue \
     ~/xcol_testbed/configs/ue_benign.conf &
python3 ~/xcol_testbed/scripts/xcol_xapp.py &
sleep 5
python3 ~/xcol_testbed/scripts/sni5gect_emulator.py &

# Stop all
sudo pkill -f "gnb"
sudo pkill -f "srsue"
sudo pkill -f "sni5gect"
sudo pkill -f "xcol_xapp"
sudo pkill -f "nearRT-RIC"
sudo systemctl stop open5gs-amfd open5gs-smfd open5gs-upfd
```

---

## Troubleshooting

### gNB fails to connect to AMF
```bash
sudo ss -tulpn | grep 38412    # AMF must be listening
sudo systemctl status open5gs-amfd
sudo journalctl -u open5gs-amfd -n 30
```

### UE cannot find cell
```bash
# ZMQ ports must cross-connect exactly:
# gNB tx_port=2000 ←→ UE rx_port=2000
# gNB rx_port=2001 ←→ UE tx_port=2001
grep "tx_port\|rx_port" ~/xcol_testbed/configs/gnb_legitimate.yaml
grep "device_args"       ~/xcol_testbed/configs/ue_benign.conf
```

### FlexRIC E2 not connecting
```bash
sudo ss -tulpn | grep 36421    # FlexRIC must be listening
# Check E2 section in gNB config
grep -A5 "^e2:" ~/xcol_testbed/configs/gnb_legitimate.yaml
```

### SNI5GECT emulator sees no events
```bash
# Verify log file exists and is growing
ls -lh ~/xcol_testbed/logs/gnb_legit.log
tail -20 ~/xcol_testbed/logs/gnb_legit.log

# Verify PCAP exists
ls -lh ~/xcol_testbed/pcaps/gnb_legit_mac.pcap

# Test pyshark manually
python3 -c "import pyshark; print('pyshark OK')"
```

### Out of memory
```bash
# Add swap space
sudo fallocate -l 4G /swapfile
sudo chmod 600 /swapfile
sudo mkswap /swapfile
sudo swapon /swapfile

# Reduce MUE instances
~/xcol_testbed/scripts/run_mue_flood.sh 2   # use 2 instead of 5
```

---

*XCOL Testbed Setup Guide v2.0*
*ZMQ-based 5G O-RAN Security Testbed with SNI5GECT Emulation (Approach B+C)*
*For IEEE Globecom 2026 paper validation*
