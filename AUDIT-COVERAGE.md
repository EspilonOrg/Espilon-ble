# BLE audit coverage — map & roadmap

Goal: **analyze a BLE device thoroughly**. This document lists every
dimension of a BLE audit, what the tool covers **today**, what remains to be
**developed** (prioritized), how to **test** it, and what falls **outside the
scope** of a GATT client (requires hardware / third-party tools).

- Validation of what exists → [TEST-LINUX.md](TEST-LINUX.md)
- Backend strategy (bleak default, bluepy/low-level) → `README.md` §Backends
- Reference target: BLE CTF ESP32 `AC:EB:E6:DA:26:8A` / `BLECTF_268A`.

Legend: ✅ done · 🟡 partial · ⬜ to do · 🔧 needs hardware/third-party tool.
Priorities: **P1** core of the audit · **P2** convenience/depth · **P3** advanced.

---

## A. Reconnaissance / advertising layer

| Capability | State | Cmd / lead |
|---|---|---|
| Passive scan (name, MAC, RSSI) — default | ✅ | `recon` (passive) |
| Active scan (SCAN_REQ → SCAN_RSP), optional | ✅ | `recon --active` |
| Advertisement detail for a device | 🟡 | `recon <mac>` |
| **Full AD structure decoding** (flags, UUIDs 16/32/128, service data, appearance, tx power) | ⬜ P1 | structured AD parser |
| **Address type** (public / random static / RPA / non-resolvable) | ⬜ P1 | read from advertising |
| **Company ID** lookup (manufacturer data) | ✅ | BT SIG table (`recon`/`report`) |
| Connectable / scannable / directed | ⬜ P2 | PDU flags |
| **RPA / MAC rotation** (traceability) observed over time | ⬜ P2 | extended scan + correlation |
| RSSI over time (proximity) | ⬜ P3 | `recon --watch` |

## B. GATT enumeration

| Capability | State | Cmd / lead |
|---|---|---|
| Services + characteristics + properties | ✅ | `info` |
| **Descriptors** (CCCD, user desc, presentation format…) | 🟡 | full descriptor enumeration |
| **Included** / secondary services | ⬜ P2 | full GATT traversal |
| **Naming of known UUIDs** (assigned numbers) | ⬜ P2 | UUID database → name |
| Full GATT dump in JSON (baseline) | 🟡 | `info --json` + desc |

## C. Access audit (cleartext vs advertised) — **core**

| Capability | State | Cmd / lead |
|---|---|---|
| Actual read per char + classification | ✅ | `audit gatt` |
| ATT error mapping (0x02/03/05/08/0c/0f) | ✅ | `audit gatt` |
| JSON output | ✅ | `audit gatt --json` |
| **Audit at the descriptor level** (not just chars) | ⬜ P1 | extend `audit gatt` |
| **Write probe** with guard-rails (handle guard-rails) | ✅ | `audit write` (handles mandatory, `--write-all` to force) |
| Distinguish **authentication vs encryption vs authorization** in the verdict | 🟡 | refine the wording per ATT code |
| **Diff/baseline** between two audits (regression, before/after firmware) | ✅ | `report --diff baseline.json` (exit 2 on diff) |

## D. Security / pairing (SMP)

| Capability | State | Cmd / lead |
|---|---|---|
| Pair / unpair | ✅ | `pair` / `unpair` |
| Diff of chars unlocked by the encrypted link | ✅ | `audit pairing` |
| Clean refusal + `bluetoothctl` recipe if backend without SMP | ✅ | bluepy → enriched message |
| **Pairing method** (Just Works / Passkey / Numeric Comp / OOB) | ⬜ P1 | read from feature exchange |
| **LE Secure Connections vs Legacy**, negotiated key size | ⬜ P1 | SMP pairing features |
| **IO capabilities / MITM flag** reported | ⬜ P2 | SMP |
| Bonding persistence (reconnection benefits from the link) | 🟡 | verify via re-audit |
| Test **minimum accepted key size** (downgrade) | ⬜ P3 | forced negotiation |

## E. Notifications / indications

| Capability | State | Cmd / lead |
|---|---|---|
| Subscribe and capture | ✅ | `listen` |
| Hex + ASCII decoding, timestamping | 🟡 | enrich the display |
| **Multiple characteristics** in a single session | ⬜ P2 | `listen` several handles |
| Frequency stats / file log | ⬜ P3 | `listen --log` |

## F. Write surface / fuzzing

| Capability | State | Cmd / lead |
|---|---|---|
| Write a value (text/hex), optional listening | ✅ | `write` |
| Sweep a range / wordlist + summary of responses | ✅ | `brute` |
| **Boundary tests** (min/max length, MTU, overflow) | ⬜ P2 | `brute --lengths` |
| Structured fuzzing / mutation + ranking of reactions | ⬜ P3 | mutation engine |
| **Crash/disconnect** detection during a write | ⬜ P2 | monitor the link |

## G. Low layer / link (beyond the GATT client)

| Capability | State | Cmd / lead |
|---|---|---|
| Negotiated MTU | ✅ | `shell mtu` / `--mtu` |
| **Connection parameters** (interval, latency, timeout) | ⬜ P2 | read via backend |
| **PHY** (1M / 2M / coded) | ⬜ P3 | requires low-level API |
| Data Length Extension | ⬜ P3 | low level |
| **Raw HCI / mgmt** for fine control | ⬜ P3 | scapy.layers.bluetooth / D-Bus / btmgmt (cf. memory: in-house lib possible) |

## H. Identity / privacy

| Capability | State | Cmd / lead |
|---|---|---|
| MAC spoofing for the duration of a command | ✅ | `--spoof-mac` (btmgmt) |
| Interface selection | ✅ | `--iface hciN` |
| Analysis of the target's privacy strategy (RPA) | ⬜ P2 | cf. A |

## I. Reporting / using the results

| Capability | State | Cmd / lead |
|---|---|---|
| JSON on `audit` | ✅ | `audit gatt --json` |
| **Consolidated device report** (advertising+GATT+audit) | ✅ | `report <mac>` (MD/JSON, read-only) |
| Readable Markdown export | ✅ | `report --format md` |
| HTML export | ⬜ P2 | `report --format html` |
| Report including `audit pairing` | ⬜ P2 | `report --pair` |
| Baseline + comparison over time | ✅ | `report --diff` ; `report --json` serves as a baseline |

## J. Outside the "GATT client" scope (🔧 hardware / third-party tools)

To be **orchestrated**, not reimplemented:

- **Radio sniffing** (capturing the air, the pairing) → nRF52840 + nRF Sniffer /
  Ubertooth + Wireshark. The tool can document/launch, not replace.
- **Active MITM** (GATTacker/btlejack-like) → dedicated hardware.
- **SMP capture/crack** (pairing keys) → sniffer + crypto tools.
- **Bluetooth Classic** (SDP, RFCOMM, profiles) → separate stack, later phase
  (cf. project direction). Not BLE.

---

## Suggested next steps (in order)

1. ✅ **`report <mac>`** (done) — advertising + GATT + audit in MD/JSON,
   read-only. The JSON serves as a baseline for the diff.
2. ✅ **`report --diff baseline.json`** (done) — replays the analysis and points out
   the changes (advertising stable, GATT additions/removals/changes, access per handle);
   exit code `2` if there are differences. Tested on Windows against the real ESP32.
3. ✅ **passive/active scan + Company ID lookup** (done) — `recon` passive by
   default, `--active` for the `SCAN_REQ`; manufacturer data resolved to a
   vendor name (BT SIG table) in `recon` and `report`. Still remaining: the detail
   of the raw AD structures (bleak pre-parses them) and the fine-grained address
   type/RPA *(better on Linux)*.
4. **P1 — SMP pairing info** (method, LESC vs legacy, key size) in
   `audit pairing`. *(depends on BlueZ ⇒ Linux)*
5. **P2**: audited descriptors (not just listed), multi-`listen`, `brute`
   boundaries, `report --format html`, `report --pair`.

> Platform note: #4 and the fine-grained address type require **Linux/BlueZ**;
> the rest of #3 (raw AD structures) depends on low-level access.

> CTF guard-rail: all development is tested on **non-challenge** handles
> (`0x29`, `0x2b`) or read-only (`recon`/`info`/`listen`/`audit passive|active|gatt`).
> Never read/disclose the value of a flag.
