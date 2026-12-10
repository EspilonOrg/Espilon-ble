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
| **Full AD structure decoding** (flags, UUIDs 16/32/128, service data, appearance, tx power) | ✅ | `recon <mac>` (+ iBeacon / Eddystone content decode) |
| **Address type** (public / random static / RPA / non-resolvable) | ✅ | `recon` via `classify_address` (2 MSBs → static/RPA/NRPA) |
| **Company ID** lookup (manufacturer data) | ✅ | BT SIG table (`recon`/`report`) |
| Connectable / scannable / directed | 🟡 P2 | **connectable** done (`recon` column, via `is_connectable`); scannable/directed not exposed by bleak |
| **RPA / MAC rotation** (traceability) observed over time | ✅ | `recon --watch <s>` (per-advertisement capture → address-type classification, MAC-rotation detection + payload-fingerprint correlation, rotation period) |
| RSSI over time (proximity) | ⬜ P3 | `recon --watch` |

## B. GATT enumeration

| Capability | State | Cmd / lead |
|---|---|---|
| Services + characteristics + properties | ✅ | `info` |
| **Descriptors** (CCCD, user desc, presentation format…) | 🟡 | full descriptor enumeration |
| **Included** / secondary services | ✅ | `audit sweep` (Find Information → decodes 0x2801 secondary & 0x2802 include declarations that primary-service discovery hides; `--deep` also brute-reads the range to catch handles omitted from Find Information itself) |
| **Naming of known UUIDs** (assigned numbers) | ✅ | `uuid_label` (SIG assigned numbers via bleak + `SHORT_NAMES`) |
| Full GATT dump in JSON (baseline) | 🟡 | `info --json` + desc |

## C. Access audit (cleartext vs advertised) — **core**

| Capability | State | Cmd / lead |
|---|---|---|
| Actual read per char + classification | ✅ | `audit gatt` |
| ATT error mapping (0x02/03/05/08/0c/0f) | ✅ | `audit gatt` |
| JSON output | ✅ | `audit gatt --json` |
| **Audit at the descriptor level** (not just chars) | ✅ | `audit descriptors` level (read + decode + per-descriptor verdict) + CCCD write probe under the `write` level |
| **Write probe** with guard-rails (handle guard-rails) | ✅ | `audit write` (handles mandatory, `--write-all` to force) |
| Distinguish **authentication vs encryption vs authorization** in the verdict | 🟡 | refine the wording per ATT code |
| **Diff/baseline** between two audits (regression, before/after firmware) | ✅ | `report --diff baseline.json` (exit 2 on diff) |

## D. Security / pairing (SMP)

| Capability | State | Cmd / lead |
|---|---|---|
| Pair / unpair | ✅ | `pair` / `unpair` (NoInputNoOutput agent → Just Works succeeds on desktop; `unpair` reports the real bond state) |
| Diff of chars unlocked by the encrypted link | ✅ | `audit pairing` (reliable: RemoveDevice + fresh-process after-pass) |
| Temporary bond to read a protected char | ✅ | `read --pair` / `info --pair` (pair → read → unpair) |
| **Active Passkey-Entry pairing** (not just Just Works) | ✅ | `--pair --passkey <PIN>` (KeyboardOnly agent; reaches MITM-gated chars) |
| **Passkey brute-force** (online) | 🟡 | `--pair --passkey-brute <digits>` (per-PIN connect+pair+remove, live ETA; slow — offline sniff+`crackle` is the fast path on LE Legacy, cf. J) |
| Clean refusal + `bluetoothctl` recipe if backend without SMP | ✅ | bluepy → enriched message |
| **Pairing method** (Just Works / Passkey / Numeric Comparison) | ✅ | `audit pairing --smp` (btmon) |
| **LE Secure Connections vs Legacy**, negotiated key size | ✅ | `audit pairing --smp` (btmon) |
| **IO capabilities / MITM flag** reported | ✅ | `audit pairing --smp` (btmon) |
| Bonding persistence (reconnection benefits from the link) | ✅ | verified via `audit pairing` / `--pair` re-read |
| Stale-bond detection + guidance (peripheral reset ≠ host bond) | ✅ | `[HINT]` on disconnect → `unpair` |
| OOB pairing detection | ⬜ P3 | untested (no OOB device) |
| Test **minimum accepted key size** (downgrade) | ⬜ P3 | forced negotiation |

## E. Notifications / indications

| Capability | State | Cmd / lead |
|---|---|---|
| Subscribe and capture | ✅ | `listen` |
| **Unsolicited notifications/indications without a CCCD** | ✅ | `--backend bluepy` (tolerant dispatch: catches notifies on the declaration handle too) |
| Hex + ASCII decoding, timestamping | 🟡 | enrich the display |
| **Multiple characteristics** in a single session | ✅ | `listen <mac> 0xAA 0xBB …` (accepts several handles/UUIDs in one connection) |
| Frequency stats / file log | ⬜ P3 | `listen --log` |

## F. Write surface / fuzzing

| Capability | State | Cmd / lead |
|---|---|---|
| Write a value (text/hex), optional listening | ✅ | `write` |
| Sweep a range / wordlist + summary of responses | ✅ | `brute` |
| **Boundary tests** (min/max length, MTU, overflow) | ✅ | `brute --lengths` (`brute_lengths`: boundary write lengths, reports what is accepted) |
| Structured fuzzing / mutation + ranking of reactions | ⬜ P3 | mutation engine |
| **Crash/disconnect** detection during a write | 🟡 | detected during `brute --lengths`; not yet a general per-write monitor |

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
| Analysis of the target's privacy strategy (RPA) | ✅ | `recon --watch` verdict: TRACEABLE (fixed public, or rotation defeated by a constant payload) / WEAK (static) / OK (RPA/NRPA) |

## I. Reporting / using the results

| Capability | State | Cmd / lead |
|---|---|---|
| JSON on `audit` | ✅ | `audit gatt --json` |
| **Consolidated device report** (advertising+GATT+audit) | ✅ | `report <mac>` (MD/JSON, read-only) |
| Readable Markdown export | ✅ | `report --format md` |
| HTML export | ✅ | `report --format html` (`_report_html`) |
| Report including `audit pairing` | ✅ | `report --pair` (`_report_pairing`) |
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
4. ✅ **SMP pairing info** (done) — method (Just Works / Passkey / Numeric
   Comparison), LE Secure Connections vs Legacy, negotiated key size and IO
   caps/MITM, via `audit pairing --smp` (btmon; Linux + sudo). Also delivered:
   the NoInputNoOutput agent (Just Works pairing succeeds on desktop),
   `read --pair` / `info --pair` (temporary bond), a reliable `audit pairing`
   diff (RemoveDevice + fresh-process after-pass), and a stale-bond `[HINT]`.
5. ✅ **AD structure decoding + address type** (done) — `recon <mac>` decodes
   flags, 16/32/128-bit service UUIDs, service data (incl. **Eddystone**),
   manufacturer data (incl. Apple **iBeacon**), appearance and TX power, and
   classifies the address (public / random **static / RPA / NRPA**).
6. ✅ **Descriptor-level audit** (done) — standalone `audit descriptors` level:
   reads & decodes each descriptor with a per-descriptor security verdict, plus a
   CCCD write probe ("subscribe without pairing?") under the `write` level.
   **→ No ⬜ or 🟡 P1 items remain.**
7. ✅ **Included / secondary services** (done) — `audit sweep` now runs Find
   Information (bluepy) to learn every handle's attribute **type**, then decodes
   the declarations primary-service discovery hides: secondary services
   (0x2801) and include declarations (0x2802), plus characteristic declarations
   (0x2803). Verified on the BLE CTF: a secondary service (0xFE00/0xFE01) added
   via a second GATT app is **invisible to a classic `info`** (bleak) yet listed
   and decoded by `sudo python3 espilon_ble.py audit sweep <mac>`.
8. ✅ **Privacy / RPA over time** (done) — `recon --watch <s>` observes every
   advertisement, classifies each device's address type, correlates rotating
   MACs by payload fingerprint and flags a device whose MAC rotates but whose
   payload stays identifying (trackable). Verified on the BLE CTF: with a
   privacy build (RPA, 15s rotation) the ESP is caught under 5 addresses,
   rotation period ~15s, verdict TRACEABLE (payload constant).
9. **P2 — remaining**: connection parameters (interval/latency/timeout, G), and
   the scannable/directed advertising flags (A, limited by bleak).

> Platform note: the SMP capture (#4) needs **Linux + sudo** (btmon). The
> advertising decode and address classification work on all platforms, though
> BlueZ surfaces a bit more (AdvertisingFlags / AddressType).

> CTF guard-rail: all development is tested on **non-challenge** handles
> (`0x29`, `0x2b`) or read-only (`recon`/`info`/`listen`/`audit passive|active|gatt`).
> Never read/disclose the value of a flag.
