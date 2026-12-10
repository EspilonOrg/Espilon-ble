# espilon-ble

A small command-line tool for exploring and manipulating Bluetooth Low Energy
(BLE) devices. By default it relies on
[bleak](https://github.com/hbldh/bleak) and works on **Windows**,
**Linux** and **macOS**. On Linux, it can also use
[bluepy](https://github.com/IanHarvey/bluepy) (`--backend bluepy`), which
enables what bleak cannot do: choosing the MTU and receiving unadvertised
notifications.

It was written for this repository's BLE CTF, but works with any BLE device.

> ## ⚠️ Legal and responsible use
>
> `espilon_ble.py` is a **security testing** tool. Some commands
> (`write`, `brute`, `audit`, `pair`) actively modify a device's state
> or attempt to force access to it.
>
> **Only use this tool on BLE devices that you own, or for which you hold
> explicit written authorization from the owner.**
> Scanning, querying or writing to third-party devices without permission may
> be illegal in your jurisdiction and expose you to civil and criminal
> liability.
>
> The authors and contributors disclaim all responsibility for any abusive or
> illegal use. By using this tool, you acknowledge that you are solely
> responsible for complying with applicable laws.

**Going further:** [AUDIT-COVERAGE.md](AUDIT-COVERAGE.md) (coverage map of a
full BLE audit + roadmap) and
[TEST-LINUX.md](TEST-LINUX.md) (real-world testing checklist on Linux).

---

## Contents

- [Installation](#installation)
- [Overview](#overview)
- [Global options](#global-options)
- [Backends: bleak or bluepy](#backends-bleak-or-bluepy)
- [Commands](#commands)
  - [recon: scan](#recon-scan)
  - [info: list services and characteristics](#info-list-services-and-characteristics)
  - [read: read a value](#read-read-a-value)
  - [write: write a value](#write-write-a-value)
  - [listen: listen for notifications](#listen-listen-for-notifications)
  - [brute: try a range of values](#brute-try-a-range-of-values)
  - [audit: escalation by level](#audit-escalation-by-level)
  - [pair / unpair: pairing](#pair--unpair-pairing)
  - [shell: interactive session](#shell-interactive-session)
  - [report: consolidated report](#report-consolidated-report)
  - [doctor: diagnose the environment](#doctor-diagnose-the-environment)
- [Web interface (ble_web.py)](#web-interface-ble_webpy)
- [Handles: bleak vs gatttool](#handles-bleak-vs-gatttool)
- [Choosing a target](#choosing-a-target)
- [Value format](#value-format)
- [Platform limitations](#platform-limitations)
- [Troubleshooting](#troubleshooting)
- [Writing your own scripts](#writing-your-own-scripts)

---

## Installation

Python 3.10 or newer.

### Linux - installation script (recommended)

An `install.sh` script **checks** the prerequisites (Python, BlueZ, service,
adapter, permissions), **says what to install** and **asks for `[y/N]`
confirmation** at each step. It creates a `.venv/` venv in the repository and
installs bleak into it.

```
./install.sh              # check and install (confirmation at each step)
./install.sh --dry-run    # check only, install nothing
./install.sh --yes        # accept everything automatically
./install.sh --with-bluepy  # also offer the bluepy backend (optional)
```

Then:

```
.venv/bin/python espilon_ble.py recon
# or: source .venv/bin/activate ; python espilon_ble.py -h
```

With the **bleak** backend (default), scanning, connecting and pairing work
**without root**.

When in doubt, `espilon_ble.py doctor` checks the environment (Python,
backends, BlueZ, service, adapter) without connecting to anything.

### Global installation with pipx

To have a `espilon-ble` command available everywhere (outside the venv):

```
pipx install .            # global "espilon-ble" command
pipx install '.[bluepy]'  # + bluepy backend (Linux, C compilation required)
espilon-ble doctor
```

### Windows / macOS (or manual install)

```
pip install bleak tabulate
python espilon_ble.py <command> ...
```

On Windows, you need an enabled Bluetooth 4.0+ adapter; no particular driver
is required. (On Linux / macOS manually:
`python3 espilon_ble.py ...`.)

### bluepy backend (Linux, optional, low-level)

[bluepy](#backends-bleak-or-bluepy) does not handle pairing and requires a
C compilation. `./install.sh --with-bluepy` takes care of it, or by hand:

```
sudo apt install libglib2.0-dev
pip install bluepy tabulate
```

bleak is then not mandatory: without it, only `--backend bluepy` works.

---

## Overview

| Command | Role | Connection |
|---|---|---|
| `recon` | Scan devices in range, or detail a device's advertisements | No (passive scan) |
| `info` | List services, characteristics, properties and values | Yes |
| `read` | Read a characteristic or descriptor (once, or N times with `-n`) | Yes |
| `write` | Write a value (text or hex), with optional listening | Yes |
| `listen` | Subscribe to notifications / indications | Yes |
| `brute` | Try every value in a range (or a wordlist) and summarize the responses obtained | Yes (a single one) |
| `audit` | Test actual access to each characteristic and classify the ATT response (clear vs protected) | Yes |
| `pair` / `unpair` | Pair (SMP) to encrypt the link, or remove pairing; to be bracketed by two `audit` runs for comparison | Yes |
| `shell` | Interactive session: `info`, `read`, `write`, `listen`, `brute`, `audit`, `pair`, `unpair` on a single connection | Yes (a single one) |
| `report` | Consolidated report of a device (advertising + GATT + audit) in Markdown, JSON or HTML; read-only (except `--pair`) | Yes |
| `doctor` | Diagnose the environment (Python, backends, BlueZ, service, adapter) | No (connects to nothing) |

On the command line, each command that connects opens **its own
connection**, does its work, then disconnects. Count roughly 1 to 3
seconds per call. The [`shell`](#shell-interactive-session) mode, by
contrast, keeps the connection open between commands.

### Which command when?

The commands fall into **three families**:

- **Building blocks** - one specific BLE operation: `recon` (advertisements),
  `info` (GATT structure), `read` / `write` / `listen` / `brute` (on a
  characteristic). This is what you use to explore and act step by step.
- **Pentest view** - [`audit`](#audit-escalation-by-level): the **engagement
  ladder** `passive → active → gatt → pairing → write`, from least to
  most intrusive. To be used interactively to see *what you can do* and *how
  intrusive you are being*, climbing the levels one by one.
- **Snapshot** - [`report`](#report-consolidated-report): a **consolidated
  document** (advertising + structure + access audit) in Markdown / JSON /
  HTML, to archive, share or compare (`--diff`).

**Do `audit` and `report` overlap?** No. They share the **same access-audit
engine** (each characteristic is read once, then classified
*clear* / *protected*), but with two intents: `report` ≈ `recon` + `info` +
`audit gatt` packaged into a read-only **deliverable**; `audit` is the
**interactive and progressive** view. Nothing is done twice in a single run,
and a single connection serves each command.

Deciding quickly:

| I want to... | Command |
|---|---|
| see who is in range | `recon` |
| see a device's services / characteristics | `info` |
| read or write a specific value | `read` / `write` |
| follow notifications (one or several) | `listen` |
| find a value by brute force, or probe lengths | `brute` (`--lengths`) |
| know what is accessible without and then with pairing | `audit gatt` then `audit pairing` |
| a report to keep / share / compare | `report` (`--format html`, `--diff`) |
| find **hidden** attributes — incl. **secondary / included services** — outside discovery | `audit sweep` (bluepy auto) |
| chain several commands without reconnecting | `shell` |
| check that the environment is ready | `doctor` |

Built-in help:

```
python espilon_ble.py -h
python espilon_ble.py write -h
```

---

## Global options

They go **before** the command:

```
python espilon_ble.py --no-cache info AC:EB:E6:DA:26:8A
```

| Option | Description |
|---|---|
| `--backend bleak\|bluepy` | BLE stack used (default: `bleak`). `bluepy` is only accepted on Linux, see [backends](#backends-bleak-or-bluepy). |
| `--connect-timeout SECONDS` | Maximum connection delay (default: 20 s). |
| `--no-cache` | Windows: ignore the GATT cache and rediscover services. Useful after reflashing a device whose GATT table has changed. |
| `--fresh` | **Linux/BlueZ:** purge the cached GATT (`RemoveDevice`) and rescan before connecting, forcing fresh service discovery. Use it when a device **changes its GATT between connections** (e.g. a CTF that swaps GATT servers) — otherwise BlueZ may serve stale handles. Removes the need for a manual `bluetoothctl remove`. |
| `--retry N` | Connection attempts if the device isn't reachable yet, e.g. right after a **reboot** (default: `1` = no retry). Between tries it rescans and waits `--retry-delay`. |
| `--retry-delay S` | Seconds between connection retries (default: `2`). |
| `--mtu N` | With bluepy: request MTU `N` from the device and display the one it accepts. With bleak: the MTU **cannot** be chosen, the tool displays the negotiated MTU and warns if it differs from `N` (see [limitations](#platform-limitations)). |
| `--spoof-mac XX:XX:XX:XX:XX:XX` | **Linux only.** Temporarily changes the adapter's MAC address (via `btmgmt`, requires `sudo`). |
| `--iface 0` | **Linux only.** Adapter to use: `0`, `hci0` or `/dev/hci0` (default: `0`). |

---

## Backends: bleak or bluepy

| | bleak (default) | bluepy (`--backend bluepy`) |
|---|---|---|
| Platforms | Windows, Linux, macOS | **Linux only** (refused elsewhere) |
| Choose the MTU (`--mtu`) | ❌ negotiated by the system | ✅ |
| Unadvertised notifications | ❌ ignored | ✅ received by `listen` / `write --listen` |
| Pairing (`pair` / `unpair`) | ✅ | ❌ (use `bluetoothctl`) |
| Privileges | none | `sudo` for `recon` (scan); connecting works without |

```
python3 espilon_ble.py read AC:EB:E6:DA:26:8A 0x29
sudo python3 espilon_ble.py --backend bluepy recon
python3 espilon_ble.py --backend bluepy --mtu 100 info AC:EB:E6:DA:26:8A
python3 espilon_ble.py --backend bluepy shell AC:EB:E6:DA:26:8A
```

All commands (`recon`, `info`, `read`, `write`, `listen`, `brute`,
`audit`, `shell`) and handles (declaration or value) work the same
way with both backends. Only `pair` / `unpair` is reserved for bleak
(bluepy pairing goes through `bluetoothctl`).

With bluepy, the connection first tries a public address, then a
random one. For `listen` on a characteristic without `N` / `I`, no
subscription is written: the tool simply displays what the device sends
on that handle.

---

## Commands

### recon: scan

Without an address: lists every device seen during the scan, sorted by signal
(RSSI) in descending order.

```
python espilon_ble.py recon
python espilon_ble.py recon -t 5 -u --full
```

| Option | Description |
|---|---|
| `-t`, `--timeout` | Scan duration in seconds (default: 10). |
| `-u`, `--hide-unknown` | Hide devices without a name. |
| `--full` | Add the Address type (public / random) and Connectable columns. |
| `--active` | **Active** scan (sends `SCAN_REQ`) instead of the passive default. |

By default, `recon` does a **passive scan**: it just listens to the
advertisements, without transmitting anything. `--active` sends `SCAN_REQ` to
solicit a `SCAN_RSP` - useful when the **full name** or extra data only arrive
in the scan response. In exchange, the active scan **transmits** packets
that the target receives (less discreet). *(bleak only; `--backend bluepy`
always scans actively. On Linux/BlueZ, passive mode goes through the
Advertisement Monitor API and requires BlueZ to run in **experimental mode**
(`Experimental = true` in `/etc/bluetooth/main.conf` then restart the
service); otherwise `recon` reports it and falls back to `--active`. `doctor`
shows the experimental-mode state.)*

With an address: details the advertising packets of that device.

```
python espilon_ble.py recon AC:EB:E6:DA:26:8A
```

```
Address       : AC:EB:E6:DA:26:8A
Name          : BLECTF_268A
Address type  : public (IEEE assigned / vendor OUI)
Connectable   : True
Flags         : LE General Discoverable Mode, BR/EDR Not Supported
Appearance    : -
RSSI          : -32 dBm
TX power      : -21 dBm
Service UUIDs :
  - 16 bits : 0x00ff (custom)
```

The AD structures are decoded:

- **Address type**: `public` (IEEE/OUI assigned) or `random`, with its
  subtype inferred from the 2 most significant bits - **static**, **resolvable
  (RPA)** or **non-resolvable (NRPA)**.
- **Flags** (AD type `0x01`) and **TX power** (`0x0A`) when advertised.
- **Appearance** (AD type `0x19`): decoded into a readable category (phone,
  watch, heart rate sensor...) when the device advertises it.
- **Service UUIDs** grouped by width: **16 / 32 / 128 bits** (proprietary
  128-bit UUIDs shown in full).
- **Service data** (`0x16/0x20/0x21`): the service UUID is named, and common
  frames are decoded - **Eddystone** (`0xFEAA`: URL / UID / TLM).
- **Manufacturer data** (`0xFF`): the Company ID is resolved to a vendor name
  (see below), and an **Apple iBeacon** (`0x004C`) is decoded (proximity UUID,
  major, minor, measured TX power).

The name displayed here is the one **advertised** in the advertising. It may
differ from the *Device Name* exposed in the GATT server (characteristic
`0x2A00`, visible with `info`).

If the device transmits *manufacturer data*, the **Company ID** (16 bits) is
resolved to a manufacturer name from a common BT SIG table (Apple,
Samsung, Microsoft, Espressif, Google...); an ID not in the table is marked
`unknown` rather than guessed:

```
Manufacturer 0x004c (Apple, Inc.) : 02150102030405060708090a0b0c0d0e0f1000010002c5
  → iBeacon UUID=01020304-0506-0708-090a-0b0c0d0e0f10 major=1 minor=2 TX@1m=-59 dBm
Manufacturer 0x05a7 (unknown) : 3c3b5810f0863092eb
Service data 0xfeaa Google : 100003657370
  → Eddystone-URL https://esp (TX@0m=0 dBm)
```

The same resolution appears in the *Device* section of [`report`](#report-consolidated-report).

#### Privacy watch (`recon --watch`)

`recon --watch <seconds>` observes advertisements **over time** (every event,
not a deduplicated snapshot) to audit a device's **address privacy** — a real
BLE tracking concern:

```
python3 espilon_ble.py recon --active --watch 60
```

Each observed device is classified by **address type** (public / random
**static** / **RPA** / **NRPA**) and given a verdict:

- **⚠️ TRACEABLE** — a fixed **public** address (no privacy at all), or **an
  address that rotates but keeps a constant identifying payload** (same name /
  services / manufacturer data under several addresses): the MAC rotation is
  *defeated*, the device stays trackable;
- **🟡 WEAK** — a **static** random address (stable until the device reboots);
- **✅ OK** — a rotating **RPA**/**NRPA** seen under a single address, or whose
  payload carries nothing identifying.

Addresses are correlated by a **payload fingerprint** (name + service UUIDs +
full manufacturer/service data + appearance — everything except the address), so
the rotating MACs of one device collapse into a single identity, and the median
**rotation period** is reported. Using the *full* payload (not just the company
id) avoids grouping unrelated devices of the same vendor.

```
╭────────┬───────┬───────────┬──────────┬──────┬──────────────╮
│ Name   │ #Addr │ Addr type │ Rotation │ Seen │ Privacy      │
├────────┼───────┼───────────┼──────────┼──────┼──────────────┤
│ BLECTF │     5 │ rpa       │ ~15s     │ 60s  │ ⚠️ TRACEABLE │
╰────────┴───────┴───────────┴──────────┴──────┴──────────────╯
⚠️ BLECTF — the MAC rotates but the advertising payload is constant
   (name/services identify it) — rotation defeated, device trackable
```

(bleak only; a passive watch needs BlueZ experimental mode, so use `--active`.)

---

### info: list services and characteristics

Connects, enumerates the entire GATT server and reads every readable
characteristic.

```
python espilon_ble.py info AC:EB:E6:DA:26:8A
python espilon_ble.py info AC:EB:E6:DA:26:8A -c --desc
python espilon_ble.py info AC:EB:E6:DA:26:8A --pair   # pair first → link-encrypted chars become readable
```

| Option | Description |
|---|---|
| `-c`, `--compact` | Compact table, without a separator line between characteristics. |
| `--desc` | Also display descriptors (CCCD, User Description...). |
| `--all` | Full 128-bit UUIDs and untruncated values. |
| `--pair` | **Pair (SMP) first** so link-encrypted characteristics are readable, then **unpair** at the end (temporary bond; Linux/bleak). See [pair / unpair](#pair--unpair-pairing). |

Example (`-c`):

```
╭──────────────────────────┬───────────────────────────────────┬────────┬──────────┬─────────────┬──────────────────────╮
│ Service                  │ Characteristic                    │ Handle │ gatttool │ Props       │ Value                │
├──────────────────────────┼───────────────────────────────────┼────────┼──────────┼─────────────┼──────────────────────┤
│ 0x1801 Generic Attribute │ 0x2a05 Service Changed            │ 0x0002 │ 0x0003   │       I     │                      │
│ 0x1800 Generic Access    │ 0x2a00 Device Name                │ 0x0015 │ 0x0016   │ R           │ ...                  │
│                          │ 0x2a01 Appearance                 │ 0x0017 │ 0x0018   │ R           │ 0000                 │
│ 0x00ff (custom)          │ 0xff01 (custom)                   │ 0x0029 │ 0x002a   │ R           │ Score:0 /20          │
│                          │ 0xff02 (custom)                   │ 0x002b │ 0x002c   │ R W         │ Write Flags Here     │
│                          │ 0xff0c (custom)                   │ 0x003f │ 0x0040   │ R W N       │ ...                  │
│                          │ 0xff0e (custom)                   │ 0x0044 │ 0x0045   │ R W   I     │ ...                  │
╰──────────────────────────┴───────────────────────────────────┴────────┴──────────┴─────────────┴──────────────────────╯
Props : R=read  W=write  N=notify  I=indicate  B=broadcast  X=extended-properties
```

Reading the columns:

- **Service / Characteristic**: short UUID followed by its official name
  (Bluetooth SIG table provided by bleak). Proprietary UUIDs are marked
  `(custom)`. With `--all`, the full UUID is shown underneath.
- **Handle**: bleak handle (characteristic declaration).
- **gatttool**: the *value* handle, the one used by gatttool, bluepy and
  most tutorials (see [Handles](#handles-bleak-vs-gatttool)).
- **Props**: the characteristic's properties, one letter per property, at a
  fixed position so the letters stay aligned from one line to the next.
  The legend below the table lists only the properties present on
  the device.

  | Letter | Property | Meaning |
  |---|---|---|
  | `R` | read | Reading possible |
  | `W` | write | Write with response (Write Request) |
  | `w` | write-without-response | Write without response (Write Command) |
  | `N` | notify | Can send notifications |
  | `I` | indicate | Can send indications (with acknowledgement) |
  | `B` | broadcast | Broadcast |
  | `S` | authenticated-signed-writes | Signed writes |
  | `X` | extended-properties | Extended properties (descriptor `0x2900`) |
  | `r` | reliable-write | Reliable write |
  | `a` | writable-auxiliaries | Writable auxiliaries |

- **Value**: the value read, as text if printable, otherwise as hex.
  Truncated with `…` to fit the terminal width; `--all` shows it
  in full.

The standard services present on almost every device:

| UUID | Name | Contents |
|---|---|---|
| `0x1800` | Generic Access | `0x2A00` Device Name, `0x2A01` Appearance, sometimes `0x2A04` (connection parameters), `0x2AA6` (Central Address Resolution) |
| `0x1801` | Generic Attribute | `0x2A05` Service Changed |

The `0x2902` descriptor (**CCCD**, Client Characteristic Configuration) enables
or disables a characteristic's notifications (`0100`) and indications (`0200`).
`0000` = nothing enabled.

---

### read: read a value

```
python espilon_ble.py read AC:EB:E6:DA:26:8A 0x29
python espilon_ble.py read AC:EB:E6:DA:26:8A --hex 29
python espilon_ble.py read AC:EB:E6:DA:26:8A --uuid 0000ff01-0000-1000-8000-00805f9b34fb
python espilon_ble.py read AC:EB:E6:DA:26:8A 0x29 -n 1000
python espilon_ble.py read AC:EB:E6:DA:26:8A 0x3b --raw      # raw ATT read: value only
python espilon_ble.py read AC:EB:E6:DA:26:8A 0x3b --raw -v   # + decoding (declaration, CCCD...)
python espilon_ble.py read AC:EB:E6:DA:26:8A --uuid 0000ff21-0000-1000-8000-00805f9b34fb --pair  # pair → read → unpair
```

The handle can be the bleak one or the gatttool one, or a descriptor's
(see [Choosing a target](#choosing-a-target)). Both of a characteristic's
numbers (declaration and value) are accepted: the tool resolves one to the
other via the GATT rule (**the value always follows the declaration**,
`value_handle = declaration_handle + 1`) and indicates what it read.

| Option | Description |
|---|---|
| `-n`, `--count N` | Read N times **on the same connection** (default: 1). |
| `--raw` | **Raw ATT read by handle number** (forces bluepy, Linux). Bypasses GATT discovery: reads *any* handle, **even hidden ones** (those revealed by `audit sweep`). By default, displays **only the value** of the requested handle. ⚠️ The handle must come **before** `--raw` (or via `--hex`) - argparse limitation. |
| `-v`, `--verbose` | With `--raw`: **decodes the attribute read**. If it is a `0x2803` declaration, displays props/UUID/pointer and **follows the pointer** to also read the value. If it is a **CCCD `0x2902`** (or another descriptor), names it and indicates **which characteristic** it attaches to, decoding the CCCD value. The type (UUID) and the attachment come from the **GATT table** (Find Information): an ATT read never returns anything but the value. |
| `--pair` | **Pair (SMP) first**, so a characteristic gated behind link encryption becomes readable, then **unpair** at the end (temporary bond; Linux/bleak). Uses the NoInputNoOutput agent — see [pair / unpair](#pair--unpair-pairing). The reliable way to read a protected value. |

By default, `--raw` reads just the value - a hidden handle, for example:

```
$ python espilon_ble.py read AC:EB:E6:DA:26:8A 0x3b --raw
0x003b : 0a 3c 00 0a ff   →   LE ...
```

With `-v`, a **declaration** is decoded and its value followed:

```
$ python espilon_ble.py read AC:EB:E6:DA:26:8A 0x3b --raw -v
0x003b : 0a 3c 00 0a ff   →   LE ...
  └─ declaration 0x2803: characteristic 0xff0a, props R/W, value at 0x003c.
  → read of the value at 0x003c:
0x003c : Brute force my value 00 to ff
```

And a **CCCD** is recognized and attached to its characteristic (otherwise, a
raw read only shows `00 00`, without saying it is a CCCD):

```
$ python espilon_ble.py read AC:EB:E6:DA:26:8A 0x46 --raw -v
0x0046 : 00 00   →   LE 0 · BE 0
  └─ CCCD (0x2902) of characteristic 0xff0e (@0x0044).
     value = disabled (off) (01 00 = notify, 02 00 = indicate, 03 00 = both, 00 00 = off).
```

With `-n`, the tool displays the first value, then each **change** of
value with the read number, a progress counter, and finally the last value:

```
Read 1: Score:9 /20
  ... 50/60
60 reads in 2.7s. Last value: Score:9 /20
```

Count roughly 45 ms per read on Windows, i.e. ~45 s for 1000 reads.
Relaunching the tool 1000 times would cost 1000 connections (20 to 50 minutes).

---

### write: write a value

```
python espilon_ble.py write AC:EB:E6:DA:26:8A --hex 2b -d "some text"
python espilon_ble.py write AC:EB:E6:DA:26:8A --hex 35 -d 07 --hex-data
python espilon_ble.py write AC:EB:E6:DA:26:8A --hex 3f -d test --listen -t 10
```

| Option | Description |
|---|---|
| `-d`, `--data` | **Required.** Data to write, sent as UTF-8 by default. |
| `--hex-data` | The data is hexadecimal: `-d 07`, `-d c9`, `-d 0100`, `-d 48656c6c6f`. |
| `--no-response` | Write *without response* (Write Command). The device must advertise the `w` property, otherwise the system may refuse it. |
| `--listen` | Subscribe to notifications **before** writing, then display them. |
| `-t`, `--timeout` | With `--listen`: listening duration in seconds (`0` = until Ctrl+C, default). |

Text or hex: `-d 07` sends the two ASCII characters `0` and `7`
(bytes `30 37`), whereas `-d 07 --hex-data` sends the byte `0x07`.

Why `--listen` rather than `listen`? On many devices (including the
CTF), it is the write that triggers the sending of the notifications. With
`write --listen`, the subscription is in place before the write, so nothing is
lost. Running `listen` then `write` in two separate commands does not work:
they are two different connections (in `shell` mode, the connection is the same,
but listening is blocking: `write --listen` remains the right method).

Writing to a descriptor handle (for example a CCCD) is possible:
the tool detects it and uses a descriptor write.

---

### listen: listen for notifications

```
python espilon_ble.py listen AC:EB:E6:DA:26:8A 0x3f
python espilon_ble.py listen AC:EB:E6:DA:26:8A 0x3f 0x47 0x44 -t 30   # several at once
python espilon_ble.py listen AC:EB:E6:DA:26:8A --uuid 0000ff0c-0000-1000-8000-00805f9b34fb
```

Subscribes to the notifications or indications of **one or several**
characteristics (several handles and/or repeatable `--uuid`) on **a single
connection**, and displays them as they come - each line is prefixed with the
originating handle:

```
📡 Listening to 3 characteristic(s): 0x003f, 0x0047, 0x0044... (Ctrl+C to quit)
[0x003f] Notification: ...
[0x0044] Notification: ...
```

| Option | Description |
|---|---|
| `-t`, `--timeout` | Listening duration in seconds (`0` = until Ctrl+C, default). |

If the characteristic advertises neither `N` nor `I`, the tool warns: the system
refuses to subscribe to it. Same thing if it advertises `N` / `I` but has no
CCCD (descriptor `0x2902`): there is nowhere to write the subscription. In
both cases, with `--backend bluepy` on Linux, the tool still listens to
unsolicited notifications. Giving the CCCD handle also works, the tool
goes back up to its characteristic.

With `--backend bluepy`, the notification **dispatch is tolerant of the handle**:
some firmwares emit the notify/indicate on the characteristic's *declaration*
handle (value − 1) rather than the value handle. The tool matches the nearest
active subscription instead of dropping the payload — this is also used by
`write --listen` to catch an indication a device fires in response to a write
(e.g. a fuzz-triggered flag).

---

### brute: try a range of values

```
python espilon_ble.py brute AC:EB:E6:DA:26:8A 0x2a
python espilon_ble.py brute AC:EB:E6:DA:26:8A 0x2a -q
python espilon_ble.py brute AC:EB:E6:DA:26:8A 0x2a -b 2 -r 0-65535 -q
python espilon_ble.py brute AC:EB:E6:DA:26:8A 0x2a -w words.txt --check 0x29
python espilon_ble.py brute AC:EB:E6:DA:26:8A 0x2a --match "^OK" --stop
```

Opens **a single connection**, then **tries every value**: for
each one, it writes to the target, reads back (the target, or `--check`) and
displays the response. A refused write is noted `[ERROR] ...` and the loop
continues.

```
Initial value of 0x0029: Score:8 /20
Legend: ★ = response different from the previous one
   0x00 -> ...
 ★ 0x01 -> ...
   ...

256 tries in 25.3s, 2 different response(s):
╭──────┬──────────────────────────────────────┬──────────╮
│ Cnt  │ Values sent                          │ Response │
├──────┼──────────────────────────────────────┼──────────┤
│ 1    │ 0x..                                 │ ...      │
│ 255  │ 0x00, 0x01, 0x02, 0x03, …  (+249)    │ ...      │
╰──────┴──────────────────────────────────────┴──────────╯
```

- `★` marks a try whose response differs from the previous one: that is where
  something is happening.
- The final summary groups the tries **by response**, the rarest ones
  first: a response obtained by a single value stands out.

| Option | Description |
|---|---|
| `-r`, `--range A-B` | Integer range, bounds included, decimal or hex (default: `0-255`). |
| `-b`, `--bytes N` | Size of each value in bytes, big-endian (default: 1). |
| `-w`, `--wordlist FILE` | One value per line, sent as text (replaces `--range`). |
| `--hex-data` | The wordlist lines are in hex. |
| `--check HANDLE` | Handle to read back after each write (default: the target itself). |
| `--match REGEX` | Marks with a `✅` the responses (text, or hex if non-printable) that match. |
| `--stop` | Stop at the first change (or the first match with `--match`). |
| `-q`, `--quiet` | Only display the tries marked `★`/`✅`; the summary stays complete. |
| `--no-response` | Write without response: faster, without acknowledgement. |
| `--delay SECONDS` | Pause between write and read-back, for a slow device (default: 0). |
| `--lengths` | **Boundary mode**: varies the *length* of the payload instead of the value. |
| `--max-len N` | Maximum length tested in `--lengths` mode (default: 513). |

Count roughly 0.1 s per try on Windows (write with response + read),
i.e. ~25 s for 256 values. `brute` is also available in the
[shell](#shell-interactive-session).

#### `--lengths`: length boundary tests

Instead of sweeping *values*, `--lengths` probes the **robustness** of a
write by varying the **length** of the payload: `0` (empty write), `1`, the
current length, `MTU-3` (max in a single ATT packet), just above (switches
to *long-write*), `= MTU`, `512` (max size of a BLE attribute) and `513`
(beyond). Each length is annotated, and the tool **detects a crash /
disconnection** of the device - a telltale sign of a buffer overflow.

```
python espilon_ble.py brute AC:EB:E6:DA:26:8A 0x2b --lengths
python espilon_ble.py brute AC:EB:E6:DA:26:8A 0x2b --lengths --max-len 60   (without the overflow)
```

```
╭──────────────┬──────────────────────────┬────────────╮
│ Length (b)   │ Boundary                 │ Result     │
├──────────────┼──────────────────────────┼────────────┤
│ 0            │ empty write              │ ✓ accepted │
│ 20           │ max 1 ATT packet (MTU-3) │ ✓ accepted │
│ 512          │ max BLE attribute        │ ✓ accepted │
│ 513          │ > max attribute (512)    │ 💥 DISCONNECTION (probable crash) │
╰──────────────┴──────────────────────────┴────────────╯
```

⚠️ `--lengths` **actually writes**: a handle is required (no bulk writing)
and you must target a **safe** handle (e.g. `0x2b` submit), never a
flag. Extreme lengths (`512`/`513`) can **crash** the device
- `--max-len` caps the tests; lower it to avoid the overflow, a
board restart restores the state.

Note: some characteristics accept writes even if they only advertise `R`.
A `brute` on them overwrites the displayed value (in RAM:
a board restart restores it).

---

### audit: escalation by level

`audit <levels> <mac>`: you choose **the level or levels** of intrusiveness,
from least to most visible to the target. Each level is **independent** -
`audit gatt` only does the GATT, `audit passive` only does the listening - and you
**compose** them with a comma (canonical order respected) or `all`.

```
python espilon_ble.py audit passive AC:EB:E6:DA:26:8A      (listen to advertising - no packet transmitted)
python espilon_ble.py audit active AC:EB:E6:DA:26:8A       (active SCAN_REQ scan - no connection)
python espilon_ble.py audit gatt AC:EB:E6:DA:26:8A        (connection + reading of the characteristics)
python espilon_ble.py audit gatt AC:EB:E6:DA:26:8A --descriptors   (+ descriptors: CCCD, user desc, presentation format...)
python espilon_ble.py audit descriptors AC:EB:E6:DA:26:8A   (descriptors as a level: read + decode + verdict)
python espilon_ble.py audit gatt AC:EB:E6:DA:26:8A 0x29 0x2b   (only these handles)
python espilon_ble.py audit pairing AC:EB:E6:DA:26:8A   (audit → SMP pairing → re-audit)
sudo python espilon_ble.py audit pairing AC:EB:E6:DA:26:8A --smp   (+ SMP capture via btmon: method, SC/Legacy, key size; btmon requires root)
python espilon_ble.py audit write AC:EB:E6:DA:26:8A 0x2b --probe-data test   (write probe, handles required)
python espilon_ble.py audit passive,gatt AC:EB:E6:DA:26:8A (several levels at once)
python espilon_ble.py audit all AC:EB:E6:DA:26:8A        (passive + active + gatt + pairing; write stays explicit)
python espilon_ble.py audit gatt AC:EB:E6:DA:26:8A --json > report.json
```

| Level | Intrusiveness | What it does |
|---|---|---|
| `passive` | 🟢 no packet transmitted | listens to the advertising alone (like `recon`) |
| `active` | 🟡 `SCAN_REQ` transmitted | active scan, triggers `SCAN_RSP`, **no connection** |
| `gatt` | ⚡ visible connection | connects (`CONNECT_IND`) and reads the characteristics |
| `descriptors` | ⚡ visible connection | reads & decodes each characteristic's descriptors (CCCD, user desc, presentation format, extended properties) with a per-descriptor security verdict |
| `sweep` | 🔍 raw ATT sweep + Find Information | reads each handle by force → reveals **hidden** attributes and decodes **secondary (0x2801) / included (0x2802) services** (bluepy auto; cf. [dedicated section](#audit-sweep-enumeration-by-handle-sweeping)) |
| `pairing` | 🔐 SMP | audits, **pairs**, re-audits, shows what the encrypted link unlocks |
| `write` | ✍️ modifies the device | bracketed write probe (rewrites the value read) |

`all` = `passive,active,gatt,descriptors,pairing` (the **write** always stays explicitly
requested). The levels without a connection (`passive`/`active`) and those that
require one (`gatt`/`pairing`/`write`) can be mixed: a single
connection is opened, and only if a connected level is requested - `audit
passive,active <mac>` therefore transmits nothing at all.

Where `info` displays the properties the device **advertises** (R, W, N...),
the `gatt` level **verifies** what you can actually do without pairing. For
each characteristic (or only the handles passed as arguments), it attempts
a read, classifies the response, and derives a verdict from it:

- **⚠️ readable / writable in clear** - access works without any security.
  This is the typical discovery of a pentest. An access that succeeds although
  it was not advertised is flagged "(not advertised!)".
- **🔒 protected** - the device responds with a security ATT code
  (`Insufficient Authentication` 0x05, `Insufficient Encryption` 0x0f,
  `Insufficient Authorization` 0x08, `Insufficient Encryption Key Size` 0x0c):
  an encrypted / paired link is required.
- otherwise, the exact ATT code is reported (`Read/Write Not Permitted`,
  `Request Not Supported`...), which is a matter of permission, not security.

The `passive` / `active` / `gatt` / `pairing` levels are **write-free**
(harmless). Only the `write` level modifies the device: it **rewrites the
value read** (the least destructive option) and, for write-only
characteristics, only writes if you provide `--probe-data`.

> ⚠️ **Writing to an unknown target is risky**: a write may trigger
> an action, a restart, a factory reset or a switch into DFU, even when
> rewriting the value read (some characteristics are *commands* where
> only the act of writing matters). For this reason, `audit write` **requires
> explicit handles** and refuses to write to the whole device. To force a bulk
> write anyway, you need `--write-all`.

| Option | Effect |
|---|---|
| `[handles...]` | Audit only these handles (default: all characteristics) |
| `--uuid U` | Audit the characteristic with UUID `U` (repeatable) |
| `--probe-data D` | Data to write (`write` level) for write-only characteristics |
| `--write-all` | Force the `write` level on **all** characteristics (dangerous) |
| `-t, --timeout` | Scan duration for the `passive`/`active` levels (default: 8 s) |
| `--values` | Display the values read (by default, only access and size) |
| `--descriptors` | With `gatt`: also audit the **descriptors** (same as the standalone `descriptors` level). With `write`: also **probe-write** writable descriptors (e.g. CCCD `0x2902`: "can I subscribe without pairing?"), rewriting the value read. |
| `--smp` | `pairing` level: capture the **SMP** via `btmon` (Linux + `sudo`) |
| `--pair` | Pair (SMP) first (NoInputNoOutput agent), then unpair, so link-encrypted characteristics are reachable. Used internally by `audit pairing`'s after-pass; also usable directly, e.g. `audit gatt --pair`. |
| `--json` | JSON output per level (banners and `[INFO]` go to stderr) |

With `--descriptors`, the `gatt` level enumerates and reads (read-only) the
descriptors of each characteristic and decodes them: **CCCD** (`0x2902` -
notifications/indications on/off), **User Description** (`0x2901` - text, shown
only with `--values`), **Presentation Format** (`0x2904` - type, exponent,
unit) and **Extended Properties** (`0x2900`). In JSON, they appear under the
`gatt_descriptors` key (the characteristics' `gatt` key stays unchanged).

**`audit pairing` reliability.** The before-pass reads protected characteristics
while unpaired, which makes the device drop the link and churns the (system-wide)
BlueZ daemon. So after pairing, `audit pairing` makes BlueZ **forget the device**
(`RemoveDevice`) and runs the after-pass in a **separate process** that pairs
first — the same reliable path as `read --pair` — then compares. For a single
protected value, `read <mac> --uuid <char> --pair` (or `info --pair`) is simpler.

**The SMP pairing mode (`--smp`).** The pairing *mode* (Just Works /
Passkey / Numeric Comparison, Legacy / LE Secure Connections, key size) is
negotiated in **SMP**, below GATT: neither bleak nor bluepy gives access to it
directly. But since `audit pairing` does **its own** pairing, you can
observe it **locally** - without a radio sniffer - with `--smp`, which launches
`btmon` (the BlueZ monitor) in the background during pairing and decodes the
SMP PDUs:

```
── SMP (btmon) ──
  Pairing method        : Numeric Comparison
  LE Secure Connections : yes (confirmed: Public Key/DHKey seen)
  Negotiated key size   : 16 bytes
  Bonding               : yes
  IO capabilities       : initiator=DisplayYesNo, responder=DisplayYesNo
```

`btmon` opens the kernel *monitor* socket and requires **root**: **run the whole
command with `sudo`** (`sudo python3 espilon_ble.py audit pairing <mac> --smp`),
on **Linux**. If `bleak` is installed with `--user` (`~/.local`), no
worries: the tool automatically adds your site-packages to the path when it
runs under sudo (via `SUDO_USER`), so `bleak` is still found. If btmon is missing
or the command is not run as root, pairing continues normally
and the tool reports it (no SMP capture). In JSON, the result appears under
`pairing.smp`. A **radio sniffer** (nRF52840 / Sniffle) is only still needed
to observe the pairing of *other* devices, not your own. The address type
(public / random) is already given by
[`recon`](#recon-scan).

---

### pair / unpair: pairing

```
python espilon_ble.py info AC:EB:E6:DA:26:8A                       (locked: protected chars show [Error])
python espilon_ble.py info AC:EB:E6:DA:26:8A --pair                (pair → read → unpair: what opens up)
python espilon_ble.py read AC:EB:E6:DA:26:8A --uuid <uuid> --pair  (one protected value, reliably)
python espilon_ble.py pair   AC:EB:E6:DA:26:8A                     (create a lasting bond)
python espilon_ble.py unpair AC:EB:E6:DA:26:8A                     (remove the bond)
```

`pair` launches **SMP** pairing: on success the link becomes encrypted and the
characteristics gated behind link security become readable. On Linux the tool
registers a **NoInputNoOutput agent** for the duration, so **Just Works** pairing
succeeds without a desktop prompt — otherwise BlueZ's default agent drives an
authenticated flow and pairing fails with `AuthenticationFailed`.

**The reliable way to see the difference is `--pair` on `read` / `info`.**
`read <mac> --uuid <char> --pair` and `info <mac> --pair` pair **first**, do the
read on the encrypted link, then **unpair** at the end (a *temporary* bond — nothing
lingers). Pairing before any read is exactly what makes a protected characteristic
readable, so this is the recommended one-shot.

> 💡 **`audit pairing`** runs the full before/after analysis: audit while unpaired
> (characteristics that answer `🔒 protected`), pair, re-audit, then list what the
> encrypted link unlocked. To stay reliable it resets BlueZ's view of the device and
> runs the after-pass in a **fresh process**; `--smp` additionally captures the SMP
> method (sudo + `btmon`). See [`audit`](#audit-escalation-by-level).

- **Lasting vs temporary.** `pair` creates a **lasting** bond (persists until
  `unpair`); `--pair` on `read`/`info` is **temporary** (unpaired at the end).
- **`unpair`** removes the bond and reports the real state
  (`[OK] Unpaired (bond removed)`). Run it if a later connection fails with
  `failed to discover services, device disconnected` and a `[HINT]` about a
  **stale bond**: that happens when the peripheral was reset and cleared its keys
  while the host kept the old bond — the host and device no longer match, so the
  device drops the link. The tool prints the exact `unpair` command to run.
- **Authenticated (MITM) Passkey pairing** — add `--passkey <PIN>` to `pair`,
  `read --pair` or `info --pair`: the tool registers a **KeyboardOnly** agent and
  supplies that PIN on a **Passkey Entry** pairing, reaching a characteristic
  gated behind an authenticated (MITM) bond. Example: `read <mac> 0x2c --pair
  --passkey 0` (PIN `0000`). Without `--passkey`, pairing uses **Just Works**
  (NoInputNoOutput agent). Numeric Comparison is auto-confirmed by the agent.
- **Passkey brute-force (online)** — `read --pair --passkey-brute <DIGITS>` (also on
  `pair`) tries every PIN of `DIGITS` digits until the target handle becomes
  readable, printing a **live ETA** from the measured per-attempt cost:
  ```
  read <mac> 0x2c --pair --passkey-brute 4
  [WARNING] ONLINE passkey brute-force over 10000 PIN(s) (4 digits)...
  [10/10000] ~1.8s/try · elapsed 18s · ETA for the rest ~5h 13m
  [FOUND] passkey = 0000  (after 1 attempt(s), 4s).
  ```
  ⚠️ **Slow by nature**: each PIN is a full connect + SMP pairing + `RemoveDevice`
  (~2 s), so 4 digits ≈ several hours, and many peripherals **lock out** after
  repeated failures. For **LE Legacy** pairing the fast path is instead **offline**:
  sniff one pairing (nRF52840 / Ubertooth) and recover the passkey with
  [`crackle`](https://github.com/mikeryan/crackle) in well under a second — that
  needs sniffer hardware (cf. [AUDIT-COVERAGE](AUDIT-COVERAGE.md) dimension J) and
  does not work against **LE Secure Connections** (ECDH).
- **Backend.** Pairing goes through **bleak** (default, Windows and Linux). With
  `--backend bluepy`, the tool does not handle it and refers you to `bluetoothctl`.
- **The negotiated SMP *mode*** (Just Works / Passkey, LE Secure Connections vs
  Legacy, key size) stays out of bleak's reach — capture it with
  `audit pairing --smp` (sudo + `btmon`).

---

### shell: interactive session

```
python espilon_ble.py shell AC:EB:E6:DA:26:8A
```

Connects **a single time** then displays a prompt where you type the
commands `info`, `read`, `write`, `listen`, `brute`, `audit`, `pair` and `unpair`, with the same syntax as on the
command line but **without the MAC address**. Each command runs in
the already-open connection: a few tens of milliseconds instead of
1 to 3 seconds.

```
Connected to AC:EB:E6:DA:26:8A (MTU 500). Type 'help' for help, 'quit' to exit.
[AC:EB:E6:DA:26:8A]> read 0x29
Score:8 /20
[AC:EB:E6:DA:26:8A]> write 0x2b -d "my flag"
Write successful.
[AC:EB:E6:DA:26:8A]> read 0x99
[ERROR] No characteristic or descriptor at handle 0x0099
[AC:EB:E6:DA:26:8A]> listen 0x3f -t 5
📡 Listening to notifications of 0x003f... (5s)
[AC:EB:E6:DA:26:8A]> info -c
...
[AC:EB:E6:DA:26:8A]> quit
```

Commands specific to the shell:

| Command | Description |
|---|---|
| `help`, `?` | Summary of the commands (`<command> -h` for the detail of a command). |
| `mtu` | MTU negotiated for the connection. |
| `quit`, `exit`, `q` | Disconnect and quit (Ctrl+Z then Enter on Windows, Ctrl+D elsewhere, also works). |

Good to know:

- The global options (`--no-cache`, `--connect-timeout`, `--mtu`, `--iface`,
  `--spoof-mac`) go before `shell`, as for the other commands:
  `python espilon_ble.py --no-cache shell AC:EB:E6:DA:26:8A`.
- `listen` and `write --listen` listen for **10 s by default** in the shell
  (instead of "until Ctrl+C"), because Ctrl+C closes the whole session.
  `-t 0` is still possible to listen without a limit.
- An error (unknown handle, missing argument, refused write) displays
  `[ERROR] ...` and the session continues.
- Quotes work for values with spaces: `write 0x2b -d "a b"`.
- If the connection drops, the shell reports it and stops: relaunch the command.

### report: consolidated report

`report` chains in a single command: **advertising pre-scan** → **GATT
structure** (services, characteristics, descriptors) → **access audit** (actual
read vs advertised, ATT codes). It produces a **Markdown** (default),
**JSON** or **HTML** document, ideal as a device fingerprint or comparison baseline.

**Read-only by default**: it never writes to the device, does not pair,
and **includes no value read by default** (only the length and the access
verdict) - so no spoiler on a CTF. (Exception: `--pair`, below,
actually pairs.)

```
python espilon_ble.py report AC:EB:E6:DA:26:8A                 # Markdown on standard output
python espilon_ble.py report AC:EB:E6:DA:26:8A -o device.md    # write to a file
python espilon_ble.py report AC:EB:E6:DA:26:8A --json -o d.json # JSON format
python espilon_ble.py report AC:EB:E6:DA:26:8A --format html -o d.html  # standalone HTML page
python espilon_ble.py report AC:EB:E6:DA:26:8A --no-scan        # without pre-scan (faster)
python espilon_ble.py report AC:EB:E6:DA:26:8A --json -o base.json  # 1. baseline
python espilon_ble.py report AC:EB:E6:DA:26:8A --diff base.json     # 2. what changed?
```

| Option | Role |
|---|---|
| `--format md\|json\|html` | Output format (`--json` = shortcut for `--format json`) |
| `-o, --output <file>` | Write to a file instead of standard output |
| `-t, --timeout <s>` | Duration of the advertising pre-scan (default: 8 s) |
| `--no-scan` | Skip the pre-scan (no advertising section) |
| `--values` | Include the values read - ⚠️ **may reveal CTF flags** |
| `--pair` | Pair (SMP) then re-audit; adds the Pairing section - ⚠️ **creates a bonding** |
| `--smp` | With `--pair`: capture the SMP via `btmon` (sudo + Linux) |
| `--diff <baseline.json>` | Compare against an earlier JSON report instead of displaying the report |

**`--pair` (pairing in the report).** Adds a
**Pairing (SMP)** section to the report: it pairs the device, re-audits, and lists the
characteristics **unlocked by the encrypted link** (like `audit pairing`).
With `--smp`, it also captures the SMP mode via `btmon` (method / SC-vs-Legacy /
key size; run with `sudo`, cf. [`audit`](#audit-escalation-by-level)).
⚠️ `--pair` **is no longer read-only**: it creates a **bonding** - `unpair`
to restore the initial state.

The JSON contains `target` (advertising), `gatt.services[]`, `audit[]` (same
records as `audit --json`) and `summary` - directly usable for
a diff or a report. The values are present **only** if `--values`.

The **HTML** (`--format html`) is a **standalone** page (inline CSS, automatic
light/dark theme) reusing the same sections, enriched: classified address
type, UUIDs grouped by width (16/32/128 bits) and colored access
verdicts. Convenient to open in a browser or to share.

**`--diff` (regression / before-after).** A `report --json -o base.json` serves as a
**baseline**; later, `report --diff base.json <mac>` replays the analysis and
displays **only what has changed**: stable advertising fields (address type,
flags, UUIDs, MTU), characteristics **added / removed / modified** (properties,
descriptors), and **access** changes per handle (severity, ATT code, size).
The volatile fields (RSSI, tx power, timestamp, values) are ignored. **Exit
code `2`** if there are differences, `0` otherwise - handy as a regression guard
(e.g. before/after a firmware update or pairing). Honors `--format json`.

### doctor: diagnose the environment

`doctor` checks that the machine is ready **without connecting to any
device**: Python version, present backends (bleak, bluepy), and - on
Linux - BlueZ, the `bluetooth` service, detected adapter, `rfkill` block,
membership of the `bluetooth` group, presence of `btmgmt`.

```
python espilon_ble.py doctor
python espilon_ble.py --backend bluepy doctor   # also checks for the presence of bluepy
```

Each line is marked `✓` (ok), `!` (point to watch) or `✗`
(blocking prerequisite). The exit code is `0` if the environment is ready,
`1` if a blocking prerequisite is missing - handy in a script or before a
demo. It is the first thing to try when a scan finds nothing.

---

## audit sweep: enumeration by handle sweeping

The GATT properties (`R W N …`) are **advertised** and can lie; the real
permissions are only discovered by **trying** and reading the ATT error code.
Better: a server may have **hidden** attributes, which do not come out
of GATT discovery but still respond to a direct read by handle.

The audit's **`sweep`** level first runs an ATT **Find Information** scan (so it
learns every handle's **attribute type**), then reads **each handle** of a range
in **raw ATT** and classifies the response:

- **readable** → the attribute exists and leaks its value;
- **protected** → it exists but refuses (`Read Not Permitted` 0x02, or security
  0x05/0x0f) - a `0x02` **proves the existence** of the handle, useful in
  enumeration;
- **empty** (`Attribute Not Found` 0x0a / `Invalid Handle` 0x01) → nothing at that handle.

Handles that exist but **do not appear** in GATT discovery are
marked **⚠️ HIDDEN**.

Because the attribute **type** is known (Find Information), the sweep also
**decodes the declarations that a classic `info` never shows**:

- **secondary services** (`0x2801`) — services meant to be *included* by another,
  never returned by primary-service discovery (so bleak/BlueZ, and `info`, miss them);
- **include declarations** (`0x2802`) — decoded to the included handle range + UUID;
- **characteristic declarations** (`0x2803`) and **CCCD** (`0x2902`).

Any secondary service or include found is called out in a dedicated summary
(**⚠️ N SECONDARY service(s) … invisible to standard GATT discovery**). This is
the reliable way to spot a service that a device keeps out of normal discovery.

```
python3 espilon_ble.py audit sweep AC:EB:E6:DA:26:8A
python3 espilon_ble.py audit sweep AC:EB:E6:DA:26:8A -r 0x0001-0x00ff
```

**`--deep` (verify the whole table).** Find Information is itself a discovery
request — a non-conformant server could answer it while **omitting** a handle it
still serves on a direct read. With `--deep`, after the Find Information pass the
sweep **reads every handle of the range by force** (blind) and flags any that
responds but was *not* listed by Find Information as **⚠️⚠️ beyond Find
Information**. Slower (one read per handle), so scope it with `-r`:

```
python3 espilon_ble.py audit sweep AC:EB:E6:DA:26:8A --deep -r 0x0001-0x00ff
```

A security-gated read that drops the link does not abort the sweep: the handle
is recorded as *protected*, the tool reconnects and carries on.

The `sweep` level **automatically forces the bluepy backend** (the raw ATT
read by handle is not possible via bleak/BlueZ, which only reads the
**discovered** attributes) - no need to type `--backend bluepy`. bluepy requires
low-level privileges: OK if `bluepy-helper` has the `setcap` (set by `install.sh`), otherwise
relaunch with `sudo`. You can combine it (`audit gatt,sweep`), and it is also
available in one click in the web interface (**🔍 Sweep** button).

---

## Web interface (ble_web.py)

A small **local web interface** drives the same engine from the browser:
scan, connect, explore the GATT, read/write (**hex or ascii**) and see
the **notifications in real time**. Handy for digging through a device
interactively without retyping commands.

```
pip install aiohttp          # dependency (or: pip install '.[web]')
python3 ble_web.py           # http://127.0.0.1:8765
python3 ble_web.py --port 9000 --iface 0
```

Launch **from the repository folder** (`ble_web.html` must be alongside it).

- **Scan** → list of devices (name, address, type, RSSI, **connectability**
  from the flags), sorted by signal, with a name/address filter. Tick *active*
  if the passive scan is not available (cf. BlueZ experimental mode).
- **Click on a device** → **global view**: a table of **all** the
  characteristics at once (handle, name, props, value, write, subscription),
  with no submenu to expand.
- **Read**: each value is displayed in **hex + ascii**. **🔄 Read all**
  re-reads every readable handle (like a GATT scan), also done once on
  connection; **auto 5 s** relaunches it in a loop to follow the changes.
- **Write** inline per line (global **hex/ascii** format + *with response*).
- **📡 All**: attempts `start_notify` on **each** characteristic, **even
  those that do not advertise** notify/indicate - a pentest reflex, the flags
  can lie. The ones that refuse are flagged, the others spit out their
  notifications (real-time **SSE** stream).
- **bluepy backend - unsolicited notifications.** In bleak, subscribing requires
  that the characteristic advertise notify/indicate and have a CCCD; otherwise BlueZ
  refuses. With **bluepy**, you can listen to the **unsolicited** notifications:
  the device can emit them even without advertising them, and bluepy lets them through
  (no CCCD written). Launch the server in bluepy then (Linux + `sudo`):
  ```
  sudo python3 ble_web.py --backend bluepy
  ```
  The subscription first tries the normal CCCD, then **falls back on unsolicited
  listening** - each line indicates "📡 unsolicited listen (bluepy)" where
  applicable. The active backend is displayed in the header.
- **Log** (right panel): the history **over time** - only the **changes** of
  value and the **notifications** appear in it, each one
  timestamped and tagged with its handle. The table row **flashes** when its value
  changes.
- **Right click = ✏️ report a change**: a right click on any
  element (button, field, row, text...) opens a "Describe a change
  here" menu. You type whatever you want, and the tool copies to the clipboard
  the exact identity of the block (id, selector, text) + the request - ready to paste
  to have the interface modified.

> ⚠️ The server only listens on **127.0.0.1** and allows **both** reading and
> writing BLE **without authentication**: never expose it to the network. It is a
> local pentest tool.

---

## Handles: bleak vs gatttool

In the GATT table, a characteristic occupies at least two handles:

| Handle | Contents |
|---|---|
| N | **Declaration**: properties, UUID and value handle |
| N + 1 | **Value** of the characteristic |
| N + 2, ... | Possible descriptors (CCCD...) |

- **bleak** designates a characteristic by its **declaration** (N).
- **gatttool, bluepy** and most writeups use the **value** (N + 1).

Rule: **gatttool handle = bleak handle + 1**. The `info` command displays the
two columns side by side.

For descriptors, there is no offset: the two columns are
identical.

---

## Choosing a target

`read`, `write` and `listen` accept three ways to designate the target:

```
read AC:EB:E6:DA:26:8A 0x2b          # positional handle
read AC:EB:E6:DA:26:8A --hex 2b      # handle with --hex (0x optional)
read AC:EB:E6:DA:26:8A --uuid 0000ff02-0000-1000-8000-00805f9b34fb
```

Resolving a handle, in order:

1. a characteristic declared at that handle (bleak numbering);
2. a descriptor at that handle;
3. a characteristic whose **value** is at that handle (gatttool
   numbering). The tool indicates it:
   `[INFO] 0x002c is the value handle of characteristic 0x002b`.

You can therefore copy the handles from a gatttool tutorial as-is.

With `--uuid`, if several characteristics share the same UUID, prefer
the handle.

---

## Value format

The values read are displayed:

- as **text** if they decode to printable UTF-8 (the trailing `\x00`
  are removed);
- otherwise as **hexadecimal** (`0100`, `c9`, ...).

An empty value is displayed as an empty string.

---

## Platform limitations

| Feature | Windows | Linux (BlueZ) | macOS |
|---|---|---|---|
| Scan, connect, read, write | ✅ | ✅ | ✅ |
| Advertised notifications / indications | ✅ | ✅ | ✅ |
| **Unadvertised** notifications (without subscription) | ❌ ignored by the system | ❌ via bleak, ✅ with `--backend bluepy` | ❌ |
| Choose the MTU | ❌ negotiated by Windows (often 500+) | ❌ via bleak, ✅ with `--backend bluepy --mtu N` | ❌ |
| Change the adapter's MAC (`--spoof-mac`) | ❌ | ✅ (`btmgmt`, sudo) | ❌ |
| Devices' MAC address | ✅ | ✅ | ❌ (opaque UUIDs) |
| `0x1800` / `0x1801` services visible | ✅ | ✅ | ⚠️ sometimes masked |

For what is impossible on Windows, a Linux machine (or a Raspberry Pi)
with BlueZ will do the job.

### Scope: BLE only, no Bluetooth Classic

The tool only sees and manipulates **BLE (LE)**. Both backends are
LE-only stacks: bleak scans via WinRT (BLE advertisers only) and bluepy is
a BlueZ LE wrapper (`hcitool lescan`). A **Bluetooth Classic
(BR/EDR)** device - typically audio: headset, speaker, hands-free kit - therefore
**never** shows up in `recon`. A *dual-mode* device only appears
because it also advertises in LE; you see it through its BLE face, not its
audio face. This is consistent with the tool's model: GATT (read / write /
notify) is a BLE concept; Classic uses SDP profiles (A2DP, HFP, HID)
and a completely different model.

**Lead (not implemented).** Covering Classic would require a separate
subcommand, on Linux only, relying on `btmgmt find` (LE + BR/EDR
discovery) or `bluetoothctl` / `hcitool scan`, keeping the
"BLE world" (GATT) and the "Classic world" (SDP) strictly separate. It would be almost a
second tool grafted alongside, not an extension of the current commands.

---

## Troubleshooting

**`Error: Device with address ... was not found.`**
The device is not in range, is off, or is already connected to another host
(a BLE peripheral often accepts only one connection). Check it with
`recon`, close the other connected tools, or restart the device.

**The services do not match after a reflash**
Windows caches the GATT table. Relaunch with `--no-cache`, or remove
the device in *Settings > Bluetooth* if it was paired there.

**`Error: No characteristic or descriptor at handle 0x....`**
The handle does not exist. Check with `info --desc`.

**`listen` receives nothing**
Either the device only sends after a write (use
`write ... --listen`), or the characteristic does not advertise `N` / `I` (see
the limitations above).

**`--backend bluepy is only available on Linux`**
bluepy only exists for BlueZ: on Windows and macOS, stay on bleak.

**bluepy: `scan failed (run with sudo?)`**
The bluepy scan requires root privileges. Launch with `sudo`, or give the
capabilities to the helper once and for all:
`sudo setcap cap_net_raw,cap_net_admin+eip $(python3 -c "import bluepy,os;print(os.path.dirname(bluepy.__file__))")/bluepy-helper`

**Weird characters in the table**
The console must be in UTF-8 for the borders. Under cmd: `chcp 65001`.
If the table is cut off, widen the window or use `info -c`.

---

## Writing your own scripts

For a few manual operations, the [`shell`](#shell-interactive-session) mode
is enough. To chain many of them automatically, a Python script that keeps
**a single connection** open is better: each call to `espilon_ble.py` costs a full
connection (1 to 3 s), whereas an operation within an already-open
connection takes a few tens of milliseconds.

Skeleton:

```python
import asyncio
from bleak import BleakClient

ADDR = "AC:EB:E6:DA:26:8A"

async def main():
    async with BleakClient(ADDR, timeout=20) as client:
        # read (bleak handle)
        data = await client.read_gatt_char(0x29)
        print(data.decode(errors="replace"))

        # write with response
        await client.write_gatt_char(0x2B, b"test", response=True)

        # notifications: subscribe before triggering
        def on_notify(sender, data):
            print("notif:", bytes(data))
        await client.start_notify(0x3F, on_notify)
        await client.write_gatt_char(0x3F, b"test", response=True)
        await asyncio.sleep(3)
        await client.stop_notify(0x3F)

asyncio.run(main())
```

Reminders:

- the handles passed to `read_gatt_char` / `write_gatt_char` are the
  **bleak** ones (declaration);
- `response=False` (Write Command) is only accepted if the characteristic
  advertises `w`;
- `client.services` lets you walk through services, characteristics and
  descriptors;
- `client.mtu_size` gives the negotiated MTU.
