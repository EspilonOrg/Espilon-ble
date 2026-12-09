# Checklist — real-hardware test on Linux (with a Bluetooth adapter)

What WSL **cannot** cover (no BT controller) and that must be validated on a
real Linux machine with a Bluetooth 4.0+ adapter switched on.

> For the big picture (all the dimensions of a BLE audit, what exists
> vs what remains to be developed): [AUDIT-COVERAGE.md](AUDIT-COVERAGE.md).
> This checklist validates **what exists**; as new commands arrive
> (e.g. `report`, `report --diff`), add their test line here.

Reference target: BLE CTF ESP32 — MAC `AC:EB:E6:DA:26:8A`, name `BLECTF_268A`.

> ⚠️ **No CTF spoilers.** For anything that writes to / tests the target, stick
> to the **non-challenge** handles: `0x29` (score) and `0x2b` (submit).
> `recon`, `info`, `listen` and `audit passive|active|gatt` are OK everywhere.
> Never read/disclose the value of a flag handle.

---

## 0. Environment

- [ ] `./install.sh --dry-run` → checks and installs nothing, consistent summary
- [ ] `./install.sh` → creates `.venv/`, installs bleak, `[y/N]` confirmations OK
- [ ] `python espilon_ble.py doctor` → **everything `✓`**, exit code `0`
      (otherwise follow the messages: `bluez`, `systemctl enable --now bluetooth`,
      `rfkill unblock bluetooth`, `bluetooth` group)
- [ ] `echo $?` after a `doctor` on a machine **without** an adapter → `1` (blocking)

## 1. bleak backend (default) — without root

> **Passive scan & BlueZ experimental.** On Linux, the passive scan (the default
> for `recon`) requires BlueZ to run in experimental mode (Advertisement Monitor
> API): `Experimental = true` in `/etc/bluetooth/main.conf`, then
> `sudo systemctl restart bluetooth`. Otherwise, `recon` prints the steps to
> follow and falls back to `recon --active`. `doctor` reports the state of
> experimental mode.

- [x] `python espilon_ble.py recon --active` → the ESP32 appears (`BLECTF_268A`)
      *(hardware-validated 2026-12-01; passive `recon` OK once experimental is enabled)*
- [x] `python espilon_ble.py recon AC:EB:E6:DA:26:8A --active` → advertisement detail
      *(hardware-validated 2026-12-01: address type classified as "public", UUID
      0x00ff filed under 16 bits, tx power -21 dBm; random/appearance/32-128
      bit branches covered by unit tests)*
- [x] `python espilon_ble.py recon --active --watch 60` → privacy watch: the ESP
      (fixed public address) is flagged ⚠️ TRACEABLE; nearby devices classified
      RPA/NRPA/static. *(hardware-validated: with a privacy build of the BLE CTF
      — RPA, 15s rotation — the ESP was caught under 5 addresses, rotation ~15s,
      correlated by payload fingerprint, verdict TRACEABLE "payload constant")*
- [x] `python espilon_ble.py info AC:EB:E6:DA:26:8A` → GATT table (services, chars, props)
      *(hardware-validated 2026-12-01; fixes a `tabulate` crash under tabulate 0.9.0)*
- [x] `python espilon_ble.py read AC:EB:E6:DA:26:8A 0x29` → reads the score
      *(validated via `shell` 2026-12-01 → `Score:15/20`)*
- [x] `python espilon_ble.py listen AC:EB:E6:DA:26:8A 0x3f -t 8` → subscription OK,
      listens then exits cleanly *(validated 2026-12-01; no spontaneous notification on
      this challenge, the listening mechanism works without crashing)*
- [ ] `python espilon_ble.py write AC:EB:E6:DA:26:8A 0x2b -d "test"` → write accepted
      (submit handle, not a flag)

## 2. audit — escalation by levels

- [ ] `python espilon_ble.py audit passive AC:EB:E6:DA:26:8A` → 🟢 banner, listens to
      advertising, **no connection** opened
- [ ] `python espilon_ble.py audit active AC:EB:E6:DA:26:8A` → 🟡 banner, active scan
      (`SCAN_REQ`), still no connection
- [x] `python espilon_ble.py audit gatt AC:EB:E6:DA:26:8A` → each char classified
      (cleartext / protected, ATT error mapping: 0x05, 0x08, 0x0c, 0x0f)
      *(hardware-validated 2026-12-01: 24 cleartext / 0 protected, read-only)*
- [ ] `python espilon_ble.py audit passive,gatt AC:EB:E6:DA:26:8A` → both phases
      (scan then GATT table) in sequence *(requires passive mode = BlueZ experimental)*
- [x] `python espilon_ble.py audit gatt AC:EB:E6:DA:26:8A --json` → well-formed JSON
      per level; banners/`[INFO]` on **stderr** (stdout = pure JSON)
      *(hardware-validated 2026-12-01: stdout = valid JSON (`gatt` key), banners on stderr)*
- [x] `python espilon_ble.py audit gatt AC:EB:E6:DA:26:8A --descriptors` → a
      "descriptors" section: CCCD/User Desc/Presentation Format/Ext Props decoded
      *(hardware-validated 2026-12-01: 5 CCCDs on the target; JSON `gatt_descriptors`;
      other decoders covered by unit tests)*
- [ ] `python espilon_ble.py audit write AC:EB:E6:DA:26:8A` → **[REFUSED]** (no
      handle); then `audit write AC:EB:E6:DA:26:8A 0x2b --probe-data test`
      → write probe on the submit handle (not a flag)

## 3. audit pairing (SMP pairing, bleak only)

- [x] `python espilon_ble.py audit pairing AC:EB:E6:DA:26:8A`
      → before / pairing / after / diff of the unlocked chars
      *(hardware-validated 2026-12-01: the target enforces no security — 0 protected
      char — so BlueZ refuses the pairing (`AuthenticationCanceled`); the tool shows
      the enriched refusal without crashing, no diff since there is nothing to unlock)*
- [x] `python espilon_ble.py unpair AC:EB:E6:DA:26:8A` → returns to the unpaired state
      *(validated 2026-12-01; fixes a bleak `AssertionError` crash: unpair must not
      open a connection, and "device not found" = nothing to unpair)*
- [ ] `sudo python espilon_ble.py audit pairing <mac> --smp` → "SMP (btmon)"
      section with method / SC-vs-Legacy / key size. btmon requires root;
      the tool adds the --user site-packages to the path (SUDO_USER) to find
      bleak under sudo. **To be done on a device that enforces SMP** (the CTF
      target refuses pairing → nothing to capture). Parser unit-tested; path-fix +
      not-root message validated.
- [ ] `python espilon_ble.py audit pairing --backend bluepy AC:EB:E6:DA:26:8A`
      → **enriched refusal** (`bluetoothctl` recipe), no crash

## 4. bluepy backend (optional, low level)

- [ ] `./install.sh --with-bluepy` → compiles `bluepy-helper` (libglib2.0-dev),
      `setcap` applied
- [ ] `python espilon_ble.py doctor --backend bluepy` → `bluepy present ✓`
- [ ] `python espilon_ble.py --backend bluepy info AC:EB:E6:DA:26:8A` → GATT table
      (check the bleak vs gatttool handle mapping)
- [ ] `python espilon_ble.py --backend bluepy read AC:EB:E6:DA:26:8A 0x29`

### 4b. Secondary / included services (raw sweep)

Requires a device exposing a secondary service (BLE CTF firmware with the
second GATT app: secondary service `0xFE00` / char `0xFE01`).

- [ ] `python espilon_ble.py info <mac>` → the secondary service `0xFE00`/`0xFE01`
      does **NOT** appear (primary-service discovery hides it)
- [ ] `sudo python espilon_ble.py audit sweep <mac>` → the `0x2801` SECONDARY
      service is listed, decoded (`SECONDARY service 0xfe00`) and flagged
      **⚠️ HIDDEN**, with the "N SECONDARY service(s) … invisible to standard
      GATT discovery" summary line
- [ ] (web) `sudo python3 ble_web.py --backend bluepy` → **🔍 Sweep** shows the
      Type column and decodes the secondary service
- [x] `sudo python espilon_ble.py audit sweep <mac> -r 0x005b-0x0070` → the
      secondary service `0xFE00` appears at `0x0061` (⚠️ HIDDEN); the ENC_MITM
      chars (ff21/ff22) drop the link → "protected", the sweep reconnects and
      continues (validated on ESP32-C6)
- [ ] `sudo python espilon_ble.py audit sweep <mac> --deep -r 0x0001-0x00ff` → the
      blind pass runs; a handle served on a raw read but omitted from Find
      Information shows as **⚠️⚠️ beyond Find Information** (needs a non-conformant
      server to actually trigger)

## 5. Global packaging (pipx)

- [ ] `pipx install .` → `espilon-ble` command available outside the venv
- [ ] `espilon-ble doctor` → identical to the venv version
- [ ] `pipx install '.[bluepy]'` → pulls in bluepy (C compilation)
- [ ] `pipx uninstall espilon-ble` → uninstalls cleanly

## 6. Interactive shell & options

- [x] `python espilon_ble.py shell AC:EB:E6:DA:26:8A` → `info`, `read 0x29`,
      `audit gatt`, `mtu`, `quit` over a single connection
      *(hardware-validated 2026-12-01: single connection, `info` + `read 0x29`
      (Score:15/20) + `quit` OK. ⚠️ bleak `UserWarning` "default MTU value"
      shows up — cosmetic, to be cleaned up, cf. NEXT-SESSION)*
- [ ] `--spoof-mac` (if `btmgmt` present) → MAC changed for the duration of the command
- [ ] `--iface hci1` (if a 2nd adapter) → correct interface used

---

### Already validated under WSL (do not redo)

- `doctor` Linux branch (messages/return codes), `py_compile`.
- Build `pyproject.toml` → wheel + `espilon-ble` console script.
- Dependency resolution (bleak+dbus-fast) and the `[bluepy]` extra.
