#!/usr/bin/env python3
"""BLE tools: bleak backend (default, Windows/Linux/macOS) or bluepy (Linux, --backend bluepy).

Examples:
    python espilon_ble.py recon
    python espilon_ble.py recon AC:EB:E6:DA:26:8A
    python espilon_ble.py info AC:EB:E6:DA:26:8A
    python espilon_ble.py read AC:EB:E6:DA:26:8A --hex 0x29
    python espilon_ble.py write AC:EB:E6:DA:26:8A --hex 0x2b -d "12345678901234567890"
    python espilon_ble.py write AC:EB:E6:DA:26:8A --hex 0x35 -d 07 --hex-data
    python espilon_ble.py write AC:EB:E6:DA:26:8A --uuid 0000ff0c-0000-1000-8000-00805f9b34fb -d test --listen
    python espilon_ble.py listen AC:EB:E6:DA:26:8A --hex 0x3f
    python espilon_ble.py brute AC:EB:E6:DA:26:8A 0x2a -r 0-255 --match "^OK"
    python espilon_ble.py shell AC:EB:E6:DA:26:8A      (single connection, interactive commands)
    sudo python3 espilon_ble.py --backend bluepy --mtu 100 read AC:EB:E6:DA:26:8A 0x29   (Linux)

Handles: a characteristic occupies at least two handles — the *declaration*
(type 0x2803) then the *value* right after — and the tools don't all display
the same one. The handle exposed by bleak (`char.handle`) is NOT portable: depending
on the backend (BlueZ / Windows / macOS) it may point to the declaration or the value.
So we never hardcode a handle nor treat a "+1" offset as a certainty:
we enumerate the device and rely on what it answers. Consequently `resolve()`
accepts the declaration number as the value one (it searches at +/-1) and
reads/writes always go through the resolved characteristic object, never through
a recomputed integer. The displayed "declaration + 1" value handles are
guesses, flagged as such.
"""
import argparse
import asyncio
import contextlib
import hashlib
import html
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import warnings

# bleak (BlueZ) emits "Using default MTU value" as soon as client.mtu_size is read
# before MTU negotiation: a cosmetic warning that clutters shell/info.
warnings.filterwarnings("ignore", message="Using default MTU value")

import tabulate as tabulate_module
from tabulate import tabulate


def _add_sudo_user_site():
    """Under `sudo`, root does not see the original user's --user site-packages
    (where bleak is often installed): we add it to the path. Allows running the
    whole tool under sudo (required for btmon --smp) without "bleak missing"."""
    su = os.environ.get("SUDO_USER")
    if not su or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    try:
        import pwd
        home = pwd.getpwnam(su).pw_dir
    except (KeyError, ImportError):
        home = os.path.expanduser(f"~{su}")
    ver = f"python{sys.version_info.major}.{sys.version_info.minor}"
    usp = os.path.join(home, ".local", "lib", ver, "site-packages")
    if os.path.isdir(usp) and usp not in sys.path:
        sys.path.insert(0, usp)


_add_sudo_user_site()

try:
    from bleak import BleakClient, BleakScanner
    from bleak.exc import BleakError
    from bleak.uuids import uuidstr_to_str
    HAVE_BLEAK = True
except ImportError:  # possible on Linux if only bluepy is installed
    HAVE_BLEAK = False

    class BleakError(Exception):
        pass

    def uuidstr_to_str(u):
        return "Unknown"

MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
IS_LINUX = sys.platform.startswith("linux")
IS_WINDOWS = sys.platform == "win32"

# expected BLE errors; BluepyError is added when the bluepy backend is loaded
BLE_ERRORS = (BleakError,)
BACKENDS = ("bleak", "bluepy")


def load_bluepy():
    """Imports the bluepy backend (Linux) and adds its errors to BLE_ERRORS."""
    global BLE_ERRORS
    try:
        import bluepy_backend
    except ImportError as e:
        print(f"[ERROR] bluepy backend unavailable ({e}). Install it: pip install bluepy")
        sys.exit(1)
    if bluepy_backend.BluepyError not in BLE_ERRORS:
        BLE_ERRORS += (bluepy_backend.BluepyError,)
    return bluepy_backend


# ---------------------------------------------------------------- utilities

def as_text(data: bytes):
    """Returns the value as text if it is printable, otherwise None."""
    data = bytes(data)
    try:
        text = data.decode("utf-8").rstrip("\x00")
    except UnicodeDecodeError:
        return None
    return text if text.isprintable() and (text or not data) else None


def fmt_value(data: bytes) -> str:
    """Text if the value is printable, otherwise hex (wire order)."""
    text = as_text(data)
    return text if text is not None else bytes(data).hex()


def hex_spaced(data: bytes) -> str:
    """Hex with one space per byte: "2c 01" rather than "2c01"."""
    return " ".join(f"{b:02x}" for b in bytes(data))


def int_views(data: bytes):
    """Integer reading of a short value, in both byte orders.

    BLE stores almost everything little-endian, but nothing guarantees it for
    a generic value: we show both and let the user decide instead of assuming
    (e.g. "2c 01" = 300 in LE, NOT 11265). Returns None if it makes no sense
    (empty value or too long to be an integer)."""
    data = bytes(data)
    n = len(data)
    if n == 0 or n > 8:
        return None
    le = int.from_bytes(data, "little")
    if n == 1:
        return str(le)
    be = int.from_bytes(data, "big")
    return f"LE {le} · BE {be}"


def read_display(data: bytes) -> str:
    """Display of a read value: text as-is, otherwise bytes + LE/BE readings
    to defuse the endianness trap (used by the `read` command)."""
    data = bytes(data)
    text = as_text(data)
    if text is not None:
        return text
    views = int_views(data)
    if views is None:
        return data.hex()
    return f"{hex_spaced(data)}   →   {views}"


def parse_handle(value: str) -> int:
    return int(value, 16)


# Bits of the "properties" byte of a characteristic declaration (0x2803).
_PROP_BITS = [
    (0x01, "B", "broadcast"), (0x02, "R", "read"),
    (0x04, "w", "write-without-response"), (0x08, "W", "write"),
    (0x10, "N", "notify"), (0x20, "I", "indicate"),
    (0x40, "S", "signed-writes"), (0x80, "X", "extended-props"),
]


def _props_from_byte(props: int):
    """Properties byte -> list of letters (R/W/N/...), bit order."""
    return [letter for bit, letter, _ in _PROP_BITS if props & bit]


def _decode_char_declaration(data: bytes):
    """Decodes a characteristic declaration attribute (UUID 0x2803) if `data`
    has the right shape: 1 properties byte + 2 bytes value handle (little-endian)
    + UUID (2, 4 or 16 bytes, little-endian on the wire).

    Returns (props_byte, value_handle, uuid_str, [letters]) or None if the size
    does not fit. NB: only the shape is checked — cross-check with the handle
    (a real declaration points to handle+1) before concluding."""
    data = bytes(data)
    if len(data) not in (5, 7, 19):
        return None
    props = data[0]
    vhandle = int.from_bytes(data[1:3], "little")
    ub = data[3:]
    if len(ub) == 2:
        uuid = f"0x{int.from_bytes(ub, 'little'):04x}"
    elif len(ub) == 4:
        uuid = f"0x{int.from_bytes(ub, 'little'):08x}"
    else:  # 128 bits: little-endian bytes on the wire -> we reverse
        b = ub[::-1]
        uuid = (f"{b[0:4].hex()}-{b[4:6].hex()}-{b[6:8].hex()}-"
                f"{b[8:10].hex()}-{b[10:16].hex()}")
    return props, vhandle, uuid, _props_from_byte(props)


def _decode_uuid_le(ub: bytes):
    """UUID from its little-endian on-the-wire bytes (2, 4 or 16), or None."""
    ub = bytes(ub)
    if len(ub) == 2:
        return f"0x{int.from_bytes(ub, 'little'):04x}"
    if len(ub) == 4:
        return f"0x{int.from_bytes(ub, 'little'):08x}"
    if len(ub) == 16:
        b = ub[::-1]
        return (f"{b[0:4].hex()}-{b[4:6].hex()}-{b[6:8].hex()}-"
                f"{b[8:10].hex()}-{b[10:16].hex()}")
    return None


def decode_service_declaration(data: bytes):
    """Service declaration value (primary 0x2800 / secondary 0x2801): the value
    IS the service UUID (16/32/128 bits, little-endian). Returns the UUID str."""
    return _decode_uuid_le(data)


def decode_include_declaration(data: bytes):
    """Include declaration value (0x2802): included-service handle range
    (start + end, 2 bytes each, little-endian) + optional 16-bit service UUID.
    Returns (start_handle, end_handle, uuid_str|None), or None if malformed."""
    data = bytes(data)
    if len(data) not in (4, 6):
        return None
    start = int.from_bytes(data[0:2], "little")
    end = int.from_bytes(data[2:4], "little")
    uuid = f"0x{int.from_bytes(data[4:6], 'little'):04x}" if len(data) == 6 else None
    return start, end, uuid


def _full_uuid(u):
    """'0xfe00' / 'fe00' / '0x0000fe00' -> full 128-bit SIG UUID; 128-bit passes through."""
    s = str(u).lower().removeprefix("0x")
    if len(s) == 4:
        s = "0000" + s
    if len(s) == 8:
        s = s + SIG_BASE
    return s


def decode_ble_flags(flag_value):
    """Decodes the Flags field (AD type 0x01) of a BLE advertisement."""
    if isinstance(flag_value, str):
        flag_value = int(flag_value, 16)
    results = []
    if flag_value & 0x01:
        results.append("LE Limited Discoverable Mode")
    if flag_value & 0x02:
        results.append("LE General Discoverable Mode")
    if flag_value & 0x04:
        results.append("BR/EDR Not Supported")
    if flag_value & 0x08:
        results.append("Simultaneous LE and BR/EDR (Controller)")
    if flag_value & 0x10:
        results.append("Simultaneous LE and BR/EDR (Host)")
    if flag_value & 0xE0:
        results.append("Reserved bits set (unexpected)")
    return results or ["No known flag set"]


def classify_address(address, addr_type):
    """Human-readable BLE address type. 'public' = IEEE-assigned (manufacturer OUI).
    A 'random' address is sub-classified via the 2 most-significant bits of the 1st byte:
    0b11 = static, 0b01 = resolvable (RPA), 0b00 = non-resolvable (NRPA),
    0b10 = reserved."""
    if not addr_type:
        return "?"
    at = str(addr_type).lower()
    if at == "public":
        return "public (IEEE-assigned / manufacturer OUI)"
    if at == "random":
        try:
            msb = int(str(address).split(":")[0], 16)
        except (ValueError, AttributeError, IndexError):
            return "random (undetermined sub-type)"
        kind = {0b11: "static", 0b01: "resolvable (RPA)",
                0b00: "non-resolvable (NRPA)", 0b10: "reserved"}[(msb >> 6) & 0b11]
        return f"random — {kind}"
    return at


# "Appearance" categories (BT SIG): value >> 6 = category, low 6 bits = sub-cat.
# Common subset; a missing category is reported as "unknown".
APPEARANCE_CATEGORIES = {
    0x000: "Generic / Unknown", 0x001: "Phone", 0x002: "Computer",
    0x003: "Watch", 0x004: "Clock", 0x005: "Display", 0x006: "Remote Control",
    0x007: "Glasses", 0x008: "Tag", 0x009: "Keyring", 0x00A: "Media Player",
    0x00B: "Barcode Scanner", 0x00C: "Thermometer",
    0x00D: "Heart Rate Sensor", 0x00E: "Blood Pressure",
    0x00F: "HID Device", 0x010: "Glucose Meter", 0x011: "Running/Walking Sensor",
    0x012: "Cycling", 0x031: "Pulse Oximeter", 0x033: "Scale / Weight",
    0x051: "Outdoor Sensor",
}


def decode_appearance(value):
    """Decodes the Appearance field (16 bits) into a readable category, or None."""
    if value is None:
        return None
    try:
        value = int(value)
    except (TypeError, ValueError):
        return None
    cat = (value >> 6) & 0x3FF
    sub = value & 0x3F
    name = APPEARANCE_CATEGORIES.get(cat, "unknown category")
    s = f"0x{value:04x} — {name}"
    if sub:
        s += f" (sub-category {sub})"
    return s


# ------------------------------------------- Company IDs (manufacturer data)

# Subset of the official BT SIG "Assigned Numbers / Company Identifiers" list.
# Deliberately partial (common vendors): a missing ID is reported as
# "unknown" rather than guessed. Ref: bluetooth.com/specifications/assigned-numbers.
COMPANY_IDS = {
    0x0000: "Ericsson Technology Licensing",
    0x0001: "Nokia Mobile Phones",
    0x0002: "Intel Corp.",
    0x0003: "IBM Corp.",
    0x0006: "Microsoft",
    0x000A: "Qualcomm",
    0x000D: "Texas Instruments",
    0x001D: "Qualcomm",
    0x004C: "Apple, Inc.",
    0x0059: "Nordic Semiconductor ASA",
    0x0075: "Samsung Electronics Co. Ltd.",
    0x0087: "Garmin International, Inc.",
    0x009E: "Bose Corporation",
    0x00C4: "LEGO System A/S",
    0x00D2: "Dialog Semiconductor",
    0x00E0: "Google",
    0x0117: "Logitech International SA",
    0x012D: "Sony Corporation",
    0x0157: "Anhui Huami (Xiaomi / Amazfit)",
    0x0171: "Amazon.com Services LLC",
    0x02E5: "Espressif Incorporated",
    0x038F: "Xiaomi Inc.",
    0x0499: "Ruuvi Innovations Ltd.",
    0x0646: "Fitbit, Inc.",
}


def company_name(cid):
    """Manufacturer name for a Company ID (16 bits), or 'unknown'."""
    if isinstance(cid, str):
        cid = int(cid, 16)
    return COMPANY_IDS.get(cid, "unknown")


# ----------------------------------------------- ATT error codes (audit)

# Bluetooth Core, Vol 3 Part F 3.4.1.1: code -> name.
ATT_ERRORS = {
    0x01: "Invalid Handle",
    0x02: "Read Not Permitted",
    0x03: "Write Not Permitted",
    0x04: "Invalid PDU",
    0x05: "Insufficient Authentication",
    0x06: "Request Not Supported",
    0x07: "Invalid Offset",
    0x08: "Insufficient Authorization",
    0x09: "Prepare Queue Full",
    0x0A: "Attribute Not Found",
    0x0B: "Attribute Not Long",
    0x0C: "Insufficient Encryption Key Size",
    0x0D: "Invalid Attribute Value Length",
    0x0E: "Unlikely Error",
    0x0F: "Insufficient Encryption",
    0x10: "Unsupported Group Type",
    0x11: "Insufficient Resources",
    0x12: "Database Out Of Sync",
    0x13: "Value Not Allowed",
}
# codes that reveal a genuine security protection (vs a plain permission)
ATT_SECURITY = {0x05, 0x08, 0x0C, 0x0F}
ATT_PERMISSION = {0x02, 0x03}


def _find_att_code(msg, op):
    """Finds an ATT error code in the exception message (bleak/bluepy).

    The three backends phrase it differently: WinRT gives the name
    (`InsufficientAuthentication`), BlueZ a D-Bus name (`NotPermitted`),
    bluepy a `code: N`. `op` ('read'/'write') resolves the NotPermitted ambiguity.
    """
    low = msg.lower()
    nospace = re.sub(r"[\s_]", "", low)
    # 1) full ATT name (WinRT GattProtocolError, or text "write not permitted")
    for code, name in ATT_ERRORS.items():
        if re.sub(r"\s", "", name.lower()) in nospace:
            return code
    # 2) BlueZ D-Bus error names
    if "notauthorized" in nospace:
        return 0x05
    if "notpermitted" in nospace:
        return 0x03 if op == "write" else 0x02
    if "notsupported" in nospace:
        return 0x06
    if "invalidvaluelength" in nospace:
        return 0x0D
    # 3) bluepy: "code: 5"
    m = re.search(r"code:?\s*(\d+)", low)
    if m and int(m.group(1)) in ATT_ERRORS:
        return int(m.group(1))
    # 4) hex code near an error word
    m = re.search(r"(?:error|status|protocol)[^0-9a-fx]*0x([0-9a-f]{2})", low)
    if m and int(m.group(1), 16) in ATT_ERRORS:
        return int(m.group(1), 16)
    return None


def classify_att(exc, op):
    """BLE exception -> {code, name, category, error}. category: secure/perm/other."""
    msg = str(exc)
    code = _find_att_code(msg, op)
    if code is None:
        return {"code": None, "name": None, "category": "other", "error": msg}
    cat = "secure" if code in ATT_SECURITY else "perm" if code in ATT_PERMISSION else "other"
    return {"code": code, "name": ATT_ERRORS[code], "category": cat, "error": msg}


# ------------------------------------------------------- spoof MAC (Linux)

def run(cmd):
    try:
        return subprocess.check_output(cmd, shell=True, text=True).strip()
    except subprocess.CalledProcessError as e:
        print(f"[ERROR] {cmd} -> {e.output}")
        sys.exit(1)


def get_current_mac(iface):
    output = run(f"hciconfig hci{iface}")
    match = re.search(r"BD Address: ([0-9A-Fa-f:]{17})", output)
    if match:
        return match.group(1).upper()
    raise RuntimeError(f"Bluetooth MAC not found on hci{iface}")


def set_mac(iface, new_mac):
    run(f"sudo hciconfig hci{iface} down")
    run(f"sudo btmgmt --index {iface} public-addr {new_mac}")
    run(f"sudo hciconfig hci{iface} up")
    time.sleep(1)


# ----------------------------------------------------------------- recon

def decode_ibeacon(company_id, data):
    """Apple iBeacon in manufacturer data (company 0x004C): payload 0x02 0x15 +
    16-byte proximity UUID + 2-byte major + 2-byte minor + 1-byte measured TX
    power (signed). Returns a readable string, or None if it is not an iBeacon."""
    b = bytes(data)
    if company_id != 0x004C or len(b) < 23 or b[0] != 0x02 or b[1] != 0x15:
        return None
    h = b[2:18].hex()
    uuid = f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"
    major = int.from_bytes(b[18:20], "big")
    minor = int.from_bytes(b[20:22], "big")
    tx = int.from_bytes(b[22:23], "big", signed=True)
    return f"iBeacon UUID={uuid} major={major} minor={minor} TX@1m={tx} dBm"


_EDDYSTONE_URL_SCHEMES = {0x00: "http://www.", 0x01: "https://www.",
                         0x02: "http://", 0x03: "https://"}
_EDDYSTONE_URL_EXPANSIONS = {0x00: ".com/", 0x01: ".org/", 0x02: ".edu/", 0x03: ".net/",
                            0x04: ".info/", 0x05: ".biz/", 0x06: ".gov/", 0x07: ".com",
                            0x08: ".org", 0x09: ".edu", 0x0a: ".net", 0x0b: ".info",
                            0x0c: ".biz", 0x0d: ".gov"}


def decode_eddystone(data):
    """Eddystone frame in service data for UUID 0xFEAA: UID, URL or TLM.
    Returns a readable string, or None if the frame type is not recognized."""
    b = bytes(data)
    if not b:
        return None
    ftype = b[0]
    if ftype == 0x00 and len(b) >= 18:          # UID
        return f"Eddystone-UID namespace={b[2:12].hex()} instance={b[12:18].hex()}"
    if ftype == 0x10 and len(b) >= 3:           # URL
        tx = int.from_bytes(b[1:2], "big", signed=True)
        url = _EDDYSTONE_URL_SCHEMES.get(b[2], "")
        for c in b[3:]:
            url += _EDDYSTONE_URL_EXPANSIONS.get(c, chr(c) if 0x20 <= c < 0x7f else f"\\x{c:02x}")
        return f"Eddystone-URL {url} (TX@0m={tx} dBm)"
    if ftype == 0x20 and len(b) >= 6:           # TLM (unencrypted)
        vbatt = int.from_bytes(b[2:4], "big")
        temp = int.from_bytes(b[4:6], "big", signed=True) / 256
        return f"Eddystone-TLM battery={vbatt} mV temp={temp:.1f} C"
    return None


def _adv_details(adv):
    """Platform-dependent info: flags, address type, connectable,
    appearance (when the stack exposes them)."""
    flags = addr_type = connectable = appearance = None
    pdata = adv.platform_data
    if IS_WINDOWS and len(pdata) > 1 and pdata[1] is not None:
        ev = pdata[1].adv or pdata[1].scan
        if ev is not None:
            try:
                f = ev.advertisement.flags
                flags = int(f) if f is not None else None
            except Exception:
                pass
            try:
                addr_type = "random" if int(ev.bluetooth_address_type) == 1 else "public"
            except Exception:
                pass
            try:
                connectable = bool(ev.is_connectable)
            except Exception:
                pass
    elif IS_LINUX and len(pdata) > 1 and isinstance(pdata[1], dict):
        props = pdata[1]
        addr_type = props.get("AddressType")
        adv_flags = props.get("AdvertisingFlags")
        if adv_flags:
            flags = adv_flags[0]
        appearance = props.get("Appearance")
    return flags, addr_type, connectable, appearance


def _passive_or_patterns():
    """'catch-all' patterns required by BlueZ for passive scanning (Advertisement
    Monitor API). One OrPattern per common AD type, empty content = any
    value; their union (OR) covers nearly all real advertisements.
    Without these patterns, bleak refuses passive mode on Linux."""
    from bleak.args.bluez import OrPattern
    from bleak.assigned_numbers import AdvertisementDataType as T
    types = [
        T.FLAGS, T.COMPLETE_LOCAL_NAME, T.SHORTENED_LOCAL_NAME,
        T.MANUFACTURER_SPECIFIC_DATA, T.TX_POWER_LEVEL,
        T.SERVICE_DATA_UUID16, T.SERVICE_DATA_UUID32, T.SERVICE_DATA_UUID128,
        T.INCOMPLETE_LIST_SERVICE_UUID16, T.COMPLETE_LIST_SERVICE_UUID16,
        T.INCOMPLETE_LIST_SERVICE_UUID128, T.COMPLETE_LIST_SERVICE_UUID128,
    ]
    return [OrPattern(0, t, b"") for t in types]


async def scan_bleak(timeout, adapter_kw=None, passive=False):
    """Scan with bleak -> list of dicts (same format as bluepy_backend.parse_scan_entry).

    passive=True: pure listening (no SCAN_REQ emitted). passive=False: active scan
    (SCAN_REQ -> SCAN_RSP, often retrieves the full name / scan response data).
    """
    mode = "passive" if passive else "active"
    kwargs = dict(adapter_kw or {})
    if passive and IS_LINUX:
        # Under BlueZ, passive scanning goes through the Advertisement Monitor and
        # requires or_patterns; we add them without overwriting the adapter already in 'bluez'.
        bluez = dict(kwargs.get("bluez") or {})
        bluez["or_patterns"] = _passive_or_patterns()
        kwargs["bluez"] = bluez
    found = await BleakScanner.discover(timeout=timeout, return_adv=True,
                                        scanning_mode=mode, **kwargs)
    entries = []
    for dev, adv in found.values():
        flags, addr_type, connectable, appearance = _adv_details(adv)
        entries.append({
            "address": dev.address.upper(),
            "name": adv.local_name or dev.name,
            "addr_type": addr_type,
            "connectable": connectable,
            "rssi": adv.rssi,
            "flags": flags,
            "appearance": appearance,
            "tx_power": adv.tx_power,
            "service_uuids": list(adv.service_uuids),
            "manufacturer_data": dict(adv.manufacturer_data),
            "service_data": dict(adv.service_data),
        })
    return entries


# ----- privacy / RPA observation over time (recon --watch) -----

def _addr_kind(classified):
    """classify_address(...) text -> short kind: public / static / rpa / nrpa / ?."""
    s = str(classified).lower()
    if s.startswith("public"):
        return "public"
    if "resolvable (rpa)" in s:
        return "rpa"
    if "non-resolvable" in s:
        return "nrpa"
    if "static" in s:
        return "static"
    return "?"


def _adv_fingerprint(entry):
    """Identifying fingerprint of an advertisement payload — everything EXCEPT
    the address: local name, service UUIDs, FULL manufacturer data (company id +
    bytes), FULL service data (uuid + bytes) and appearance. Two DIFFERENT
    addresses sharing this fingerprint carry the EXACT same payload, so they are
    almost certainly one device rotating its MAC while keeping an identifying
    payload (a real privacy weakness). Using the full bytes (not just company
    ids) is deliberate: it avoids grouping unrelated devices of the same vendor
    (e.g. every nearby iPhone shares Apple's 0x004C). Returns a short hex digest,
    or None when the payload carries nothing identifying."""
    name = entry.get("name") or ""
    svcs = ",".join(sorted(str(u).lower() for u in (entry.get("service_uuids") or [])))
    md = ",".join(f"{cid:04x}:{bytes(d).hex()}"
                  for cid, d in sorted((entry.get("manufacturer_data") or {}).items()))
    sd = ",".join(f"{str(u).lower()}:{bytes(v).hex()}"
                  for u, v in sorted((entry.get("service_data") or {}).items(), key=lambda x: str(x[0])))
    appearance = entry.get("appearance")
    if not any([name, svcs, md, sd]):   # nothing identifying in the payload
        return None
    blob = "|".join([name, svcs, md, sd, str(appearance)])
    return hashlib.sha1(blob.encode("utf-8", "replace")).hexdigest()[:12]


def _rotation_interval(addrs):
    """Median seconds between the first appearance of consecutive addresses of a
    group (a rough rotation period), or None if fewer than 2 addresses."""
    firsts = sorted(a["first"] for a in addrs)
    if len(firsts) < 2:
        return None
    gaps = [b - a for a, b in zip(firsts, firsts[1:])]
    gaps.sort()
    mid = len(gaps) // 2
    return gaps[mid] if len(gaps) % 2 else (gaps[mid - 1] + gaps[mid]) / 2


def _privacy_verdict(addrs):
    """Privacy verdict for a group of addresses sharing one payload fingerprint
    (or a single address). addrs: list of {address, kind, first, last, count}.
    Returns (level, message). level: TRACEABLE / WEAK / OK."""
    kinds = {a["kind"] for a in addrs}
    rotating = len({a["address"] for a in addrs}) > 1
    if not rotating:
        kind = next(iter(kinds))
        return {
            "public": ("TRACEABLE", "fixed public address — fully traceable, no privacy"),
            "static": ("WEAK", "static random address — stable until reboot, traceable within a session"),
            "rpa": ("OK", "resolvable private address (RPA) — rotating type; only one seen in the window"),
            "nrpa": ("OK", "non-resolvable private address — not reused"),
        }.get(kind, ("WEAK", f"address type '{kind}' — undetermined privacy"))
    # several distinct addresses share the SAME identifying payload
    if kinds <= {"rpa", "nrpa"}:
        return ("TRACEABLE", "the MAC rotates but the advertising payload is constant "
                "(name/services/company identify it) — rotation defeated, device trackable")
    if kinds & {"public", "static"}:
        return ("TRACEABLE", "multiple addresses incl. a fixed/static one with the same payload — traceable")
    return ("WEAK", "multiple addresses with the same payload — partial privacy")


async def recon_watch(duration, adapter_kw=None, passive=False):
    """Observe advertisements over `duration` seconds (every event, not the
    deduplicated discover()) to study address privacy: capture each advertising
    event with its address, type, payload fingerprint and timing. Returns
    (records, nb_events, duration). Each record: address, addr_type, kind, first,
    last, count, rssi, fp, name, entry."""
    kwargs = dict(adapter_kw or {})
    mode = "passive" if passive else "active"
    if passive and IS_LINUX:
        bluez = dict(kwargs.get("bluez") or {})
        bluez["or_patterns"] = _passive_or_patterns()
        kwargs["bluez"] = bluez
    seen, events = {}, 0

    def cb(dev, adv):
        nonlocal events
        events += 1
        now = time.monotonic()
        addr = dev.address.upper()
        _flags, addr_type, _conn, appearance = _adv_details(adv)
        entry = {"name": adv.local_name or dev.name,
                 "service_uuids": list(adv.service_uuids),
                 "manufacturer_data": dict(adv.manufacturer_data),
                 "service_data": dict(adv.service_data),
                 "appearance": appearance}
        fp = _adv_fingerprint(entry)
        rec = seen.get(addr)
        if rec is None:
            seen[addr] = {"address": addr, "addr_type": addr_type,
                          "kind": _addr_kind(classify_address(addr, addr_type)),
                          "first": now, "last": now, "count": 1, "rssi": adv.rssi,
                          "fp": fp, "name": entry["name"], "entry": entry}
        else:
            rec["last"], rec["count"], rec["rssi"] = now, rec["count"] + 1, adv.rssi
            if rec["fp"] is None:
                rec["fp"] = fp
            if not rec["name"] and entry["name"]:
                rec["name"] = entry["name"]
    scanner = BleakScanner(detection_callback=cb, scanning_mode=mode, **kwargs)
    await scanner.start()
    try:
        await asyncio.sleep(duration)
    finally:
        await scanner.stop()
    return list(seen.values()), events, duration


def _watch_groups(records):
    """Group observed addresses by payload fingerprint (so rotating MACs of one
    device collapse into one identity). Returns a list of groups (each a list of
    records), most-addresses first. Addresses with no fingerprint stay alone."""
    groups = {}
    singletons = []
    for r in records:
        if r["fp"] is None:
            singletons.append([r])
        else:
            groups.setdefault(r["fp"], []).append(r)
    out = list(groups.values()) + singletons
    out.sort(key=lambda g: (-len({r["address"] for r in g}), -sum(r["count"] for r in g)))
    return out


def _watch_print(records, events, duration):
    print(f"privacy watch: {duration:.0f}s, {events} advertisement(s) from "
          f"{len(records)} address(es).\n")
    groups = _watch_groups(records)
    rows, flags = [], []
    for g in groups:
        addrs = sorted({r["address"] for r in g})
        kind = "/".join(sorted({r["kind"] for r in g}))
        name = next((r["name"] for r in g if r["name"]), "") or "—"
        level, msg = _privacy_verdict(g)
        span = max(r["last"] for r in g) - min(r["first"] for r in g)
        interval = _rotation_interval(g) if len(addrs) > 1 else None
        rot = f"~{interval:.0f}s" if interval else ("—" if len(addrs) == 1 else "?")
        badge = {"TRACEABLE": "⚠️ TRACEABLE", "WEAK": "🟡 WEAK", "OK": "✅ OK"}[level]
        rows.append([name[:18], f"{len(addrs)}", kind, rot, f"{span:.0f}s", badge])
        if level == "TRACEABLE":
            flags.append((name, addrs, msg))
    print(tabulate(rows, headers=["Name", "#Addr", "Addr type", "Rotation", "Seen", "Privacy"],
                   tablefmt="rounded_grid") if rows else "No advertisement captured.")
    for name, addrs, msg in flags:
        print(f"\n⚠️ {name or '(unnamed)'} — {msg}")
        if len(addrs) > 1:
            print("     addresses: " + ", ".join(addrs[:6]) + (" …" if len(addrs) > 6 else ""))
    print("\nRotation = median gap between new addresses sharing one payload "
          "fingerprint; a device that rotates its MAC but keeps a constant "
          "identifying payload is still trackable.")


async def scan_ble(mac, timeout, hide_unknown=False, full=False, adapter_kw=None, backend="bleak",
                   iface="0", passive=True):
    mode = "passive" if passive else "active"
    print(f"{mode} BLE scan ({backend})... (duration: {timeout}s)")
    if backend == "bluepy":
        # bluepy always scans actively; the passive option only applies to bleak.
        if passive:
            print("[INFO] --backend bluepy ignores passive mode (active scan).")
        found = await load_bluepy().scan(timeout, iface)
    else:
        try:
            found = await scan_bleak(timeout, adapter_kw, passive=passive)
        except BLE_ERRORS as e:
            if passive:
                if "experimental" in str(e).lower():
                    print("[INFO] Passive scan unavailable: BlueZ must run in "
                          "experimental mode (Advertisement Monitor API).")
                    print("        -> enable 'Experimental = true' in /etc/bluetooth/main.conf "
                          "then: sudo systemctl restart bluetooth")
                    print("        -> otherwise, run an active scan right away with --active")
                else:
                    print(f"[INFO] Passive scan refused ({e}). Retry with --active, or "
                          "check BlueZ experimental mode (see 'doctor').")
                return
            raise
    if not found:
        print("No device found.")
        return

    if mac is None:
        table = []
        for e in found:
            if hide_unknown and not e["name"]:
                continue
            table.append([e["address"], e["name"] or "<unknown>", e["addr_type"] or "?",
                          "?" if e["connectable"] is None else e["connectable"], e["rssi"]])
        table.sort(key=lambda r: r[4], reverse=True)
        if full:
            headers = ["Address", "Name", "Type", "Connectable", "RSSI (dBm)"]
            print(tabulate(table, headers=headers, tablefmt="fancy_grid"))
        else:
            print(tabulate([[r[0], r[1], r[4]] for r in table],
                           headers=["Address", "Name", "RSSI (dBm)"], tablefmt="fancy_grid"))
        return

    for e in found:
        if e["address"] != mac.upper():
            continue
        flags = e["flags"]
        appearance = decode_appearance(e.get("appearance"))
        print(f"Address       : {e['address']}")
        print(f"Name          : {e['name'] or '<unknown>'}")
        print(f"Address type  : {classify_address(e['address'], e['addr_type'])}")
        print(f"Connectable   : {'?' if e['connectable'] is None else e['connectable']}")
        print(f"Flags         : {', '.join(decode_ble_flags(flags)) if flags is not None else 'No flag'}")
        print(f"Appearance    : {appearance or '-'}")
        print(f"RSSI          : {e['rssi']} dBm")
        print(f"TX power      : {str(e['tx_power']) + ' dBm' if e['tx_power'] is not None else '-'}")
        # Service UUIDs grouped by width (16 / 32 / 128 bits).
        by_width = {16: [], 32: [], 128: []}
        for width, label in categorize_uuids(e["service_uuids"]):
            by_width[width].append(label)
        if any(by_width.values()):
            print("Service UUIDs :")
            for width in (16, 32, 128):
                if by_width[width]:
                    print(f"  - {width} bits: {', '.join(by_width[width])}")
        else:
            print("Service UUIDs : -")
        for cid, data in e["manufacturer_data"].items():
            ib = decode_ibeacon(cid, data)
            print(f"Manufacturer 0x{cid:04x} ({company_name(cid)}) : {bytes(data).hex()}"
                  + (f"\n  → {ib}" if ib else ""))
        for uuid, data in e["service_data"].items():
            eddy = decode_eddystone(data) if str(uuid).lower().startswith("0000feaa") else None
            print(f"Service data {uuid_label(uuid)} : {fmt_value(data)}"
                  + (f"\n  → {eddy}" if eddy else ""))
        return
    print(f"{mac} not found during the scan.")


# ------------------------------------------------------- target resolution

def resolve(client, handle=None, uuid=None):
    """Returns ('char', obj) or ('desc', obj) for a handle or a UUID."""
    services = client.services
    if uuid is not None:
        char = services.get_characteristic(uuid)
        if char is None:
            raise BleakError(f"No characteristic with UUID {uuid}")
        return "char", char

    char = services.get_characteristic(handle)
    if char is not None:
        return "char", char
    desc = services.get_descriptor(handle)
    if desc is not None:
        return "desc", desc
    # bleak's number is not portable: depending on the stack, a characteristic
    # is numbered at its DECLARATION (Linux/BlueZ) or at its VALUE. But the spec
    # (Core Vol 3 Part G 3.3) requires the value to follow the declaration
    # IMMEDIATELY: value_handle = declaration_handle + 1, always. So we resolve
    # the ambiguity with this rule instead of refusing.
    below = services.get_characteristic(handle - 1)  # H = value of (H-1)?
    if below is not None:
        # H follows a declaration -> H is necessarily its VALUE attribute.
        print(f"[INFO] 0x{handle:04x} = VALUE handle of characteristic "
              f"{uuid_label(below.uuid)} (declared at 0x{below.handle:04x}). "
              f"Reading its value.")
        return "char", below
    above = services.get_characteristic(handle + 1)  # H = declaration, value at H+1?
    if above is not None:
        print(f"[INFO] 0x{handle:04x} = DECLARATION of {uuid_label(above.uuid)} "
              f"(value at 0x{above.handle + 1:04x}). Reading the value.")
        return "char", above
    raise BleakError(
        f"No characteristic nor descriptor at handle 0x{handle:04x}. "
        f"If it is a HIDDEN handle (seen via 'audit sweep'), read it raw: "
        f"'read --raw 0x{handle:04x}' (direct ATT read, bluepy).")


def notify_target(client, kind, obj):
    """Characteristic to subscribe to (a CCCD points back to its characteristic)."""
    if kind == "desc":
        return client.services.get_characteristic(obj.characteristic_handle)
    return obj


# --------------------------------------------------------------- commands

SIG_BASE = "-0000-1000-8000-00805f9b34fb"
SHORT_NAMES = {"2902": "CCCD (notif/indic on-off)", "2901": "User Description",
               "2900": "Extended Properties"}


def uuid_label(u, show_all=False):
    """Short UUID + readable name (Bluetooth SIG table provided by bleak).

    0x1800 -> "0x1800 Generic Access Profile"; proprietary 128-bit UUID
    -> truncated (or full with --all).
    """
    u = str(u).lower()
    if u.endswith(SIG_BASE) and u.startswith("0000"):
        name = SHORT_NAMES.get(u[4:8]) or uuidstr_to_str(u).removesuffix(" Profile")
        label = f"0x{u[4:8]}"
        if name and name != "Unknown":
            label += f" {'(custom)' if name == 'Vendor specific' else name}"
        return f"{label}\n{u}" if show_all else label
    return u if show_all else u[:8] + "..."


def categorize_uuids(uuids):
    """Splits UUIDs (bleak provides them as 128 bits) by SIG width:
    16 or 32 bits (SIG base 0000...-0000-1000-8000-00805f9b34fb) or 128 bits
    (proprietary). Returns [(width, label), ...], order preserved, no duplicates."""
    out = []
    for u in dict.fromkeys(str(x).lower() for x in uuids):
        if u.endswith(SIG_BASE):
            if u.startswith("0000"):
                out.append((16, uuid_label(u)))
            else:
                nm = uuidstr_to_str(u)
                out.append((32, f"0x{u[:8]}" + (f" {nm}" if nm and nm != "Unknown" else "")))
        else:
            out.append((128, u))
    return out


# ------------------------------------------- GATT descriptors (desc.-level audit)

# Characteristic Presentation Format types (0x2904); common subset.
PRES_FORMAT_TYPES = {
    0x01: "boolean", 0x04: "uint8", 0x06: "uint16", 0x08: "uint32", 0x0A: "uint48",
    0x0C: "uint64", 0x0E: "sint8", 0x10: "sint16", 0x12: "sint32", 0x14: "sint64",
    0x19: "utf8s", 0x1A: "utf16s", 0x25: "float32", 0x26: "float64",
}

# Namespace of the Description field (0x2904). Only the SIG is publicly defined.
PRES_FORMAT_NS = {0x01: "Bluetooth SIG"}


def _sig16_name(code):
    """SIG name of a 16-bit UUID (e.g. a GATT unit 0x27xx), or None if unknown.
    Resolved via bleak's table — no hardcoded values here."""
    name = uuidstr_to_str(f"0000{code:04x}{SIG_BASE}")
    return name if name and name != "Unknown" else None


def decode_cccd(raw):
    """Client Characteristic Configuration (0x2902): bit0 = notif, bit1 = indic."""
    if not raw:
        return "empty"
    v = int.from_bytes(raw[:2], "little")
    bits = []
    if v & 0x0001:
        bits.append("notifications ON")
    if v & 0x0002:
        bits.append("indications ON")
    return ", ".join(bits) if bits else "disabled (off)"


def decode_presentation_format(raw):
    """Characteristic Presentation Format (0x2904): 7 bytes
    (format, signed exponent, unit, namespace, description).

    The unit is a 16-bit SIG UUID (0x27xx) resolved into a readable name; namespace
    0x01 = Bluetooth SIG. The Description field is an enumeration specific to the
    namespace (0x0000 = not applicable); for the SIG the other codes are left
    in hex ("GATT Namespace Descriptors" table of the Assigned Numbers)."""
    if len(raw) < 7:
        return f"incomplete ({raw.hex()})"
    fmt = raw[0]
    exp = int.from_bytes(raw[1:2], "little", signed=True)
    unit = int.from_bytes(raw[2:4], "little")
    ns = raw[4]
    desc = int.from_bytes(raw[5:7], "little")
    if unit == 0x0000:
        unit_txt = "0x0000 (none)"
    else:
        unit_name = _sig16_name(unit)
        unit_txt = f"0x{unit:04x}" + (f" {unit_name}" if unit_name else "")
    ns_txt = f"0x{ns:02x}" + (f" {PRES_FORMAT_NS[ns]}" if ns in PRES_FORMAT_NS else "")
    if desc == 0x0000:
        desc_txt = "0x0000 (not applicable)"
    elif ns == 0x01:
        desc_txt = f"0x{desc:04x} (SIG description — cf. Assigned Numbers)"
    else:
        desc_txt = f"0x{desc:04x}"
    return (f"type={PRES_FORMAT_TYPES.get(fmt, f'0x{fmt:02x}')}, exponent={exp}, "
            f"unit={unit_txt}, namespace={ns_txt}, description={desc_txt}")


def decode_ext_properties(raw):
    """Characteristic Extended Properties (0x2900): bit0 = reliable-write,
    bit1 = writable-auxiliaries."""
    v = int.from_bytes(raw[:2], "little") if raw else 0
    bits = []
    if v & 0x0001:
        bits.append("reliable-write")
    if v & 0x0002:
        bits.append("writable-auxiliaries")
    return ", ".join(bits) or "none"


def _desc_short(uuid):
    """16-bit UUID of a SIG descriptor (e.g. '2902'), or None if proprietary."""
    u = str(uuid).lower()
    return u[4:8] if (u.endswith(SIG_BASE) and u.startswith("0000")) else None


def decode_descriptor(uuid, raw):
    """Decodes a well-known GATT descriptor into readable text; otherwise hex/text."""
    short = _desc_short(uuid)
    if short == "2902":
        return f"CCCD → {decode_cccd(raw)}"
    if short == "2901":
        return "User Description → " + raw.decode("utf-8", "replace")
    if short == "2904":
        return "Presentation Format → " + decode_presentation_format(raw)
    if short == "2900":
        return "Extended Properties → " + decode_ext_properties(raw)
    return fmt_value(raw)


# bleak property -> letter; each letter has a fixed position in the column
PROP_ABBR = {
    "read": "R", "write": "W", "write-without-response": "w", "notify": "N",
    "indicate": "I", "broadcast": "B", "authenticated-signed-writes": "S",
    "extended-properties": "X", "reliable-write": "r", "writable-auxiliaries": "a",
}


def fit_last_column(table, headers):
    """Truncates the last column so the table fits in the terminal."""
    term = shutil.get_terminal_size(fallback=(200, 24)).columns
    ncols = len(headers)
    widths = [max(len(line) for row in table + [headers] for line in str(row[i]).split("\n"))
              for i in range(ncols - 1)]
    # "│ x " border per column + trailing "│"; tabulate padding disabled (MIN_PADDING = 0)
    room = max(20, term - sum(widths) - 3 * ncols - 2)
    for row in table:
        v = str(row[-1])
        if len(v) > room:
            row[-1] = v[:room - 1] + "…"


async def show_info(client, show_all=False, show_desc=False, compact=False):
    def short(u):
        return uuid_label(u, show_all)

    rows = []  # (service, char, handle, gatttool handle, properties, value)
    # Sort by handle: bleak discovery guarantees no order.
    for svc in sorted(client.services, key=lambda s: s.handle):
        first = True
        for char in sorted(svc.characteristics, key=lambda c: c.handle):
            value = ""
            if "read" in char.properties:
                try:
                    value = fmt_value(await asyncio.wait_for(client.read_gatt_char(char), 12))
                except asyncio.TimeoutError:
                    value = "[Error] read timed out (security elevation?)"
                except Exception as e:
                    value = f"[Error] {e}"
            rows.append((short(svc.uuid) if first else "", short(char.uuid),
                         f"0x{char.handle:04x}", f"0x{char.handle + 1:04x}",
                         set(char.properties), value))
            first = False
            if show_desc:
                for desc in char.descriptors:
                    try:
                        dval = fmt_value(await client.read_gatt_descriptor(desc.handle))
                    except Exception as e:
                        dval = f"[Error] {e}"
                    rows.append(("", f" └ {short(desc.uuid)}", f"0x{desc.handle:04x}",
                                 f"0x{desc.handle:04x}", set(), dval))

    # single column: a fixed position per property present on the
    # device, so the letters line up (R W / RW N / R  I ...)
    present = set().union(*(r[4] for r in rows)) if rows else set()
    props = [p for p in PROP_ABBR if p in present]
    def cell(ps):
        s = " ".join(PROP_ABBR[p] if p in ps else " " for p in props)
        return s if s.strip() else ""
    table = [[*r[:4], cell(r[4]), r[5]] for r in rows]
    headers = ["Service", "Characteristic", "Handle", "val.≈+1", "Props", "Value"]
    if not show_all:
        fit_last_column(table, headers)
    tabulate_module.MIN_PADDING = 0
    tabulate_module.PRESERVE_WHITESPACE = True
    print(tabulate(table, headers=headers, tablefmt="rounded_outline" if compact else "rounded_grid"))
    print("Props: " + "  ".join(f"{PROP_ABBR[p]}={p}" for p in props))
    print("val.≈+1: assumed value handle (declaration+1), to be verified — the tool accepts "
          "both numbers (see 'Handle' above).")
    if not show_all:
        print("Values truncated to the terminal width: --all to show everything.")


async def _raw_read_handle(client, h):
    """Raw ATT read of a handle by its number (bluepy: readCharacteristic).
    Bypasses GATT discovery -> reads any handle, even a hidden one.
    Returns (data|None, err_info|None). err_info = classify_att(...) on refusal."""
    try:
        return bytes(await client.read_gatt_descriptor(h)), None
    except Exception as e:  # noqa: BLE001 — bluepy raises btle.BTLEException (not a BleakError)
        return None, classify_att(e, "read")


def _explain_raw_attribute(client, handle, data):
    """Prints the explanation lines (-v) of the raw-read attribute.

    Returns the value handle to follow if `data` is a consistent characteristic
    declaration (0x2803 pointing to handle+1), otherwise None.

    Reminder: an ATT read returns ONLY the value, never the type (the UUID).
    To know that a handle is a CCCD (0x2902) or another descriptor, and which
    characteristic it belongs to, we therefore query the GATT table
    discovered at connection time (Find Information) — not the read bytes. The
    CCCD -> characteristic binding is purely positional in GATT."""
    # 1) characteristic declaration (0x2803): detected from shape + pointer.
    decl = _decode_char_declaration(data)
    if decl and decl[1] == handle + 1:
        props, vhandle, uuid, letters = decl
        print(f"  └─ declaration 0x2803: characteristic {uuid}, "
              f"props {'/'.join(letters) or '—'}, value at 0x{vhandle:04x}.")
        return vhandle
    # 2) known descriptor via the GATT table (the type comes from the table, not the read).
    desc = None
    services = getattr(client, "services", None)
    if services is not None:
        try:
            desc = services.get_descriptor(handle)
        except Exception:  # noqa: BLE001
            desc = None
    if desc is not None:
        parent = None
        phandle = getattr(desc, "characteristic_handle", None)
        if phandle is not None:
            try:
                parent = services.get_characteristic(phandle)
            except Exception:  # noqa: BLE001
                parent = None
        ptxt = (f" of characteristic {uuid_label(parent.uuid)} (@0x{parent.handle:04x})"
                if parent is not None else "")
        if _desc_short(desc.uuid) == "2902":  # CCCD: we also decode the value (2 bytes)
            print(f"  └─ CCCD (0x2902){ptxt}.")
            print(f"     value = {decode_cccd(data)} "
                  f"(01 00 = notif, 02 00 = indic, 03 00 = both, 00 00 = off).")
        else:
            print(f"  └─ descriptor {uuid_label(desc.uuid)}{ptxt}.")
        return None
    # 3) handle outside the table (hidden): the type is not known from a raw read.
    if len(data) == 2:
        print("  └─ 2 bytes: maybe a CCCD, but the type is not confirmed — "
              "an ATT read does not return the UUID (enumerate with 'info' or Find Information).")
    return None


async def read_raw(client, handle, follow=True, _depth=0, verbose=False):
    """Reads a handle RAW and displays its value.

    By default: displays only the value of the requested handle. With
    verbose=True (-v), adds the attribute decoding: characteristic
    declaration (0x2803) followed by reading the pointed value, or
    a known descriptor (CCCD 0x2902 and its characteristic, etc.)."""
    data, err = await _raw_read_handle(client, handle)
    if err is not None:
        if err["code"] is not None:
            print(f"0x{handle:04x} : {err['name']} (0x{err['code']:02x}) — "
                  f"the attribute exists but refuses the read.")
        else:
            print(f"0x{handle:04x} : read failed ({err['error']}).")
        return
    print(f"0x{handle:04x} : {read_display(data)}")
    if not verbose:
        return
    vhandle = _explain_raw_attribute(client, handle, data)
    if vhandle is not None and follow and _depth == 0:  # follow the declaration pointer
        print(f"  → reading the value at 0x{vhandle:04x} :")
        await read_raw(client, vhandle, follow=False, _depth=1, verbose=True)


async def read_char(client, handle, uuid, count=1, raw=False, verbose=False):
    if raw:
        if handle is None:
            print("[ERROR] --raw requires a handle (positional or --hex), not --uuid.")
            return
        await read_raw(client, handle, verbose=verbose)
        return
    if verbose:
        print("[INFO] -v only adds detail with --raw (raw ATT read).")
    kind, obj = resolve(client, handle, uuid)

    async def read_once():
        if kind == "desc":
            return await client.read_gatt_descriptor(obj.handle)
        return await client.read_gatt_char(obj)

    if count <= 1:
        print(read_display(await read_once()))
        return

    # N reads on the same connection; we report each value change
    t0 = time.monotonic()
    previous = None
    for i in range(1, count + 1):
        text = read_display(await read_once())
        if text != previous:
            if previous is not None:
                print(" " * 40, end="\r")
            print(f"Read {i} : {text}", flush=True)
            previous = text
        if i % 25 == 0 and i < count:
            print(f"  ... {i}/{count}", end="\r", flush=True)
    print(" " * 40, end="\r")
    print(f"{count} reads in {time.monotonic() - t0:.1f}s. Last value: {previous}")


async def wait_notifications(client, char, duration):
    def handler(sender, data):
        print(f"[0x{char.handle:04x}] Notification : {fmt_value(data)}", flush=True)

    props = char.properties
    if "notify" not in props and "indicate" not in props:
        reason = f"announces neither notify nor indicate ({','.join(props)})"
    elif not any(str(d.uuid).lower().startswith("00002902") for d in char.descriptors):
        # notify/indicate announced, but no CCCD (0x2902) to write the subscription
        reason = f"announces {','.join(props)} but has no CCCD (0x2902)"
    else:
        await client.start_notify(char, handler)
        return True

    if getattr(client, "accepts_unsolicited", False):
        # bluepy: nothing to write, but received notifications are forwarded anyway
        print(f"[INFO] 0x{char.handle:04x} {reason}: no subscription possible, "
              "listening for unsolicited notifications (bluepy).")
        await client.start_notify(char, handler, enable_cccd=False)
        return True
    print(f"[WARNING] 0x{char.handle:04x} {reason}: cannot subscribe to it. "
          "The system ignores unsolicited notifications "
          "(on Linux: --backend bluepy, or gatttool --listen).")
    return False


async def listen_loop(duration):
    if duration > 0:
        await asyncio.sleep(duration)
    else:
        while True:
            await asyncio.sleep(5)
            print("⏳ Waiting...", flush=True)


def _is_disconnect_error(e):
    """True if an exception denotes the link dropping (common when a write makes
    the peripheral reboot/warp): dbus socket closed (EOFError), BleakError
    'disconnected', 'not connected', etc."""
    if isinstance(e, EOFError):
        return True
    s = f"{type(e).__name__}: {e}".lower()
    return any(k in s for k in ("disconnect", "not connected", "eoferror",
                                "connection reset", "transport not"))


async def write_char(client, handle, uuid, data, hex_data=False, listen=False,
                     no_response=False, duration=0):
    kind, obj = resolve(client, handle, uuid)
    value = bytes.fromhex(data) if hex_data else data.encode("utf-8")

    subscribed = False
    if listen:
        # subscribe BEFORE writing, otherwise we miss the notification
        target = notify_target(client, kind, obj)
        try:
            subscribed = await wait_notifications(client, target, duration)
        except Exception as e:
            print(f"[WARNING] subscription failed: {e}")

    try:
        if kind == "desc":
            await client.write_gatt_descriptor(obj.handle, value)
        else:
            await client.write_gatt_char(obj, value, response=not no_response)
    except Exception as e:  # noqa: BLE001
        if _is_disconnect_error(e):
            print("[INFO] Link dropped on write — the device likely rebooted "
                  "(expected for a 'warp'/goto that restarts it). Write was delivered.")
            return
        raise
    print("Write succeeded.")

    if subscribed:
        target = notify_target(client, kind, obj)
        print(f"📡 Listening for notifications from 0x{target.handle:04x}... "
              f"({f'{duration:g}s' if duration > 0 else 'Ctrl+C to quit'})", flush=True)
        try:
            await listen_loop(duration)
        finally:
            await stop_notify_quietly(client, target)


async def listen(client, handles, uuids, duration=0):
    """Listens for notifications/indications from ONE or MORE characteristics
    on a single connection. Each notification is prefixed with its handle."""
    specs = [(h, None) for h in (handles or [])] + [(None, u) for u in (uuids or [])]
    if not specs:
        print("[ERROR] Provide at least one handle (e.g. listen <mac> 0x3f 0x47) or --uuid.")
        return
    targets, seen = [], set()
    for h, u in specs:
        try:
            kind, obj = resolve(client, h, u)
        except BleakError as e:
            print(f"[WARNING] target {h if h is not None else u} not found: {e}")
            continue
        char = notify_target(client, kind, obj)
        if char.handle not in seen:
            seen.add(char.handle)
            targets.append(char)

    subscribed = []
    for char in targets:
        try:
            if await wait_notifications(client, char, duration):
                subscribed.append(char)
        except Exception as e:  # noqa: BLE001
            print(f"[WARNING] subscription to 0x{char.handle:04x} failed: {e}")
    if not subscribed:
        print("No active subscription.")
        return

    hs = ", ".join(f"0x{c.handle:04x}" for c in subscribed)
    print(f"📡 Listening to {len(subscribed)} characteristic(s): {hs}... "
          f"({f'{duration:g}s' if duration > 0 else 'Ctrl+C to quit'})", flush=True)
    try:
        await listen_loop(duration)
    finally:
        for char in subscribed:
            await stop_notify_quietly(client, char)


def parse_range(value: str):
    """'0-255', '0x00-0xff' or '10' -> (start, end) inclusive."""
    a, _, b = value.partition("-")
    start = int(a, 0)
    end = int(b, 0) if b else start
    if start < 0 or end < start:
        raise argparse.ArgumentTypeError(f"invalid range: {value}")
    return start, end


def brute_payloads(rng, width, wordlist, hex_data):
    """Generates (label, bytes) to try."""
    if wordlist:
        with open(wordlist, encoding="utf-8") as f:
            for line in f:
                word = line.rstrip("\r\n")
                if word:
                    yield word, bytes.fromhex(word) if hex_data else word.encode("utf-8")
        return
    start, end = rng
    if end >= 256 ** width:
        raise ValueError(f"range end 0x{end:x} too large for {width} byte(s) (--bytes)")
    for i in range(start, end + 1):
        yield f"0x{i:0{width * 2}x}", i.to_bytes(width, "big")


async def brute(client, handle, uuid, rng=(0, 255), width=1, wordlist=None, hex_data=False,
                check=None, match=None, no_response=False, delay=0.0, stop=False, quiet=False):
    """Writes each value, reads back after each one and shows what happens for all of them."""
    if not wordlist and rng[1] >= 256 ** width:
        raise ValueError(f"range end 0x{rng[1]:x} too large for {width} byte(s) (--bytes)")
    kind, obj = resolve(client, handle, uuid)
    ckind, cobj = resolve(client, check, None) if check is not None else (kind, obj)

    async def read_back():
        if ckind == "desc":
            return bytes(await client.read_gatt_descriptor(cobj.handle))
        return bytes(await client.read_gatt_char(cobj))

    async def write(value):
        if kind == "desc":
            await client.write_gatt_descriptor(obj.handle, value)
        else:
            await client.write_gatt_char(obj, value, response=not no_response)

    pattern = re.compile(match) if match else None
    previous = fmt_value(await read_back())
    print(f"Initial value of 0x{cobj.handle:04x} : {previous}")
    print("Legend: ★ = response different from the previous one"
          + (f", ✅ = matches /{match}/" if pattern else "")
          + (" | stop at first " + ("match" if pattern else "change") if stop else ""),
          flush=True)

    t0 = time.monotonic()
    results = {}  # response -> list of tried values that produced it
    tried = 0
    for label, value in brute_payloads(rng, width, wordlist, hex_data):
        try:
            await write(value)
            if delay:
                await asyncio.sleep(delay)
            text = fmt_value(await read_back())
        except BLE_ERRORS as e:
            if not client.is_connected:
                print(f"[ERROR] connection lost after {tried} tries ({label}).")
                break
            text = f"[ERROR] {e}"
        tried += 1
        results.setdefault(text, []).append(label)
        changed = text != previous
        hit = bool(pattern and pattern.search(text))
        previous = text
        if not quiet or changed or hit:
            mark = ("✅" if hit else "  ") + ("★" if changed else " ")
            print(f"{mark} {label} -> {text}", flush=True)
        if stop and (hit if pattern else changed):
            break

    print(f"\n{tried} tries in {time.monotonic() - t0:.1f}s, "
          f"{len(results)} different response(s):")
    rows = []
    for text, labels in sorted(results.items(), key=lambda kv: len(kv[1])):
        shown = ", ".join(labels[:6]) + (f", … (+{len(labels) - 6})" if len(labels) > 6 else "")
        rows.append([len(labels), shown, text])
    print(tabulate(rows, headers=["Count", "Values sent", "Response"], tablefmt="rounded_outline",
                   disable_numparse=True))


def _length_candidates(mtu, att_single, cur, max_len):
    """Write lengths to probe at the boundaries (deduplicated, sorted, bounded)."""
    cands = {0, 1, 2, 20, att_single, att_single + 1, mtu, 244, 512, 513}
    if cur is not None:
        cands.update({cur, cur + 1})
    return sorted(n for n in cands if 0 <= n <= max_len)


def _length_note(n, mtu, att_single, cur):
    notes = []
    if n == 0:
        notes.append("empty write")
    if cur is not None and n == cur:
        notes.append("current length")
    if n == att_single:
        notes.append("max 1 ATT packet (MTU-3)")
    elif n == att_single + 1:
        notes.append("1st byte into long-write")
    if n == mtu:
        notes.append("= MTU")
    if n == 512:
        notes.append("max BLE attribute")
    elif n > 512:
        notes.append("> max attribute (512)")
    return ", ".join(notes)


async def brute_lengths(client, handle, uuid, no_response=False, delay=0.0, max_len=513):
    """Probes the robustness of a write by varying the LENGTH of the payload
    (0, 1, MTU-3, >MTU, 512, 513…) rather than the value. Detects ATT errors
    by length and a possible crash/disconnection of the device."""
    kind, obj = resolve(client, handle, uuid)
    mtu = getattr(client, "mtu_size", 23) or 23
    att_single = max(mtu - 3, 1)

    async def read_len():
        if kind == "desc":
            return len(bytes(await client.read_gatt_descriptor(obj.handle)))
        return len(bytes(await client.read_gatt_char(obj)))

    async def write(value):
        if kind == "desc":
            await client.write_gatt_descriptor(obj.handle, value)
        else:
            await client.write_gatt_char(obj, value, response=not no_response)

    cur = None
    with contextlib.suppress(Exception):
        cur = await read_len()
    target = f"0x{obj.handle:04x}"
    print(f"Length boundary test on {target} (MTU {mtu}, max 1 ATT packet = "
          f"{att_single} b){' — current value: ' + str(cur) + ' b' if cur is not None else ''}")
    print("⚠️ Real write: only target a safe handle (e.g. 0x2b submit), never a flag.\n")

    rows, crashed = [], False
    for n in _length_candidates(mtu, att_single, cur, max_len):
        payload = bytes((0x41 + (i % 26)) for i in range(n))  # visible ABC… pattern
        note = _length_note(n, mtu, att_single, cur)
        try:
            await write(payload)
            status = "✓ accepted"
        except BLE_ERRORS as e:
            if not client.is_connected:
                rows.append([n, note, "💥 DISCONNECTED (likely crash)"])
                crashed = True
                break
            info = classify_att(e, "write")
            status = (f"✗ 0x{info['code']:02x} {info['name']}" if info["code"] is not None
                      else f"✗ {str(e)[:40]}")
        if not client.is_connected:
            rows.append([n, note, "💥 DISCONNECTED after write"])
            crashed = True
            break
        rows.append([n, note, status])
        if delay:
            await asyncio.sleep(delay)

    print(tabulate(rows, headers=["Length (b)", "Boundary", "Result"],
                   tablefmt="rounded_grid", disable_numparse=True))
    ok = sum(1 for r in rows if r[2].startswith("✓"))
    print(f"\n{len(rows)} length(s) tested: {ok} accepted, "
          f"{len(rows) - ok} rejected/abnormal.")
    if crashed:
        print("💥 The device disconnected on a given length: likely buffer "
              "overflow (the handle does not validate the size). Consider restarting it.")
    else:
        print("No disconnection: the device withstood all tested lengths.")


async def _probe_read(client, char):
    try:
        return {"ok": True, "value": bytes(await asyncio.wait_for(client.read_gatt_char(char), 12))}
    except asyncio.TimeoutError:
        # A read can hang if the stack tries to elevate security (e.g. BlueZ
        # re-pairing for an authenticated/MITM read) and waits on an agent.
        return {"ok": False, "code": None, "category": "error", "name": "read timed out"}
    except Exception as e:  # noqa: BLE001 — we classify the error, we don't swallow it
        return {"ok": False, **classify_att(e, "read")}


async def _probe_write(client, char, payload):
    try:
        await client.write_gatt_char(char, payload, response=True)
        return {"ok": True, "value": payload}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, **classify_att(e, "write")}


def _audit_verdict(props, r, w):
    """Summarizes the actual access of a characteristic (security first)."""
    for res in (r, w):
        if res and not res["ok"] and res["category"] == "secure":
            return "secure", f"🔒 protected — {res['name']}"
    findings = []
    if r and r["ok"]:
        findings.append("readable in the clear" + (" (not announced!)" if "read" not in props else ""))
    if w and w["ok"]:
        findings.append("WRITABLE in the clear" + (" (not announced!)" if "write" not in props else ""))
    if findings:
        return "open", "⚠️ " + " + ".join(findings)
    notes = []
    for label, res in (("read", r), ("write", w)):
        if res and not res["ok"] and res["code"] is not None:
            notes.append(f"{label}: {res['name']}")
        elif res and not res["ok"]:
            notes.append(f"{label}: error")
    return "none", ", ".join(notes) or "—"


def _probe_cell(res, show_values):
    if res is None:
        return "—"
    if res.get("skipped"):
        return res["skipped"]
    if res["ok"]:
        n = len(res.get("value", b""))
        if show_values and "value" in res:
            return f"✓ {fmt_value(res['value'])}"
        return f"✓ in the clear ({n} b)"
    if res["code"] is not None:
        sym = "🔒" if res["category"] == "secure" else "✗"
        short = ATT_ERRORS[res["code"]].replace("Insufficient ", "").replace(" Not Permitted", " Denied")
        return f"{sym} 0x{res['code']:02x} {short}"
    return "✗ error"


_SMP_NOTE = ("Note: the exact pairing method (Just Works / Passkey, Legacy / Secure "
             "Connections) lives in SMP, out of reach of bleak/bluepy — btmon or a sniffer.")


def _resolve_audit_chars(client, handles, uuids, as_json):
    """Resolves the characteristics to audit (handles/uuids, otherwise all)."""
    if not (handles or uuids):
        # bleak returns the characteristics in discovery order (hashed);
        # we sort by ascending handle for a natural reading of the table.
        return sorted((c for svc in client.services for c in svc.characteristics),
                      key=lambda c: c.handle)
    chars = []
    # in --json, the resolution [INFO] lines go to stderr so as not to break the stream
    with contextlib.redirect_stdout(sys.stderr if as_json else sys.stdout):
        for h in handles or []:
            kind, obj = resolve(client, h, None)
            if kind == "char":
                chars.append(obj)
            else:
                print(f"[INFO] 0x{h:04x} is not a characteristic, ignored.")
        for u in uuids or []:
            chars.append(resolve(client, None, u)[1])
    return chars


async def _reconnect(client, attempts=2):
    """Best-effort reconnect of a BleakClient after a mid-audit drop — e.g. the
    device closes the link when a security-gated characteristic is read without
    pairing. Bounded (≤ ~8s per try) so a protected-characteristic sweep stays
    responsive. Returns True once reconnected (services re-discovered)."""
    for _ in range(attempts):
        if getattr(client, "is_connected", False):
            return True
        with contextlib.suppress(Exception):
            await asyncio.wait_for(client.connect(), timeout=8)
            if client.is_connected:
                return True
        await asyncio.sleep(0.5)  # let the device re-advertise before retrying
    return getattr(client, "is_connected", False)


async def _connect_with_retry(client, args, adapter_kw):
    """Open the connection, retrying `--retry` times if the device is not
    reachable yet (e.g. it just rebooted after a warp/goto). Between tries it
    rescans (bleak) so BlueZ rediscovers the device, then waits `--retry-delay`."""
    attempts = max(1, getattr(args, "retry", 1))
    delay = getattr(args, "retry_delay", 2.0)
    for i in range(1, attempts + 1):
        try:
            await client.connect()
            return
        except Exception as e:  # noqa: BLE001
            if i >= attempts:
                raise
            print(f"[INFO] connect attempt {i}/{attempts} failed ({type(e).__name__}); "
                  f"the device may be rebooting — rescanning and retrying in {delay:g}s…",
                  flush=True)
            if args.backend != "bluepy":
                with contextlib.suppress(Exception):
                    await scan_bleak(min(delay, 8) or 3, adapter_kw,
                                     passive=not getattr(args, "active", False))
            await asyncio.sleep(delay)


async def _audit_pass(client, chars, probe_write, write_payload, show_values,
                      reconnect_on_drop=False):
    """One probing pass over already-resolved characteristics. Returns (rows, records).
    With reconnect_on_drop, a mid-pass disconnect (common when reading an
    encryption/authentication-gated characteristic without pairing) is recovered:
    the characteristic is still recorded (as protected), the tool reconnects,
    re-resolves the remaining characteristics with fresh objects and continues."""
    rows, records = [], []
    i = 0
    while i < len(chars):
        char = chars[i]
        props = set(char.properties)
        r = await _probe_read(client, char)
        w = None
        if probe_write and client.is_connected:
            payload = write_payload
            if payload is None and r["ok"] and r.get("value"):
                payload = r["value"]  # rewrites the read value: the least destructive
            if payload is None:
                w = {"skipped": "not tested (write-only: --probe-data)"}
            else:
                w = await _probe_write(client, char, payload)

        sev, verdict = _audit_verdict(props, r, w if w and "skipped" not in w else None)
        announced = " ".join(PROP_ABBR[p] for p in PROP_ABBR if p in props) or "-"
        rows.append([f"0x{char.handle:04x}", f"0x{char.handle + 1:04x}", uuid_label(char.uuid),
                     announced, _probe_cell(r, show_values),
                     _probe_cell(w, show_values), verdict])
        rec = {"handle": char.handle, "value_handle": char.handle + 1,
               "value_handle_assumed": True,
               "uuid": str(char.uuid), "properties": sorted(props),
               "read": _json_probe(r, show_values), "verdict": verdict, "severity": sev}
        if w is not None:
            rec["write"] = _json_probe(w, show_values)
        records.append(rec)

        if not client.is_connected:
            if reconnect_on_drop and await _reconnect(client):
                print(f"[INFO] link dropped at 0x{char.handle:04x} (likely security-gated); "
                      "reconnected, continuing.", file=sys.stderr)
                # Re-resolve the remaining characteristics: after a reconnect the
                # old char objects point at a stale service collection.
                fresh = {c.handle: c for svc in client.services for c in svc.characteristics}
                chars = chars[:i + 1] + [fresh.get(c.handle, c) for c in chars[i + 1:]]
            else:
                print(f"[ERROR] connection lost during the audit of 0x{char.handle:04x}.",
                      file=sys.stderr)
                break
        i += 1
    return rows, records


def _print_audit_table(rows, records, probe_write, final_note=True):
    headers = ["Handle", "val.≈+1", "Characteristic", "Announced", "Read", "Write", "Verdict"]
    tabulate_module.MIN_PADDING = 0
    print(tabulate(rows, headers=headers, tablefmt="rounded_grid"))
    print("Props: " + "  ".join(f"{PROP_ABBR[p]}={p}" for p in PROP_ABBR
                                  if any(PROP_ABBR[p] in row[3] for row in rows)))
    print("val.≈+1: assumed value handle (declaration+1), not guaranteed — the tool also "
          "accepts the 'Handle' handle.")
    opens = sum(1 for r in records if r["severity"] == "open")
    secs = sum(1 for r in records if r["severity"] == "secure")
    print(f"\n{len(records)} characteristic(s): ⚠️ {opens} accessible in the clear, "
          f"🔒 {secs} protected by link security.")
    if final_note and not probe_write:
        print("Read only (safe). Use 'audit write <mac> <handle>' to test writing.")
    if final_note:
        print(_SMP_NOTE)


async def _probe_read_descriptor(client, desc):
    try:
        return {"ok": True, "value": bytes(await client.read_gatt_descriptor(desc.handle))}
    except Exception as e:  # noqa: BLE001 — we classify the error, we don't swallow it
        return {"ok": False, **classify_att(e, "read")}


async def _probe_write_descriptor(client, desc, payload):
    """Probe-write a descriptor (rewrites the value read = least destructive)."""
    try:
        await client.write_gatt_descriptor(desc.handle, payload)
        return {"ok": True, "value": payload}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, **classify_att(e, "write")}


def _desc_verdict(r, w):
    """Security-first verdict for a descriptor: 🔒 protected / ⚠️ in the clear / error."""
    for res in (r, w):
        if res and not res["ok"] and res.get("category") == "secure":
            return "secure", f"🔒 protected — {res['name']}"
    out = []
    if r and r["ok"]:
        out.append("readable in the clear")
    if w and w["ok"]:
        out.append("WRITABLE in the clear")
    if out:
        return "open", "⚠️ " + " + ".join(out)
    notes = []
    for lbl, res in (("read", r), ("write", w)):
        if res and not res["ok"] and res.get("code") is not None:
            notes.append(f"{lbl}: {res['name']}")
        elif res and not res["ok"]:
            notes.append(f"{lbl}: error")
    return "none", ", ".join(notes) or "—"


def _desc_write_probe_eligible(char, desc):
    """Writable descriptors worth a write probe: the CCCD (0x2902, the subscribe
    gate — 'can I enable notifications without pairing?') and the User Description
    (0x2901) when the characteristic announces writable-auxiliaries."""
    s = _desc_short(desc.uuid)
    if s == "2902":
        return True
    return s == "2901" and "writable-auxiliaries" in set(char.properties)


async def _audit_descriptors(client, chars, hide_user_desc=False, probe_write=False):
    """Enumerates and reads (read only) the descriptors of each characteristic.
    Decodes CCCD / User Description / Presentation Format / Extended Properties.
    Returns (rows, records). Values are always displayed (regardless of
    --values); only --hide-user-desc hides the text AND the hex of User
    Descriptions (0x2901), free-form, potentially sensitive content.

    Also correlates the Extended Properties descriptor (0x2900) with the
    'extended-properties' (X) bit of the declaration: flags X announced without 0x2900,
    and 0x2900 present without X announced."""
    rows, records = [], []
    for char in chars:
        announces_x = "extended-properties" in set(char.properties)
        has_2900 = any(_desc_short(d.uuid) == "2900" for d in char.descriptors)
        char_name = uuid_label(char.uuid)
        # characteristic name + handle, displayed once (the following
        # descriptors stay grouped underneath, empty column)
        pending = f"{char_name}\n0x{char.handle:04x}"
        # anomaly: X bit announced in the declaration but 0x2900 descriptor absent
        if announces_x and not has_2900:
            note = "⚠ 'extended-properties' (X) bit announced, but no 0x2900 descriptor"
            rows.append([pending, "—", "0x2900 (expected)", "✗ absent", note, "—"])
            pending = ""
            records.append({"char_handle": char.handle, "char_uuid": str(char.uuid),
                            "char_name": char_name, "handle": None,
                            "uuid": None, "name": "Extended Properties (expected)",
                            "read": None, "decoded": None,
                            "anomaly": "ext_props_announced_without_2900"})
        for desc in char.descriptors:
            r = await _probe_read_descriptor(client, desc)
            if not client.is_connected:
                print(f"[ERROR] connection lost while reading the descriptors "
                      f"of 0x{char.handle:04x}.")
                return rows, records
            short = _desc_short(desc.uuid)
            masked = short == "2901" and hide_user_desc
            anomaly = None
            if r["ok"]:
                if masked:
                    decoded = f"User Description ({len(r['value'])} b) — masked"
                else:
                    decoded = decode_descriptor(desc.uuid, r["value"])
                # anomaly: 0x2900 present but X bit not announced in the declaration
                if short == "2900" and not announces_x:
                    decoded += "  ⚠ present without announced X bit"
                    anomaly = "ext_props_2900_without_announced_x"
                access = f"✓ ({len(r['value'])} b)"
            else:
                decoded = "—"
                access = _probe_cell(r, False)
            # Write probe (least destructive: rewrites the value read) on writable
            # descriptors — tests e.g. "can I enable notifications (CCCD) unpaired?".
            w = None
            if probe_write and r["ok"] and _desc_write_probe_eligible(char, desc):
                w = await _probe_write_descriptor(client, desc, r["value"])
            sev, verdict = _desc_verdict(r, w)
            rows.append([pending, f"0x{desc.handle:04x}",
                         uuid_label(desc.uuid), access, decoded, verdict])
            pending = ""
            rec = {"char_handle": char.handle, "char_uuid": str(char.uuid),
                   "char_name": char_name, "handle": desc.handle,
                   "uuid": str(desc.uuid), "name": uuid_label(desc.uuid),
                   "read": _json_probe(r, not masked),
                   "decoded": decoded if r["ok"] else None,
                   "severity": sev, "verdict": verdict}
            if w is not None:
                rec["write"] = _json_probe(w, True)
            if anomaly:
                rec["anomaly"] = anomaly
            records.append(rec)
    return rows, records


def _print_descriptor_table(rows):
    if not rows:
        print("No descriptor on the audited characteristics.")
        return
    headers = ["Characteristic", "Descr.", "Descriptor", "Read", "Decoded value", "Verdict"]
    tabulate_module.MIN_PADDING = 0
    print(tabulate(rows, headers=headers, tablefmt="rounded_grid"))
    print(f"{len(rows)} row(s) — CCCD, User Description, Presentation Format "
          "(unit/namespace/description), Extended Properties decoded (read only). "
          "⚠ = X bit ↔ 0x2900 descriptor inconsistency.")


def _pair_opened(recs_before, recs_after):
    """Characteristics that were not 'open' before and became so after pairing."""
    before = {r["handle"]: r for r in recs_before}
    return [ra for ra in recs_after
            if before.get(ra["handle"], {}).get("severity") != "open" and ra["severity"] == "open"]


def _print_pair_diff(recs_before, recs_after):
    opened = _pair_opened(recs_before, recs_after)
    print()
    if opened:
        print(f"➡️  {len(opened)} characteristic(s) unlocked by pairing:")
        for ra in opened:
            print(f"    0x{ra['handle']:04x} ({ra['uuid']}) → {ra['verdict']}")
    else:
        print("➡️  Nothing more after pairing: the encrypted link unlocked no "
              "characteristic (or pairing did not succeed).")
    print("   (Still paired — use 'unpair' to return to the initial state.)")


# ----- audit by engagement level (escalation scale) -----
# From least intrusive (nothing emitted) to most intrusive (modifies the device).
AUDIT_LEVELS = ["passive", "active", "gatt", "descriptors", "sweep", "pairing", "write"]
_AUDIT_TOUT = ["passive", "active", "gatt", "descriptors", "pairing"]  # 'all' = bleak observation, no writing (sweep stays explicit: bluepy)
_AUDIT_CONN = {"gatt", "descriptors", "sweep", "pairing", "write"}  # levels requiring a connection
_AUDIT_SCAN = {"passive", "active"}                  # levels without a connection

_AUDIT_BANNERS = {
    "passive": "🟢 PASSIVE — advertising listening (no packet emitted)",
    "active": "🟡 ACTIVE — active scan (SCAN_REQ emitted, no connection)",
    "gatt": "⚡ GATT — connection + reading the characteristics (visible to the device)",
    "descriptors": "🔎 DESCRIPTORS — read & decode descriptors (CCCD, user desc, ...) with a verdict",
    "sweep": "🔍 SWEEP — raw ATT sweep + Find Information: reveals hidden attributes, incl. secondary (0x2801) & included (0x2802) services (bluepy)",
    "pairing": "🔐 PAIRING — SMP pairing then re-audit (what the encrypted link unlocks)",
    "write": "✍️  WRITE — scoped write probe (modifies the device)",
}


def parse_audit_levels(spec):
    """'gatt' | 'passive,gatt' | 'all' → canonically ordered list, [] of unknowns.
    'all' expands to passive,active,gatt,pairing (writing stays explicit)."""
    raw = [s.strip().lower() for s in spec.split(",") if s.strip()]
    expanded = []
    for s in raw:
        expanded.extend(_AUDIT_TOUT if s == "all" else [s])
    bad = [s for s in expanded if s not in AUDIT_LEVELS]
    if bad:
        return None, bad
    return [lvl for lvl in AUDIT_LEVELS if lvl in expanded], []


def _audit_banner(level, as_json=False):
    print(f"\n═══ {_AUDIT_BANNERS[level]} ═══", file=sys.stderr if as_json else sys.stdout)


def _print_bluepy_pair_help():
    print("[INFO] The 'pairing' level is not available with --backend bluepy: bluepy has "
          "no pairing API (SMP is handled by bluetoothd, not exposed by bluepy).")
    print("        On Linux, two options:")
    print("          • stay on bleak (default): it handles pairing natively —")
    print("            simply drop '--backend bluepy'.")
    print("          • pair manually with bluetoothctl, then re-audit:")
    print("              audit gatt <mac>               (before: access in the clear)")
    print("              bluetoothctl pair <mac>        (pairing; agent required if Passkey)")
    print("              audit gatt <mac>               (after: what the encrypted link opens)")
    print("              bluetoothctl remove <mac>      (return to the unpaired state)")
    print("        BlueZ keeps the bonding at the daemon level: the next bluepy connection "
          "benefits from the encrypted link. (bluetoothctl is interactive outside Just Works.)")


# ----- SMP via btmon (local capture of the pairing, without a radio sniffer) -----

_SMP_IO_CAPS = {0x00: "DisplayOnly", 0x01: "DisplayYesNo", 0x02: "KeyboardOnly",
                0x03: "NoInputNoOutput", 0x04: "KeyboardDisplay"}


def _parse_smp_text(text):
    """Parses the text output of `btmon -r`: extracts the SMP Pairing
    Request/Response PDUs (IO capability, auth flags, max key size) and detects
    the LE Secure Connections PDUs (Public Key / DHKey Check) and a possible failure."""
    def section(start, end_markers):
        i = text.find(start)
        if i < 0:
            return None
        rest = text[i + len(start):]
        cut = min((p for p in (rest.find(m) for m in end_markers) if p >= 0), default=-1)
        return rest[:cut] if cut >= 0 else rest

    def fields(block):
        if block is None:
            return None
        io = re.search(r"IO capability:.*\(0x([0-9a-fA-F]{2})\)", block)
        auth = re.search(r"Authentication requirement:.*\(0x([0-9a-fA-F]{2})\)", block)
        ks = re.search(r"Max encryption key size:\s*(\d+)", block)
        io_code = int(io.group(1), 16) if io else None
        av = int(auth.group(1), 16) if auth else 0
        return {"io": _SMP_IO_CAPS.get(io_code, f"0x{io_code:02x}" if io_code is not None else "?"),
                "bonding": bool(av & 0x03), "mitm": bool(av & 0x04), "sc": bool(av & 0x08),
                "keysize": int(ks.group(1)) if ks else None}

    req = fields(section("Pairing Request", ("Pairing Response", "Pairing Failed")))
    resp = fields(section("Pairing Response", ("SMP:", "> ", "< ")))
    failed = None
    m = re.search(r"Pairing Failed.*?Reason:\s*([^\n]+)", text, re.S)
    if m:
        failed = m.group(1).strip()
    return {"req": req, "resp": resp, "failed": failed,
            "public_key": "Public Key" in text, "dhkey": "DHKey Check" in text}


def _smp_method(req, resp, sc):
    """Infers the pairing method from the IO capabilities + MITM flag (approx. of
    the BT core association table)."""
    if not req["mitm"] and not resp["mitm"]:
        return "Just Works (no MITM required)"
    if req["io"] == "NoInputNoOutput" or resp["io"] == "NoInputNoOutput":
        return "Just Works (one side NoInputNoOutput)"
    yesno = {"DisplayYesNo", "KeyboardDisplay"}
    if sc and req["io"] in yesno and resp["io"] in yesno:
        return "Numeric Comparison"
    return "Passkey Entry"


def _smp_summary(parsed):
    """Readable lines from a dict parsed by _parse_smp_text."""
    req, resp = parsed["req"], parsed["resp"]
    lines = []
    if parsed["failed"]:
        lines.append(f"⚠️ SMP pairing failed — {parsed['failed']}")
    if not req or not resp:
        lines.append("Pairing Request/Response PDUs not captured "
                     "(no SMP exchange, or btmon did not run at the right moment).")
        return lines
    sc = req["sc"] and resp["sc"]
    sc_note = " (confirmed: Public Key/DHKey seen)" if sc and (parsed["public_key"] or parsed["dhkey"]) else ""
    keys = [k for k in (req["keysize"], resp["keysize"]) if k is not None]
    lines.append(f"Pairing method        : {_smp_method(req, resp, sc)}")
    lines.append(f"LE Secure Connections : {'yes' if sc else 'no (Legacy)'}{sc_note}")
    lines.append(f"Negotiated key size   : {min(keys)} bytes" if keys else "Key size              : ?")
    lines.append(f"Bonding               : {'yes' if req['bonding'] and resp['bonding'] else 'no'}")
    lines.append(f"IO capabilities       : initiator={req['io']}, responder={resp['io']}")
    return lines


async def _capture_smp(iface, pair_coro):
    """Starts btmon during the pairing (pair_coro) and parses the SMP PDUs captured
    locally — no radio sniffer. btmon requires root: run the whole tool under
    `sudo` (the --user site-packages is added to the path to find bleak).
    Returns the parsed dict, or None. `pair_coro` is awaited exactly once."""
    if not shutil.which("btmon"):
        print("[INFO] --smp: btmon not found (package 'bluez'). Pairing without SMP capture.")
        await pair_coro
        return None
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("[INFO] --smp: btmon requires root. Re-run the command with sudo "
              "(e.g. 'sudo python3 espilon_ble.py audit pairing <mac> --smp'). "
              "Pairing without SMP capture.")
        await pair_coro
        return None
    fd, cap = tempfile.mkstemp(prefix="ble_smp_", suffix=".btsnoop")
    os.close(fd)
    proc = None
    try:
        try:
            proc = subprocess.Popen(["btmon", "-i", f"hci{iface}", "-w", cap],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        except OSError as e:
            print(f"[INFO] --smp: cannot launch btmon ({e}). Without SMP capture.")
            await pair_coro
            return None
        await asyncio.sleep(0.5)  # let btmon attach to the monitor socket
        if proc.poll() is not None:  # btmon exited right away -> insufficient privileges
            err = (proc.stderr.read() or b"").decode("utf-8", "replace").strip()
            print(f"[INFO] --smp: btmon could not capture ({err or 'permission'}). "
                  "Pairing without SMP capture.")
            proc = None
            await pair_coro
            return None
        await pair_coro
        await asyncio.sleep(0.4)  # let the last PDUs be written
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.SubprocessError:
                proc.kill()
    parsed = None
    try:
        out = subprocess.run(["btmon", "-r", cap], capture_output=True, text=True, timeout=10)
        parsed = _parse_smp_text(out.stdout)
    except (OSError, subprocess.SubprocessError) as e:
        print(f"[INFO] --smp: btmon rendering failed ({e}).")
    finally:
        with contextlib.suppress(OSError):
            os.unlink(cap)
    return parsed


async def _audit_connected(client, args, levels):
    """Runs the levels that require a connection (gatt / pairing / write),
    in order, on the same connection. Each level is independent: 'gatt' only
    reads, 'pairing' pairs then compares, 'write' probes writing."""
    as_json = args.json
    chars = _resolve_audit_chars(client, args.handles, args.uuid, as_json)
    if not chars:
        print("No characteristic to audit.", file=sys.stderr if as_json else sys.stdout)
        return
    write_payload = args.probe_data.encode("utf-8") if getattr(args, "probe_data", None) else None
    results = {}

    if "gatt" in levels:
        _audit_banner("gatt", as_json)
        rows, records = await _audit_pass(client, chars, False, None, args.values)
        if as_json:
            results["gatt"] = records
        else:
            _print_audit_table(rows, records, False)
        if getattr(args, "descriptors", False):
            drows, drecords = await _audit_descriptors(
                client, chars, getattr(args, "hide_user_desc", False))
            if as_json:
                results["gatt_descriptors"] = drecords
            else:
                print("\n── descriptors ──")
                _print_descriptor_table(drows)

    if "descriptors" in levels:
        _audit_banner("descriptors", as_json)
        drows, drecords = await _audit_descriptors(
            client, chars, getattr(args, "hide_user_desc", False))
        if as_json:
            results["descriptors"] = drecords
        else:
            _print_descriptor_table(drows)

    if "sweep" in levels:
        _audit_banner("sweep", as_json)
        if args.backend != "bluepy":
            print("[REFUSED] the 'sweep' level requires the bluepy backend (raw ATT read by "
                  "handle, impossible via bleak/BlueZ). Re-run: sudo python3 espilon_ble.py "
                  "audit sweep <mac>", file=sys.stderr if as_json else sys.stdout)
        else:
            records, empty_count, rng = await _sweep_run(
                client, getattr(args, "range", None), deep=getattr(args, "deep", False))
            if as_json:
                results["sweep"] = {"attributes": records, "empty": empty_count, "range": list(rng)}
            else:
                _sweep_print(records, empty_count, rng, deep=getattr(args, "deep", False))

    if "pairing" in levels:
        _audit_banner("pairing", as_json)
        if args.backend == "bluepy":
            _print_bluepy_pair_help()
        else:
            if not as_json:
                print("── audit before pairing ──")
            rows_b, recs_b = await _audit_pass(client, chars, False, None, args.values,
                                               reconnect_on_drop=True)
            if not as_json:
                _print_audit_table(rows_b, recs_b, False, final_note=False)
                print("\n── pairing ──")
            # Re-audit the "after" state in a SEPARATE PROCESS. bleak shares one D-Bus
            # manager per process, and the before-pass (reading protected chars drops
            # the link) poisons it, so an in-process re-pair cannot re-encrypt. A fresh
            # process that pairs first ('audit gatt --pair', the reliable 'read --pair'
            # pattern) does reach the now-unlocked characteristics; we read back its
            # JSON for the diff. The local connection is closed first.
            with contextlib.suppress(Exception):
                await client.disconnect()
            # The before-pass churns bluetoothd (reading protected chars unpaired
            # triggers failed on-demand pairings). Make BlueZ forget the device so the
            # subprocess re-discovers it clean, then pairs.
            await _bluez_remove_device(args.mac, args.iface)
            smp = None
            pair_result = {}
            recs_a = None
            sub_cmd = [sys.executable, os.path.abspath(__file__),
                       "--iface", str(args.iface), "--backend", args.backend,
                       "audit", "gatt", args.mac, "--json", "--pair"]
            if args.values:
                sub_cmd.append("--values")

            async def _after_in_subprocess():
                proc = await asyncio.create_subprocess_exec(
                    *sub_cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
                stdout, _ = await proc.communicate()
                return stdout

            try:
                if getattr(args, "smp", False):
                    box = {}
                    async def _run_capture():
                        box["out"] = await _after_in_subprocess()
                    smp = await _capture_smp(args.iface, _run_capture())
                    raw = box.get("out", b"")
                else:
                    raw = await _after_in_subprocess()
                text = raw.decode("utf-8", "replace")
                start = text.find("{")  # skip the subprocess's leading [INFO]/banner lines
                if start >= 0:
                    # raw_decode parses just the JSON object and ignores the trailing
                    # '-- removing the temporary bond --' / unpair lines after it.
                    obj, _ = json.JSONDecoder().raw_decode(text[start:])
                    recs_a = obj.get("gatt")
            except Exception as e:  # noqa: BLE001
                print(f"[INFO] Re-audit after pairing (subprocess) failed: {e}",
                      file=sys.stderr if as_json else sys.stdout)
            if smp is not None and not as_json:
                print("\n── SMP (btmon) ──")
                for ln in _smp_summary(smp):
                    print(f"  {ln}")
            if recs_a is not None and not as_json:
                print("\n── after pairing (re-audited in a fresh session) ──")
                _print_pair_diff(recs_b, recs_a)
                if smp is None:
                    print(_SMP_NOTE)
            elif recs_a is None and not as_json:
                print("[INFO] Could not re-audit after pairing.")
            if as_json:
                if recs_a is not None:
                    opened = [r["handle"] for r in _pair_opened(recs_b, recs_a)]
                    pair_result = {"before": recs_b, "after": recs_a, "unblocked": opened}
                if smp is not None:
                    pair_result["smp"] = smp
                results["pairing"] = pair_result

    if "write" in levels:
        _audit_banner("write", as_json)
        scoped = bool(args.handles or args.uuid)
        if not scoped and not getattr(args, "write_all", False):
            print("[REFUSED] 'audit write' without a handle would write to ALL characteristics: "
                  "on an unknown target, a write can trigger an action, a reset or a "
                  "switch to DFU. Provide the handles (e.g. audit write <mac> 0x2b), "
                  "or --write-all to force it.", file=sys.stderr if as_json else sys.stdout)
        else:
            rows, records = await _audit_pass(client, chars, True, write_payload, args.values)
            if as_json:
                results["write"] = records
            else:
                _print_audit_table(rows, records, True)
            if getattr(args, "descriptors", False):
                drows, drecords = await _audit_descriptors(
                    client, chars, getattr(args, "hide_user_desc", False), probe_write=True)
                if as_json:
                    results["write_descriptors"] = drecords
                else:
                    print("\n── descriptors (write probe: e.g. CCCD subscribe) ──")
                    _print_descriptor_table(drows)

    if as_json:
        print(json.dumps(results, indent=2, ensure_ascii=False))


def _json_probe(res, show_values):
    if res is None:
        return None
    if res.get("skipped"):
        return {"tested": False, "reason": res["skipped"]}
    out = {"ok": res["ok"]}
    if res["ok"]:
        out["length"] = len(res.get("value", b""))
        if show_values and "value" in res:
            out["value_hex"] = res["value"].hex()
    else:
        out["att_code"] = res["code"]
        out["att_name"] = res["name"]
        out["category"] = res["category"]
    return out


@contextlib.asynccontextmanager
async def _bluez_pairing_agent(passkey=None):
    """On Linux/BlueZ, temporarily register a pairing agent and make it the
    default, so pairing uses our policy instead of the desktop agent.

    passkey=None  -> NoInputNoOutput capability: negotiates **Just Works** (the
                     default; avoids AuthenticationFailed on a Just Works peer).
    passkey=<int> -> KeyboardOnly capability: BlueZ asks us for the passkey on a
                     **Passkey Entry** pairing and we return this value (e.g. 0
                     for PIN "0000"). Lets 'read --pair --passkey 0' reach a
                     characteristic gated behind an authenticated bond.
    Best-effort: if D-Bus/BlueZ is unavailable or refuses, pairing proceeds with
    the system default agent."""
    if not IS_LINUX:
        yield None
        return
    capability = "NoInputNoOutput" if passkey is None else "KeyboardOnly"
    pin_str = "0000" if passkey is None else str(int(passkey)).zfill(6)
    pass_val = 0 if passkey is None else int(passkey)
    try:
        from dbus_fast.aio import MessageBus
        from dbus_fast.service import ServiceInterface, method
        from dbus_fast import BusType
    except Exception:
        yield None
        return

    class _Agent(ServiceInterface):
        def __init__(self):
            super().__init__("org.bluez.Agent1")
        @method()
        def Release(self):  # noqa: N802 (BlueZ method names)
            pass
        @method()
        def RequestPinCode(self, device: 'o') -> 's':  # noqa: N802
            return pin_str
        @method()
        def DisplayPinCode(self, device: 'o', pincode: 's'):  # noqa: N802
            pass
        @method()
        def RequestPasskey(self, device: 'o') -> 'u':  # noqa: N802
            return pass_val
        @method()
        def DisplayPasskey(self, device: 'o', passkey: 'u', entered: 'q'):  # noqa: N802
            pass
        @method()
        def RequestConfirmation(self, device: 'o', passkey: 'u'):  # noqa: N802
            return  # returning (no exception) accepts -> Just Works
        @method()
        def RequestAuthorization(self, device: 'o'):  # noqa: N802
            return
        @method()
        def AuthorizeService(self, device: 'o', uuid: 's'):  # noqa: N802
            return
        @method()
        def Cancel(self):  # noqa: N802
            pass

    bus = None
    mgr = None
    path = "/org/espilon_ble/agent"
    registered = False
    try:
        bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
        bus.export(path, _Agent())
        intro = await bus.introspect("org.bluez", "/org/bluez")
        mgr = bus.get_proxy_object("org.bluez", "/org/bluez", intro).get_interface("org.bluez.AgentManager1")
        await mgr.call_register_agent(path, capability)
        with contextlib.suppress(Exception):
            await mgr.call_request_default_agent(path)
        registered = True
        if passkey is None:
            print("[INFO] Just Works pairing agent active (NoInputNoOutput).")
        else:
            print(f"[INFO] Passkey pairing agent active (KeyboardOnly, passkey={pass_val:06d}).")
    except Exception as e:  # noqa: BLE001
        print(f"[INFO] Could not register a NoInputNoOutput agent ({e}); "
              "using the system default agent (Just Works pairing may fail on desktops).")
        with contextlib.suppress(Exception):
            if bus is not None:
                bus.disconnect()
        yield None
        return
    try:
        yield bus
    finally:
        with contextlib.suppress(Exception):
            if registered and mgr is not None:
                await mgr.call_unregister_agent(path)
        with contextlib.suppress(Exception):
            bus.disconnect()


async def _bluez_is_bonded(address, iface="0"):
    """Return True if BlueZ currently stores a bond/pairing for the device. Linux only."""
    if not IS_LINUX:
        return False
    try:
        from dbus_fast.aio import MessageBus
        from dbus_fast import BusType
    except Exception:
        return False
    adapter = re.sub(r"\D", "", str(iface)) or "0"
    prefix = f"/org/bluez/hci{adapter}/"
    target = address.upper()
    bus = None
    try:
        bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
        intro = await bus.introspect("org.bluez", "/")
        om = bus.get_proxy_object("org.bluez", "/", intro).get_interface(
            "org.freedesktop.DBus.ObjectManager")
        objects = await om.call_get_managed_objects()
        for path, ifaces in objects.items():
            dev = ifaces.get("org.bluez.Device1")
            if not path.startswith(prefix) or not dev:
                continue
            props = {k: v.value for k, v in dev.items()}
            if str(props.get("Address", "")).upper() == target:
                return bool(props.get("Bonded") or props.get("Paired"))
        return False
    except Exception:  # noqa: BLE001
        return False
    finally:
        with contextlib.suppress(Exception):
            if bus is not None:
                bus.disconnect()


def _maybe_stale_bond_hint(args, exc):
    """On a connect/discovery drop where BlueZ still holds a bond, tell the user it
    is likely a STALE bond (peripheral reset -> cleared its keys, so the two sides no
    longer match) and that 'unpair' clears it. Turns a cryptic 'device disconnected'
    into an actionable message."""
    if not IS_LINUX or getattr(args, "backend", "bleak") == "bluepy":
        return
    mac = getattr(args, "mac", None)
    if not mac:
        return
    msg = str(exc).lower()
    if "disconnect" not in msg and "discover" not in msg:
        return
    try:
        bonded = asyncio.run(_bluez_is_bonded(mac, getattr(args, "iface", "0")))
    except Exception:  # noqa: BLE001
        bonded = False
    if bonded:
        print(f"[HINT] The link dropped during connection, and BlueZ still has a bond for "
              f"{mac}. This is usually a STALE bond: the peripheral was reset and cleared "
              f"its keys, so the two sides no longer match. Clear it and retry:\n"
              f"         python3 espilon_ble.py unpair {mac}")


async def _bluez_remove_device(address, iface="0"):
    """Adapter1.RemoveDevice: make BlueZ fully forget the device (clears the bond and
    cached GATT/security state), so the next connection re-discovers it clean. Used to
    reset a bluetoothd state churned by reading protected characteristics unpaired
    (which triggers failed on-demand pairings). Linux only, best effort."""
    if not IS_LINUX:
        return
    try:
        from dbus_fast.aio import MessageBus
        from dbus_fast import BusType
    except Exception:
        return
    adapter = re.sub(r"\D", "", str(iface)) or "0"
    apath = f"/org/bluez/hci{adapter}"
    dpath = f"{apath}/dev_" + address.upper().replace(":", "_")
    bus = None
    try:
        bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
        intro = await bus.introspect("org.bluez", apath)
        ad = bus.get_proxy_object("org.bluez", apath, intro).get_interface("org.bluez.Adapter1")
        with contextlib.suppress(Exception):
            await ad.call_remove_device(dpath)
    except Exception:  # noqa: BLE001
        pass
    finally:
        with contextlib.suppress(Exception):
            if bus is not None:
                bus.disconnect()


async def _bluez_free_held_device(address, iface="0"):
    """Best-effort: if BlueZ holds the device connected (e.g. after bonding), it no
    longer advertises and a scan-based connect fails with 'not found'. Disconnect it
    at the BlueZ level so it re-advertises and the normal connect finds it — the
    equivalent of a manual 'bluetoothctl disconnect', done by the tool. No-op if the
    device is unknown or not connected. Linux/bleak only."""
    if not IS_LINUX:
        return
    try:
        from dbus_fast.aio import MessageBus
        from dbus_fast import BusType
    except Exception:
        return
    adapter = re.sub(r"\D", "", str(iface)) or "0"
    prefix = f"/org/bluez/hci{adapter}/"
    target = address.upper()
    bus = None
    try:
        bus = await MessageBus(bus_type=BusType.SYSTEM).connect()
        intro = await bus.introspect("org.bluez", "/")
        om = bus.get_proxy_object("org.bluez", "/", intro).get_interface(
            "org.freedesktop.DBus.ObjectManager")
        objects = await om.call_get_managed_objects()
        for path, ifaces in objects.items():
            dev = ifaces.get("org.bluez.Device1")
            if not path.startswith(prefix) or not dev:
                continue
            props = {k: v.value for k, v in dev.items()}
            if str(props.get("Address", "")).upper() != target:
                continue
            if not props.get("Connected"):
                return  # known but not held: nothing to free
            dintro = await bus.introspect("org.bluez", path)
            d1 = bus.get_proxy_object("org.bluez", path, dintro).get_interface("org.bluez.Device1")
            with contextlib.suppress(Exception):
                await d1.call_disconnect()
            return
    except Exception:  # noqa: BLE001 — best effort
        return
    finally:
        with contextlib.suppress(Exception):
            if bus is not None:
                bus.disconnect()


async def pair(client, backend="bleak", suggest_reaudit=True, passkey=None):
    """Starts SMP pairing. The negotiation (Just Works / Passkey / LE Secure
    Connections) is handled by the device and the system; we report the result.
    Once paired, the link is encrypted: re-running 'audit' shows what becomes
    accessible. suggest_reaudit=False when the caller already re-audits (audit pairing).
    On Linux we register a NoInputNoOutput agent for the duration (see
    _bluez_pairing_agent) so Just Works pairing is not rejected by the desktop agent."""
    if backend == "bluepy":
        print("[INFO] Pairing is not handled by the bluepy backend. Use the "
              "bleak backend (default), or 'bluetoothctl pair <mac>' on Linux.")
        return None
    try:
        async with _bluez_pairing_agent(passkey=passkey):
            ok = await client.pair()
    except NotImplementedError:
        print("[INFO] This platform does not handle pairing via bleak "
              "(try 'bluetoothctl' on Linux).")
        return None
    except Exception as e:  # pairing errors vary widely across OS/device
        print(f"[FAILED] Pairing refused or impossible: {e}")
        print("        Likely causes: the device requires no security "
              "(nothing to pair — cf. '0 protected' in the audit); it is already "
              "paired (run 'unpair' first); or it is waiting for an entry "
              "(Passkey) to confirm in the system window.")
        return False
    if ok:
        print("[OK] Paired — the link is now encrypted." + (
              " Re-run 'audit <mac>' to compare what becomes accessible."
              if suggest_reaudit else ""))
    else:
        print("[INFO] bleak did not report a fresh confirmation — on BlueZ the bond "
              "is often still created. Verify with 'info <mac>' / 'read': a protected "
              "characteristic becomes readable once bonded (disconnect first so the "
              "device re-advertises).")
    return bool(ok)


def _fmt_duration(seconds):
    """Human duration: 45s / 12m 30s / 3h 20m."""
    seconds = int(max(0, seconds))
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m {seconds % 60:02d}s"
    return f"{seconds // 3600}h {(seconds % 3600) // 60:02d}m"


async def passkey_bruteforce(args, handle, uuid, digits, adapter_kw):
    """ONLINE brute-force of a Passkey-Entry pairing PIN (LE Legacy). For each
    candidate PIN it does a full connect → pair (KeyboardOnly agent) → test →
    RemoveDevice, stopping when the target handle becomes readable (read) or the
    bond is created (pair). Slow by nature (one SMP handshake per PIN) and prints
    a live ETA derived from the measured per-attempt cost. Linux/BlueZ only."""
    if not IS_LINUX or args.backend == "bluepy":
        print("[ERROR] --passkey-brute needs Linux with the bleak backend (BlueZ SMP).")
        return
    space = 10 ** digits
    want_read = handle is not None or uuid is not None
    print(f"[WARNING] ONLINE passkey brute-force over {space} PIN(s) ({digits} digits).")
    print(f"          Each attempt is a full connect + SMP pair + RemoveDevice "
          f"(~seconds). The whole space can take HOURS, and many devices lock out "
          f"after repeated failures. Ctrl+C to stop. Offline sniff+crackle (LE Legacy) "
          f"is the fast alternative when you have a BLE sniffer.")
    t0 = time.monotonic()
    found = None
    for pk in range(space):
        attempt = pk + 1
        await _bluez_remove_device(args.mac, args.iface)   # fresh state each try
        client = BleakClient(args.mac, timeout=args.connect_timeout, **adapter_kw)
        value = None
        try:
            await asyncio.wait_for(client.connect(), timeout=max(8, args.connect_timeout))
            async with _bluez_pairing_agent(passkey=pk):
                with contextlib.suppress(Exception):
                    await client.pair()
            if want_read:
                with contextlib.suppress(Exception):
                    kind, obj = resolve(client, handle, uuid)
                    data = (bytes(await client.read_gatt_descriptor(obj.handle))
                            if kind == "desc" else bytes(await client.read_gatt_char(obj)))
                    value = data
            else:
                if await _bluez_is_bonded(args.mac, args.iface):
                    value = b""
        except Exception:  # noqa: BLE001 — a failed PIN just moves to the next
            pass
        finally:
            with contextlib.suppress(Exception):
                await client.disconnect()
        if value is not None:
            found = pk
            print(f"\n[FOUND] passkey = {pk:0{digits}d}  (after {attempt} attempt(s), "
                  f"{_fmt_duration(time.monotonic() - t0)}).")
            if want_read and value:
                print(f"0x{(handle if handle is not None else obj.handle):04x} : {read_display(value)}")
            break
        elapsed = time.monotonic() - t0
        per = elapsed / attempt
        if attempt <= 3 or attempt % 5 == 0:
            eta = (space - attempt) * per
            print(f"[{attempt}/{space}] ~{per:.1f}s/try · elapsed {_fmt_duration(elapsed)} · "
                  f"ETA for the rest ~{_fmt_duration(eta)}", flush=True)
    if found is None:
        print(f"[NOT FOUND] exhausted {space} PIN(s) in {_fmt_duration(time.monotonic() - t0)}.")
    with contextlib.suppress(Exception):
        await _bluez_remove_device(args.mac, args.iface)   # clean up the bond we created


async def unpair(client, backend="bleak", iface="0"):
    """Removes the pairing/bonding with the device. On Linux bleak's unpair() return
    value is unreliable (it often reports failure even when the bond was removed), so
    we report based on the ACTUAL BlueZ bond state before/after instead."""
    if backend == "bluepy":
        print("[INFO] Unpairing is not handled by the bluepy backend. Use "
              "'bluetoothctl remove <mac>' on Linux.")
        return
    was_bonded = await _bluez_is_bonded(client.address, iface) if IS_LINUX else None
    try:
        ok = await client.unpair()
    except NotImplementedError:
        print("[INFO] This platform does not handle unpairing via bleak "
              "(try 'bluetoothctl' on Linux).")
        return
    except Exception as e:
        msg = str(e).lower()
        if "not found" in msg or "does not exist" in msg or "no such" in msg:
            # Device absent from the adapter registry = no bond to remove.
            print("[INFO] Nothing to unpair (device unknown to the adapter: "
                  "no existing pairing).")
            return
        print(f"[FAILED] Unpairing impossible: {e}")
        return
    if IS_LINUX:
        # bleak's return is unreliable: trust the real bond state.
        if await _bluez_is_bonded(client.address, iface):
            print("[FAILED] The bond is still present after unpairing.")
        elif was_bonded:
            print("[OK] Unpaired (bond removed).")
        else:
            print("[INFO] Nothing to unpair (no existing pairing).")
    else:
        print("[OK] Unpaired." if ok else
              "[INFO] Nothing to unpair (no existing pairing).")


# ------------------------------------------------------- consolidated report

def _gatt_structure(client):
    """GATT structure (services / characteristics / descriptors) WITHOUT reading
    any value: only handles, UUIDs and announced properties."""
    services = []
    for svc in client.services:
        chars = []
        for ch in svc.characteristics:
            chars.append({
                "handle": ch.handle, "value_handle": ch.handle + 1,
                "value_handle_assumed": True,
                "uuid": str(ch.uuid), "name": uuid_label(ch.uuid),
                "properties": sorted(set(ch.properties)),
                "descriptors": [{"handle": d.handle, "uuid": str(d.uuid),
                                 "name": uuid_label(d.uuid)} for d in ch.descriptors],
            })
        services.append({"uuid": str(svc.uuid), "name": uuid_label(svc.uuid),
                         "handle": getattr(svc, "handle", None), "characteristics": chars})
    return services


def _report_build(mac, adv, services_data, audit_records, mtu):
    """Assembles the report dict (advertising + structure + access)."""
    target = {"mac": mac.upper(), "name": None, "addr_type": None, "connectable": None,
              "rssi": None, "tx_power": None, "flags": None,
              "service_uuids": [], "manufacturer_data": {}, "service_data": {}}
    if adv is not None:
        target.update({
            "name": adv["name"], "addr_type": adv["addr_type"],
            "connectable": adv["connectable"], "rssi": adv["rssi"],
            "tx_power": adv["tx_power"],
            "flags": decode_ble_flags(adv["flags"]) if adv["flags"] is not None else None,
            "service_uuids": [str(u) for u in dict.fromkeys(adv["service_uuids"])],
            "manufacturer_data": {f"0x{cid:04x}": bytes(d).hex()
                                  for cid, d in adv["manufacturer_data"].items()},
            "service_data": {str(u): bytes(d).hex() for u, d in adv["service_data"].items()},
        })
    opens = sum(1 for r in audit_records if r["severity"] == "open")
    secs = sum(1 for r in audit_records if r["severity"] == "secure")
    nchar = sum(len(s["characteristics"]) for s in services_data)
    return {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "tool": "espilon_ble report",
        "target": target,
        "gatt": {"services": services_data},
        "audit": audit_records,
        "summary": {"services": len(services_data), "characteristics": nchar,
                    "open": opens, "secure": secs, "mtu": mtu},
    }


def _props_letters(props):
    return " ".join(PROP_ABBR[p] for p in PROP_ABBR if p in props) or "-"


def _report_markdown(rep):
    t, s = rep["target"], rep["summary"]
    out = [f"# BLE Report — {t['name'] or '<unknown>'} ({t['mac']})",
           f"_Generated on {rep['generated_at']} by {rep['tool']}_", "",
           "## Device (advertising)", ""]
    adv_rows = [
        ["Name", t["name"] or "—"],
        ["Address type", t["addr_type"] or "—"],
        ["Connectable", "—" if t["connectable"] is None else t["connectable"]],
        ["RSSI", "—" if t["rssi"] is None else f"{t['rssi']} dBm"],
        ["TX power", "—" if t["tx_power"] is None else t["tx_power"]],
        ["Flags", ", ".join(t["flags"]) if t["flags"] else "—"],
        ["Services (adv)", ", ".join(t["service_uuids"]) or "—"],
        ["Negotiated MTU", s["mtu"] if s["mtu"] is not None else "—"],
    ]
    for cid, hexd in t["manufacturer_data"].items():
        adv_rows.append([f"Manufacturer {cid} ({company_name(cid)})", hexd])
    out += [tabulate(adv_rows, headers=["Field", "Value"], tablefmt="github"), ""]

    out += ["## GATT (structure)", ""]
    for svc in rep["gatt"]["services"]:
        out += [f"### {svc['name']}", f"`{svc['uuid']}`", ""]
        rows = [[f"0x{ch['handle']:04x}", ch["name"], _props_letters(ch["properties"]),
                 ", ".join(d["name"] for d in ch["descriptors"]) or "—"]
                for ch in svc["characteristics"]]
        out += [tabulate(rows, headers=["Handle", "Characteristic", "Props", "Descriptors"],
                         tablefmt="github"), ""]

    out += ["## Access audit (read only)", ""]
    arows = []
    for r in rep["audit"]:
        rd = r["read"]
        if rd is None:
            acc = "—"
        elif rd["ok"]:
            acc = f"✓ in the clear ({rd['length']} b)"
        elif rd.get("att_code") is not None:
            acc = f"0x{rd['att_code']:02x} {rd['att_name']}"
        else:
            acc = "error"
        arows.append([f"0x{r['handle']:04x}", uuid_label(r["uuid"]),
                      _props_letters(r["properties"]), acc, r["verdict"]])
    out += [tabulate(arows, headers=["Handle", "Characteristic", "Announced", "Read", "Verdict"],
                     tablefmt="github"), ""]

    pr = rep.get("pairing")
    if pr:
        out += ["## Pairing (SMP)", ""]
        if pr["paired"]:
            out.append("- ✅ Pairing succeeded — encrypted link established.")
        elif pr["paired"] is False:
            out.append("- ❌ Pairing refused or failed.")
        else:
            out.append("- ⚠️ Pairing not confirmed by the system.")
        if not pr["connected_after"]:
            out.append("- Connection lost during pairing (re-audit impossible).")
        if pr["unlocked"]:
            out.append(f"- ➡️ **{len(pr['unlocked'])}** characteristic(s) unlocked "
                       "by the encrypted link:")
            out += [f"  - `0x{u['handle']:04x}` ({u['uuid']}) → {u['verdict']}"
                    for u in pr["unlocked"]]
        elif pr["connected_after"]:
            out.append("- Nothing more after pairing (no characteristic unlocked).")
        if pr.get("smp"):
            out += ["", "**SMP (btmon):**"] + [f"- {ln}" for ln in _smp_summary(pr["smp"])]
        if pr["paired"]:
            out.append("\n> ⚠️ `--pair` paired the device (bonding). `unpair` to restore.")
        out.append("")

    out += ["## Summary", "",
            f"- **{s['services']}** services, **{s['characteristics']}** characteristics",
            f"- ⚠️ **{s['open']}** accessible in the clear, 🔒 **{s['secure']}** "
            "protected by link security",
            f"- Negotiated MTU: **{s['mtu'] if s['mtu'] is not None else '?'}**",
            "", f"> {_SMP_NOTE}"]
    return "\n".join(out)


_REPORT_CSS = """
:root{--bg:#fff;--fg:#1a1a1a;--muted:#666;--border:#e4e4e7;--card:#f7f7f8;
--head:#f0f0f2;--open:#b45309;--open-bg:#fef3c7;--secure:#15803d;--secure-bg:#dcfce7;
--accent:#2563eb}
@media(prefers-color-scheme:dark){:root{--bg:#0f1115;--fg:#e8e8ea;--muted:#9aa0a6;
--border:#2a2d33;--card:#171a1f;--head:#1d2026;--open:#fbbf24;--open-bg:#3a2e0a;
--secure:#4ade80;--secure-bg:#0f2a16;--accent:#60a5fa}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;padding:24px 16px}
main{max-width:1000px;margin:0 auto}h1{font-size:1.6rem;margin:0 0 .2rem}
h2{font-size:1.2rem;margin:2rem 0 .6rem;padding-bottom:.3rem;border-bottom:1px solid var(--border)}
h3{font-size:1rem;margin:1.2rem 0 .3rem}.sub{color:var(--muted);font-size:.85rem;margin:0 0 1rem}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.85em;
background:var(--card);padding:.1em .35em;border-radius:4px}
.badges{display:flex;flex-wrap:wrap;gap:8px;margin:1rem 0}
.badge{background:var(--card);border:1px solid var(--border);border-radius:8px;
padding:.4rem .7rem;font-size:.85rem}.badge b{font-size:1.1rem;display:block}
table{border-collapse:collapse;width:100%;margin:.4rem 0 1rem;font-size:.88rem}
th,td{text-align:left;padding:.45rem .6rem;border-bottom:1px solid var(--border);
vertical-align:top}th{background:var(--head);font-weight:600;white-space:nowrap}
td code{white-space:nowrap}tr:last-child td{border-bottom:none}
.dl{display:grid;grid-template-columns:max-content 1fr;gap:.35rem 1.2rem;margin:.4rem 0 1rem}
.dl dt{color:var(--muted)}.dl dd{margin:0}
.sev-open{color:var(--open);font-weight:600}.sev-secure{color:var(--secure);font-weight:600}
.sev-none{color:var(--muted)}.pill{display:inline-block;border-radius:6px;padding:.05em .4em;
font-size:.8rem}.pill-open{background:var(--open-bg);color:var(--open)}
.pill-secure{background:var(--secure-bg);color:var(--secure)}
footer{margin-top:2rem;color:var(--muted);font-size:.8rem;border-top:1px solid var(--border);padding-top:.8rem}
"""


def _report_html(rep):
    """Standalone HTML report (inline CSS, light/dark theme). Reuses the
    same sections as the Markdown, enriched (classified address type, UUIDs by
    width) and with a color code on the access verdicts."""
    esc = html.escape
    t, s = rep["target"], rep["summary"]
    title = f"{t['name'] or '<unknown>'} ({t['mac']})"
    p = [f"<!doctype html><html lang=en><head><meta charset=utf-8>",
         "<meta name=viewport content='width=device-width,initial-scale=1'>",
         f"<title>BLE Report — {esc(title)}</title><style>{_REPORT_CSS}</style></head><body><main>",
         f"<h1>BLE Report — {esc(t['name'] or '<unknown>')}</h1>",
         f"<p class=sub><code>{esc(t['mac'])}</code> · generated on {esc(rep['generated_at'])} "
         f"by {esc(rep['tool'])}</p>"]

    # Summary badges
    p.append("<div class=badges>")
    p.append(f"<div class=badge><b>{s['services']}</b>services</div>")
    p.append(f"<div class=badge><b>{s['characteristics']}</b>characteristics</div>")
    p.append(f"<div class=badge><b class=sev-open>{s['open']}</b>in the clear ⚠️</div>")
    p.append(f"<div class=badge><b class=sev-secure>{s['secure']}</b>protected 🔒</div>")
    p.append(f"<div class=badge><b>{s['mtu'] if s['mtu'] is not None else '?'}</b>MTU</div>")
    p.append("</div>")

    # Device (advertising)
    p.append("<h2>Device (advertising)</h2><div class=dl>")

    def dl(k, v):
        p.append(f"<dt>{esc(k)}</dt><dd>{v}</dd>")

    dl("Name", esc(t["name"] or "—"))
    dl("Address type", esc(classify_address(t["mac"], t["addr_type"])))
    dl("Connectable", "—" if t["connectable"] is None else esc(str(t["connectable"])))
    dl("RSSI", "—" if t["rssi"] is None else f"{t['rssi']} dBm")
    dl("TX power", "—" if t["tx_power"] is None else f"{esc(str(t['tx_power']))} dBm")
    dl("Flags", esc(", ".join(t["flags"])) if t["flags"] else "—")
    uuid_groups = []
    by_w = {16: [], 32: [], 128: []}
    for w, lab in categorize_uuids(t["service_uuids"]):
        by_w[w].append(lab)
    for w in (16, 32, 128):
        if by_w[w]:
            uuid_groups.append(f"{w} bits: " + ", ".join(esc(x) for x in by_w[w]))
    dl("Services (adv)", "<br>".join(uuid_groups) or "—")
    for cid, hexd in t["manufacturer_data"].items():
        dl(f"Manufacturer {esc(cid)} ({esc(company_name(int(cid, 16)))})", f"<code>{esc(hexd)}</code>")
    for u, hexd in t["service_data"].items():
        dl(f"Service data {esc(u)}", f"<code>{esc(hexd)}</code>")
    p.append("</div>")

    # GATT structure
    p.append("<h2>GATT (structure)</h2>")
    for svc in rep["gatt"]["services"]:
        p.append(f"<h3>{esc(svc['name'])} <code>{esc(svc['uuid'])}</code></h3>")
        p.append("<table><thead><tr><th>Handle</th><th>Characteristic</th>"
                 "<th>Props</th><th>Descriptors</th></tr></thead><tbody>")
        for ch in svc["characteristics"]:
            desc = ", ".join(d["name"] for d in ch["descriptors"]) or "—"
            p.append(f"<tr><td><code>0x{ch['handle']:04x}</code></td><td>{esc(ch['name'])}</td>"
                     f"<td><code>{esc(_props_letters(ch['properties']))}</code></td>"
                     f"<td>{esc(desc)}</td></tr>")
        p.append("</tbody></table>")

    # Access audit
    p.append("<h2>Access audit (read only)</h2>")
    p.append("<table><thead><tr><th>Handle</th><th>Characteristic</th><th>Announced</th>"
             "<th>Read</th><th>Verdict</th></tr></thead><tbody>")
    for r in rep["audit"]:
        rd = r["read"]
        if rd is None:
            acc = "—"
        elif rd["ok"]:
            acc = f"✓ in the clear ({rd['length']} b)"
        elif rd.get("att_code") is not None:
            acc = f"0x{rd['att_code']:02x} {rd['att_name']}"
        else:
            acc = "error"
        sev = {"open": "sev-open", "secure": "sev-secure"}.get(r["severity"], "sev-none")
        p.append(f"<tr><td><code>0x{r['handle']:04x}</code></td><td>{esc(uuid_label(r['uuid']))}</td>"
                 f"<td><code>{esc(_props_letters(r['properties']))}</code></td><td>{esc(acc)}</td>"
                 f"<td class={sev}>{esc(r['verdict'])}</td></tr>")
    p.append("</tbody></table>")

    # Pairing (if --pair)
    pr = rep.get("pairing")
    if pr:
        p.append("<h2>Pairing (SMP)</h2>")
        if pr["paired"]:
            p.append("<p class=sev-secure>✅ Pairing succeeded — encrypted link established.</p>")
        elif pr["paired"] is False:
            p.append("<p class=sev-open>❌ Pairing refused or failed.</p>")
        else:
            p.append("<p class=sev-none>⚠️ Pairing not confirmed by the system.</p>")
        if not pr["connected_after"]:
            p.append("<p class=sev-none>Connection lost during pairing "
                     "(re-audit impossible).</p>")
        if pr["unlocked"]:
            p.append(f"<p>➡️ <b>{len(pr['unlocked'])}</b> characteristic(s) unlocked "
                     "by the encrypted link:</p><ul>")
            for u in pr["unlocked"]:
                p.append(f"<li><code>0x{u['handle']:04x}</code> ({esc(u['uuid'])}) → "
                         f"{esc(u['verdict'])}</li>")
            p.append("</ul>")
        elif pr["connected_after"]:
            p.append("<p class=sev-none>Nothing more after pairing (no "
                     "characteristic unlocked).</p>")
        if pr.get("smp"):
            p.append("<div class=dl>")
            for ln in _smp_summary(pr["smp"]):
                k, _, v = ln.partition(":")
                if v:
                    p.append(f"<dt>{esc(k.strip())}</dt><dd>{esc(v.strip())}</dd>")
                else:
                    p.append(f"<dt></dt><dd>{esc(k.strip())}</dd>")
            p.append("</div>")
        if pr["paired"]:
            p.append("<p class=sub>⚠️ <code>--pair</code> paired the device (bonding); "
                     "<code>unpair</code> to restore.</p>")

    p.append(f"<footer>{esc(_SMP_NOTE)}</footer></main></body></html>")
    return "".join(p)


# ----- diff entre deux rapports (baseline JSON vs rapport courant) -----

def _char_index(rep):
    return {c["handle"]: c for s in rep["gatt"]["services"] for c in s["characteristics"]}


def _read_sig(r):
    """Comparable signature of the read access (ignores volatile fields)."""
    if r is None:
        return None
    return ("ok", r.get("length")) if r.get("ok") else ("err", r.get("att_code"))


def _read_label(r):
    if r is None:
        return "—"
    if r.get("ok"):
        return f"clear ({r.get('length')} b)"
    return f"0x{r.get('att_code'):02x} {r.get('att_name')}"


def _chg(a, b):
    return {"from": a, "to": b} if a != b else None


def _report_diff(base, cur):
    """Compares two reports: stable advertising, GATT structure, access.
    Volatile fields (RSSI, tx_power, timestamp, values) are ignored."""
    diff = {"baseline_generated_at": base.get("generated_at"),
            "current_generated_at": cur.get("generated_at"),
            "target": {}, "gatt": {"added": [], "removed": [], "changed": []},
            "audit": {"changed": []}}
    tb, tc = base.get("target", {}), cur.get("target", {})
    for f in ("name", "addr_type", "connectable"):
        c = _chg(tb.get(f), tc.get(f))
        if c:
            diff["target"][f] = c
    for f in ("flags", "service_uuids"):
        a, b = sorted(tb.get(f) or []), sorted(tc.get(f) or [])
        if a != b:
            diff["target"][f] = {"from": a, "to": b}
    if (tb.get("manufacturer_data") or {}) != (tc.get("manufacturer_data") or {}):
        diff["target"]["manufacturer_data"] = {"from": tb.get("manufacturer_data"),
                                                "to": tc.get("manufacturer_data")}
    cm = _chg(base.get("summary", {}).get("mtu"), cur.get("summary", {}).get("mtu"))
    if cm:
        diff["target"]["mtu"] = cm

    cb, cc = _char_index(base), _char_index(cur)
    for h in sorted(cc.keys() - cb.keys()):
        diff["gatt"]["added"].append({"handle": h, "uuid": cc[h]["uuid"], "name": cc[h]["name"]})
    for h in sorted(cb.keys() - cc.keys()):
        diff["gatt"]["removed"].append({"handle": h, "uuid": cb[h]["uuid"], "name": cb[h]["name"]})
    for h in sorted(cb.keys() & cc.keys()):
        a, b = cb[h], cc[h]
        entry = {"handle": h, "uuid": b["uuid"], "name": b["name"]}
        if sorted(a["properties"]) != sorted(b["properties"]):
            entry["properties"] = {"from": sorted(a["properties"]), "to": sorted(b["properties"])}
        da = sorted((d["handle"], d["uuid"]) for d in a.get("descriptors", []))
        db = sorted((d["handle"], d["uuid"]) for d in b.get("descriptors", []))
        if da != db:
            entry["descriptors"] = {"from": [d["name"] for d in a.get("descriptors", [])],
                                    "to": [d["name"] for d in b.get("descriptors", [])]}
        if len(entry) > 3:
            diff["gatt"]["changed"].append(entry)

    ab = {r["handle"]: r for r in base.get("audit", [])}
    ac = {r["handle"]: r for r in cur.get("audit", [])}
    for h in sorted(ab.keys() & ac.keys()):
        a, b = ab[h], ac[h]
        entry = {"handle": h, "uuid": b["uuid"]}
        cs = _chg(a.get("severity"), b.get("severity"))
        if cs:
            entry["severity"] = cs
        cv = _chg(a.get("verdict"), b.get("verdict"))
        if cv:
            entry["verdict"] = cv
        if _read_sig(a.get("read")) != _read_sig(b.get("read")):
            entry["read"] = {"from": _read_label(a.get("read")), "to": _read_label(b.get("read"))}
        if len(entry) > 2:
            diff["audit"]["changed"].append(entry)
    return diff


def _diff_has_changes(diff):
    g, a = diff["gatt"], diff["audit"]
    return bool(diff["target"] or g["added"] or g["removed"] or g["changed"] or a["changed"])


def _fmt(v):
    if v is None:
        return "∅"
    if isinstance(v, list):
        return ", ".join(map(str, v)) or "∅"
    return str(v)


def _diff_markdown(diff):
    out = ["# BLE report diff",
           f"_baseline: {diff['baseline_generated_at']} → current: {diff['current_generated_at']}_", ""]
    if diff["target"]:
        rows = [[f, _fmt(c["from"]), _fmt(c["to"])] for f, c in diff["target"].items()]
        out += ["## Device", "",
                tabulate(rows, headers=["Field", "Before", "After"], tablefmt="github"), ""]
    g = diff["gatt"]
    if g["added"] or g["removed"] or g["changed"]:
        out += ["## GATT", ""]
        for ch in g["added"]:
            out.append(f"- ➕ **added** 0x{ch['handle']:04x} {ch['name']}")
        for ch in g["removed"]:
            out.append(f"- ➖ **removed** 0x{ch['handle']:04x} {ch['name']}")
        for ch in g["changed"]:
            parts = []
            if "properties" in ch:
                parts.append(f"props {_fmt(ch['properties']['from'])} → {_fmt(ch['properties']['to'])}")
            if "descriptors" in ch:
                parts.append(f"descriptors {_fmt(ch['descriptors']['from'])} → {_fmt(ch['descriptors']['to'])}")
            out.append(f"- ✏️ 0x{ch['handle']:04x} {ch['name']}: " + " ; ".join(parts))
        out.append("")
    if diff["audit"]["changed"]:
        rows = []
        for r in diff["audit"]["changed"]:
            desc = []
            if "severity" in r:
                desc.append(f"severity {r['severity']['from']}→{r['severity']['to']}")
            if "read" in r:
                desc.append(f"read {r['read']['from']}→{r['read']['to']}")
            if "verdict" in r and "severity" not in r:
                desc.append("verdict changed")
            rows.append([f"0x{r['handle']:04x}", uuid_label(r["uuid"]), " ; ".join(desc)])
        out += ["## Access audit", "",
                tabulate(rows, headers=["Handle", "Characteristic", "Change"], tablefmt="github"), ""]
    if not _diff_has_changes(diff):
        out.append("✅ **No change** compared to the baseline.")
    return "\n".join(out)


def _emit_report(text, output, kind, extra=""):
    if output:
        with open(output, "w", encoding="utf-8") as f:
            f.write(text + "\n")
        print(f"[OK] {kind} written to {output}{extra}.")
    else:
        print(text)


async def _report_pairing(client, args, chars, records_before, show_values):
    """Pairs the device then re-audits: returns the 'pairing' block of the report
    (success, characteristics unlocked by the encrypted link, SMP if --smp).
    ⚠️ modifies the device (bonding) — use 'unpair' to restore."""
    smp = None
    pair_box = {}

    async def _do_pair():
        pair_box["ok"] = await pair(client, backend=args.backend, suggest_reaudit=False)

    if getattr(args, "smp", False):
        smp = await _capture_smp(args.iface, _do_pair())
    else:
        await _do_pair()
    block = {"attempted": True, "paired": pair_box.get("ok"),
             "connected_after": client.is_connected, "unlocked": [], "smp": smp}
    if client.is_connected:
        _, after = await _audit_pass(client, chars, False, None, show_values)
        block["unlocked"] = [{"handle": r["handle"], "uuid": r["uuid"], "verdict": r["verdict"]}
                             for r in _pair_opened(records_before, after)]
    return block


# ----- enumeration by handle sweeping (raw ATT read, bluepy) -----

def _known_handles(client):
    """handle -> label, for everything GATT discovery revealed.

    Since the handle exposed by bleak is not guaranteed to be a "declaration" (cf.
    the module docstring), we only label as certain what discovery actually
    returned; the +1 is added only as a guess, and never on top of an exact
    handle."""
    known, guesses = {}, {}
    for svc in client.services:
        shandle = getattr(svc, "handle", None)
        if shandle is not None:  # service declaration (type 0x2800): properly discovered
            known[shandle] = f"service {uuid_label(svc.uuid)}"
        for ch in svc.characteristics:
            known[ch.handle] = f"char. {uuid_label(ch.uuid)}"
            vh = getattr(ch, "value_handle", None)  # bluepy provides the real value handle
            if vh is not None:
                known[vh] = f"value {uuid_label(ch.uuid)}"
            else:  # bleak only exposes the declaration: we assume decl+1 (GATT rule)
                guesses.setdefault(ch.handle + 1, f"assumed value {uuid_label(ch.uuid)}")
            for d in ch.descriptors:
                known[d.handle] = uuid_label(d.uuid)
    for h, label in guesses.items():
        known.setdefault(h, label)
    return known


def _sweep_classify(exc):
    """Read error of a handle -> (state, detail). 'empty' = no attribute."""
    return _sweep_state_from_err(classify_att(exc, "read"))


def _sweep_state_from_err(info):
    """classify_att(...) dict -> (state, detail). 'empty' = no attribute there."""
    code = info.get("code")
    low = str(info.get("error", "")).lower()
    if code in (0x01, 0x0A) or "not found" in low or "invalid handle" in low:
        return "empty", None
    if code == 0x02:
        return "protected", "Read Not Permitted (exists but read denied)"
    if code in ATT_SECURITY:
        return "protected", f"{ATT_ERRORS[code]} (exists, security required)"
    if code is not None:
        return "exists", ATT_ERRORS[code]
    return "exists?", (info.get("name") or low[:40])  # unmapped error: probably present


def _sweep_decode(type_short, data):
    """Decodes a raw-read value given the attribute TYPE (known via Find
    Information): service / include / characteristic declarations, CCCD.
    Returns a human string, or None when nothing special to say."""
    if data is None:
        return None
    if type_short == "2800":
        u = decode_service_declaration(data)
        return f"PRIMARY service {uuid_label(_full_uuid(u))}" if u else None
    if type_short == "2801":
        u = decode_service_declaration(data)
        return f"SECONDARY service {uuid_label(_full_uuid(u))}" if u else None
    if type_short == "2802":
        inc = decode_include_declaration(data)
        if inc:
            s, e, u = inc
            return (f"INCLUDE → handles 0x{s:04x}-0x{e:04x}"
                    + (f" ({uuid_label(_full_uuid(u))})" if u else ""))
        return None
    if type_short == "2803":
        decl = _decode_char_declaration(data)
        if decl:
            _props, vh, u, letters = decl
            return f"char decl → {uuid_label(_full_uuid(u))} [{'/'.join(letters) or '—'}] val@0x{vh:04x}"
        return None
    if type_short == "2902":
        return f"CCCD → {decode_cccd(data)}"
    return None


def _sweep_record(handle, type_uuid, data, err, known):
    """Builds a sweep record for a handle whose TYPE is known (Find Information)."""
    short = _desc_short(type_uuid) if type_uuid else None
    if err is not None:
        state, detail = _sweep_state_from_err(err)
        if state == "empty":  # Find Information proved it exists; the read was just refused
            state, detail = "exists", (detail or "read refused")
    else:
        state, detail = "readable", f"{len(data)} b"
    return {"handle": handle, "type": type_uuid, "type_short": short,
            "type_label": uuid_label(type_uuid) if type_uuid else "",
            "state": state, "detail": detail,
            "decoded": _sweep_decode(short, data),
            "hidden": handle not in known, "known": known.get(handle),
            "beyond_find_info": False}


def _blind_record(h, state, detail, known, beyond=False):
    """Record for a handle read blindly (no Find Information type)."""
    return {"handle": h, "type": None, "type_short": None, "type_label": "",
            "state": state, "detail": detail, "decoded": None,
            "hidden": h not in known, "known": known.get(h),
            "beyond_find_info": beyond}


async def _sweep_run(client, rng=None, deep=False):
    """Raw ATT enumeration of the attribute table, INCLUDING attributes that
    primary-service discovery (bleak / BlueZ) never returns — chiefly secondary
    services (type 0x2801) and include declarations (0x2802).

    When the backend offers Find Information (bluepy), every handle's attribute
    TYPE is known, so each declaration value is decoded (service UUID, include
    range, char declaration). Otherwise we fall back to a blind per-handle read
    (no type, so declarations cannot be told apart).

    With `deep`, after the Find Information pass we ALSO read every handle of the
    range that Find Information did not list — catching an attribute a
    non-conformant server omits from Find Information itself (flagged
    'beyond Find Information'). Returns (records, nb_empty, (start, end))."""
    known = _known_handles(client)
    maxk = max(known) if known else 0x20
    start, end = rng or (0x0001, min(0xFFFF, max(0x00FF, maxk + 0x30)))

    typed = None
    finder = getattr(client, "find_information", None)
    if finder is not None:
        try:
            typed = await finder(start, end)
        except Exception:  # noqa: BLE001 — fall back to the blind sweep
            typed = None

    # Reading an encryption/MITM/auth-gated VALUE on an unpaired link often makes
    # the peripheral drop the connection. One such handle must not abort the whole
    # sweep: we record it as protected, reconnect, and carry on with the next.
    reconnects = 0
    max_reconnects = 12

    async def _dropped_abort():
        nonlocal reconnects
        reconnects += 1
        if reconnects > max_reconnects:
            print("[ERROR] too many link drops during the sweep — stopping "
                  "(partial results).")
            return True
        if not await _reconnect(client):
            print("[ERROR] connection lost during the sweep and reconnect failed "
                  "(partial results).")
            return True
        return False

    records, empty_count = [], 0
    if typed is not None:
        seen = {h for h, _ in typed}
        for h, type_uuid in typed:
            data, err = await _raw_read_handle(client, h)
            if not client.is_connected:   # the read dropped the link
                rec = _sweep_record(h, type_uuid, None, err, known)
                rec["state"] = "protected"
                rec["detail"] = "link dropped on read (encryption/MITM/auth likely)"
                records.append(rec)
                if await _dropped_abort():
                    break
                continue
            records.append(_sweep_record(h, type_uuid, data, err, known))

        # Deep pass: brute-force the handles Find Information did NOT return.
        if deep and client.is_connected:
            for h in range(start, end + 1):
                if h in seen:
                    continue
                data, err = await _raw_read_handle(client, h)
                if not client.is_connected:
                    records.append(_blind_record(
                        h, "protected", "link dropped on read (encryption/MITM/auth likely)",
                        known, beyond=True))
                    if await _dropped_abort():
                        break
                    continue
                if err is not None:
                    state, detail = _sweep_state_from_err(err)
                    if state == "empty":
                        empty_count += 1
                        continue
                else:
                    state, detail = "readable", f"{len(data)} b"
                records.append(_blind_record(h, state, detail, known, beyond=True))
    else:
        for h in range(start, end + 1):
            dropped = False
            try:
                data = bytes(await client.read_gatt_descriptor(h))
                state, detail = "readable", f"{len(data)} b"
            except Exception as e:  # noqa: BLE001
                if not client.is_connected:
                    dropped = True
                    state, detail = "protected", "link dropped on read (encryption/MITM/auth likely)"
                else:
                    state, detail = _sweep_classify(e)
            if state == "empty":
                empty_count += 1
                continue
            records.append(_blind_record(h, state, detail, known))
            if dropped and await _dropped_abort():
                break
    records.sort(key=lambda r: r["handle"])
    return records, empty_count, (start, end)


def _sweep_print(records, empty_count, rng, deep=False):
    start, end = rng
    typed = any(r.get("type") for r in records)
    print(f"ATT sweep 0x{start:04x}→0x{end:04x} (bluepy, raw read by handle"
          + (" + Find Information: attribute types known)" if typed
             else ") — no Find Information: types unknown, declarations not decoded"))

    def discovery(r):
        if r.get("beyond_find_info"):
            return "⚠️⚠️ beyond Find Information"
        return "⚠️ HIDDEN" if r["hidden"] else (r.get("known") or "")

    rows = [[f"0x{r['handle']:04x}", r.get("type_label") or "", r["state"],
             r.get("decoded") or r.get("detail") or "", discovery(r)]
            for r in records]
    print(tabulate(rows, headers=["Handle", "Type", "State", "Decoded / detail", "Discovery"],
                   tablefmt="rounded_grid") if rows else "No attribute in the range.")

    # Structural findings a plain GATT discovery would miss.
    sec = [r for r in records if r.get("type_short") == "2801"]
    inc = [r for r in records if r.get("type_short") == "2802"]
    beyond = [r for r in records if r.get("beyond_find_info")]
    for label, group in (("SECONDARY service(s) (0x2801) — invisible to standard GATT discovery", sec),
                         ("INCLUDE declaration(s) (0x2802)", inc)):
        if group:
            print(f"\n⚠️ {len(group)} {label}:")
            for r in group:
                print(f"     0x{r['handle']:04x}: {r.get('decoded') or '(undecoded)'}")
    if beyond:
        print(f"\n⚠️⚠️ {len(beyond)} attribute(s) BEYOND Find Information — exist on a raw "
              f"read but the server omits them from Find Information itself:")
        for r in beyond:
            print(f"     0x{r['handle']:04x}: {r['state']} ({r.get('detail') or ''})")

    lis = sum(1 for r in records if r["state"] == "readable")
    pro = sum(1 for r in records if r["state"] == "protected")
    oth, caches = len(records) - lis - pro, sum(1 for r in records if r["hidden"])
    print(f"\n{len(records)} existing attribute(s): {lis} readable, {pro} protected"
          + (f", {oth} other(s)" if oth else "")
          + (f" — including ⚠️ {caches} HIDDEN (outside GATT discovery)"
             if caches else " — all seen by GATT discovery, none hidden")
          + (f". {empty_count} empty handle(s)." if empty_count else "."))
    if typed and not deep:
        print("[HINT] Find Information itself could hide a handle on a non-conformant "
              "server. To read every handle of the range by force and catch it, add "
              "--deep (slower).")


async def report(client, args, adv):
    """Consolidated report of a device: advertising (pre-scan) + GATT structure
    + access audit. Read only BY DEFAULT (writes nothing, does not pair); with
    --pair it actually pairs then re-audits. By default includes no read value
    (--values to add them). With --diff, compares to a previous JSON report."""
    show_values = getattr(args, "values", False)
    chars = [c for svc in client.services for c in svc.characteristics]
    _, records = await _audit_pass(client, chars, False, None, show_values)
    rep = _report_build(args.mac, adv, _gatt_structure(client), records,
                        getattr(client, "mtu_size", None))
    if getattr(args, "pair", False) and not getattr(args, "diff", None):
        rep["pairing"] = await _report_pairing(client, args, chars, records, show_values)

    baseline = getattr(args, "diff", None)
    if baseline:
        try:
            with open(baseline, encoding="utf-8") as f:
                base = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            print(f"[ERROR] Unreadable baseline ({baseline}): {e}")
            sys.exit(1)
        if not (isinstance(base, dict) and "gatt" in base and "audit" in base):
            print(f"[ERROR] {baseline} is not a JSON report (generated by 'report --json').")
            sys.exit(1)
        diff = _report_diff(base, rep)
        changed = _diff_has_changes(diff)
        status = "differences detected" if changed else "identical to the baseline"
        text = (json.dumps(diff, indent=2, ensure_ascii=False)
                if args.format == "json" else _diff_markdown(diff))
        _emit_report(text, args.output, "Diff", f" ({status})")
        if not args.output and args.format == "json":
            print("⚠️  Differences were detected." if changed
                  else "✅ Identical to the baseline.", file=sys.stderr)
        sys.exit(2 if changed else 0)

    if args.format == "json":
        text = json.dumps(rep, indent=2, ensure_ascii=False)
    elif args.format == "html":
        text = _report_html(rep)
    else:
        text = _report_markdown(rep)
    _emit_report(text, args.output, "Report",
                 f" ({len(records)} characteristic(s), format {args.format})")


async def run_command(client, args, handle, uuid):
    if args.command == "info":
        await show_info(client, show_all=args.all, show_desc=args.desc, compact=args.compact)
    elif args.command == "read":
        await read_char(client, handle, uuid, count=args.count,
                        raw=getattr(args, "raw", False),
                        verbose=getattr(args, "verbose", False))
    elif args.command == "write":
        await write_char(client, handle, uuid, args.data, hex_data=args.hex_data,
                         listen=args.listen, no_response=args.no_response, duration=args.timeout)
    elif args.command == "listen":
        lh = list(args.handles or []) + list(getattr(args, "hex_handles", None) or [])
        await listen(client, lh, getattr(args, "uuid", None), duration=args.timeout)
    elif args.command == "brute":
        if getattr(args, "lengths", False):
            await brute_lengths(client, handle, uuid, no_response=args.no_response,
                                delay=args.delay, max_len=args.max_len)
        else:
            await brute(client, handle, uuid, rng=args.range, width=args.bytes,
                        wordlist=args.wordlist, hex_data=args.hex_data, check=args.check,
                        match=args.match, no_response=args.no_response, delay=args.delay,
                        stop=args.stop, quiet=args.quiet)
    elif args.command == "audit":
        levels = getattr(args, "_conn_levels", None)
        if levels is None:  # shell mode: we parse here (passive/active unavailable, already connected)
            parsed, bad = parse_audit_levels(args.levels)
            if bad:
                print(f"[ERROR] Unknown level(s): {', '.join(bad)}. "
                      f"Available: {', '.join(AUDIT_LEVELS)}, all.")
                return
            skipped = [l for l in parsed if l in _AUDIT_SCAN]
            if skipped:
                print(f"[INFO] Level(s) {', '.join(skipped)} ignored: already connected in the shell "
                      "(use 'recon' outside the shell for advertising).")
            levels = [l for l in parsed if l in _AUDIT_CONN]
            if not levels:
                return
        await _audit_connected(client, args, levels)
    elif args.command == "pair":
        await pair(client, backend=args.backend, passkey=getattr(args, "passkey", None))
    elif args.command == "unpair":
        await unpair(client, backend=args.backend, iface=args.iface)


async def stop_notify_quietly(client, char):
    """Unsubscribe (needed in shell mode to be able to re-subscribe)."""
    if client.is_connected:
        try:
            await client.stop_notify(char)
        except Exception:
            pass


# ------------------------------------------------------------------ shell

class ShellArgError(Exception):
    pass


class ShellParser(argparse.ArgumentParser):
    """argparse that raises an exception instead of exiting the program."""

    def error(self, message):
        raise ShellArgError(message)

    def exit(self, status=0, message=None):
        if message:
            print(message, end="")
        raise ShellArgError("")


SHELL_HELP = """\
Commands (same syntax as the tool, without the MAC address):
  info [-c] [--desc] [--all]
  read <handle> | --hex H | --uuid U [-n N]
  write <handle> -d DATA [--hex-data] [--no-response] [--listen] [-t SECONDS]
  listen <handle> [-t SECONDS]
  brute <handle> [-r A-B] [-b N] [-w FILE] [--check H] [--match REGEX] [--stop] [-q]
  audit <levels> [handles...] [--probe-data D] [--write-all] [--values] [--json]
        levels: gatt · pairing · write · all (passive/active = outside the shell, cf. 'recon')
  pair                pair (encrypt the link), then re-run 'audit' to compare
  unpair              remove the pairing
  mtu                 negotiated MTU
  help                this help (or <command> -h)
  quit / exit         disconnect and quit
In shell mode, listening lasts 10 s by default (-t to change)."""


def build_shell_parser():
    parser = ShellParser(prog="", add_help=False)
    sub = parser.add_subparsers(dest="command", required=True, parser_class=ShellParser)
    add_info_args(sub.add_parser("info", prog="info"))
    read_p = sub.add_parser("read", prog="read")
    add_target(read_p)
    add_read_args(read_p)
    write_p = sub.add_parser("write", prog="write")
    add_target(write_p)
    add_write_args(write_p, default_timeout=10)
    listen_p = sub.add_parser("listen", prog="listen")
    add_listen_targets(listen_p)
    listen_p.add_argument("-t", "--timeout", type=float, default=10, help="Listening duration in s")
    brute_p = sub.add_parser("brute", prog="brute")
    add_target(brute_p)
    add_brute_args(brute_p)
    audit_sp = sub.add_parser("audit", prog="audit")
    add_audit_levels(audit_sp)
    add_audit_args(audit_sp)
    sub.add_parser("pair", prog="pair")
    sub.add_parser("unpair", prog="unpair")
    return parser


async def shell(client, mac, backend="bleak"):
    parser = build_shell_parser()
    print(f"Connected to {mac} (MTU {client.mtu_size}). Type 'help' for help, 'quit' to exit.")
    while True:
        if not client.is_connected:
            print("[ERROR] Connection lost.")
            return
        try:
            line = await asyncio.to_thread(input, f"[{mac}]> ")
        except EOFError:
            print()
            return
        try:
            words = shlex.split(line, posix=not IS_WINDOWS)
            if IS_WINDOWS:  # non-posix shlex keeps the quotes
                words = [w[1:-1] if len(w) > 1 and w[0] == w[-1] and w[0] in "\"'" else w
                         for w in words]
        except ValueError as e:
            print(f"[ERROR] {e}")
            continue
        if not words:
            continue
        cmd = words[0].lower()
        if cmd in ("quit", "exit", "q"):
            return
        if cmd in ("help", "?", "h"):
            print(SHELL_HELP)
            continue
        if cmd == "mtu":
            print(f"MTU : {client.mtu_size}")
            continue
        try:
            args = parser.parse_args(words)
        except ShellArgError as e:
            if str(e):
                print(f"[ERROR] {e}  (type 'help')")
            continue
        handle = args.hex_handle if getattr(args, "hex_handle", None) is not None \
            else getattr(args, "handle", None)
        uuid = getattr(args, "uuid", None)
        if args.command not in ("info", "audit", "pair", "unpair", "listen") and handle is None and uuid is None:
            print("[ERROR] Provide a handle (positional or --hex) or --uuid.")
            continue
        args.backend = backend  # the shell has no --backend: it inherits from the connection
        try:
            await run_command(client, args, handle, uuid)
        except BLE_ERRORS + (ValueError, OSError, TimeoutError) as e:
            print(f"[ERROR] {e}")


# -------------------------------------------------------------------- main

def add_target(p):
    p.add_argument("handle", nargs="?", type=parse_handle, help="Handle in hex (e.g. 0x2a)")
    p.add_argument("--hex", dest="hex_handle", type=parse_handle, help="Handle in hex (e.g. 0x2a or 2a)")
    p.add_argument("--uuid", help="Characteristic UUID")


def add_listen_targets(p):
    """Multiple targets for 'listen': several handles and/or UUIDs."""
    p.add_argument("handles", nargs="*", type=parse_handle,
                   help="One or more handles to listen to (e.g. 0x3f 0x47)")
    p.add_argument("--hex", dest="hex_handles", type=parse_handle, action="append",
                   help="Handle in hex to listen to (repeatable)")
    p.add_argument("--uuid", action="append", help="UUID to listen to (repeatable)")


def add_info_args(p):
    p.add_argument("--all", action="store_true", help="Show the full UUIDs")
    p.add_argument("--desc", action="store_true", help="Also show the descriptors")
    p.add_argument("-c", "--compact", action="store_true",
                   help="Compact table, without a line between characteristics")


def positive_int(value: str) -> int:
    n = int(value, 0)
    if n < 1:
        raise argparse.ArgumentTypeError(f"must be >= 1: {value}")
    return n


def add_read_args(p):
    p.add_argument("-n", "--count", type=positive_int, default=1,
                   help="Read N times on the same connection and show each value change")
    p.add_argument("--raw", dest="raw", action="store_true",
                   help="RAW ATT read by handle number (bluepy, forced): "
                        "bypasses GATT discovery, reads any handle even a HIDDEN one. "
                        "By default, shows only the value (use -v for the decoding)")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="With --raw: explains the read attribute — 0x2803 declaration "
                        "(+ reading the pointed value), CCCD 0x2902 and its characteristic, "
                        "other descriptors. Without -v, only the value is shown")


def add_write_args(p, default_timeout=0):
    p.add_argument("-d", "--data", required=True, help="Data to write (utf-8 by default)")
    p.add_argument("--hex-data", action="store_true", help="The data is in hex (e.g. 07 or c9)")
    p.add_argument("--listen", action="store_true", help="Listen for notifications after the write")
    p.add_argument("--no-response", action="store_true", help="Write without response")
    p.add_argument("-t", "--timeout", type=float, default=default_timeout,
                   help=f"Listening duration in s (0 = infinite, default: {default_timeout:g})")


def add_brute_args(p):
    p.add_argument("-r", "--range", type=parse_range, default=(0, 255),
                   help="Range of integer values, bounds included (default: 0-255; e.g. 0x00-0xff)")
    p.add_argument("-b", "--bytes", type=int, default=1, help="Size of each value in bytes, big-endian (default: 1)")
    p.add_argument("-w", "--wordlist", help="File: one value per line (replaces --range)")
    p.add_argument("--hex-data", action="store_true", help="The wordlist lines are in hex")
    p.add_argument("--check", type=parse_handle, help="Handle to re-read after each write (default: the target)")
    p.add_argument("--match", help="Mark with a ✅ the responses matching this regex")
    p.add_argument("--stop", action="store_true",
                   help="Stop at the first change (or at the first match with --match)")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="Only show the tries whose response changes (the summary stays complete)")
    p.add_argument("--no-response", action="store_true", help="Write without response")
    p.add_argument("--delay", type=float, default=0.0, help="Pause in s between write and read-back (default: 0)")
    p.add_argument("--lengths", action="store_true",
                   help="Boundary mode: varies the LENGTH of the payload (0, 1, MTU-3, >MTU, 512, 513…) "
                        "instead of the value, and detects crash/disconnection. Ignores --range/--wordlist.")
    p.add_argument("--max-len", type=int, default=513, dest="max_len",
                   help="Maximum length tested in --lengths mode (default: 513; lower it to avoid overflow)")


def add_audit_levels(p):
    p.add_argument("levels",
                   help="Audit level(s) — from least to most intrusive: "
                        + " · ".join(AUDIT_LEVELS) + " · all. "
                        "Comma-separated list (e.g. passive,gatt). "
                        "'all' = passive,active,gatt,descriptors,pairing (writing stays explicit).")


def add_audit_args(p):
    p.add_argument("handles", nargs="*", type=parse_handle,
                   help="Targeted handles ('write' level: mandatory; otherwise: all characteristics)")
    p.add_argument("--uuid", action="append", help="UUID to target (repeatable)")
    p.add_argument("--probe-data", help="Data to write at the 'write' level (utf-8; default: re-reads then rewrites the value)")
    p.add_argument("--write-all", dest="write_all", action="store_true",
                   help="Allow the 'write' level on ALL characteristics (dangerous)")
    p.add_argument("-t", "--timeout", type=float, default=8,
                   help="Scan duration for the passive/active levels (default: 8 s)")
    p.add_argument("--values", action="store_true", help="Show the read values (⚠️ may reveal CTF flags)")
    p.add_argument("--descriptors", action="store_true",
                   help="'gatt' level: also audit the descriptors (CCCD 0x2902, "
                        "User Description 0x2901, Presentation Format 0x2904, Extended Properties)")
    p.add_argument("--hide-user-desc", action="store_true",
                   help="'gatt' level: hide the User Description text (0x2901) "
                        "in --descriptors (shown by default)")
    p.add_argument("--smp", action="store_true",
                   help="'pairing' level: capture the SMP via btmon (method, "
                        "LE Secure Connections vs Legacy, key size). Linux; "
                        "run the whole command with sudo (btmon requires root).")
    p.add_argument("-r", "--range", type=parse_range, default=None,
                   help="'sweep' level: range of handles to sweep (e.g. 0x0001-0x00ff; default: auto)")
    p.add_argument("--deep", action="store_true",
                   help="'sweep' level: after Find Information, also read EVERY handle of the "
                        "range by force (blind sweep) to catch an attribute that Find Information "
                        "itself omits (a non-conformant server) — flagged 'beyond Find Information'. Slower.")
    p.add_argument("--json", action="store_true", help="JSON output (gatt/pairing/write levels)")
    p.add_argument("--pair", action="store_true",
                   help="Pair (SMP) first so link-encrypted characteristics are reachable, "
                        "then unpair at the end (temporary bond; Linux/bleak). Used internally "
                        "by 'audit pairing' to run its after-pass in a clean session.")


def _pkg_version(name):
    """Version of an installed package, or '?' if not found."""
    try:
        from importlib.metadata import version, PackageNotFoundError
        try:
            return version(name)
        except PackageNotFoundError:
            return "?"
    except Exception:
        return "?"


def _doctor_run(cmd):
    """Runs a short command, returns (ok, output). Never raises."""
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        return out.returncode == 0, (out.stdout + out.stderr).strip()
    except (OSError, subprocess.SubprocessError):
        return False, ""


def _bluez_experimental_enabled():
    """True if the BlueZ daemon runs in experimental mode (prerequisite for passive
    scanning via the Advertisement Monitor API), otherwise False. Never raises."""
    okc, out = _doctor_run(["ps", "-eo", "args"])
    if okc:
        for ln in out.splitlines():
            if "bluetoothd" in ln and ("--experimental" in ln
                                       or re.search(r"\s-E(\s|$)", ln)):
                return True
    try:
        with open("/etc/bluetooth/main.conf", encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                s = ln.strip()
                if not s.startswith("#") and re.match(r"(?i)Experimental\s*=\s*true", s):
                    return True
    except OSError:
        pass
    return False


def doctor(args):
    """Diagnoses the runtime environment (Python, backends, BlueZ,
    service, adapter, permissions) and says what to fix. Connects to
    nothing. Returns an exit code (0 = ready, 1 = blocking prerequisite)."""
    problems, advices = [], []

    def line(mark, msg):
        print(f"  {mark} {msg}")

    print("== espilon_ble diagnostic ==")

    pv = "%d.%d.%d" % sys.version_info[:3]
    if sys.version_info >= (3, 10):
        line("✓", f"Python {pv}")
    else:
        line("✗", f"Python {pv} — 3.10+ required")
        problems.append("Python 3.10+")
    line("•", f"Platform: {sys.platform}")
    line("✓", f"tabulate {getattr(tabulate_module, '__version__', '?')}")

    if HAVE_BLEAK:
        line("✓", f"bleak {_pkg_version('bleak')} (default backend)")
    else:
        line("✗", "bleak missing — pip install bleak")
        problems.append("bleak")

    want_bluepy = getattr(args, "backend", "bleak") == "bluepy"
    if IS_LINUX:
        try:
            import bluepy  # noqa: F401
            line("✓", "bluepy present (--backend bluepy)")
        except Exception:
            if want_bluepy:
                line("✗", "bluepy requested but missing — ./install.sh --with-bluepy")
                problems.append("bluepy")
            else:
                line("•", "bluepy missing (optional) — ./install.sh --with-bluepy")

        okc, out = _doctor_run(["bluetoothctl", "--version"])
        if okc:
            line("✓", f"BlueZ: {out.splitlines()[0] if out else '?'}")
        else:
            line("✗", "bluetoothctl not found — package 'bluez'")
            problems.append("BlueZ")

        if _bluez_experimental_enabled():
            line("✓", "BlueZ experimental mode active (passive scan available)")
        else:
            line("•", "BlueZ experimental mode inactive — passive scan unavailable "
                      "(recon stays available with --active). To enable it: "
                      "'Experimental = true' in /etc/bluetooth/main.conf, "
                      "then sudo systemctl restart bluetooth.")

        if shutil.which("systemctl"):
            okc, out = _doctor_run(["systemctl", "is-active", "bluetooth"])
            if okc and out.strip() == "active":
                line("✓", "bluetooth service active")
            else:
                line("!", "bluetooth service not active — sudo systemctl enable --now bluetooth")
                advices.append("start the bluetooth service")

        okc, out = _doctor_run(["bluetoothctl", "list"])
        if okc and "Controller" in out:
            line("✓", "Bluetooth controller detected")
        elif _doctor_run(["hciconfig"])[0]:
            line("✓", "HCI interface detected (hciconfig)")
        else:
            line("!", "No controller detected — adapter plugged in/powered on?")
            advices.append("check the adapter")

        okc, out = _doctor_run(["rfkill", "list", "bluetooth"])
        if okc and "blocked: yes" in out.lower():
            line("!", "Bluetooth blocked (rfkill) — sudo rfkill unblock bluetooth")
            advices.append("rfkill unblock bluetooth")

        okc, out = _doctor_run(["id", "-nG"])
        if okc and "bluetooth" in out.split():
            line("✓", "Member of the 'bluetooth' group")
        else:
            line("•", "Not in the 'bluetooth' group (sometimes required) — "
                      "sudo usermod -aG bluetooth $USER")

        if shutil.which("btmgmt"):
            line("✓", "btmgmt present (--spoof-mac possible)")
        else:
            line("•", "btmgmt missing (--spoof-mac unavailable) — package 'bluez'")
        if shutil.which("btmon"):
            line("✓", "btmon present (audit pairing --smp possible, with sudo)")
        else:
            line("•", "btmon missing (audit pairing --smp unavailable) — package 'bluez'")
        line("•", "With bleak, scan/connection/pairing do not require root.")
    elif IS_WINDOWS:
        line("•", "Windows: an enabled Bluetooth 4.0+ adapter is required (bleak via WinRT).")
    else:
        line("•", "macOS/other: bleak via CoreBluetooth; allow Bluetooth for the terminal.")

    if want_bluepy and not IS_LINUX:
        line("✗", "--backend bluepy requested but unavailable outside Linux.")
        problems.append("bluepy outside Linux")

    print()
    if problems:
        print(f"  ✗ {len(problems)} blocking prerequisite(s): " + ", ".join(problems))
        print("    Fix them (on Linux: ./install.sh) then re-run.")
        return 1
    if advices:
        print(f"  ! Ready, with {len(advices)} point(s) to watch: " + ", ".join(advices))
    else:
        print("  ✓ Environment ready.")
    return 0


def build_parser():
    parser = argparse.ArgumentParser(description="BLE tools (bleak by default, bluepy optionally on Linux)")
    parser.add_argument("--backend", choices=BACKENDS, default="bleak",
                        help="BLE stack: bleak (default, all platforms) or bluepy (Linux only)")
    parser.add_argument("--spoof-mac", help="Temporarily change the Bluetooth MAC address (Linux only)")
    parser.add_argument("--iface", default="0", help="Linux Bluetooth interface: 0, hci0 or /dev/hci0 (default: 0)")
    parser.add_argument("--mtu", type=int, help="Desired MTU (set with bluepy; with bleak, only the negotiated MTU is shown)")
    parser.add_argument("--no-cache", action="store_true", help="Windows: ignore the GATT cache")
    parser.add_argument("--fresh", action="store_true",
                        help="Linux/BlueZ: purge the cached GATT (RemoveDevice) and rescan before "
                             "connecting, forcing fresh service discovery. Use it when a device "
                             "changes its GATT between connections (handles would otherwise be stale).")
    parser.add_argument("--retry", type=int, default=1, metavar="N",
                        help="Connection attempts if the device is not reachable yet, e.g. just "
                             "after a reboot (default: 1 = no retry). Rescans and waits between tries.")
    parser.add_argument("--retry-delay", type=float, default=2.0, dest="retry_delay", metavar="S",
                        help="Seconds between connection retries (default: 2).")
    parser.add_argument("--connect-timeout", type=float, default=20, help="Connection timeout (default: 20s)")

    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("recon", help="Scan BLE devices")
    scan_p.add_argument("mac", nargs="?", default=None, help="Address of the device to detail (optional)")
    scan_p.add_argument("-t", "--timeout", type=float, default=10)
    scan_p.add_argument("-u", "--hide-unknown", action="store_true")
    scan_p.add_argument("--full", action="store_true", help="Show all the columns")
    scan_p.add_argument("--active", action="store_true",
                        help="Active scan (emits SCAN_REQ); by default the scan is passive (pure listening). "
                             "Useful if the full name only arrives in the SCAN_RSP. bleak only.")
    scan_p.add_argument("--watch", type=float, default=0, metavar="SECONDS",
                        help="Privacy watch: observe advertisements for SECONDS and study address "
                             "privacy — classifies each device (public/static/RPA/NRPA), detects MAC "
                             "rotation, and flags a device whose MAC rotates but whose payload stays "
                             "identifying (trackable). bleak only.")

    info_p = sub.add_parser("info", help="Show the services and characteristics")
    info_p.add_argument("mac")
    add_info_args(info_p)
    info_p.add_argument("--pair", action="store_true",
                        help="Pair (SMP) first so link-encrypted characteristics are readable, "
                             "then unpair at the end (temporary bond; Linux/bleak).")
    info_p.add_argument("--passkey", type=lambda s: int(s), metavar="PIN",
                        help="With --pair: pair via Passkey Entry using this PIN (e.g. --passkey 0 "
                             "for \"0000\"); registers a KeyboardOnly agent (Linux/BlueZ). "
                             "Without it, --pair uses Just Works.")

    read_p = sub.add_parser("read", help="Read a characteristic or a descriptor")
    read_p.add_argument("mac")
    add_target(read_p)
    add_read_args(read_p)
    read_p.add_argument("--pair", action="store_true",
                        help="Pair (SMP) first to reach a link-encrypted characteristic, then "
                             "unpair at the end (temporary bond; Linux/bleak).")
    read_p.add_argument("--passkey", type=lambda s: int(s), metavar="PIN",
                        help="With --pair: Passkey Entry pairing with this PIN (e.g. --passkey 0 "
                             "for \"0000\"); KeyboardOnly agent (Linux/BlueZ). Default: Just Works.")
    read_p.add_argument("--passkey-brute", type=int, metavar="DIGITS", dest="passkey_brute",
                        help="With --pair: ONLINE brute-force of the Passkey over all PINs of DIGITS "
                             "digits (e.g. 4 → 0000-9999), stopping when the target handle becomes "
                             "readable. ⚠️ SLOW (one full connect+pair+remove per PIN) and may trip "
                             "device lockout — see the warning/ETA it prints. Linux/BlueZ.")

    write_p = sub.add_parser("write", help="Write to a characteristic or a descriptor")
    write_p.add_argument("mac")
    add_target(write_p)
    add_write_args(write_p)

    listen_p = sub.add_parser("listen", help="Listen for notifications/indications (one or more characteristics)")
    listen_p.add_argument("mac")
    add_listen_targets(listen_p)
    listen_p.add_argument("-t", "--timeout", type=float, default=0, help="Listening duration in s (0 = infinite)")

    brute_p = sub.add_parser("brute", help="Try a range of values (or a wordlist) on a single connection")
    brute_p.add_argument("mac")
    add_target(brute_p)
    add_brute_args(brute_p)

    audit_p = sub.add_parser("audit", help="Audit a device by engagement level (passive → write)")
    add_audit_levels(audit_p)
    audit_p.add_argument("mac", nargs="?", default=None)
    add_audit_args(audit_p)

    pair_p = sub.add_parser("pair", help="Pair (SMP): encrypt the link to reach the protected characteristics")
    pair_p.add_argument("mac")
    pair_p.add_argument("--passkey", type=lambda s: int(s), metavar="PIN",
                        help="Pair via Passkey Entry with this PIN (e.g. --passkey 0 for \"0000\"); "
                             "registers a KeyboardOnly agent (Linux/BlueZ). Default: Just Works.")
    pair_p.add_argument("--passkey-brute", type=int, metavar="DIGITS", dest="passkey_brute",
                        help="ONLINE brute-force of the Passkey over all PINs of DIGITS digits, "
                             "stopping when the bond succeeds. ⚠️ SLOW — see the warning/ETA. Linux/BlueZ.")

    unpair_p = sub.add_parser("unpair", help="Remove the pairing/bonding with the device")
    unpair_p.add_argument("mac")

    report_p = sub.add_parser("report", help="Consolidated report of a device: advertising + GATT + audit (read only)")
    report_p.add_argument("mac")
    report_p.add_argument("--format", choices=["md", "json", "html"], default="md", help="Output format (default: md)")
    report_p.add_argument("--json", action="store_const", const="json", dest="format", help="Shortcut for --format json")
    report_p.add_argument("-o", "--output", help="Write the report to a file instead of standard output")
    report_p.add_argument("-t", "--timeout", type=float, default=8, help="Advertising pre-scan duration in s (default: 8; 0 with --no-scan)")
    report_p.add_argument("--no-scan", action="store_true", help="Skip the advertising pre-scan (faster, no advertising section)")
    report_p.add_argument("--values", action="store_true", help="Include the read values (⚠️ may reveal CTF flags)")
    report_p.add_argument("--active", action="store_true",
                          help="Active advertising pre-scan (SCAN_REQ); passive by default. bleak only.")
    report_p.add_argument("--pair", action="store_true",
                          help="Pair (SMP) then re-audit, and include the Pairing section "
                               "(⚠️ NO LONGER read only: creates a bonding; 'unpair' to restore)")
    report_p.add_argument("--smp", action="store_true",
                          help="With --pair: capture the SMP via btmon (method, SC/Legacy, key size; sudo+Linux)")
    report_p.add_argument("--diff", metavar="BASELINE.json", help="Compare to a previous JSON report (report --json) and show the changes (exit code 2 if differences)")

    shell_p = sub.add_parser("shell", help="Interactive session: a single connection for several commands")
    shell_p.add_argument("mac")

    sub.add_parser("doctor", help="Diagnose the environment (Python, backends, BlueZ, adapter) — connects to nothing")
    return parser


def normalize_iface(iface):
    m = re.fullmatch(r"(?:/dev/)?(?:hci)?(\d+)", iface)
    if not m:
        print("[ERROR] (--iface) Invalid format. Use 0, hci0 or /dev/hci0.")
        sys.exit(1)
    return m.group(1)


async def main(args):
    adapter_kw = {"bluez": {"adapter": f"hci{args.iface}"}} if IS_LINUX else {}

    if args.command == "recon":
        if getattr(args, "watch", 0):
            if args.backend != "bleak":
                print("[ERROR] --watch needs the bleak backend (per-advertisement callback).")
                sys.exit(1)
            print(f"Privacy watch ({'passive' if not args.active else 'active'} scan, "
                  f"{args.watch:.0f}s)… Ctrl-C to stop early.")
            records, events, dur = await recon_watch(args.watch, adapter_kw, passive=not args.active)
            _watch_print(records, events, dur)
            return
        await scan_ble(args.mac, args.timeout, args.hide_unknown, args.full, adapter_kw,
                       backend=args.backend, iface=args.iface, passive=not args.active)
        return

    # audit: level scale. The passive/active levels open no connection
    # (advertising scan); we only connect if gatt/pairing/write is requested.
    if args.command == "audit":
        if args.mac is None:
            if ":" in args.levels:  # old syntax 'audit <mac>': the MAC landed in levels
                print(f"[ERROR] A LEVEL is required before the MAC: e.g. 'audit gatt {args.levels}'. "
                      f"Levels: {', '.join(AUDIT_LEVELS)}, all.")
            else:
                print("[ERROR] Missing MAC address: 'audit <levels> <mac>'.")
            sys.exit(1)
        levels, bad = parse_audit_levels(args.levels)
        if bad:
            hint = ("  (a level is now required BEFORE the MAC: e.g. 'audit gatt <mac>')"
                    if any(":" in b for b in bad) else "")
            print(f"[ERROR] Unknown level(s): {', '.join(bad)}. "
                  f"Available: {', '.join(AUDIT_LEVELS)}, all.{hint}")
            sys.exit(1)
        if "sweep" in levels:
            # 'sweep' requires the raw ATT read by handle -> bluepy backend forced.
            if not IS_LINUX:
                print("[ERROR] the 'sweep' level is only available on Linux (bluepy).")
                sys.exit(1)
            if args.backend != "bluepy":
                print("[INFO] 'sweep' level: bluepy backend enabled automatically (raw ATT read).")
                args.backend = "bluepy"
            if hasattr(os, "geteuid") and os.geteuid() != 0:
                print("[INFO] 'sweep' goes through bluepy (low-level privileges required): OK if "
                      "bluepy-helper has the setcap (via install.sh); otherwise, on a "
                      "'Permission Denied' error, re-run 'sudo python3 espilon_ble.py audit sweep <mac>'.")
        for lvl in (l for l in levels if l in _AUDIT_SCAN):
            _audit_banner(lvl, args.json)
            await scan_ble(args.mac, args.timeout, False, False, adapter_kw,
                           backend=args.backend, iface=args.iface, passive=(lvl == "passive"))
        conn_levels = [l for l in levels if l in _AUDIT_CONN]
        if not conn_levels:
            return
        args._conn_levels = conn_levels

    # report: advertising pre-scan (before connection) for the "Device" section
    report_adv = None
    if args.command == "report" and not args.no_scan:
        mode = "active" if args.active else "passive"
        print(f"{mode} advertising pre-scan ({args.timeout}s)...")
        try:
            if args.backend == "bluepy":
                found = await load_bluepy().scan(args.timeout, args.iface)
            else:
                found = await scan_bleak(args.timeout, adapter_kw, passive=not args.active)
            report_adv = next((e for e in found if e["address"] == args.mac.upper()), None)
            if report_adv is None:
                print(f"[INFO] {args.mac} absent from the pre-scan: empty advertising section "
                      "(the device may already be connected, or out of advertising range).")
        except Exception as e:  # the scan must not block the report
            print(f"[INFO] Pre-scan failed ({e}): empty advertising section.")

    handle = getattr(args, "hex_handle", None)
    if handle is None:
        handle = getattr(args, "handle", None)
    uuid = getattr(args, "uuid", None)
    if args.command not in ("info", "shell", "audit", "pair", "unpair", "report", "listen") and handle is None and uuid is None:
        print("[ERROR] Provide a handle (positional or --hex) or --uuid.")
        sys.exit(1)

    if getattr(args, "passkey_brute", None) is not None:
        if getattr(args, "passkey", None) is not None:
            print("[ERROR] Use either --passkey or --passkey-brute, not both.")
            sys.exit(1)
        if args.passkey_brute < 1:
            print("[ERROR] --passkey-brute DIGITS must be >= 1.")
            sys.exit(1)
        await passkey_bruteforce(args, handle, uuid, args.passkey_brute, adapter_kw)
        return

    if args.command == "read" and getattr(args, "raw", False):
        # Raw read by handle = direct ATT -> bluepy mandatory (bleak only reads
        # the attributes discovered by GATT).
        if handle is None:
            print("[ERROR] --raw requires a handle (positional or --hex), not --uuid.")
            sys.exit(1)
        if not IS_LINUX:
            print("[ERROR] --raw (raw ATT read) is only available on Linux (bluepy).")
            sys.exit(1)
        if args.backend != "bluepy":
            print("[INFO] read --raw: bluepy backend enabled automatically (raw ATT read).")
            args.backend = "bluepy"

    if args.backend == "bluepy":
        client = load_bluepy().BluepyClient(args.mac, iface=int(args.iface),
                                            timeout=args.connect_timeout, mtu=args.mtu)
    else:
        client_kw = dict(adapter_kw)
        if IS_WINDOWS and args.no_cache:
            client_kw["winrt"] = {"use_cached_services": False}
        client = BleakClient(args.mac, timeout=args.connect_timeout, **client_kw)

    if args.command == "unpair":
        # Unpairing is an adapter operation: no GATT connection is required.
        # Moreover client.unpair() (BlueZ) tears down the D-Bus bus, which
        # makes the disconnect of 'async with client' fail (AssertionError).
        # So we run it outside a connection.
        await unpair(client, backend=args.backend, iface=args.iface)
        return

    # A device BlueZ still holds connected (e.g. right after bonding) no longer
    # advertises, so the scan-based connect below would fail with 'not found'.
    # Free it first so it re-advertises — no manual 'bluetoothctl disconnect' needed.
    await _bluez_free_held_device(args.mac, args.iface)

    # --fresh: drop BlueZ's cached GATT so a device that changed its services
    # between connections (e.g. a CTF that swaps GATT servers) isn't read with
    # stale handles. RemoveDevice forgets the device, so rescan to find it again.
    if getattr(args, "fresh", False) and IS_LINUX and args.backend != "bluepy":
        print("[INFO] --fresh: purging the BlueZ GATT cache (RemoveDevice) and rescanning…")
        await _bluez_remove_device(args.mac, args.iface)
        with contextlib.suppress(Exception):
            await scan_bleak(min(8, args.connect_timeout) or 5, adapter_kw,
                             passive=not getattr(args, "active", False))

    pair_requested = getattr(args, "pair", False)  # 'read'/'info' --pair: temporary bond
    await _connect_with_retry(client, args, adapter_kw)
    try:
        if args.mtu is not None:
            if args.mtu == client.mtu_size:
                print(f"[INFO] MTU : {client.mtu_size}")
            elif args.backend == "bluepy":
                print(f"[WARNING] MTU requested {args.mtu}, accepted by the device: {client.mtu_size}")
            else:
                print(f"[WARNING] bleak does not allow choosing the MTU: requested {args.mtu}, "
                      f"negotiated {client.mtu_size} (on Linux: --backend bluepy).")

        if pair_requested:
            print("── temporary pairing (--pair) ──")
            await pair(client, backend=args.backend, suggest_reaudit=False,
                       passkey=getattr(args, "passkey", None))

        if args.command == "shell":
            await shell(client, args.mac, backend=args.backend)
        elif args.command == "report":
            await report(client, args, report_adv)
        else:
            await run_command(client, args, handle, uuid)
    finally:
        with contextlib.suppress(Exception):
            await client.disconnect()

    if pair_requested:
        # Unpair OUTSIDE the connection: bleak's unpair tears down the D-Bus bus,
        # which would otherwise break the connection teardown above.
        print("── removing the temporary bond (--pair) ──")
        await unpair(client, backend=args.backend, iface=args.iface)

def cli():
    sys.stdout.reconfigure(errors="replace")
    args = build_parser().parse_args()

    if args.command == "doctor":
        sys.exit(doctor(args))

    args.iface = normalize_iface(args.iface)

    if args.backend == "bluepy" and not IS_LINUX:
        print("[ERROR] --backend bluepy is only available on Linux (bleak is used elsewhere).")
        sys.exit(1)
    if args.backend == "bleak" and not HAVE_BLEAK:
        print("[ERROR] bleak is not installed: pip install bleak"
              + (" (or --backend bluepy)" if IS_LINUX else ""))
        sys.exit(1)

    for label, mac in (("mac", getattr(args, "mac", None)), ("--spoof-mac", args.spoof_mac)):
        if mac is not None and not MAC_RE.match(mac):
            print(f"[ERROR] ({label}) Invalid MAC format. Use XX:XX:XX:XX:XX:XX.")
            sys.exit(1)

    real_mac = None
    if args.spoof_mac:
        if not IS_LINUX:
            print("[ERROR] --spoof-mac is only possible on Linux (btmgmt).")
            sys.exit(1)
        real_mac = get_current_mac(args.iface)
        print(f"Current MAC: {real_mac}")
        set_mac(args.iface, args.spoof_mac.upper())
        print(f"→ Spoofed MAC: {args.spoof_mac.upper()}")

    try:
        asyncio.run(main(args))
    except KeyboardInterrupt:
        print("\nStopped by the user.")
    except BLE_ERRORS + (TimeoutError, OSError, EOFError) as e:
        if _is_disconnect_error(e):
            print("[INFO] Link dropped — the device may have rebooted (expected after "
                  "a 'warp'/goto). Reconnect to continue.")
            return
        print(f"Error: {e}")
        _maybe_stale_bond_hint(args, e)
        sys.exit(1)
    finally:
        if real_mac:
            set_mac(args.iface, real_mac)
            print(f"→ MAC restored: {real_mac}")


if __name__ == "__main__":
    cli()
