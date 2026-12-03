#!/usr/bin/env python3
"""Outils BLE : backend bleak (défaut, Windows/Linux/macOS) ou bluepy (Linux, --backend bluepy).

Exemples :
    python ble_tools.py recon
    python ble_tools.py recon AC:EB:E6:DA:26:8A
    python ble_tools.py info AC:EB:E6:DA:26:8A
    python ble_tools.py read AC:EB:E6:DA:26:8A --hex 0x29
    python ble_tools.py write AC:EB:E6:DA:26:8A --hex 0x2b -d "12345678901234567890"
    python ble_tools.py write AC:EB:E6:DA:26:8A --hex 0x35 -d 07 --hex-data
    python ble_tools.py write AC:EB:E6:DA:26:8A --uuid 0000ff0c-0000-1000-8000-00805f9b34fb -d test --listen
    python ble_tools.py listen AC:EB:E6:DA:26:8A --hex 0x3f
    python ble_tools.py brute AC:EB:E6:DA:26:8A 0x2a -r 0-255 --match "^OK"
    python ble_tools.py shell AC:EB:E6:DA:26:8A      (une seule connexion, commandes interactives)
    sudo python3 ble_tools.py --backend bluepy --mtu 100 read AC:EB:E6:DA:26:8A 0x29   (Linux)

Handles : une caractéristique occupe au moins deux handles — la *déclaration*
(type 0x2803) puis la *valeur* juste après — et les outils n'affichent pas tous
le même. Le handle exposé par bleak (`char.handle`) n'est PAS portable : selon le
backend (BlueZ / Windows / macOS) il peut pointer la déclaration ou la valeur. On
ne code donc jamais un handle en dur ni un décalage « +1 » comme une certitude :
on énumère l'appareil et on se fie à ce qu'il répond. En conséquence `resolve()`
accepte le numéro de déclaration comme celui de valeur (il cherche à ±1) et les
lectures/écritures passent toujours par l'objet caractéristique résolu, jamais par
un entier recalculé. Les value handles « déclaration + 1 » affichés sont des
suppositions, signalées comme telles.
"""
import argparse
import asyncio
import contextlib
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

# bleak (BlueZ) émet « Using default MTU value » dès qu'on lit client.mtu_size
# avant la négociation MTU : avertissement cosmétique qui pollue shell/info.
warnings.filterwarnings("ignore", message="Using default MTU value")

import tabulate as tabulate_module
from tabulate import tabulate


def _add_sudo_user_site():
    """Sous `sudo`, root ne voit pas le site-packages --user de l'utilisateur
    d'origine (où bleak est souvent installé) : on l'ajoute au path. Permet de
    lancer tout l'outil en sudo (requis pour btmon --smp) sans « bleak absent »."""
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
except ImportError:  # possible sous Linux si seul bluepy est installé
    HAVE_BLEAK = False

    class BleakError(Exception):
        pass

    def uuidstr_to_str(u):
        return "Unknown"

MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
IS_LINUX = sys.platform.startswith("linux")
IS_WINDOWS = sys.platform == "win32"

# erreurs BLE attendues ; BluepyError s'y ajoute quand le backend bluepy est chargé
BLE_ERRORS = (BleakError,)
BACKENDS = ("bleak", "bluepy")


def load_bluepy():
    """Importe le backend bluepy (Linux) et ajoute ses erreurs à BLE_ERRORS."""
    global BLE_ERRORS
    try:
        import bluepy_backend
    except ImportError as e:
        print(f"[ERROR] backend bluepy indisponible ({e}). Installez-le : pip install bluepy")
        sys.exit(1)
    if bluepy_backend.BluepyError not in BLE_ERRORS:
        BLE_ERRORS += (bluepy_backend.BluepyError,)
    return bluepy_backend


# ---------------------------------------------------------------- utilitaires

def as_text(data: bytes):
    """Renvoie la valeur en texte si elle est imprimable, sinon None."""
    data = bytes(data)
    try:
        text = data.decode("utf-8").rstrip("\x00")
    except UnicodeDecodeError:
        return None
    return text if text.isprintable() and (text or not data) else None


def fmt_value(data: bytes) -> str:
    """Texte si la valeur est imprimable, sinon hex (ordre du fil)."""
    text = as_text(data)
    return text if text is not None else bytes(data).hex()


def hex_spaced(data: bytes) -> str:
    """Hex avec un espace par octet : « 2c 01 » plutôt que « 2c01 »."""
    return " ".join(f"{b:02x}" for b in bytes(data))


def int_views(data: bytes):
    """Lecture entière d'une valeur courte, dans les deux ordres d'octets.

    Le BLE stocke presque tout en little-endian, mais rien ne le garantit pour
    une valeur générique : on montre les deux et on laisse l'utilisateur trancher
    au lieu de supposer (ex. « 2c 01 » = 300 en LE, PAS 11265). Renvoie None si
    ça n'a pas de sens (valeur vide ou trop longue pour être un entier)."""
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
    """Affichage d'une valeur lue : texte tel quel, sinon octets + lectures LE/BE
    pour désamorcer le piège de l'endianness (utilisé par la commande `read`)."""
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


# Bits de l'octet « propriétés » d'une déclaration de caractéristique (0x2803).
_PROP_BITS = [
    (0x01, "B", "broadcast"), (0x02, "R", "read"),
    (0x04, "w", "write-sans-réponse"), (0x08, "W", "write"),
    (0x10, "N", "notify"), (0x20, "I", "indicate"),
    (0x40, "S", "signed-writes"), (0x80, "X", "extended-props"),
]


def _props_from_byte(props: int):
    """Octet de propriétés -> liste de lettres (R/W/N/...), ordre des bits."""
    return [letter for bit, letter, _ in _PROP_BITS if props & bit]


def _decode_char_declaration(data: bytes):
    """Décode un attribut déclaration de caractéristique (UUID 0x2803) si `data`
    en a la forme : 1 octet propriétés + 2 octets handle de valeur (little-endian)
    + UUID (2, 4 ou 16 octets, little-endian sur le fil).

    Renvoie (props_byte, value_handle, uuid_str, [lettres]) ou None si la taille
    ne colle pas. NB : seule la forme est vérifiée — à recouper avec le handle
    (une vraie déclaration pointe vers handle+1) avant de conclure."""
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
    else:  # 128 bits : octets en little-endian sur le fil -> on inverse
        b = ub[::-1]
        uuid = (f"{b[0:4].hex()}-{b[4:6].hex()}-{b[6:8].hex()}-"
                f"{b[8:10].hex()}-{b[10:16].hex()}")
    return props, vhandle, uuid, _props_from_byte(props)


def decode_ble_flags(flag_value):
    """Décode le champ Flags (AD type 0x01) d'une publicité BLE."""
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
    return results or ["Aucun flag connu activé"]


def classify_address(address, addr_type):
    """Type d'adresse BLE lisible. 'public' = assignée IEEE (OUI constructeur).
    Une adresse 'random' se sous-classe via les 2 bits de poids fort du 1er octet :
    0b11 = statique, 0b01 = résoluble (RPA), 0b00 = non-résoluble (NRPA),
    0b10 = réservé."""
    if not addr_type:
        return "?"
    at = str(addr_type).lower()
    if at == "public":
        return "public (assignée IEEE / OUI constructeur)"
    if at == "random":
        try:
            msb = int(str(address).split(":")[0], 16)
        except (ValueError, AttributeError, IndexError):
            return "random (sous-type indéterminé)"
        kind = {0b11: "statique", 0b01: "résoluble (RPA)",
                0b00: "non-résoluble (NRPA)", 0b10: "réservé"}[(msb >> 6) & 0b11]
        return f"random — {kind}"
    return at


# Catégories « Appearance » (BT SIG) : value >> 6 = catégorie, 6 bits bas = sous-cat.
# Sous-ensemble courant ; une catégorie absente est signalée « inconnue ».
APPEARANCE_CATEGORIES = {
    0x000: "Générique / Inconnu", 0x001: "Téléphone", 0x002: "Ordinateur",
    0x003: "Montre", 0x004: "Horloge", 0x005: "Écran", 0x006: "Télécommande",
    0x007: "Lunettes", 0x008: "Tag", 0x009: "Porte-clés", 0x00A: "Lecteur multimédia",
    0x00B: "Lecteur code-barres", 0x00C: "Thermomètre",
    0x00D: "Capteur fréquence cardiaque", 0x00E: "Tension artérielle",
    0x00F: "Périphérique HID", 0x010: "Glucomètre", 0x011: "Capteur course/marche",
    0x012: "Cyclisme", 0x031: "Oxymètre de pouls", 0x033: "Balance / poids",
    0x051: "Capteur extérieur",
}


def decode_appearance(value):
    """Décode le champ Appearance (16 bits) en catégorie lisible, ou None."""
    if value is None:
        return None
    try:
        value = int(value)
    except (TypeError, ValueError):
        return None
    cat = (value >> 6) & 0x3FF
    sub = value & 0x3F
    name = APPEARANCE_CATEGORIES.get(cat, "catégorie inconnue")
    s = f"0x{value:04x} — {name}"
    if sub:
        s += f" (sous-catégorie {sub})"
    return s


# ------------------------------------------- Company IDs (manufacturer data)

# Sous-ensemble de la liste officielle BT SIG "Assigned Numbers / Company
# Identifiers". Volontairement partiel (vendors courants) : un ID absent est
# signalé "inconnu" plutôt que deviné. Réf : bluetooth.com/specifications/assigned-numbers.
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
    """Nom du fabricant pour un Company ID (16 bits), ou 'inconnu'."""
    if isinstance(cid, str):
        cid = int(cid, 16)
    return COMPANY_IDS.get(cid, "inconnu")


# ----------------------------------------------- codes d'erreur ATT (audit)

# Bluetooth Core, Vol 3 Part F §3.4.1.1 : code -> nom.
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
# codes qui trahissent une vraie protection de sécurité (vs simple permission)
ATT_SECURITY = {0x05, 0x08, 0x0C, 0x0F}
ATT_PERMISSION = {0x02, 0x03}


def _find_att_code(msg, op):
    """Retrouve un code d'erreur ATT dans le message d'exception (bleak/bluepy).

    Les trois backends le formulent autrement : WinRT donne le nom
    (`InsufficientAuthentication`), BlueZ un nom D-Bus (`NotPermitted`),
    bluepy un `code: N`. `op` ('read'/'write') lève l'ambiguïté de NotPermitted.
    """
    low = msg.lower()
    nospace = re.sub(r"[\s_]", "", low)
    # 1) nom ATT complet (WinRT GattProtocolError, ou texte « write not permitted »)
    for code, name in ATT_ERRORS.items():
        if re.sub(r"\s", "", name.lower()) in nospace:
            return code
    # 2) noms d'erreur D-Bus de BlueZ
    if "notauthorized" in nospace:
        return 0x05
    if "notpermitted" in nospace:
        return 0x03 if op == "write" else 0x02
    if "notsupported" in nospace:
        return 0x06
    if "invalidvaluelength" in nospace:
        return 0x0D
    # 3) bluepy : « code: 5 »
    m = re.search(r"code:?\s*(\d+)", low)
    if m and int(m.group(1)) in ATT_ERRORS:
        return int(m.group(1))
    # 4) code hex près d'un mot d'erreur
    m = re.search(r"(?:error|status|protocol)[^0-9a-fx]*0x([0-9a-f]{2})", low)
    if m and int(m.group(1), 16) in ATT_ERRORS:
        return int(m.group(1), 16)
    return None


def classify_att(exc, op):
    """Exception BLE -> {code, name, category, error}. category : secure/perm/other."""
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
        print(f"[ERREUR] {cmd} -> {e.output}")
        sys.exit(1)


def get_current_mac(iface):
    output = run(f"hciconfig hci{iface}")
    match = re.search(r"BD Address: ([0-9A-Fa-f:]{17})", output)
    if match:
        return match.group(1).upper()
    raise RuntimeError(f"MAC Bluetooth non trouvée sur hci{iface}")


def set_mac(iface, new_mac):
    run(f"sudo hciconfig hci{iface} down")
    run(f"sudo btmgmt --index {iface} public-addr {new_mac}")
    run(f"sudo hciconfig hci{iface} up")
    time.sleep(1)


# ----------------------------------------------------------------- recon

def _adv_details(adv):
    """Infos dépendantes de la plateforme : flags, type d'adresse, connectable,
    appearance (quand la pile les expose)."""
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
    """Motifs 'catch-all' exigés par BlueZ pour le scan passif (API Advertisement
    Monitor). Un OrPattern par type d'AD courant, contenu vide = n'importe quelle
    valeur ; leur union (OR) couvre la quasi-totalité des advertisements réels.
    Sans ces motifs, bleak refuse le mode passif sous Linux."""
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
    """Scan avec bleak -> liste de dicts (même format que bluepy_backend.parse_scan_entry).

    passive=True : écoute pure (aucun SCAN_REQ émis). passive=False : scan actif
    (SCAN_REQ -> SCAN_RSP, récupère souvent le nom complet / données de scan response).
    """
    mode = "passive" if passive else "active"
    kwargs = dict(adapter_kw or {})
    if passive and IS_LINUX:
        # Sous BlueZ, le scan passif passe par l'Advertisement Monitor et exige des
        # or_patterns ; on les ajoute sans écraser l'adaptateur déjà dans 'bluez'.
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


async def scan_ble(mac, timeout, hide_unknown=False, full=False, adapter_kw=None, backend="bleak",
                   iface="0", passive=True):
    mode = "passif" if passive else "actif"
    print(f"Scan BLE {mode} ({backend})... (durée : {timeout}s)")
    if backend == "bluepy":
        # bluepy scanne toujours en actif ; l'option passive ne s'applique qu'à bleak.
        if passive:
            print("[INFO] --backend bluepy ignore le mode passif (scan actif).")
        found = await load_bluepy().scan(timeout, iface)
    else:
        try:
            found = await scan_bleak(timeout, adapter_kw, passive=passive)
        except BLE_ERRORS as e:
            if passive:
                if "experimental" in str(e).lower():
                    print("[INFO] Scan passif indisponible : BlueZ doit tourner en mode "
                          "expérimental (API Advertisement Monitor).")
                    print("        → active 'Experimental = true' dans /etc/bluetooth/main.conf "
                          "puis : sudo systemctl restart bluetooth")
                    print("        → sinon, scan actif immédiat avec --active")
                else:
                    print(f"[INFO] Scan passif refusé ({e}). Réessaie avec --active, ou "
                          "vérifie le mode expérimental BlueZ (voir 'doctor').")
                return
            raise
    if not found:
        print("Aucun périphérique trouvé.")
        return

    if mac is None:
        table = []
        for e in found:
            if hide_unknown and not e["name"]:
                continue
            table.append([e["address"], e["name"] or "<inconnu>", e["addr_type"] or "?",
                          "?" if e["connectable"] is None else e["connectable"], e["rssi"]])
        table.sort(key=lambda r: r[4], reverse=True)
        if full:
            headers = ["Adresse", "Name", "Type", "Connectable", "RSSI (dBm)"]
            print(tabulate(table, headers=headers, tablefmt="fancy_grid"))
        else:
            print(tabulate([[r[0], r[1], r[4]] for r in table],
                           headers=["Adresse", "Name", "RSSI (dBm)"], tablefmt="fancy_grid"))
        return

    for e in found:
        if e["address"] != mac.upper():
            continue
        flags = e["flags"]
        appearance = decode_appearance(e.get("appearance"))
        print(f"Adresse       : {e['address']}")
        print(f"Nom           : {e['name'] or '<inconnu>'}")
        print(f"Type d'adresse: {classify_address(e['address'], e['addr_type'])}")
        print(f"Connectable   : {'?' if e['connectable'] is None else e['connectable']}")
        print(f"Flags         : {', '.join(decode_ble_flags(flags)) if flags is not None else 'Aucun flag'}")
        print(f"Appearance    : {appearance or '-'}")
        print(f"RSSI          : {e['rssi']} dBm")
        print(f"TX power      : {str(e['tx_power']) + ' dBm' if e['tx_power'] is not None else '-'}")
        # UUIDs de service groupés par largeur (16 / 32 / 128 bits).
        by_width = {16: [], 32: [], 128: []}
        for width, label in categorize_uuids(e["service_uuids"]):
            by_width[width].append(label)
        if any(by_width.values()):
            print("UUIDs service :")
            for width in (16, 32, 128):
                if by_width[width]:
                    print(f"  - {width} bits : {', '.join(by_width[width])}")
        else:
            print("UUIDs service : -")
        for cid, data in e["manufacturer_data"].items():
            print(f"Manufacturer 0x{cid:04x} ({company_name(cid)}) : {bytes(data).hex()}")
        for uuid, data in e["service_data"].items():
            print(f"Service data {uuid} : {fmt_value(data)}")
        return
    print(f"{mac} non trouvé pendant le scan.")


# ------------------------------------------------------- résolution cible

def resolve(client, handle=None, uuid=None):
    """Retourne ('char', obj) ou ('desc', obj) pour un handle ou un UUID."""
    services = client.services
    if uuid is not None:
        char = services.get_characteristic(uuid)
        if char is None:
            raise BleakError(f"Aucune caractéristique avec l'UUID {uuid}")
        return "char", char

    char = services.get_characteristic(handle)
    if char is not None:
        return "char", char
    desc = services.get_descriptor(handle)
    if desc is not None:
        return "desc", desc
    # Le numéro de bleak n'est pas portable : selon le stack, une caractéristique
    # est numérotée à sa DÉCLARATION (Linux/BlueZ) ou à sa VALEUR. Mais la spec
    # (Core Vol 3 Part G §3.3) impose que la valeur suive IMMÉDIATEMENT la
    # déclaration : handle_valeur = handle_déclaration + 1, toujours. On lève donc
    # l'ambiguïté avec cette règle au lieu de refuser.
    below = services.get_characteristic(handle - 1)  # H = valeur de (H-1) ?
    if below is not None:
        # H suit une déclaration -> H est forcément son attribut de VALEUR.
        print(f"[INFO] 0x{handle:04x} = handle de VALEUR de la caractéristique "
              f"{uuid_label(below.uuid)} (déclarée à 0x{below.handle:04x}). "
              f"Lecture de sa valeur.")
        return "char", below
    above = services.get_characteristic(handle + 1)  # H = déclaration, valeur à H+1 ?
    if above is not None:
        print(f"[INFO] 0x{handle:04x} = DÉCLARATION de {uuid_label(above.uuid)} "
              f"(valeur à 0x{above.handle + 1:04x}). Lecture de la valeur.")
        return "char", above
    raise BleakError(
        f"Aucune caractéristique ni descripteur au handle 0x{handle:04x}. "
        f"Si c'est un handle CACHÉ (vu par « audit sweep »), lis-le en brut : "
        f"« read --brut 0x{handle:04x} » (lecture ATT directe, bluepy).")


def notify_target(client, kind, obj):
    """Caractéristique à laquelle s'abonner (un CCCD renvoie vers sa caractéristique)."""
    if kind == "desc":
        return client.services.get_characteristic(obj.characteristic_handle)
    return obj


# --------------------------------------------------------------- commandes

SIG_BASE = "-0000-1000-8000-00805f9b34fb"
SHORT_NAMES = {"2902": "CCCD (notif/indic on-off)", "2901": "User Description",
               "2900": "Extended Properties"}


def uuid_label(u, show_all=False):
    """UUID court + nom lisible (table du Bluetooth SIG fournie par bleak).

    0x1800 -> "0x1800 Generic Access Profile" ; UUID propriétaire 128 bits
    -> tronqué (ou complet avec --all).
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
    """Répartit des UUID (bleak les fournit en 128 bits) par largeur SIG :
    16 ou 32 bits (base SIG 0000...-0000-1000-8000-00805f9b34fb) ou 128 bits
    (propriétaire). Renvoie [(largeur, label), ...], ordre préservé, sans doublon."""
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


# ------------------------------------------- descripteurs GATT (audit niveau desc.)

# Types du Characteristic Presentation Format (0x2904) ; sous-ensemble courant.
PRES_FORMAT_TYPES = {
    0x01: "boolean", 0x04: "uint8", 0x06: "uint16", 0x08: "uint32", 0x0A: "uint48",
    0x0C: "uint64", 0x0E: "sint8", 0x10: "sint16", 0x12: "sint32", 0x14: "sint64",
    0x19: "utf8s", 0x1A: "utf16s", 0x25: "float32", 0x26: "float64",
}

# Namespace du champ Description (0x2904). Seul le SIG est publiquement défini.
PRES_FORMAT_NS = {0x01: "Bluetooth SIG"}


def _sig16_name(code):
    """Nom SIG d'un UUID 16 bits (ex. une unité GATT 0x27xx), ou None si inconnu.
    Résolu via la table de bleak — aucune valeur codée en dur ici."""
    name = uuidstr_to_str(f"0000{code:04x}{SIG_BASE}")
    return name if name and name != "Unknown" else None


def decode_cccd(raw):
    """Client Characteristic Configuration (0x2902) : bit0 = notif, bit1 = indic."""
    if not raw:
        return "vide"
    v = int.from_bytes(raw[:2], "little")
    bits = []
    if v & 0x0001:
        bits.append("notifications ON")
    if v & 0x0002:
        bits.append("indications ON")
    return ", ".join(bits) if bits else "désactivé (off)"


def decode_presentation_format(raw):
    """Characteristic Presentation Format (0x2904) : 7 octets
    (format, exposant signé, unité, namespace, description).

    L'unité est un UUID 16 bits SIG (0x27xx) résolu en nom lisible ; le namespace
    0x01 = Bluetooth SIG. Le champ Description est une énumération propre au
    namespace (0x0000 = sans objet) ; pour le SIG les autres codes sont laissés
    en hexa (table « GATT Namespace Descriptors » de l'Assigned Numbers)."""
    if len(raw) < 7:
        return f"incomplet ({raw.hex()})"
    fmt = raw[0]
    exp = int.from_bytes(raw[1:2], "little", signed=True)
    unit = int.from_bytes(raw[2:4], "little")
    ns = raw[4]
    desc = int.from_bytes(raw[5:7], "little")
    if unit == 0x0000:
        unit_txt = "0x0000 (aucune)"
    else:
        unit_name = _sig16_name(unit)
        unit_txt = f"0x{unit:04x}" + (f" {unit_name}" if unit_name else "")
    ns_txt = f"0x{ns:02x}" + (f" {PRES_FORMAT_NS[ns]}" if ns in PRES_FORMAT_NS else "")
    if desc == 0x0000:
        desc_txt = "0x0000 (sans objet)"
    elif ns == 0x01:
        desc_txt = f"0x{desc:04x} (description SIG — cf. Assigned Numbers)"
    else:
        desc_txt = f"0x{desc:04x}"
    return (f"type={PRES_FORMAT_TYPES.get(fmt, f'0x{fmt:02x}')}, exposant={exp}, "
            f"unité={unit_txt}, namespace={ns_txt}, description={desc_txt}")


def decode_ext_properties(raw):
    """Characteristic Extended Properties (0x2900) : bit0 = reliable-write,
    bit1 = writable-auxiliaries."""
    v = int.from_bytes(raw[:2], "little") if raw else 0
    bits = []
    if v & 0x0001:
        bits.append("reliable-write")
    if v & 0x0002:
        bits.append("writable-auxiliaries")
    return ", ".join(bits) or "aucune"


def _desc_short(uuid):
    """UUID 16 bits d'un descripteur SIG (ex. '2902'), ou None si propriétaire."""
    u = str(uuid).lower()
    return u[4:8] if (u.endswith(SIG_BASE) and u.startswith("0000")) else None


def decode_descriptor(uuid, raw):
    """Décode un descripteur GATT bien connu en texte lisible ; sinon hex/texte."""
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


# propriété bleak -> lettre ; chaque lettre a sa position fixe dans la colonne
PROP_ABBR = {
    "read": "R", "write": "W", "write-without-response": "w", "notify": "N",
    "indicate": "I", "broadcast": "B", "authenticated-signed-writes": "S",
    "extended-properties": "X", "reliable-write": "r", "writable-auxiliaries": "a",
}


def fit_last_column(table, headers):
    """Tronque la dernière colonne pour que le tableau tienne dans le terminal."""
    term = shutil.get_terminal_size(fallback=(200, 24)).columns
    ncols = len(headers)
    widths = [max(len(line) for row in table + [headers] for line in str(row[i]).split("\n"))
              for i in range(ncols - 1)]
    # bordure "│ x " par colonne + "│" final ; padding tabulate désactivé (MIN_PADDING = 0)
    room = max(20, term - sum(widths) - 3 * ncols - 2)
    for row in table:
        v = str(row[-1])
        if len(v) > room:
            row[-1] = v[:room - 1] + "…"


async def show_info(client, show_all=False, show_desc=False, compact=False):
    def short(u):
        return uuid_label(u, show_all)

    rows = []  # (service, carac, handle, handle gatttool, propriétés, valeur)
    # Tri par handle : la découverte bleak ne garantit aucun ordre.
    for svc in sorted(client.services, key=lambda s: s.handle):
        first = True
        for char in sorted(svc.characteristics, key=lambda c: c.handle):
            value = ""
            if "read" in char.properties:
                try:
                    value = fmt_value(await client.read_gatt_char(char))
                except Exception as e:
                    value = f"[Erreur] {e}"
            rows.append((short(svc.uuid) if first else "", short(char.uuid),
                         f"0x{char.handle:04x}", f"0x{char.handle + 1:04x}",
                         set(char.properties), value))
            first = False
            if show_desc:
                for desc in char.descriptors:
                    try:
                        dval = fmt_value(await client.read_gatt_descriptor(desc.handle))
                    except Exception as e:
                        dval = f"[Erreur] {e}"
                    rows.append(("", f" └ {short(desc.uuid)}", f"0x{desc.handle:04x}",
                                 f"0x{desc.handle:04x}", set(), dval))

    # une seule colonne : une position fixe par propriété présente sur
    # l'appareil, pour que les lettres s'alignent (R W / RW N / R  I ...)
    present = set().union(*(r[4] for r in rows)) if rows else set()
    props = [p for p in PROP_ABBR if p in present]
    def cell(ps):
        s = " ".join(PROP_ABBR[p] if p in ps else " " for p in props)
        return s if s.strip() else ""
    table = [[*r[:4], cell(r[4]), r[5]] for r in rows]
    headers = ["Service", "Caractéristique", "Handle", "val.≈+1", "Props", "Valeur"]
    if not show_all:
        fit_last_column(table, headers)
    tabulate_module.MIN_PADDING = 0
    tabulate_module.PRESERVE_WHITESPACE = True
    print(tabulate(table, headers=headers, tablefmt="rounded_outline" if compact else "rounded_grid"))
    print("Props : " + "  ".join(f"{PROP_ABBR[p]}={p}" for p in props))
    print("val.≈+1 : handle de valeur supposé (déclaration+1), à vérifier — l'outil accepte "
          "les deux numéros (voir « Handle » ci-dessus).")
    if not show_all:
        print("Valeurs tronquées à la largeur du terminal : --all pour tout afficher.")


async def _raw_read_handle(client, h):
    """Lecture ATT brute d'un handle par son numéro (bluepy : readCharacteristic).
    Contourne la découverte GATT -> lit n'importe quel handle, même caché.
    Renvoie (data|None, err_info|None). err_info = classify_att(...) si refus."""
    try:
        return bytes(await client.read_gatt_descriptor(h)), None
    except Exception as e:  # noqa: BLE001 — bluepy lève btle.BTLEException (hors BleakError)
        return None, classify_att(e, "read")


def _explain_raw_attribute(client, handle, data):
    """Affiche les lignes d'explication (-v) de l'attribut lu en brut.

    Renvoie le handle de valeur à suivre si `data` est une déclaration de
    caractéristique cohérente (0x2803 pointant vers handle+1), sinon None.

    Rappel : une lecture ATT ne renvoie QUE la valeur, jamais le type (l'UUID).
    Pour savoir qu'un handle est un CCCD (0x2902) ou un autre descripteur, et à
    quelle caractéristique il se rattache, on interroge donc la table GATT
    découverte à la connexion (Find Information) — pas les octets lus. Le
    rattachement CCCD -> caractéristique est purement positionnel dans GATT."""
    # 1) déclaration de caractéristique (0x2803) : détectée sur la forme + pointeur.
    decl = _decode_char_declaration(data)
    if decl and decl[1] == handle + 1:
        props, vhandle, uuid, letters = decl
        print(f"  └─ déclaration 0x2803 : caractéristique {uuid}, "
              f"props {'/'.join(letters) or '—'}, valeur à 0x{vhandle:04x}.")
        return vhandle
    # 2) descripteur connu via la table GATT (le type vient de la table, pas du read).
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
        ptxt = (f" de la caractéristique {uuid_label(parent.uuid)} (@0x{parent.handle:04x})"
                if parent is not None else "")
        if _desc_short(desc.uuid) == "2902":  # CCCD : on décode aussi la valeur (2 octets)
            print(f"  └─ CCCD (0x2902){ptxt}.")
            print(f"     valeur = {decode_cccd(data)} "
                  f"(01 00 = notif, 02 00 = indic, 03 00 = les deux, 00 00 = off).")
        else:
            print(f"  └─ descripteur {uuid_label(desc.uuid)}{ptxt}.")
        return None
    # 3) handle hors table (caché) : le type n'est pas connu depuis une lecture brute.
    if len(data) == 2:
        print("  └─ 2 octets : peut-être un CCCD, mais le type n'est pas confirmé — "
              "une lecture ATT ne renvoie pas l'UUID (énumère avec « info » ou Find Information).")
    return None


async def read_raw(client, handle, follow=True, _depth=0, verbose=False):
    """Lit un handle en BRUT et affiche sa valeur.

    Par défaut : affiche seulement la valeur du handle demandé. Avec
    verbose=True (-v), ajoute le décodage de l'attribut : déclaration de
    caractéristique (0x2803) suivie de la lecture de la valeur pointée, ou
    descripteur connu (CCCD 0x2902 et sa caractéristique, etc.)."""
    data, err = await _raw_read_handle(client, handle)
    if err is not None:
        if err["code"] is not None:
            print(f"0x{handle:04x} : {err['name']} (0x{err['code']:02x}) — "
                  f"l'attribut existe mais refuse la lecture.")
        else:
            print(f"0x{handle:04x} : lecture impossible ({err['error']}).")
        return
    print(f"0x{handle:04x} : {read_display(data)}")
    if not verbose:
        return
    vhandle = _explain_raw_attribute(client, handle, data)
    if vhandle is not None and follow and _depth == 0:  # suivre le pointeur de déclaration
        print(f"  → lecture de la valeur à 0x{vhandle:04x} :")
        await read_raw(client, vhandle, follow=False, _depth=1, verbose=True)


async def read_char(client, handle, uuid, count=1, raw=False, verbose=False):
    if raw:
        if handle is None:
            print("[ERREUR] --brut exige un handle (positionnel ou --hex), pas --uuid.")
            return
        await read_raw(client, handle, verbose=verbose)
        return
    if verbose:
        print("[INFO] -v n'ajoute du détail qu'avec --brut (lecture ATT brute).")
    kind, obj = resolve(client, handle, uuid)

    async def read_once():
        if kind == "desc":
            return await client.read_gatt_descriptor(obj.handle)
        return await client.read_gatt_char(obj)

    if count <= 1:
        print(read_display(await read_once()))
        return

    # N lectures sur la même connexion ; on signale chaque changement de valeur
    t0 = time.monotonic()
    previous = None
    for i in range(1, count + 1):
        text = read_display(await read_once())
        if text != previous:
            if previous is not None:
                print(" " * 40, end="\r")
            print(f"Lecture {i} : {text}", flush=True)
            previous = text
        if i % 25 == 0 and i < count:
            print(f"  ... {i}/{count}", end="\r", flush=True)
    print(" " * 40, end="\r")
    print(f"{count} lectures en {time.monotonic() - t0:.1f}s. Dernière valeur : {previous}")


async def wait_notifications(client, char, duration):
    def handler(sender, data):
        print(f"[0x{char.handle:04x}] Notification : {fmt_value(data)}", flush=True)

    props = char.properties
    if "notify" not in props and "indicate" not in props:
        reason = f"n'annonce ni notify ni indicate ({','.join(props)})"
    elif not any(str(d.uuid).lower().startswith("00002902") for d in char.descriptors):
        # notify/indicate annoncé, mais pas de CCCD (0x2902) où écrire l'abonnement
        reason = f"annonce {','.join(props)} mais n'a pas de CCCD (0x2902)"
    else:
        await client.start_notify(char, handler)
        return True

    if getattr(client, "accepts_unsolicited", False):
        # bluepy : rien à écrire, mais les notifications reçues sont transmises quand même
        print(f"[INFO] 0x{char.handle:04x} {reason} : pas d'abonnement possible, "
              "écoute des notifications non sollicitées (bluepy).")
        await client.start_notify(char, handler, enable_cccd=False)
        return True
    print(f"[ATTENTION] 0x{char.handle:04x} {reason} : impossible de s'y abonner. "
          "Le système ignore les notifications non sollicitées "
          "(sous Linux : --backend bluepy, ou gatttool --listen).")
    return False


async def listen_loop(duration):
    if duration > 0:
        await asyncio.sleep(duration)
    else:
        while True:
            await asyncio.sleep(5)
            print("⏳ En attente...", flush=True)


async def write_char(client, handle, uuid, data, hex_data=False, listen=False,
                     no_response=False, duration=0):
    kind, obj = resolve(client, handle, uuid)
    value = bytes.fromhex(data) if hex_data else data.encode("utf-8")

    subscribed = False
    if listen:
        # s'abonner AVANT d'écrire, sinon on rate la notification
        target = notify_target(client, kind, obj)
        try:
            subscribed = await wait_notifications(client, target, duration)
        except Exception as e:
            print(f"[ATTENTION] abonnement impossible : {e}")

    if kind == "desc":
        await client.write_gatt_descriptor(obj.handle, value)
    else:
        await client.write_gatt_char(obj, value, response=not no_response)
    print("Écriture réussie.")

    if subscribed:
        target = notify_target(client, kind, obj)
        print(f"📡 Écoute des notifications de 0x{target.handle:04x}... "
              f"({f'{duration:g}s' if duration > 0 else 'Ctrl+C pour quitter'})", flush=True)
        try:
            await listen_loop(duration)
        finally:
            await stop_notify_quietly(client, target)


async def listen(client, handles, uuids, duration=0):
    """Écoute les notifications/indications de UNE ou PLUSIEURS caractéristiques
    sur une seule connexion. Chaque notification est préfixée de son handle."""
    specs = [(h, None) for h in (handles or [])] + [(None, u) for u in (uuids or [])]
    if not specs:
        print("[ERROR] Indiquez au moins un handle (ex : listen <mac> 0x3f 0x47) ou --uuid.")
        return
    targets, seen = [], set()
    for h, u in specs:
        try:
            kind, obj = resolve(client, h, u)
        except BleakError as e:
            print(f"[ATTENTION] cible {h if h is not None else u} introuvable : {e}")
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
            print(f"[ATTENTION] abonnement 0x{char.handle:04x} impossible : {e}")
    if not subscribed:
        print("Aucun abonnement actif.")
        return

    hs = ", ".join(f"0x{c.handle:04x}" for c in subscribed)
    print(f"📡 Écoute de {len(subscribed)} caractéristique(s) : {hs}... "
          f"({f'{duration:g}s' if duration > 0 else 'Ctrl+C pour quitter'})", flush=True)
    try:
        await listen_loop(duration)
    finally:
        for char in subscribed:
            await stop_notify_quietly(client, char)


def parse_range(value: str):
    """'0-255', '0x00-0xff' ou '10' -> (début, fin) inclus."""
    a, _, b = value.partition("-")
    start = int(a, 0)
    end = int(b, 0) if b else start
    if start < 0 or end < start:
        raise argparse.ArgumentTypeError(f"plage invalide : {value}")
    return start, end


def brute_payloads(rng, width, wordlist, hex_data):
    """Génère (libellé, octets) à essayer."""
    if wordlist:
        with open(wordlist, encoding="utf-8") as f:
            for line in f:
                word = line.rstrip("\r\n")
                if word:
                    yield word, bytes.fromhex(word) if hex_data else word.encode("utf-8")
        return
    start, end = rng
    if end >= 256 ** width:
        raise ValueError(f"fin de plage 0x{end:x} trop grande pour {width} octet(s) (--bytes)")
    for i in range(start, end + 1):
        yield f"0x{i:0{width * 2}x}", i.to_bytes(width, "big")


async def brute(client, handle, uuid, rng=(0, 255), width=1, wordlist=None, hex_data=False,
                check=None, match=None, no_response=False, delay=0.0, stop=False, quiet=False):
    """Écrit chaque valeur, relit après chacune et affiche ce qui se passe pour toutes."""
    if not wordlist and rng[1] >= 256 ** width:
        raise ValueError(f"fin de plage 0x{rng[1]:x} trop grande pour {width} octet(s) (--bytes)")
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
    print(f"Valeur initiale de 0x{cobj.handle:04x} : {previous}")
    print("Légende : ★ = réponse différente de la précédente"
          + (f", ✅ = matche /{match}/" if pattern else "")
          + (" | arrêt au premier " + ("match" if pattern else "changement") if stop else ""),
          flush=True)

    t0 = time.monotonic()
    results = {}  # réponse -> liste des valeurs essayées qui l'ont produite
    tried = 0
    for label, value in brute_payloads(rng, width, wordlist, hex_data):
        try:
            await write(value)
            if delay:
                await asyncio.sleep(delay)
            text = fmt_value(await read_back())
        except BLE_ERRORS as e:
            if not client.is_connected:
                print(f"[ERREUR] connexion perdue après {tried} essais ({label}).")
                break
            text = f"[ERREUR] {e}"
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

    print(f"\n{tried} essais en {time.monotonic() - t0:.1f}s, "
          f"{len(results)} réponse(s) différente(s) :")
    rows = []
    for text, labels in sorted(results.items(), key=lambda kv: len(kv[1])):
        shown = ", ".join(labels[:6]) + (f", … (+{len(labels) - 6})" if len(labels) > 6 else "")
        rows.append([len(labels), shown, text])
    print(tabulate(rows, headers=["Nb", "Valeurs envoyées", "Réponse"], tablefmt="rounded_outline",
                   disable_numparse=True))


def _length_candidates(mtu, att_single, cur, max_len):
    """Longueurs d'écriture à sonder aux bornes (dédupliquées, triées, bornées)."""
    cands = {0, 1, 2, 20, att_single, att_single + 1, mtu, 244, 512, 513}
    if cur is not None:
        cands.update({cur, cur + 1})
    return sorted(n for n in cands if 0 <= n <= max_len)


def _length_note(n, mtu, att_single, cur):
    notes = []
    if n == 0:
        notes.append("écriture vide")
    if cur is not None and n == cur:
        notes.append("longueur actuelle")
    if n == att_single:
        notes.append("max 1 paquet ATT (MTU-3)")
    elif n == att_single + 1:
        notes.append("1er octet en long-write")
    if n == mtu:
        notes.append("= MTU")
    if n == 512:
        notes.append("max attribut BLE")
    elif n > 512:
        notes.append("> max attribut (512)")
    return ", ".join(notes)


async def brute_lengths(client, handle, uuid, no_response=False, delay=0.0, max_len=513):
    """Sonde la robustesse d'une écriture en variant la LONGUEUR du payload
    (0, 1, MTU-3, >MTU, 512, 513…) plutôt que la valeur. Détecte les erreurs
    ATT par longueur et un crash/déconnexion éventuel de l'appareil."""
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
    print(f"Test de bornes de longueur sur {target} (MTU {mtu}, max 1 paquet ATT = "
          f"{att_single} o){' — valeur actuelle : ' + str(cur) + ' o' if cur is not None else ''}")
    print("⚠️ Écriture réelle : ne vise qu'un handle sûr (ex. 0x2b submit), jamais un flag.\n")

    rows, crashed = [], False
    for n in _length_candidates(mtu, att_single, cur, max_len):
        payload = bytes((0x41 + (i % 26)) for i in range(n))  # motif ABC… visible
        note = _length_note(n, mtu, att_single, cur)
        try:
            await write(payload)
            status = "✓ accepté"
        except BLE_ERRORS as e:
            if not client.is_connected:
                rows.append([n, note, "💥 DÉCONNEXION (crash probable)"])
                crashed = True
                break
            info = classify_att(e, "write")
            status = (f"✗ 0x{info['code']:02x} {info['name']}" if info["code"] is not None
                      else f"✗ {str(e)[:40]}")
        if not client.is_connected:
            rows.append([n, note, "💥 DÉCONNEXION après écriture"])
            crashed = True
            break
        rows.append([n, note, status])
        if delay:
            await asyncio.sleep(delay)

    print(tabulate(rows, headers=["Longueur (o)", "Borne", "Résultat"],
                   tablefmt="rounded_grid", disable_numparse=True))
    ok = sum(1 for r in rows if r[2].startswith("✓"))
    print(f"\n{len(rows)} longueur(s) testée(s) : {ok} acceptée(s), "
          f"{len(rows) - ok} rejetée(s)/anormale(s).")
    if crashed:
        print("💥 L'appareil s'est déconnecté sur une longueur donnée : dépassement de "
              "buffer probable (le handle n'en valide pas la taille). Pense à le redémarrer.")
    else:
        print("Aucune déconnexion : l'appareil a encaissé toutes les longueurs testées.")


async def _probe_read(client, char):
    try:
        return {"ok": True, "value": bytes(await client.read_gatt_char(char))}
    except Exception as e:  # noqa: BLE001 — on classe l'erreur, on ne l'avale pas
        return {"ok": False, **classify_att(e, "read")}


async def _probe_write(client, char, payload):
    try:
        await client.write_gatt_char(char, payload, response=True)
        return {"ok": True, "value": payload}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, **classify_att(e, "write")}


def _audit_verdict(props, r, w):
    """Résume l'accès réel d'une caractéristique (sécurité d'abord)."""
    for res in (r, w):
        if res and not res["ok"] and res["category"] == "secure":
            return "secure", f"🔒 protégé — {res['name']}"
    findings = []
    if r and r["ok"]:
        findings.append("lisible en clair" + (" (non annoncé !)" if "read" not in props else ""))
    if w and w["ok"]:
        findings.append("INSCRIPTIBLE en clair" + (" (non annoncé !)" if "write" not in props else ""))
    if findings:
        return "open", "⚠️ " + " + ".join(findings)
    notes = []
    for label, res in (("lecture", r), ("écriture", w)):
        if res and not res["ok"] and res["code"] is not None:
            notes.append(f"{label} : {res['name']}")
        elif res and not res["ok"]:
            notes.append(f"{label} : erreur")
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
        return f"✓ en clair ({n} o)"
    if res["code"] is not None:
        sym = "🔒" if res["category"] == "secure" else "✗"
        short = ATT_ERRORS[res["code"]].replace("Insufficient ", "").replace(" Not Permitted", " interdit")
        return f"{sym} 0x{res['code']:02x} {short}"
    return "✗ erreur"


_SMP_NOTE = ("Note : le mode d'appairage exact (Just Works / Passkey, Legacy / Secure "
             "Connections) vit dans SMP, hors de portée de bleak/bluepy — btmon ou un sniffer.")


def _resolve_audit_chars(client, handles, uuids, as_json):
    """Résout les caractéristiques à auditer (handles/uuids, sinon toutes)."""
    if not (handles or uuids):
        # bleak renvoie les caractéristiques dans l'ordre de découverte (haché) ;
        # on trie par handle croissant pour une lecture naturelle de la table.
        return sorted((c for svc in client.services for c in svc.characteristics),
                      key=lambda c: c.handle)
    chars = []
    # en --json, les [INFO] de résolution vont sur stderr pour ne pas casser le flux
    with contextlib.redirect_stdout(sys.stderr if as_json else sys.stdout):
        for h in handles or []:
            kind, obj = resolve(client, h, None)
            if kind == "char":
                chars.append(obj)
            else:
                print(f"[INFO] 0x{h:04x} n'est pas une caractéristique, ignoré.")
        for u in uuids or []:
            chars.append(resolve(client, None, u)[1])
    return chars


async def _audit_pass(client, chars, probe_write, write_payload, show_values):
    """Une passe de sondage sur des caractéristiques déjà résolues. Renvoie (rows, records)."""
    rows, records = [], []
    for char in chars:
        props = set(char.properties)
        r = await _probe_read(client, char)
        w = None
        if probe_write:
            payload = write_payload
            if payload is None and r["ok"] and r.get("value"):
                payload = r["value"]  # réécrit la valeur lue : le moins destructif
            if payload is None:
                w = {"skipped": "non testé (write-only : --probe-data)"}
            else:
                w = await _probe_write(client, char, payload)

        if not client.is_connected:
            print(f"[ERREUR] connexion perdue pendant l'audit de 0x{char.handle:04x}.")
            break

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
    return rows, records


def _print_audit_table(rows, records, probe_write, final_note=True):
    headers = ["Handle", "val.≈+1", "Caractéristique", "Annoncé", "Lecture", "Écriture", "Verdict"]
    tabulate_module.MIN_PADDING = 0
    print(tabulate(rows, headers=headers, tablefmt="rounded_grid"))
    print("Props : " + "  ".join(f"{PROP_ABBR[p]}={p}" for p in PROP_ABBR
                                  if any(PROP_ABBR[p] in row[3] for row in rows)))
    print("val.≈+1 : handle de valeur supposé (déclaration+1), non garanti — l'outil accepte "
          "aussi le handle « Handle ».")
    opens = sum(1 for r in records if r["severity"] == "open")
    secs = sum(1 for r in records if r["severity"] == "secure")
    print(f"\n{len(records)} caractéristique(s) : ⚠️ {opens} accessible(s) en clair, "
          f"🔒 {secs} protégée(s) par la sécurité du lien.")
    if final_note and not probe_write:
        print("Lecture seule (sûr). Utilisez « audit ecriture <mac> <handle> » pour tester l'écriture.")
    if final_note:
        print(_SMP_NOTE)


async def _probe_read_descriptor(client, desc):
    try:
        return {"ok": True, "value": bytes(await client.read_gatt_descriptor(desc.handle))}
    except Exception as e:  # noqa: BLE001 — on classe l'erreur, on ne l'avale pas
        return {"ok": False, **classify_att(e, "read")}


async def _audit_descriptors(client, chars, hide_user_desc=False):
    """Énumère et lit (lecture seule) les descripteurs de chaque caractéristique.
    Décode CCCD / User Description / Presentation Format / Extended Properties.
    Renvoie (rows, records). Les valeurs sont toujours affichées (indépendamment
    de --values) ; seul --masquer-user-desc masque le texte ET le hex des User
    Description (0x2901), contenu libre potentiellement sensible.

    Corrèle aussi le descripteur Extended Properties (0x2900) avec le bit
    'extended-properties' (X) de la déclaration : signale X annoncé sans 0x2900,
    et 0x2900 présent sans X annoncé."""
    rows, records = [], []
    for char in chars:
        announces_x = "extended-properties" in set(char.properties)
        has_2900 = any(_desc_short(d.uuid) == "2900" for d in char.descriptors)
        char_name = uuid_label(char.uuid)
        # nom + handle de la caractéristique, affiché une fois (les descripteurs
        # suivants restent groupés dessous, colonne vide)
        pending = f"{char_name}\n0x{char.handle:04x}"
        # anomalie : bit X annoncé dans la déclaration mais descripteur 0x2900 absent
        if announces_x and not has_2900:
            note = "⚠ bit 'extended-properties' (X) annoncé, mais aucun descripteur 0x2900"
            rows.append([pending, "—", "0x2900 (attendu)", "✗ absent", note])
            pending = ""
            records.append({"char_handle": char.handle, "char_uuid": str(char.uuid),
                            "char_name": char_name, "handle": None,
                            "uuid": None, "name": "Extended Properties (attendu)",
                            "read": None, "decoded": None,
                            "anomaly": "ext_props_announced_without_2900"})
        for desc in char.descriptors:
            r = await _probe_read_descriptor(client, desc)
            if not client.is_connected:
                print(f"[ERREUR] connexion perdue pendant la lecture des descripteurs "
                      f"de 0x{char.handle:04x}.")
                return rows, records
            short = _desc_short(desc.uuid)
            masked = short == "2901" and hide_user_desc
            anomaly = None
            if r["ok"]:
                if masked:
                    decoded = f"User Description ({len(r['value'])} o) — masqué"
                else:
                    decoded = decode_descriptor(desc.uuid, r["value"])
                # anomalie : 0x2900 présent mais bit X non annoncé dans la déclaration
                if short == "2900" and not announces_x:
                    decoded += "  ⚠ présent sans bit X annoncé"
                    anomaly = "ext_props_2900_without_announced_x"
                access = f"✓ ({len(r['value'])} o)"
            else:
                decoded = "—"
                access = _probe_cell(r, False)
            rows.append([pending, f"0x{desc.handle:04x}",
                         uuid_label(desc.uuid), access, decoded])
            pending = ""
            rec = {"char_handle": char.handle, "char_uuid": str(char.uuid),
                   "char_name": char_name, "handle": desc.handle,
                   "uuid": str(desc.uuid), "name": uuid_label(desc.uuid),
                   "read": _json_probe(r, not masked),
                   "decoded": decoded if r["ok"] else None}
            if anomaly:
                rec["anomaly"] = anomaly
            records.append(rec)
    return rows, records


def _print_descriptor_table(rows):
    if not rows:
        print("Aucun descripteur sur les caractéristiques auditées.")
        return
    headers = ["Caractéristique", "Descr.", "Descripteur", "Lecture", "Valeur décodée"]
    tabulate_module.MIN_PADDING = 0
    print(tabulate(rows, headers=headers, tablefmt="rounded_grid"))
    print(f"{len(rows)} ligne(s) — CCCD, User Description, Presentation Format "
          "(unité/namespace/description), Extended Properties décodés (lecture seule). "
          "⚠ = incohérence bit X ↔ descripteur 0x2900.")


def _pair_opened(recs_before, recs_after):
    """Caractéristiques qui n'étaient pas 'open' avant et le sont devenues après appairage."""
    before = {r["handle"]: r for r in recs_before}
    return [ra for ra in recs_after
            if before.get(ra["handle"], {}).get("severity") != "open" and ra["severity"] == "open"]


def _print_pair_diff(recs_before, recs_after):
    opened = _pair_opened(recs_before, recs_after)
    print()
    if opened:
        print(f"➡️  {len(opened)} caractéristique(s) débloquée(s) par l'appairage :")
        for ra in opened:
            print(f"    0x{ra['handle']:04x} ({ra['uuid']}) → {ra['verdict']}")
    else:
        print("➡️  Rien de plus après appairage : le lien chiffré n'a débloqué aucune "
              "caractéristique (ou l'appairage n'a pas abouti).")
    print("   (Toujours appairé — utilisez 'unpair' pour revenir à l'état initial.)")


# ----- audit par niveaux d'engagement (échelle d'escalade) -----
# Du moins intrusif (rien émis) au plus intrusif (modifie l'appareil).
AUDIT_LEVELS = ["passif", "actif", "gatt", "sweep", "appairage", "ecriture"]
_AUDIT_TOUT = ["passif", "actif", "gatt", "appairage"]  # 'tout' = observation bleak, sans écriture (sweep reste explicite : bluepy)
_AUDIT_CONN = {"gatt", "sweep", "appairage", "ecriture"}  # niveaux exigeant une connexion
_AUDIT_SCAN = {"passif", "actif"}                         # niveaux sans connexion

_AUDIT_BANNERS = {
    "passif": "🟢 PASSIF — écoute advertising (aucun paquet émis)",
    "actif": "🟡 ACTIF — scan actif (SCAN_REQ émis, pas de connexion)",
    "gatt": "⚡ GATT — connexion + lecture des caractéristiques (visible de l'appareil)",
    "sweep": "🔍 SWEEP — balayage ATT brut par handle : révèle les attributs cachés (bluepy)",
    "appairage": "🔐 APPAIRAGE — appairage SMP puis ré-audit (ce que le lien chiffré débloque)",
    "ecriture": "✍️  ÉCRITURE — probe d'écriture encadré (modifie l'appareil)",
}


def parse_audit_levels(spec):
    """'gatt' | 'passif,gatt' | 'tout' → liste ordonnée canoniquement, [] d'inconnus.
    'tout' s'étend à passif,actif,gatt,appairage (l'écriture reste explicite)."""
    raw = [s.strip().lower() for s in spec.split(",") if s.strip()]
    expanded = []
    for s in raw:
        expanded.extend(_AUDIT_TOUT if s == "tout" else [s])
    bad = [s for s in expanded if s not in AUDIT_LEVELS]
    if bad:
        return None, bad
    return [lvl for lvl in AUDIT_LEVELS if lvl in expanded], []


def _audit_banner(level, as_json=False):
    print(f"\n═══ {_AUDIT_BANNERS[level]} ═══", file=sys.stderr if as_json else sys.stdout)


def _print_bluepy_pair_help():
    print("[INFO] Le niveau 'appairage' n'est pas disponible avec --backend bluepy : bluepy n'a "
          "pas d'API d'appairage (SMP est géré par bluetoothd, pas exposé par bluepy).")
    print("        Sous Linux, deux options :")
    print("          • rester sur bleak (défaut) : il gère l'appairage nativement —")
    print("            retirez simplement '--backend bluepy'.")
    print("          • faire l'appairage à la main avec bluetoothctl, puis ré-auditer :")
    print("              audit gatt <mac>               (avant : accès en clair)")
    print("              bluetoothctl pair <mac>        (appairage ; agent requis si Passkey)")
    print("              audit gatt <mac>               (après : ce que le lien chiffré ouvre)")
    print("              bluetoothctl remove <mac>      (revenir à l'état non appairé)")
    print("        BlueZ garde le bonding au niveau du démon : la prochaine connexion bluepy "
          "profite du lien chiffré. (bluetoothctl est interactif hors Just Works.)")


# ----- SMP via btmon (capture locale de l'appairage, sans sniffer radio) -----

_SMP_IO_CAPS = {0x00: "DisplayOnly", 0x01: "DisplayYesNo", 0x02: "KeyboardOnly",
                0x03: "NoInputNoOutput", 0x04: "KeyboardDisplay"}


def _parse_smp_text(text):
    """Parse la sortie texte de `btmon -r` : extrait les PDU SMP Pairing
    Request/Response (IO capability, flags d'auth, taille de clé max) et détecte
    les PDU LE Secure Connections (Public Key / DHKey Check) et un échec éventuel."""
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
    """Déduit la méthode d'appairage des IO capabilities + flag MITM (approx. de
    la table d'association du cœur BT)."""
    if not req["mitm"] and not resp["mitm"]:
        return "Just Works (aucun MITM requis)"
    if req["io"] == "NoInputNoOutput" or resp["io"] == "NoInputNoOutput":
        return "Just Works (un côté NoInputNoOutput)"
    yesno = {"DisplayYesNo", "KeyboardDisplay"}
    if sc and req["io"] in yesno and resp["io"] in yesno:
        return "Numeric Comparison"
    return "Passkey Entry"


def _smp_summary(parsed):
    """Lignes lisibles à partir d'un dict parsé par _parse_smp_text."""
    req, resp = parsed["req"], parsed["resp"]
    lines = []
    if parsed["failed"]:
        lines.append(f"⚠️ Appairage SMP échoué — {parsed['failed']}")
    if not req or not resp:
        lines.append("PDU Pairing Request/Response non capturés "
                     "(pas d'échange SMP, ou btmon n'a pas tourné au bon moment).")
        return lines
    sc = req["sc"] and resp["sc"]
    sc_note = " (confirmé : Public Key/DHKey vus)" if sc and (parsed["public_key"] or parsed["dhkey"]) else ""
    keys = [k for k in (req["keysize"], resp["keysize"]) if k is not None]
    lines.append(f"Méthode d'appairage   : {_smp_method(req, resp, sc)}")
    lines.append(f"LE Secure Connections : {'oui' if sc else 'non (Legacy)'}{sc_note}")
    lines.append(f"Taille de clé négociée: {min(keys)} octets" if keys else "Taille de clé         : ?")
    lines.append(f"Bonding               : {'oui' if req['bonding'] and resp['bonding'] else 'non'}")
    lines.append(f"IO capabilities       : initiateur={req['io']}, répondeur={resp['io']}")
    return lines


async def _capture_smp(iface, pair_coro):
    """Lance btmon pendant l'appairage (pair_coro) et parse les PDU SMP capturés
    localement — pas de sniffer radio. btmon exige root : lancer tout l'outil en
    `sudo` (le site-packages --user est rajouté au path pour retrouver bleak).
    Renvoie le dict parsé, ou None. `pair_coro` est awaité exactement une fois."""
    if not shutil.which("btmon"):
        print("[INFO] --smp : btmon introuvable (paquet 'bluez'). Appairage sans capture SMP.")
        await pair_coro
        return None
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("[INFO] --smp : btmon exige root. Relance la commande avec sudo "
              "(ex. « sudo python3 ble_tools.py audit appairage <mac> --smp »). "
              "Appairage sans capture SMP.")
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
            print(f"[INFO] --smp : lancement de btmon impossible ({e}). Sans capture SMP.")
            await pair_coro
            return None
        await asyncio.sleep(0.5)  # laisser btmon s'attacher à la socket monitor
        if proc.poll() is not None:  # btmon a quitté aussitôt → droits insuffisants
            err = (proc.stderr.read() or b"").decode("utf-8", "replace").strip()
            print(f"[INFO] --smp : btmon n'a pas pu capturer ({err or 'permission'}). "
                  "Appairage sans capture SMP.")
            proc = None
            await pair_coro
            return None
        await pair_coro
        await asyncio.sleep(0.4)  # laisser les derniers PDU s'écrire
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
        print(f"[INFO] --smp : rendu btmon impossible ({e}).")
    finally:
        with contextlib.suppress(OSError):
            os.unlink(cap)
    return parsed


async def _audit_connected(client, args, levels):
    """Exécute les niveaux qui exigent une connexion (gatt / appairage / ecriture),
    dans l'ordre, sur la même connexion. Chaque niveau est indépendant : 'gatt' ne
    fait que lire, 'appairage' appaire puis compare, 'ecriture' sonde l'écriture."""
    as_json = args.json
    chars = _resolve_audit_chars(client, args.handles, args.uuid, as_json)
    if not chars:
        print("Aucune caractéristique à auditer.", file=sys.stderr if as_json else sys.stdout)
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
        if getattr(args, "descripteurs", False):
            drows, drecords = await _audit_descriptors(
                client, chars, getattr(args, "masquer_user_desc", False))
            if as_json:
                results["gatt_descripteurs"] = drecords
            else:
                print("\n── descripteurs ──")
                _print_descriptor_table(drows)

    if "sweep" in levels:
        _audit_banner("sweep", as_json)
        if args.backend != "bluepy":
            print("[REFUS] le niveau 'sweep' exige le backend bluepy (lecture ATT brute par "
                  "handle, impossible via bleak/BlueZ). Relance : sudo python3 ble_tools.py "
                  "audit sweep <mac>", file=sys.stderr if as_json else sys.stdout)
        else:
            records, vides, rng = await _sweep_run(client, getattr(args, "range", None))
            if as_json:
                results["sweep"] = {"attributs": records, "vides": vides, "range": list(rng)}
            else:
                _sweep_print(records, vides, rng)

    if "appairage" in levels:
        _audit_banner("appairage", as_json)
        if args.backend == "bluepy":
            _print_bluepy_pair_help()
        else:
            if not as_json:
                print("── audit avant appairage ──")
            rows_b, recs_b = await _audit_pass(client, chars, False, None, args.values)
            if not as_json:
                _print_audit_table(rows_b, recs_b, False, final_note=False)
                print("\n── appairage ──")
            if getattr(args, "smp", False):
                smp = await _capture_smp(
                    args.iface, pair(client, backend=args.backend, suggest_reaudit=False))
            else:
                smp = None
                await pair(client, backend=args.backend, suggest_reaudit=False)
            if smp is not None and not as_json:
                print("\n── SMP (btmon) ──")
                for ln in _smp_summary(smp):
                    print(f"  {ln}")
            pair_result = {}
            if not client.is_connected:
                print("[INFO] Connexion perdue pendant l'appairage : ré-audit impossible.")
            else:
                if not as_json:
                    print("\n── audit après appairage ──")
                rows_a, recs_a = await _audit_pass(client, chars, False, None, args.values)
                if as_json:
                    opened = [r["handle"] for r in _pair_opened(recs_b, recs_a)]
                    pair_result = {"avant": recs_b, "apres": recs_a, "debloquees": opened}
                else:
                    _print_audit_table(rows_a, recs_a, False, final_note=False)
                    _print_pair_diff(recs_b, recs_a)
                    if smp is None:
                        print(_SMP_NOTE)
            if as_json:
                if smp is not None:
                    pair_result["smp"] = smp
                results["appairage"] = pair_result

    if "ecriture" in levels:
        _audit_banner("ecriture", as_json)
        scoped = bool(args.handles or args.uuid)
        if not scoped and not getattr(args, "ecrire_tout", False):
            print("[REFUS] 'audit ecriture' sans handle écrirait sur TOUTES les caractéristiques : "
                  "sur une cible inconnue, une écriture peut déclencher une action, un reset ou un "
                  "passage en DFU. Indiquez les handles (ex. audit ecriture <mac> 0x2b), "
                  "ou --ecrire-tout pour forcer.", file=sys.stderr if as_json else sys.stdout)
        else:
            rows, records = await _audit_pass(client, chars, True, write_payload, args.values)
            if as_json:
                results["ecriture"] = records
            else:
                _print_audit_table(rows, records, True)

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


async def pair(client, backend="bleak", suggest_reaudit=True):
    """Lance l'appairage SMP. La négociation (Just Works / Passkey / LE Secure
    Connections) est gérée par l'appareil et le système ; on rapporte le résultat.
    Une fois appairé, le lien est chiffré : relancer 'audit' montre ce qui devient
    accessible. suggest_reaudit=False quand l'appelant ré-audite déjà (audit appairage)."""
    if backend == "bluepy":
        print("[INFO] L'appairage n'est pas géré par le backend bluepy. Utilisez le "
              "backend bleak (défaut), ou 'bluetoothctl pair <mac>' sous Linux.")
        return None
    try:
        ok = await client.pair()
    except NotImplementedError:
        print("[INFO] Cette plateforme ne gère pas l'appairage via bleak "
              "(essayez 'bluetoothctl' sous Linux).")
        return None
    except Exception as e:  # erreurs d'appairage très variables selon l'OS/l'appareil
        print(f"[ÉCHEC] Appairage refusé ou impossible : {e}")
        print("        Causes probables : l'appareil ne demande aucune sécurité "
              "(rien à appairer — cf. « 0 protégée » à l'audit) ; il est déjà "
              "appairé (faites 'unpair' d'abord) ; ou il attend une saisie "
              "(Passkey) à confirmer dans la fenêtre du système.")
        return False
    if ok:
        print("[OK] Appairé — le lien est maintenant chiffré." + (
              " Relancez 'audit <mac>' pour comparer ce qui devient accessible."
              if suggest_reaudit else ""))
    else:
        print("[INFO] Appairage non confirmé par le système "
              "(peut-être déjà appairé, ou refusé par l'appareil).")
    return bool(ok)


async def unpair(client, backend="bleak"):
    """Supprime l'appairage/bonding avec l'appareil."""
    if backend == "bluepy":
        print("[INFO] Le dés-appairage n'est pas géré par le backend bluepy. Utilisez "
              "'bluetoothctl remove <mac>' sous Linux.")
        return
    try:
        ok = await client.unpair()
    except NotImplementedError:
        print("[INFO] Cette plateforme ne gère pas le dés-appairage via bleak "
              "(essayez 'bluetoothctl' sous Linux).")
        return
    except Exception as e:
        msg = str(e).lower()
        if "not found" in msg or "does not exist" in msg or "no such" in msg:
            # Appareil absent du registre de l'adaptateur = aucun bond à retirer.
            print("[INFO] Rien à dés-appairer (appareil inconnu de l'adaptateur : "
                  "aucun appairage existant).")
            return
        print(f"[ÉCHEC] Dés-appairage impossible : {e}")
        return
    print("[OK] Dés-appairé." if ok else
          "[INFO] Rien à dés-appairer (aucun appairage existant).")


# ------------------------------------------------------- rapport consolidé

def _gatt_structure(client):
    """Structure GATT (services / caractéristiques / descripteurs) SANS lire
    aucune valeur : uniquement handles, UUID et propriétés annoncées."""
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
    """Assemble le dict rapport (advertising + structure + accès)."""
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
        "tool": "ble_tools report",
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
    out = [f"# Rapport BLE — {t['name'] or '<inconnu>'} ({t['mac']})",
           f"_Généré le {rep['generated_at']} par {rep['tool']}_", "",
           "## Appareil (advertising)", ""]
    adv_rows = [
        ["Nom", t["name"] or "—"],
        ["Type d'adresse", t["addr_type"] or "—"],
        ["Connectable", "—" if t["connectable"] is None else t["connectable"]],
        ["RSSI", "—" if t["rssi"] is None else f"{t['rssi']} dBm"],
        ["TX power", "—" if t["tx_power"] is None else t["tx_power"]],
        ["Flags", ", ".join(t["flags"]) if t["flags"] else "—"],
        ["Services (adv)", ", ".join(t["service_uuids"]) or "—"],
        ["MTU négociée", s["mtu"] if s["mtu"] is not None else "—"],
    ]
    for cid, hexd in t["manufacturer_data"].items():
        adv_rows.append([f"Manufacturer {cid} ({company_name(cid)})", hexd])
    out += [tabulate(adv_rows, headers=["Champ", "Valeur"], tablefmt="github"), ""]

    out += ["## GATT (structure)", ""]
    for svc in rep["gatt"]["services"]:
        out += [f"### {svc['name']}", f"`{svc['uuid']}`", ""]
        rows = [[f"0x{ch['handle']:04x}", ch["name"], _props_letters(ch["properties"]),
                 ", ".join(d["name"] for d in ch["descriptors"]) or "—"]
                for ch in svc["characteristics"]]
        out += [tabulate(rows, headers=["Handle", "Caractéristique", "Props", "Descripteurs"],
                         tablefmt="github"), ""]

    out += ["## Audit d'accès (lecture seule)", ""]
    arows = []
    for r in rep["audit"]:
        rd = r["read"]
        if rd is None:
            acc = "—"
        elif rd["ok"]:
            acc = f"✓ en clair ({rd['length']} o)"
        elif rd.get("att_code") is not None:
            acc = f"0x{rd['att_code']:02x} {rd['att_name']}"
        else:
            acc = "erreur"
        arows.append([f"0x{r['handle']:04x}", uuid_label(r["uuid"]),
                      _props_letters(r["properties"]), acc, r["verdict"]])
    out += [tabulate(arows, headers=["Handle", "Caractéristique", "Annoncé", "Lecture", "Verdict"],
                     tablefmt="github"), ""]

    pr = rep.get("pairing")
    if pr:
        out += ["## Appairage (SMP)", ""]
        if pr["paired"]:
            out.append("- ✅ Appairage réussi — lien chiffré établi.")
        elif pr["paired"] is False:
            out.append("- ❌ Appairage refusé ou échoué.")
        else:
            out.append("- ⚠️ Appairage non confirmé par le système.")
        if not pr["connected_after"]:
            out.append("- Connexion perdue pendant l'appairage (ré-audit impossible).")
        if pr["unlocked"]:
            out.append(f"- ➡️ **{len(pr['unlocked'])}** caractéristique(s) débloquée(s) "
                       "par le lien chiffré :")
            out += [f"  - `0x{u['handle']:04x}` ({u['uuid']}) → {u['verdict']}"
                    for u in pr["unlocked"]]
        elif pr["connected_after"]:
            out.append("- Rien de plus après appairage (aucune caractéristique débloquée).")
        if pr.get("smp"):
            out += ["", "**SMP (btmon) :**"] + [f"- {ln}" for ln in _smp_summary(pr["smp"])]
        if pr["paired"]:
            out.append("\n> ⚠️ `--pair` a appairé l'appareil (bonding). `unpair` pour restaurer.")
        out.append("")

    out += ["## Résumé", "",
            f"- **{s['services']}** services, **{s['characteristics']}** caractéristiques",
            f"- ⚠️ **{s['open']}** accessible(s) en clair, 🔒 **{s['secure']}** "
            "protégée(s) par la sécurité du lien",
            f"- MTU négociée : **{s['mtu'] if s['mtu'] is not None else '?'}**",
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
    """Rapport autonome en HTML (CSS inline, thème clair/sombre). Reprend les
    mêmes sections que le Markdown, enrichi (type d'adresse classifié, UUIDs par
    largeur) et avec un code couleur sur les verdicts d'accès."""
    esc = html.escape
    t, s = rep["target"], rep["summary"]
    title = f"{t['name'] or '<inconnu>'} ({t['mac']})"
    p = [f"<!doctype html><html lang=fr><head><meta charset=utf-8>",
         "<meta name=viewport content='width=device-width,initial-scale=1'>",
         f"<title>Rapport BLE — {esc(title)}</title><style>{_REPORT_CSS}</style></head><body><main>",
         f"<h1>Rapport BLE — {esc(t['name'] or '<inconnu>')}</h1>",
         f"<p class=sub><code>{esc(t['mac'])}</code> · généré le {esc(rep['generated_at'])} "
         f"par {esc(rep['tool'])}</p>"]

    # Badges de résumé
    p.append("<div class=badges>")
    p.append(f"<div class=badge><b>{s['services']}</b>services</div>")
    p.append(f"<div class=badge><b>{s['characteristics']}</b>caractéristiques</div>")
    p.append(f"<div class=badge><b class=sev-open>{s['open']}</b>en clair ⚠️</div>")
    p.append(f"<div class=badge><b class=sev-secure>{s['secure']}</b>protégées 🔒</div>")
    p.append(f"<div class=badge><b>{s['mtu'] if s['mtu'] is not None else '?'}</b>MTU</div>")
    p.append("</div>")

    # Appareil (advertising)
    p.append("<h2>Appareil (advertising)</h2><div class=dl>")

    def dl(k, v):
        p.append(f"<dt>{esc(k)}</dt><dd>{v}</dd>")

    dl("Nom", esc(t["name"] or "—"))
    dl("Type d'adresse", esc(classify_address(t["mac"], t["addr_type"])))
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
            uuid_groups.append(f"{w} bits : " + ", ".join(esc(x) for x in by_w[w]))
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
        p.append("<table><thead><tr><th>Handle</th><th>Caractéristique</th>"
                 "<th>Props</th><th>Descripteurs</th></tr></thead><tbody>")
        for ch in svc["characteristics"]:
            desc = ", ".join(d["name"] for d in ch["descriptors"]) or "—"
            p.append(f"<tr><td><code>0x{ch['handle']:04x}</code></td><td>{esc(ch['name'])}</td>"
                     f"<td><code>{esc(_props_letters(ch['properties']))}</code></td>"
                     f"<td>{esc(desc)}</td></tr>")
        p.append("</tbody></table>")

    # Audit d'accès
    p.append("<h2>Audit d'accès (lecture seule)</h2>")
    p.append("<table><thead><tr><th>Handle</th><th>Caractéristique</th><th>Annoncé</th>"
             "<th>Lecture</th><th>Verdict</th></tr></thead><tbody>")
    for r in rep["audit"]:
        rd = r["read"]
        if rd is None:
            acc = "—"
        elif rd["ok"]:
            acc = f"✓ en clair ({rd['length']} o)"
        elif rd.get("att_code") is not None:
            acc = f"0x{rd['att_code']:02x} {rd['att_name']}"
        else:
            acc = "erreur"
        sev = {"open": "sev-open", "secure": "sev-secure"}.get(r["severity"], "sev-none")
        p.append(f"<tr><td><code>0x{r['handle']:04x}</code></td><td>{esc(uuid_label(r['uuid']))}</td>"
                 f"<td><code>{esc(_props_letters(r['properties']))}</code></td><td>{esc(acc)}</td>"
                 f"<td class={sev}>{esc(r['verdict'])}</td></tr>")
    p.append("</tbody></table>")

    # Appairage (si --pair)
    pr = rep.get("pairing")
    if pr:
        p.append("<h2>Appairage (SMP)</h2>")
        if pr["paired"]:
            p.append("<p class=sev-secure>✅ Appairage réussi — lien chiffré établi.</p>")
        elif pr["paired"] is False:
            p.append("<p class=sev-open>❌ Appairage refusé ou échoué.</p>")
        else:
            p.append("<p class=sev-none>⚠️ Appairage non confirmé par le système.</p>")
        if not pr["connected_after"]:
            p.append("<p class=sev-none>Connexion perdue pendant l'appairage "
                     "(ré-audit impossible).</p>")
        if pr["unlocked"]:
            p.append(f"<p>➡️ <b>{len(pr['unlocked'])}</b> caractéristique(s) débloquée(s) "
                     "par le lien chiffré :</p><ul>")
            for u in pr["unlocked"]:
                p.append(f"<li><code>0x{u['handle']:04x}</code> ({esc(u['uuid'])}) → "
                         f"{esc(u['verdict'])}</li>")
            p.append("</ul>")
        elif pr["connected_after"]:
            p.append("<p class=sev-none>Rien de plus après appairage (aucune "
                     "caractéristique débloquée).</p>")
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
            p.append("<p class=sub>⚠️ <code>--pair</code> a appairé l'appareil (bonding) ; "
                     "<code>unpair</code> pour restaurer.</p>")

    p.append(f"<footer>{esc(_SMP_NOTE)}</footer></main></body></html>")
    return "".join(p)


# ----- diff entre deux rapports (baseline JSON vs rapport courant) -----

def _char_index(rep):
    return {c["handle"]: c for s in rep["gatt"]["services"] for c in s["characteristics"]}


def _read_sig(r):
    """Signature comparable de l'accès en lecture (ignore les champs volatils)."""
    if r is None:
        return None
    return ("ok", r.get("length")) if r.get("ok") else ("err", r.get("att_code"))


def _read_label(r):
    if r is None:
        return "—"
    if r.get("ok"):
        return f"clair ({r.get('length')} o)"
    return f"0x{r.get('att_code'):02x} {r.get('att_name')}"


def _chg(a, b):
    return {"from": a, "to": b} if a != b else None


def _report_diff(base, cur):
    """Compare deux rapports : advertising stable, structure GATT, accès.
    Les champs volatils (RSSI, tx_power, horodatage, valeurs) sont ignorés."""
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
    out = ["# Diff rapport BLE",
           f"_baseline : {diff['baseline_generated_at']} → actuel : {diff['current_generated_at']}_", ""]
    if diff["target"]:
        rows = [[f, _fmt(c["from"]), _fmt(c["to"])] for f, c in diff["target"].items()]
        out += ["## Appareil", "",
                tabulate(rows, headers=["Champ", "Avant", "Après"], tablefmt="github"), ""]
    g = diff["gatt"]
    if g["added"] or g["removed"] or g["changed"]:
        out += ["## GATT", ""]
        for ch in g["added"]:
            out.append(f"- ➕ **ajoutée** 0x{ch['handle']:04x} {ch['name']}")
        for ch in g["removed"]:
            out.append(f"- ➖ **retirée** 0x{ch['handle']:04x} {ch['name']}")
        for ch in g["changed"]:
            parts = []
            if "properties" in ch:
                parts.append(f"props {_fmt(ch['properties']['from'])} → {_fmt(ch['properties']['to'])}")
            if "descriptors" in ch:
                parts.append(f"descripteurs {_fmt(ch['descriptors']['from'])} → {_fmt(ch['descriptors']['to'])}")
            out.append(f"- ✏️ 0x{ch['handle']:04x} {ch['name']} : " + " ; ".join(parts))
        out.append("")
    if diff["audit"]["changed"]:
        rows = []
        for r in diff["audit"]["changed"]:
            desc = []
            if "severity" in r:
                desc.append(f"sévérité {r['severity']['from']}→{r['severity']['to']}")
            if "read" in r:
                desc.append(f"lecture {r['read']['from']}→{r['read']['to']}")
            if "verdict" in r and "severity" not in r:
                desc.append("verdict modifié")
            rows.append([f"0x{r['handle']:04x}", uuid_label(r["uuid"]), " ; ".join(desc)])
        out += ["## Audit d'accès", "",
                tabulate(rows, headers=["Handle", "Caractéristique", "Changement"], tablefmt="github"), ""]
    if not _diff_has_changes(diff):
        out.append("✅ **Aucun changement** par rapport à la baseline.")
    return "\n".join(out)


def _emit_report(text, output, kind, extra=""):
    if output:
        with open(output, "w", encoding="utf-8") as f:
            f.write(text + "\n")
        print(f"[OK] {kind} écrit dans {output}{extra}.")
    else:
        print(text)


async def _report_pairing(client, args, chars, records_before, show_values):
    """Appaire l'appareil puis ré-audite : renvoie le bloc 'pairing' du rapport
    (succès, caractéristiques débloquées par le lien chiffré, SMP si --smp).
    ⚠️ modifie l'appareil (bonding) — utiliser 'unpair' pour restaurer."""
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


# ----- énumération par balayage de handles (lecture ATT brute, bluepy) -----

def _known_handles(client):
    """handle -> libellé, pour tout ce que la découverte GATT a révélé.

    Le handle exposé par bleak n'étant pas garanti « déclaration » (cf. docstring
    du module), on n'étiquette comme certain que ce que la découverte a réellement
    renvoyé ; le +1 n'est ajouté qu'en supposition, et jamais par-dessus un handle
    exact."""
    known, guesses = {}, {}
    for svc in client.services:
        shandle = getattr(svc, "handle", None)
        if shandle is not None:  # déclaration de service (type 0x2800) : bien découverte
            known[shandle] = f"service {uuid_label(svc.uuid)}"
        for ch in svc.characteristics:
            known[ch.handle] = f"caract. {uuid_label(ch.uuid)}"
            vh = getattr(ch, "value_handle", None)  # bluepy fournit le vrai handle de valeur
            if vh is not None:
                known[vh] = f"valeur {uuid_label(ch.uuid)}"
            else:  # bleak n'expose que la déclaration : on suppose décl+1 (règle GATT)
                guesses.setdefault(ch.handle + 1, f"valeur supposée {uuid_label(ch.uuid)}")
            for d in ch.descriptors:
                known[d.handle] = uuid_label(d.uuid)
    for h, label in guesses.items():
        known.setdefault(h, label)
    return known


def _sweep_classify(exc):
    """Erreur de lecture d'un handle -> (état, détail). 'vide' = pas d'attribut."""
    info = classify_att(exc, "read")
    code, low = info["code"], str(exc).lower()
    if code in (0x01, 0x0A) or "not found" in low or "invalid handle" in low:
        return "vide", None
    if code == 0x02:
        return "protégé", "Read Not Permitted (existe mais lecture interdite)"
    if code in ATT_SECURITY:
        return "protégé", f"{ATT_ERRORS[code]} (existe, sécurité requise)"
    if code is not None:
        return "existe", ATT_ERRORS[code]
    return "existe?", (info["name"] or str(exc)[:40])  # erreur non mappée : probablement présent


async def _sweep_run(client, rng=None):
    """Balaye les handles en lecture ATT BRUTE (par handle) pour cartographier la
    table d'attributs — y compris les handles CACHÉS que la découverte GATT ne
    renvoie pas. Renvoie (records, nb_vides, (start, end))."""
    known = _known_handles(client)
    maxk = max(known) if known else 0x20
    start, end = rng or (0x0001, min(0xFFFF, max(0x00FF, maxk + 0x30)))
    records, vides = [], 0
    for h in range(start, end + 1):
        try:
            data = bytes(await client.read_gatt_descriptor(h))
            etat, detail = "lisible", f"{len(data)} o"
        except Exception as e:  # noqa: BLE001
            if not client.is_connected:
                print("[ERREUR] connexion perdue pendant le balayage.")
                break
            etat, detail = _sweep_classify(e)
        if etat == "vide":
            vides += 1
            continue
        records.append({"handle": h, "etat": etat, "detail": detail,
                        "hidden": h not in known, "known": known.get(h)})
    return records, vides, (start, end)


def _sweep_print(records, vides, rng):
    start, end = rng
    print(f"Balayage ATT 0x{start:04x}→0x{end:04x} (bluepy, lecture brute par handle)")
    rows = [[f"0x{r['handle']:04x}", r["etat"], r["detail"] or "",
             "⚠️ CACHÉ" if r["hidden"] else (r["known"] or "")] for r in records]
    print(tabulate(rows, headers=["Handle", "État", "Détail", "Découverte"],
                   tablefmt="rounded_grid") if rows else "Aucun attribut dans la plage.")
    lis = sum(1 for r in records if r["etat"] == "lisible")
    pro = sum(1 for r in records if r["etat"] == "protégé")
    oth, caches = len(records) - lis - pro, sum(1 for r in records if r["hidden"])
    print(f"\n{len(records)} attribut(s) existant(s) : {lis} lisible(s), {pro} protégé(s)"
          + (f", {oth} autre(s)" if oth else "")
          + (f" — dont ⚠️ {caches} CACHÉ(S) (hors découverte GATT)"
             if caches else " — tous vus par la découverte GATT, aucun caché")
          + f". {vides} handle(s) vide(s).")


async def report(client, args, adv):
    """Rapport consolidé d'un appareil : advertising (pré-scan) + structure GATT
    + audit d'accès. Lecture seule PAR DÉFAUT (n'écrit rien, n'appaire pas) ; avec
    --pair il appaire réellement puis ré-audite. Par défaut n'inclut aucune valeur
    lue (--values pour les ajouter). Avec --diff, compare à un rapport JSON antérieur."""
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
            print(f"[ERREUR] Baseline illisible ({baseline}) : {e}")
            sys.exit(1)
        if not (isinstance(base, dict) and "gatt" in base and "audit" in base):
            print(f"[ERREUR] {baseline} n'est pas un rapport JSON (généré par 'report --json').")
            sys.exit(1)
        diff = _report_diff(base, rep)
        changed = _diff_has_changes(diff)
        status = "différences détectées" if changed else "identique à la baseline"
        text = (json.dumps(diff, indent=2, ensure_ascii=False)
                if args.format == "json" else _diff_markdown(diff))
        _emit_report(text, args.output, "Diff", f" ({status})")
        if not args.output and args.format == "json":
            print("⚠️  Des différences ont été détectées." if changed
                  else "✅ Identique à la baseline.", file=sys.stderr)
        sys.exit(2 if changed else 0)

    if args.format == "json":
        text = json.dumps(rep, indent=2, ensure_ascii=False)
    elif args.format == "html":
        text = _report_html(rep)
    else:
        text = _report_markdown(rep)
    _emit_report(text, args.output, "Rapport",
                 f" ({len(records)} caractéristique(s), format {args.format})")


async def run_command(client, args, handle, uuid):
    if args.command == "info":
        await show_info(client, show_all=args.all, show_desc=args.desc, compact=args.compact)
    elif args.command == "read":
        await read_char(client, handle, uuid, count=args.count,
                        raw=getattr(args, "brut", False),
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
        if levels is None:  # mode shell : on parse ici (passif/actif indisponibles, déjà connecté)
            parsed, bad = parse_audit_levels(args.niveaux)
            if bad:
                print(f"[ERREUR] Niveau(x) inconnu(s) : {', '.join(bad)}. "
                      f"Dispo : {', '.join(AUDIT_LEVELS)}, tout.")
                return
            skipped = [l for l in parsed if l in _AUDIT_SCAN]
            if skipped:
                print(f"[INFO] Niveau(x) {', '.join(skipped)} ignoré(s) : déjà connecté en shell "
                      "(utilise 'recon' hors shell pour l'advertising).")
            levels = [l for l in parsed if l in _AUDIT_CONN]
            if not levels:
                return
        await _audit_connected(client, args, levels)
    elif args.command == "pair":
        await pair(client, backend=args.backend)
    elif args.command == "unpair":
        await unpair(client, backend=args.backend)


async def stop_notify_quietly(client, char):
    """Se désabonner (nécessaire en mode shell pour pouvoir se réabonner)."""
    if client.is_connected:
        try:
            await client.stop_notify(char)
        except Exception:
            pass


# ------------------------------------------------------------------ shell

class ShellArgError(Exception):
    pass


class ShellParser(argparse.ArgumentParser):
    """argparse qui lève une exception au lieu de quitter le programme."""

    def error(self, message):
        raise ShellArgError(message)

    def exit(self, status=0, message=None):
        if message:
            print(message, end="")
        raise ShellArgError("")


SHELL_HELP = """\
Commandes (même syntaxe que l'outil, sans l'adresse MAC) :
  info [-c] [--desc] [--all]
  read <handle> | --hex H | --uuid U [-n N]
  write <handle> -d DATA [--hex-data] [--no-response] [--listen] [-t SECONDES]
  listen <handle> [-t SECONDES]
  brute <handle> [-r A-B] [-b N] [-w FICHIER] [--check H] [--match REGEX] [--stop] [-q]
  audit <niveaux> [handles...] [--probe-data D] [--ecrire-tout] [--values] [--json]
        niveaux : gatt · appairage · ecriture · tout (passif/actif = hors shell, cf. 'recon')
  pair                appairer (chiffrer le lien), puis relancer 'audit' pour comparer
  unpair              supprimer l'appairage
  mtu                 MTU négociée
  help                cette aide (ou <commande> -h)
  quit / exit         se déconnecter et quitter
En mode shell, l'écoute dure 10 s par défaut (-t pour changer)."""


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
    listen_p.add_argument("-t", "--timeout", type=float, default=10, help="Durée d'écoute en s")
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
    print(f"Connecté à {mac} (MTU {client.mtu_size}). Tapez 'help' pour l'aide, 'quit' pour sortir.")
    while True:
        if not client.is_connected:
            print("[ERREUR] Connexion perdue.")
            return
        try:
            line = await asyncio.to_thread(input, f"[{mac}]> ")
        except EOFError:
            print()
            return
        try:
            words = shlex.split(line, posix=not IS_WINDOWS)
            if IS_WINDOWS:  # shlex non-posix garde les guillemets
                words = [w[1:-1] if len(w) > 1 and w[0] == w[-1] and w[0] in "\"'" else w
                         for w in words]
        except ValueError as e:
            print(f"[ERREUR] {e}")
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
                print(f"[ERREUR] {e}  (tapez 'help')")
            continue
        handle = args.hex_handle if getattr(args, "hex_handle", None) is not None \
            else getattr(args, "handle", None)
        uuid = getattr(args, "uuid", None)
        if args.command not in ("info", "audit", "pair", "unpair", "listen") and handle is None and uuid is None:
            print("[ERREUR] Indiquez un handle (positionnel ou --hex) ou --uuid.")
            continue
        args.backend = backend  # le shell n'a pas de --backend : il hérite de la connexion
        try:
            await run_command(client, args, handle, uuid)
        except BLE_ERRORS + (ValueError, OSError, TimeoutError) as e:
            print(f"[ERREUR] {e}")


# -------------------------------------------------------------------- main

def add_target(p):
    p.add_argument("handle", nargs="?", type=parse_handle, help="Handle en hex (ex : 0x2a)")
    p.add_argument("--hex", dest="hex_handle", type=parse_handle, help="Handle en hex (ex : 0x2a ou 2a)")
    p.add_argument("--uuid", help="UUID de la caractéristique")


def add_listen_targets(p):
    """Cibles multiples pour 'listen' : plusieurs handles et/ou UUID."""
    p.add_argument("handles", nargs="*", type=parse_handle,
                   help="Un ou plusieurs handles à écouter (ex : 0x3f 0x47)")
    p.add_argument("--hex", dest="hex_handles", type=parse_handle, action="append",
                   help="Handle en hex à écouter (répétable)")
    p.add_argument("--uuid", action="append", help="UUID à écouter (répétable)")


def add_info_args(p):
    p.add_argument("--all", action="store_true", help="Afficher les UUID complets")
    p.add_argument("--desc", action="store_true", help="Afficher aussi les descripteurs")
    p.add_argument("-c", "--compact", action="store_true",
                   help="Tableau compact, sans ligne entre les caractéristiques")


def positive_int(value: str) -> int:
    n = int(value, 0)
    if n < 1:
        raise argparse.ArgumentTypeError(f"doit être >= 1 : {value}")
    return n


def add_read_args(p):
    p.add_argument("-n", "--count", type=positive_int, default=1,
                   help="Lire N fois sur la même connexion et afficher chaque changement de valeur")
    p.add_argument("--brut", "--raw", dest="brut", action="store_true",
                   help="Lecture ATT BRUTE par numéro de handle (bluepy, forcé) : "
                        "contourne la découverte GATT, lit n'importe quel handle même CACHÉ. "
                        "Par défaut, affiche seulement la valeur (utiliser -v pour le décodage)")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="Avec --brut : explique l'attribut lu — déclaration 0x2803 "
                        "(+ lecture de la valeur pointée), CCCD 0x2902 et sa caractéristique, "
                        "autres descripteurs. Sans -v, seule la valeur est affichée")


def add_write_args(p, default_timeout=0):
    p.add_argument("-d", "--data", required=True, help="Donnée à écrire (utf-8 par défaut)")
    p.add_argument("--hex-data", action="store_true", help="La donnée est en hex (ex : 07 ou c9)")
    p.add_argument("--listen", action="store_true", help="Écouter les notifications après l'écriture")
    p.add_argument("--no-response", action="store_true", help="Write without response")
    p.add_argument("-t", "--timeout", type=float, default=default_timeout,
                   help=f"Durée d'écoute en s (0 = infini, défaut : {default_timeout:g})")


def add_brute_args(p):
    p.add_argument("-r", "--range", type=parse_range, default=(0, 255),
                   help="Plage de valeurs entières, bornes incluses (défaut : 0-255 ; ex : 0x00-0xff)")
    p.add_argument("-b", "--bytes", type=int, default=1, help="Taille de chaque valeur en octets, big-endian (défaut : 1)")
    p.add_argument("-w", "--wordlist", help="Fichier : une valeur par ligne (remplace --range)")
    p.add_argument("--hex-data", action="store_true", help="Les lignes de la wordlist sont en hex")
    p.add_argument("--check", type=parse_handle, help="Handle à relire après chaque écriture (défaut : la cible)")
    p.add_argument("--match", help="Marquer d'un ✅ les réponses qui matchent cette regex")
    p.add_argument("--stop", action="store_true",
                   help="S'arrêter au premier changement (ou au premier match avec --match)")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="N'afficher que les essais dont la réponse change (le résumé reste complet)")
    p.add_argument("--no-response", action="store_true", help="Write without response")
    p.add_argument("--delay", type=float, default=0.0, help="Pause en s entre écriture et relecture (défaut : 0)")
    p.add_argument("--lengths", action="store_true",
                   help="Mode bornes : varie la LONGUEUR du payload (0, 1, MTU-3, >MTU, 512, 513…) "
                        "au lieu de la valeur, et détecte crash/déconnexion. Ignore --range/--wordlist.")
    p.add_argument("--max-len", type=int, default=513, dest="max_len",
                   help="Longueur maximale testée en mode --lengths (défaut : 513 ; baisse pour éviter l'overflow)")


def add_audit_levels(p):
    p.add_argument("niveaux",
                   help="Niveau(x) d'audit — du moins au plus intrusif : "
                        + " · ".join(AUDIT_LEVELS) + " · tout. "
                        "Liste séparée par des virgules (ex. passif,gatt). "
                        "'tout' = passif,actif,gatt,appairage (l'écriture reste explicite).")


def add_audit_args(p):
    p.add_argument("handles", nargs="*", type=parse_handle,
                   help="Handles ciblés (niveau 'ecriture' : obligatoires ; sinon : toutes les caractéristiques)")
    p.add_argument("--uuid", action="append", help="UUID à cibler (répétable)")
    p.add_argument("--probe-data", help="Donnée à écrire au niveau 'ecriture' (utf-8 ; défaut : relit puis réécrit la valeur)")
    p.add_argument("--ecrire-tout", dest="ecrire_tout", action="store_true",
                   help="Autoriser le niveau 'ecriture' sur TOUTES les caractéristiques (dangereux)")
    p.add_argument("-t", "--timeout", type=float, default=8,
                   help="Durée du scan pour les niveaux passif/actif (défaut : 8 s)")
    p.add_argument("--values", action="store_true", help="Afficher les valeurs lues (⚠️ peut révéler des flags CTF)")
    p.add_argument("--descripteurs", action="store_true",
                   help="Niveau 'gatt' : auditer aussi les descripteurs (CCCD 0x2902, "
                        "User Description 0x2901, Presentation Format 0x2904, Extended Properties)")
    p.add_argument("--masquer-user-desc", action="store_true",
                   help="Niveau 'gatt' : masquer le texte des User Description (0x2901) "
                        "dans --descripteurs (affiché par défaut)")
    p.add_argument("--smp", action="store_true",
                   help="Niveau 'appairage' : capturer le SMP via btmon (méthode, "
                        "LE Secure Connections vs Legacy, taille de clé). Linux ; "
                        "lance toute la commande avec sudo (btmon exige root).")
    p.add_argument("-r", "--range", type=parse_range, default=None,
                   help="Niveau 'sweep' : plage de handles à balayer (ex : 0x0001-0x00ff ; défaut : auto)")
    p.add_argument("--json", action="store_true", help="Sortie JSON (niveaux gatt/appairage/ecriture)")


def _pkg_version(name):
    """Version d'un paquet installé, ou '?' si introuvable."""
    try:
        from importlib.metadata import version, PackageNotFoundError
        try:
            return version(name)
        except PackageNotFoundError:
            return "?"
    except Exception:
        return "?"


def _doctor_run(cmd):
    """Exécute une commande courte, renvoie (ok, sortie). Ne lève jamais."""
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        return out.returncode == 0, (out.stdout + out.stderr).strip()
    except (OSError, subprocess.SubprocessError):
        return False, ""


def _bluez_experimental_enabled():
    """True si le daemon BlueZ tourne en mode expérimental (prérequis du scan
    passif via l'API Advertisement Monitor), sinon False. Ne lève jamais."""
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
    """Diagnostique l'environnement d'exécution (Python, backends, BlueZ,
    service, adaptateur, permissions) et dit quoi corriger. Ne se connecte à
    rien. Renvoie un code de sortie (0 = prêt, 1 = prérequis bloquant)."""
    problems, advices = [], []

    def line(mark, msg):
        print(f"  {mark} {msg}")

    print("== Diagnostic ble_tools ==")

    pv = "%d.%d.%d" % sys.version_info[:3]
    if sys.version_info >= (3, 10):
        line("✓", f"Python {pv}")
    else:
        line("✗", f"Python {pv} — 3.10+ requis")
        problems.append("Python 3.10+")
    line("•", f"Plateforme : {sys.platform}")
    line("✓", f"tabulate {getattr(tabulate_module, '__version__', '?')}")

    if HAVE_BLEAK:
        line("✓", f"bleak {_pkg_version('bleak')} (backend par défaut)")
    else:
        line("✗", "bleak absent — pip install bleak")
        problems.append("bleak")

    want_bluepy = getattr(args, "backend", "bleak") == "bluepy"
    if IS_LINUX:
        try:
            import bluepy  # noqa: F401
            line("✓", "bluepy présent (--backend bluepy)")
        except Exception:
            if want_bluepy:
                line("✗", "bluepy demandé mais absent — ./install.sh --with-bluepy")
                problems.append("bluepy")
            else:
                line("•", "bluepy absent (optionnel) — ./install.sh --with-bluepy")

        okc, out = _doctor_run(["bluetoothctl", "--version"])
        if okc:
            line("✓", f"BlueZ : {out.splitlines()[0] if out else '?'}")
        else:
            line("✗", "bluetoothctl introuvable — paquet 'bluez'")
            problems.append("BlueZ")

        if _bluez_experimental_enabled():
            line("✓", "BlueZ mode expérimental actif (scan passif disponible)")
        else:
            line("•", "BlueZ mode expérimental inactif — scan passif indisponible "
                      "(recon reste dispo en --active). Pour l'activer : "
                      "'Experimental = true' dans /etc/bluetooth/main.conf, "
                      "puis sudo systemctl restart bluetooth.")

        if shutil.which("systemctl"):
            okc, out = _doctor_run(["systemctl", "is-active", "bluetooth"])
            if okc and out.strip() == "active":
                line("✓", "Service bluetooth actif")
            else:
                line("!", "Service bluetooth non actif — sudo systemctl enable --now bluetooth")
                advices.append("démarrer le service bluetooth")

        okc, out = _doctor_run(["bluetoothctl", "list"])
        if okc and "Controller" in out:
            line("✓", "Contrôleur Bluetooth détecté")
        elif _doctor_run(["hciconfig"])[0]:
            line("✓", "Interface HCI détectée (hciconfig)")
        else:
            line("!", "Aucun contrôleur détecté — adaptateur branché/allumé ?")
            advices.append("vérifier l'adaptateur")

        okc, out = _doctor_run(["rfkill", "list", "bluetooth"])
        if okc and "blocked: yes" in out.lower():
            line("!", "Bluetooth bloqué (rfkill) — sudo rfkill unblock bluetooth")
            advices.append("rfkill unblock bluetooth")

        okc, out = _doctor_run(["id", "-nG"])
        if okc and "bluetooth" in out.split():
            line("✓", "Membre du groupe 'bluetooth'")
        else:
            line("•", "Pas dans le groupe 'bluetooth' (parfois requis) — "
                      "sudo usermod -aG bluetooth $USER")

        if shutil.which("btmgmt"):
            line("✓", "btmgmt présent (--spoof-mac possible)")
        else:
            line("•", "btmgmt absent (--spoof-mac indisponible) — paquet 'bluez'")
        if shutil.which("btmon"):
            line("✓", "btmon présent (audit appairage --smp possible, avec sudo)")
        else:
            line("•", "btmon absent (audit appairage --smp indisponible) — paquet 'bluez'")
        line("•", "Avec bleak, scan/connexion/appairage ne nécessitent pas root.")
    elif IS_WINDOWS:
        line("•", "Windows : adaptateur Bluetooth 4.0+ activé requis (bleak via WinRT).")
    else:
        line("•", "macOS/autre : bleak via CoreBluetooth ; autoriser le Bluetooth pour le terminal.")

    if want_bluepy and not IS_LINUX:
        line("✗", "--backend bluepy demandé mais indisponible hors Linux.")
        problems.append("bluepy hors Linux")

    print()
    if problems:
        print(f"  ✗ {len(problems)} prérequis bloquant(s) : " + ", ".join(problems))
        print("    Corrige-les (sous Linux : ./install.sh) puis relance.")
        return 1
    if advices:
        print(f"  ! Prêt, avec {len(advices)} point(s) à surveiller : " + ", ".join(advices))
    else:
        print("  ✓ Environnement prêt.")
    return 0


def build_parser():
    parser = argparse.ArgumentParser(description="Outils BLE (bleak par défaut, bluepy en option sous Linux)")
    parser.add_argument("--backend", choices=BACKENDS, default="bleak",
                        help="Pile BLE : bleak (défaut, toutes plateformes) ou bluepy (Linux uniquement)")
    parser.add_argument("--spoof-mac", help="Changer temporairement l'adresse MAC Bluetooth (Linux uniquement)")
    parser.add_argument("--iface", default="0", help="Interface Bluetooth Linux : 0, hci0 ou /dev/hci0 (défaut : 0)")
    parser.add_argument("--mtu", type=int, help="MTU souhaitée (réglée avec bluepy ; avec bleak, seule la MTU négociée est affichée)")
    parser.add_argument("--no-cache", action="store_true", help="Windows : ignorer le cache GATT")
    parser.add_argument("--connect-timeout", type=float, default=20, help="Timeout de connexion (défaut : 20s)")

    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("recon", help="Scanner les périphériques BLE")
    scan_p.add_argument("mac", nargs="?", default=None, help="Adresse du périphérique à détailler (optionnel)")
    scan_p.add_argument("-t", "--timeout", type=float, default=10)
    scan_p.add_argument("-u", "--hide-unknown", action="store_true")
    scan_p.add_argument("--full", action="store_true", help="Afficher toutes les colonnes")
    scan_p.add_argument("--active", action="store_true",
                        help="Scan actif (émet des SCAN_REQ) ; par défaut le scan est passif (écoute pure). "
                             "Utile si le nom complet n'arrive que dans le SCAN_RSP. bleak seulement.")

    info_p = sub.add_parser("info", help="Afficher les services et caractéristiques")
    info_p.add_argument("mac")
    add_info_args(info_p)

    read_p = sub.add_parser("read", help="Lire une caractéristique ou un descripteur")
    read_p.add_argument("mac")
    add_target(read_p)
    add_read_args(read_p)

    write_p = sub.add_parser("write", help="Écrire sur une caractéristique ou un descripteur")
    write_p.add_argument("mac")
    add_target(write_p)
    add_write_args(write_p)

    listen_p = sub.add_parser("listen", help="Écouter les notifications/indications (une ou plusieurs caractéristiques)")
    listen_p.add_argument("mac")
    add_listen_targets(listen_p)
    listen_p.add_argument("-t", "--timeout", type=float, default=0, help="Durée d'écoute en s (0 = infini)")

    brute_p = sub.add_parser("brute", help="Essayer une plage de valeurs (ou une wordlist) sur une seule connexion")
    brute_p.add_argument("mac")
    add_target(brute_p)
    add_brute_args(brute_p)

    audit_p = sub.add_parser("audit", help="Auditer un appareil par niveaux d'engagement (passif → écriture)")
    add_audit_levels(audit_p)
    audit_p.add_argument("mac", nargs="?", default=None)
    add_audit_args(audit_p)

    pair_p = sub.add_parser("pair", help="Appairer (SMP) : chiffrer le lien pour atteindre les caractéristiques protégées")
    pair_p.add_argument("mac")

    unpair_p = sub.add_parser("unpair", help="Supprimer l'appairage/bonding avec l'appareil")
    unpair_p.add_argument("mac")

    report_p = sub.add_parser("report", help="Rapport consolidé d'un appareil : advertising + GATT + audit (lecture seule)")
    report_p.add_argument("mac")
    report_p.add_argument("--format", choices=["md", "json", "html"], default="md", help="Format de sortie (défaut : md)")
    report_p.add_argument("--json", action="store_const", const="json", dest="format", help="Raccourci pour --format json")
    report_p.add_argument("-o", "--output", help="Écrire le rapport dans un fichier au lieu de la sortie standard")
    report_p.add_argument("-t", "--timeout", type=float, default=8, help="Durée du pré-scan advertising en s (défaut : 8 ; 0 avec --no-scan)")
    report_p.add_argument("--no-scan", action="store_true", help="Sauter le pré-scan advertising (plus rapide, pas de section advertising)")
    report_p.add_argument("--values", action="store_true", help="Inclure les valeurs lues (⚠️ peut révéler des flags CTF)")
    report_p.add_argument("--active", action="store_true",
                          help="Pré-scan advertising actif (SCAN_REQ) ; par défaut passif. bleak seulement.")
    report_p.add_argument("--pair", action="store_true",
                          help="Appairer (SMP) puis ré-auditer, et inclure la section Appairage "
                               "(⚠️ N'EST PLUS lecture seule : crée un bonding ; 'unpair' pour restaurer)")
    report_p.add_argument("--smp", action="store_true",
                          help="Avec --pair : capturer le SMP via btmon (méthode, SC/Legacy, taille de clé ; sudo+Linux)")
    report_p.add_argument("--diff", metavar="BASELINE.json", help="Comparer à un rapport JSON antérieur (report --json) et afficher les changements (code de sortie 2 si différences)")

    shell_p = sub.add_parser("shell", help="Session interactive : une seule connexion pour plusieurs commandes")
    shell_p.add_argument("mac")

    sub.add_parser("doctor", help="Diagnostiquer l'environnement (Python, backends, BlueZ, adaptateur) — ne se connecte à rien")
    return parser


def normalize_iface(iface):
    m = re.fullmatch(r"(?:/dev/)?(?:hci)?(\d+)", iface)
    if not m:
        print("[ERROR] (--iface) Format invalide. Utilisez 0, hci0 ou /dev/hci0.")
        sys.exit(1)
    return m.group(1)


async def main(args):
    adapter_kw = {"bluez": {"adapter": f"hci{args.iface}"}} if IS_LINUX else {}

    if args.command == "recon":
        await scan_ble(args.mac, args.timeout, args.hide_unknown, args.full, adapter_kw,
                       backend=args.backend, iface=args.iface, passive=not args.active)
        return

    # audit : échelle de niveaux. Les niveaux passif/actif n'ouvrent aucune connexion
    # (scan advertising) ; on ne se connecte que si gatt/appairage/ecriture est demandé.
    if args.command == "audit":
        if args.mac is None:
            if ":" in args.niveaux:  # vieille syntaxe « audit <mac> » : la MAC a atterri dans niveaux
                print(f"[ERREUR] Il faut un NIVEAU avant la MAC : ex. « audit gatt {args.niveaux} ». "
                      f"Niveaux : {', '.join(AUDIT_LEVELS)}, tout.")
            else:
                print("[ERREUR] Adresse MAC manquante : « audit <niveaux> <mac> ».")
            sys.exit(1)
        levels, bad = parse_audit_levels(args.niveaux)
        if bad:
            hint = ("  (il faut désormais un niveau AVANT la MAC : ex. « audit gatt <mac> »)"
                    if any(":" in b for b in bad) else "")
            print(f"[ERREUR] Niveau(x) inconnu(s) : {', '.join(bad)}. "
                  f"Dispo : {', '.join(AUDIT_LEVELS)}, tout.{hint}")
            sys.exit(1)
        if "sweep" in levels:
            # 'sweep' exige la lecture ATT brute par handle -> backend bluepy forcé.
            if not IS_LINUX:
                print("[ERREUR] le niveau 'sweep' n'est disponible que sous Linux (bluepy).")
                sys.exit(1)
            if args.backend != "bluepy":
                print("[INFO] niveau 'sweep' : backend bluepy activé automatiquement (lecture ATT brute).")
                args.backend = "bluepy"
            if hasattr(os, "geteuid") and os.geteuid() != 0:
                print("[INFO] 'sweep' passe par bluepy (droits bas niveau requis) : OK si "
                      "bluepy-helper a le setcap (via install.sh) ; sinon, en cas d'erreur "
                      "« Permission Denied », relance « sudo python3 ble_tools.py audit sweep <mac> ».")
        for lvl in (l for l in levels if l in _AUDIT_SCAN):
            _audit_banner(lvl, args.json)
            await scan_ble(args.mac, args.timeout, False, False, adapter_kw,
                           backend=args.backend, iface=args.iface, passive=(lvl == "passif"))
        conn_levels = [l for l in levels if l in _AUDIT_CONN]
        if not conn_levels:
            return
        args._conn_levels = conn_levels

    # report : pré-scan advertising (avant connexion) pour la section "Appareil"
    report_adv = None
    if args.command == "report" and not args.no_scan:
        mode = "actif" if args.active else "passif"
        print(f"Pré-scan advertising {mode} ({args.timeout}s)...")
        try:
            if args.backend == "bluepy":
                found = await load_bluepy().scan(args.timeout, args.iface)
            else:
                found = await scan_bleak(args.timeout, adapter_kw, passive=not args.active)
            report_adv = next((e for e in found if e["address"] == args.mac.upper()), None)
            if report_adv is None:
                print(f"[INFO] {args.mac} absent du pré-scan : section advertising vide "
                      "(l'appareil est peut-être déjà connecté, ou hors de portée en advertising).")
        except Exception as e:  # le scan ne doit pas bloquer le rapport
            print(f"[INFO] Pré-scan impossible ({e}) : section advertising vide.")

    handle = getattr(args, "hex_handle", None)
    if handle is None:
        handle = getattr(args, "handle", None)
    uuid = getattr(args, "uuid", None)
    if args.command not in ("info", "shell", "audit", "pair", "unpair", "report", "listen") and handle is None and uuid is None:
        print("[ERROR] Indiquez un handle (positionnel ou --hex) ou --uuid.")
        sys.exit(1)

    if args.command == "read" and getattr(args, "brut", False):
        # Lecture brute par handle = ATT direct -> bluepy obligatoire (bleak ne lit
        # que les attributs découverts par GATT).
        if handle is None:
            print("[ERREUR] --brut exige un handle (positionnel ou --hex), pas --uuid.")
            sys.exit(1)
        if not IS_LINUX:
            print("[ERREUR] --brut (lecture ATT brute) n'est disponible que sous Linux (bluepy).")
            sys.exit(1)
        if args.backend != "bluepy":
            print("[INFO] read --brut : backend bluepy activé automatiquement (lecture ATT brute).")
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
        # Le dés-appairage est une opération d'adaptateur : aucune connexion GATT
        # n'est requise. De plus client.unpair() (BlueZ) démonte le bus D-Bus, ce
        # qui fait échouer le disconnect de « async with client » (AssertionError).
        # On l'exécute donc hors connexion.
        await unpair(client, backend=args.backend)
        return

    async with client:
        if args.mtu is not None:
            if args.mtu == client.mtu_size:
                print(f"[INFO] MTU : {client.mtu_size}")
            elif args.backend == "bluepy":
                print(f"[ATTENTION] MTU demandée {args.mtu}, acceptée par l'appareil : {client.mtu_size}")
            else:
                print(f"[ATTENTION] bleak ne permet pas de choisir la MTU : demandée {args.mtu}, "
                      f"négociée {client.mtu_size} (sous Linux : --backend bluepy).")

        if args.command == "shell":
            await shell(client, args.mac, backend=args.backend)
        elif args.command == "report":
            await report(client, args, report_adv)
        else:
            await run_command(client, args, handle, uuid)

def cli():
    sys.stdout.reconfigure(errors="replace")
    args = build_parser().parse_args()

    if args.command == "doctor":
        sys.exit(doctor(args))

    args.iface = normalize_iface(args.iface)

    if args.backend == "bluepy" and not IS_LINUX:
        print("[ERROR] --backend bluepy n'est disponible que sous Linux (bleak est utilisé ailleurs).")
        sys.exit(1)
    if args.backend == "bleak" and not HAVE_BLEAK:
        print("[ERROR] bleak n'est pas installé : pip install bleak"
              + (" (ou --backend bluepy)" if IS_LINUX else ""))
        sys.exit(1)

    for label, mac in (("mac", getattr(args, "mac", None)), ("--spoof-mac", args.spoof_mac)):
        if mac is not None and not MAC_RE.match(mac):
            print(f"[ERROR] ({label}) Format de MAC invalide. Utilisez XX:XX:XX:XX:XX:XX.")
            sys.exit(1)

    real_mac = None
    if args.spoof_mac:
        if not IS_LINUX:
            print("[ERROR] --spoof-mac n'est possible que sous Linux (btmgmt).")
            sys.exit(1)
        real_mac = get_current_mac(args.iface)
        print(f"MAC actuelle : {real_mac}")
        set_mac(args.iface, args.spoof_mac.upper())
        print(f"→ MAC spoofée : {args.spoof_mac.upper()}")

    try:
        asyncio.run(main(args))
    except KeyboardInterrupt:
        print("\nArrêté par l'utilisateur.")
    except BLE_ERRORS + (TimeoutError, OSError) as e:
        print(f"Erreur : {e}")
        sys.exit(1)
    finally:
        if real_mac:
            set_mac(args.iface, real_mac)
            print(f"→ MAC restaurée : {real_mac}")


if __name__ == "__main__":
    cli()
