"""bluepy backend (Linux only) for espilon_ble.py.

bluepy is synchronous and drives a `bluepy-helper` process that is not
thread-safe. All of its functions are therefore called from a SINGLE
dedicated thread, and this module exposes the small part of the bleak API
that espilon_ble.py uses (BleakClient, services, characteristics, descriptors).
The tool's commands thus work unchanged with either backend.

Useful differences compared to bleak:
  - the MTU is actually configurable (--mtu);
  - bluepy-helper forwards every notification received, even on a
    characteristic that advertises neither notify nor indicate (no filtering
    by the system as with BlueZ/D-Bus or WinRT).
"""
import asyncio
from concurrent.futures import ThreadPoolExecutor

from bluepy import btle

SIG_BASE = "-0000-1000-8000-00805f9b34fb"
CCCD_UUID = "00002902" + SIG_BASE
# GATT declarations returned by "find information" that are not descriptors
DECLARATION_UUIDS = {f"0000{u}{SIG_BASE}" for u in ("2800", "2801", "2802", "2803")}

# property bit -> name used by bleak
PROP_BITS = [
    (0x01, "broadcast"), (0x02, "read"), (0x04, "write-without-response"), (0x08, "write"),
    (0x10, "notify"), (0x20, "indicate"), (0x40, "authenticated-signed-writes"),
    (0x80, "extended-properties"),
]


class BluepyError(Exception):
    pass


def normalize_uuid(u):
    """'ff01', '0xff01', '0000ff01' or full UUID -> lowercase 128-bit UUID."""
    u = str(u).lower().removeprefix("0x")
    if len(u) == 4:
        u = "0000" + u
    if len(u) == 8:
        u += SIG_BASE
    return u


# ------------------------------------------------- bleak-style objects

class Descriptor:
    def __init__(self, handle, uuid, characteristic_handle):
        self.handle = handle
        self.uuid = uuid
        self.characteristic_handle = characteristic_handle

    def __repr__(self):
        return f"<Descriptor 0x{self.handle:04x} {self.uuid}>"


class Characteristic:
    def __init__(self, handle, value_handle, uuid, prop_bits, service_uuid):
        self.handle = handle              # declaration handle (like bleak)
        self.value_handle = value_handle  # value handle (like gatttool)
        self.uuid = uuid
        self.properties = [name for bit, name in PROP_BITS if prop_bits & bit]
        self.service_uuid = service_uuid
        self.descriptors = []

    def get_descriptor(self, uuid):
        uuid = normalize_uuid(uuid)
        return next((d for d in self.descriptors if d.uuid == uuid), None)

    def __repr__(self):
        return f"<Characteristic 0x{self.handle:04x} {self.uuid}>"


class Service:
    def __init__(self, handle, end_handle, uuid):
        self.handle = handle
        self.end_handle = end_handle
        self.uuid = uuid
        self.characteristics = []


class ServiceCollection:
    def __init__(self, services):
        self._services = services
        self._chars = {c.handle: c for s in services for c in s.characteristics}
        self._descs = {d.handle: d for c in self._chars.values() for d in c.descriptors}

    def __iter__(self):
        return iter(self._services)

    def get_characteristic(self, spec):
        if isinstance(spec, int):
            return self._chars.get(spec)
        uuid = normalize_uuid(spec)
        return next((c for c in self._chars.values() if c.uuid == uuid), None)

    def get_descriptor(self, handle):
        return self._descs.get(handle)


class _Delegate(btle.DefaultDelegate):
    def __init__(self, client):
        super().__init__()
        self.client = client

    def handleNotification(self, cHandle, data):  # called in the bluepy thread
        self.client._dispatch(cHandle, bytes(data))


# ------------------------------------------------------------- client

class BluepyClient:
    """(Partial) equivalent of bleak.BleakClient on top of bluepy."""

    # bluepy also receives unsolicited notifications (see header)
    accepts_unsolicited = True

    def __init__(self, address, iface=0, timeout=20, mtu=None):
        self.address = address
        self._iface = int(iface)
        self._timeout = timeout
        self._wanted_mtu = mtu
        self._ex = ThreadPoolExecutor(max_workers=1, thread_name_prefix="bluepy")
        self._p = None
        self._connected = False
        self._mtu = 23
        self._subs = {}        # value handle -> (characteristic, callback)
        self._poller = None
        self._loop = None
        self.services = None

    # -- run in the bluepy thread, converting errors
    async def _run(self, fn, *args, **kwargs):
        def call():
            try:
                return fn(*args, **kwargs)
            except btle.BTLEDisconnectError as e:
                self._connected = False
                raise BluepyError(f"disconnected: {e}") from None
            except btle.BTLEException as e:
                raise BluepyError(str(e).strip()) from None
        return await self._loop.run_in_executor(self._ex, call)

    # -- connection
    async def __aenter__(self):
        await self.connect()
        return self

    async def __aexit__(self, *exc):
        await self.disconnect()

    async def connect(self):
        self._loop = asyncio.get_running_loop()

        def do_connect():
            last = None
            # the address type is not known in advance: try public then random
            for addr_type in (btle.ADDR_TYPE_PUBLIC, btle.ADDR_TYPE_RANDOM):
                p = btle.Peripheral()
                try:
                    try:
                        p.connect(self.address, addr_type, iface=self._iface, timeout=self._timeout)
                    except TypeError:  # bluepy < 1.3.0: no timeout
                        p.connect(self.address, addr_type, iface=self._iface)
                    return p
                except btle.BTLEException as e:
                    last = e
                    try:
                        p.disconnect()
                    except Exception:
                        pass
            raise BluepyError(f"cannot connect to {self.address}: {str(last).strip()}")

        try:
            self._p = await self._loop.run_in_executor(self._ex, do_connect)
            self._connected = True
            self._p.withDelegate(_Delegate(self))
            if self._wanted_mtu:
                resp = await self._run(self._p.setMTU, self._wanted_mtu)
                mtu = resp.get("mtu") if isinstance(resp, dict) else None
                self._mtu = int(mtu[0] if isinstance(mtu, list) else mtu) if mtu else self._wanted_mtu
            self.services = await self._run(self._discover)
        except BaseException:
            await self.disconnect()
            raise

    async def disconnect(self):
        if self._poller:
            self._poller.cancel()
            try:
                await self._poller
            except BaseException:
                pass
            self._poller = None
        if self._p is not None:
            try:
                await self._loop.run_in_executor(self._ex, self._p.disconnect)
            except Exception:
                pass
            self._p = None
        self._connected = False
        self._ex.shutdown(wait=False)

    @property
    def is_connected(self):
        return self._connected

    @property
    def mtu_size(self):
        return self._mtu

    # -- discovery
    def _discover(self):
        services = []
        for s in sorted(self._p.getServices(), key=lambda s: s.hndStart):
            svc = Service(s.hndStart, s.hndEnd, str(s.uuid).lower())
            chars = sorted(s.getCharacteristics(), key=lambda c: c.handle)
            for i, c in enumerate(chars):
                char = Characteristic(c.handle, c.valHandle, str(c.uuid).lower(),
                                      c.properties, svc.uuid)
                # descriptors: between the value and the next characteristic.
                # getDescriptors raises "No attribute found" (0x0a) if the range is
                # empty: treat it as "no descriptors" rather than breaking the
                # whole discovery.
                end = chars[i + 1].handle - 1 if i + 1 < len(chars) else s.hndEnd
                if end > c.valHandle:
                    try:
                        descs = self._p.getDescriptors(c.valHandle + 1, end)
                    except btle.BTLEException:
                        descs = []
                    for d in descs:
                        uuid = str(d.uuid).lower()
                        if uuid not in DECLARATION_UUIDS:
                            char.descriptors.append(Descriptor(d.handle, uuid, char.handle))
                svc.characteristics.append(char)
            services.append(svc)
        return ServiceCollection(services)

    # -- read / write
    def _char(self, spec):
        char = spec if isinstance(spec, Characteristic) else self.services.get_characteristic(spec)
        if char is None:
            raise BluepyError(f"characteristic not found: {spec}")
        return char

    async def read_gatt_char(self, char):
        return bytearray(await self._run(self._p.readCharacteristic, self._char(char).value_handle))

    async def read_gatt_descriptor(self, handle):
        return bytearray(await self._run(self._p.readCharacteristic, handle))

    async def find_information(self, start=0x0001, end=0xFFFF):
        """Find Information (ATT 0x04, bluepy 'desc' command): every attribute's
        (handle, type UUID) in the range — service declarations (0x2800 primary /
        0x2801 secondary), include declarations (0x2802), characteristic
        declarations (0x2803) and descriptors. Unlike primary-service discovery,
        this returns secondary and included services too. Returns a list of
        (handle, type_uuid_str) sorted by handle."""
        def call():
            return [(d.handle, normalize_uuid(str(d.uuid)))
                    for d in self._p.getDescriptors(start, end)]
        recs = await self._run(call)
        return sorted(recs, key=lambda x: x[0])

    async def write_gatt_char(self, char, data, response=None):
        await self._run(self._p.writeCharacteristic, self._char(char).value_handle,
                        bytes(data), bool(response))

    async def write_gatt_descriptor(self, handle, data):
        await self._run(self._p.writeCharacteristic, handle, bytes(data), True)

    # -- notifications
    def _dispatch(self, value_handle, data):
        # Normally a notification arrives on the characteristic's value handle.
        # Some firmwares (e.g. CTF challenges) notify on the DECLARATION handle
        # (value_handle-1) instead, so fall back to a nearby subscription, then
        # to any active one, rather than dropping the payload.
        sub = (self._subs.get(value_handle)
               or self._subs.get(value_handle + 1)
               or self._subs.get(value_handle - 1))
        if sub is None and self._subs:
            sub = next(iter(self._subs.values()))
        if sub is not None and self._loop is not None:
            char, callback = sub
            self._loop.call_soon_threadsafe(callback, char, bytearray(data))

    async def _poll(self):
        # bluepy only delivers notifications during a call: wait in small
        # slices to let the other commands through
        while self._subs and self._connected:
            await self._run(self._p.waitForNotifications, 0.05)
            await asyncio.sleep(0)

    async def start_notify(self, char, callback, enable_cccd=True):
        char = self._char(char)
        if enable_cccd:
            cccd = char.get_descriptor(CCCD_UUID)
            if cccd is None:
                raise BluepyError(f"no CCCD (0x2902) on 0x{char.handle:04x}")
            value = b"\x01\x00" if "notify" in char.properties else b"\x02\x00"
            await self.write_gatt_descriptor(cccd.handle, value)
        self._subs[char.value_handle] = (char, callback)
        if self._poller is None or self._poller.done():
            self._poller = asyncio.create_task(self._poll())

    async def stop_notify(self, char):
        char = self._char(char)
        if self._subs.pop(char.value_handle, None) is None:
            return
        cccd = char.get_descriptor(CCCD_UUID)
        if cccd is not None and ("notify" in char.properties or "indicate" in char.properties):
            await self.write_gatt_descriptor(cccd.handle, b"\x00\x00")


# --------------------------------------------------------------- scan

def _uuid_list(raw, size):
    out = []
    for i in range(0, len(raw) - size + 1, size):
        chunk = raw[i:i + size][::-1].hex()
        if size == 2:
            out.append(f"0000{chunk}{SIG_BASE}")
        elif size == 4:
            out.append(f"{chunk}{SIG_BASE}")
        else:
            out.append(f"{chunk[:8]}-{chunk[8:12]}-{chunk[12:16]}-{chunk[16:20]}-{chunk[20:]}")
    return out


def parse_scan_entry(e):
    """bluepy ScanEntry -> dict in the same format as for bleak (see espilon_ble.scan_ble)."""
    data = {tag: bytes(v) for tag, v in getattr(e, "scanData", {}).items()}
    name = None
    for tag in (0x09, 0x08):
        if tag in data:
            name = data[tag].decode("utf-8", errors="replace")
            break
    uuids = []
    for tags, size in (((0x02, 0x03), 2), ((0x04, 0x05), 4), ((0x06, 0x07), 16)):
        for tag in tags:
            if tag in data:
                uuids += _uuid_list(data[tag], size)
    manufacturer = {}
    if 0xFF in data and len(data[0xFF]) >= 2:
        manufacturer[int.from_bytes(data[0xFF][:2], "little")] = data[0xFF][2:]
    service_data = {}
    for tag, size in ((0x16, 2), (0x20, 4), (0x21, 16)):
        if tag in data and len(data[tag]) >= size:
            service_data[_uuid_list(data[tag][:size], size)[0]] = data[tag][size:]
    tx = data.get(0x0A)
    appearance = None
    if 0x19 in data and len(data[0x19]) >= 2:  # AD type 0x19 = Appearance
        appearance = int.from_bytes(data[0x19][:2], "little")
    return {
        "address": e.addr.upper(),
        "name": name,
        "addr_type": e.addrType,
        "connectable": bool(e.connectable),
        "rssi": e.rssi,
        "flags": data[0x01][0] if data.get(0x01) else None,
        "appearance": appearance,
        "tx_power": int.from_bytes(tx[:1], "little", signed=True) if tx else None,
        "service_uuids": uuids,
        "manufacturer_data": manufacturer,
        "service_data": service_data,
    }


async def scan(timeout, iface=0):
    """BLE scan (requires root privileges or CAP_NET_ADMIN on bluepy-helper)."""
    def do_scan():
        try:
            return btle.Scanner(int(iface)).scan(timeout)
        except btle.BTLEException as e:
            raise BluepyError(f"scan failed (run with sudo?): {str(e).strip()}") from None
    entries = await asyncio.to_thread(do_scan)
    return [parse_scan_entry(e) for e in entries]
