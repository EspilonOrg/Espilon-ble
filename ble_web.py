#!/usr/bin/env python3
"""Local web interface for espilon_ble.

A small aiohttp server (on 127.0.0.1 by default) that drives the same bleak
engine as espilon_ble.py: scan, connect, explore GATT, read/write (hex or ascii),
and subscribe to notifications -- including "subscribe to EVERYTHING" (force,
ignoring the advertised properties: a pentest reflex, since flags can lie).
Notifications arrive in real time over an SSE stream.

Launch:  python3 ble_web.py            (http://127.0.0.1:8765)
         python3 ble_web.py --port 9000 --iface 0

WARNING: listens on 127.0.0.1 only -- do not expose it to the network (it allows
BLE reads AND writes without authentication). This is a local pentest tool.
"""
import argparse
import asyncio
import json
import os
import time
from contextlib import suppress
from pathlib import Path

from aiohttp import web

# espilon_ble handles adding the --user site under sudo (for bluepy) THEN imports
# bleak; we import it first and reuse its BleakClient, so that --backend bluepy
# (which requires sudo) does not break the import of a --user-installed bleak.
import espilon_ble as bt
BleakClient = bt.BleakClient

HERE = Path(__file__).resolve().parent


def _ascii(data: bytes) -> str:
    """Printable ascii rendering (non-printable bytes -> '.')."""
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


def _dev_json(e: dict) -> dict:
    """Serialize a scan entry (bytes -> hex) for the front end."""
    return {
        "address": e["address"],
        "name": e["name"],
        "addr_type": bt.classify_address(e["address"], e["addr_type"]),
        "addr_type_raw": e["addr_type"],
        "connectable": e["connectable"],
        "rssi": e["rssi"],
        "tx_power": e["tx_power"],
        "appearance": bt.decode_appearance(e.get("appearance")),
        "flags": bt.decode_ble_flags(e["flags"]) if e["flags"] is not None else None,
        "service_uuids": [[w, lab] for w, lab in bt.categorize_uuids(e["service_uuids"])],
        "manufacturer": {f"0x{cid:04x}": {"name": bt.company_name(cid), "hex": bytes(d).hex()}
                         for cid, d in e["manufacturer_data"].items()},
        "service_data": {str(u): bytes(d).hex() for u, d in e["service_data"].items()},
    }


class State:
    def __init__(self, iface="0", backend="bleak"):
        self.iface = iface
        self.backend = backend                    # "bleak" or "bluepy"
        self.adapter_kw = {"bluez": {"adapter": f"hci{iface}"}} if bt.IS_LINUX else {}
        self.client = None
        self.address: str | None = None
        self.subscribed: dict[int, object] = {}   # handle -> char
        self.sse: set[asyncio.Queue] = set()
        self.lock = asyncio.Lock()                # serializes BLE operations

    def new_client(self, address):
        if self.backend == "bluepy":
            return bt.load_bluepy().BluepyClient(address, iface=int(self.iface), timeout=15)
        return BleakClient(address, timeout=15, disconnected_callback=self._on_disconnect,
                           **self.adapter_kw)

    async def do_scan(self, timeout, active):
        if self.backend == "bluepy":
            return await bt.load_bluepy().scan(timeout, self.iface)
        return await bt.scan_bleak(timeout, self.adapter_kw, passive=not active)

    def broadcast(self, kind: str, payload: dict):
        for q in list(self.sse):
            with suppress(Exception):  # queue full: drop the event
                q.put_nowait({"kind": kind, **payload})

    def _on_notify(self, sender, data: bytes):
        handle = getattr(sender, "handle", None)
        self.broadcast("notif", {"handle": handle, "hex": bytes(data).hex(),
                                 "ascii": _ascii(bytes(data)), "ts": time.time()})

    def _on_disconnect(self, _client):
        self.subscribed.clear()
        self.broadcast("status", {"connected": False,
                                  "message": f"Disconnected from {self.address}"})


# --------------------------------------------------------------------- routes

async def api_scan(request):
    st = request.app["state"]
    body = await request.json()
    active = bool(body.get("active"))
    timeout = float(body.get("timeout", 6))
    try:
        async with st.lock:
            found = await st.do_scan(timeout, active)
    except Exception as e:  # noqa: BLE001
        return web.json_response({"ok": False, "error": str(e)})
    found.sort(key=lambda d: d["rssi"] if d["rssi"] is not None else -999, reverse=True)
    return web.json_response({"ok": True, "devices": [_dev_json(d) for d in found]})


async def api_connect(request):
    st = request.app["state"]
    body = await request.json()
    address = body.get("address")
    if not address:
        return web.json_response({"ok": False, "error": "missing address"})
    async with st.lock:
        if st.client is not None and st.client.is_connected:
            with suppress(Exception):
                await st.client.disconnect()
        st.subscribed.clear()
        client = st.new_client(address)
        try:
            await client.connect()
        except Exception as e:  # noqa: BLE001
            return web.json_response({"ok": False, "error": str(e)})
        st.client = client
        st.address = address.upper()
        gatt = {"services": bt._gatt_structure(client)}
    st.broadcast("status", {"connected": True, "address": st.address,
                            "message": f"Connected to {st.address}"})
    return web.json_response({"ok": True, "address": st.address,
                             "mtu": getattr(client, "mtu_size", None), "gatt": gatt})


async def api_disconnect(request):
    st = request.app["state"]
    async with st.lock:
        if st.client is not None:
            with suppress(Exception):
                await st.client.disconnect()
        st.client = None
        st.subscribed.clear()
    return web.json_response({"ok": True})


async def api_read(request):
    st = request.app["state"]
    body = await request.json()
    handle = int(body["handle"])
    if st.client is None or not st.client.is_connected:
        return web.json_response({"ok": False, "error": "not connected"})
    try:
        async with st.lock:
            kind, obj = bt.resolve(st.client, handle=handle)
            if kind == "desc":
                data = bytes(await st.client.read_gatt_descriptor(obj.handle))
            else:
                data = bytes(await st.client.read_gatt_char(obj))
    except Exception as e:  # noqa: BLE001
        return web.json_response({"ok": False, "error": str(e)})
    return web.json_response({"ok": True, "handle": handle, "len": len(data),
                             "hex": data.hex(), "ascii": _ascii(data)})


async def api_write(request):
    st = request.app["state"]
    body = await request.json()
    handle = int(body["handle"])
    fmt = body.get("format", "hex")
    raw = body.get("data", "")
    response = bool(body.get("response", True))
    try:
        value = bytes.fromhex(raw.replace(" ", "")) if fmt == "hex" else raw.encode("utf-8")
    except ValueError as e:
        return web.json_response({"ok": False, "error": f"invalid hex: {e}"})
    if st.client is None or not st.client.is_connected:
        return web.json_response({"ok": False, "error": "not connected"})
    try:
        async with st.lock:
            kind, obj = bt.resolve(st.client, handle=handle)
            if kind == "desc":
                await st.client.write_gatt_descriptor(obj.handle, value)
            else:
                await st.client.write_gatt_char(obj, value, response=response)
    except Exception as e:  # noqa: BLE001
        return web.json_response({"ok": False, "error": str(e)})
    return web.json_response({"ok": True, "handle": handle, "wrote": len(value)})


def _all_chars(client):
    return [c for svc in client.services for c in svc.characteristics]


async def api_read_all(request):
    """Read every READABLE characteristic in one pass (like a GATT scan).
    Returns one value per handle; used for the front end's periodic refresh."""
    st = request.app["state"]
    if st.client is None or not st.client.is_connected:
        return web.json_response({"ok": False, "error": "not connected"})
    out = []
    async with st.lock:
        for char in _all_chars(st.client):
            if "read" not in char.properties:
                continue
            try:
                data = bytes(await st.client.read_gatt_char(char))
                out.append({"handle": char.handle, "ok": True,
                            "hex": data.hex(), "ascii": _ascii(data)})
            except Exception as e:  # noqa: BLE001
                out.append({"handle": char.handle, "ok": False, "error": str(e)[:60]})
            if not st.client.is_connected:
                break
    return web.json_response({"ok": True, "values": out})


async def api_sweep(request):
    """Sweep handles with raw ATT reads (bluepy) to reveal hidden attributes.
    Classifies each handle by its ATT error code."""
    st = request.app["state"]
    if st.client is None or not st.client.is_connected:
        return web.json_response({"ok": False, "error": "not connected"})
    if st.backend != "bluepy":
        return web.json_response({"ok": False, "error":
            "the sweep requires the bluepy backend (raw ATT read by handle). "
            "Relaunch: sudo python3 ble_web.py --backend bluepy"})
    body = await request.json()
    start = max(1, int(body.get("start", 0x0001)))
    end = min(0xFFFF, int(body.get("end", 0x00FF)))
    if end - start > 0x600:                     # safety guard (time)
        end = start + 0x600
    known = bt._known_handles(st.client)        # handle -> discovery label

    # Find Information (if the backend offers it) -> every handle's attribute TYPE,
    # so secondary (0x2801) / include (0x2802) declarations can be decoded.
    typed = None
    finder = getattr(st.client, "find_information", None)
    if finder is not None:
        try:
            typed = [t for t in await finder(start, end) if start <= t[0] <= end]
        except Exception:  # noqa: BLE001
            typed = None

    def record(h, type_uuid, data, state, detail):
        short = bt._desc_short(type_uuid) if type_uuid else None
        rec = {"handle": h, "state": state, "detail": detail,
               "type": type_uuid, "type_label": bt.uuid_label(type_uuid) if type_uuid else "",
               "decoded": bt._sweep_decode(short, data),
               "hidden": h not in known, "known": known.get(h)}
        if data is not None:
            rec["hex"], rec["ascii"] = data.hex(), _ascii(data)
        return rec

    out, reconnects = [], 0

    async def dropped_stop():      # a gated read dropped the link: reconnect & carry on
        nonlocal reconnects
        reconnects += 1
        return reconnects > 12 or not await bt._reconnect(st.client)

    async with st.lock:
        if typed is not None:
            for h, type_uuid in typed:
                try:
                    data = bytes(await st.client.read_gatt_descriptor(h))
                    state, detail = "readable", f"{len(data)} B"
                except Exception as e:  # noqa: BLE001
                    data, (state, detail) = None, bt._sweep_classify(e)
                    if state == "empty":    # Find Information proved it exists
                        state, detail = "exists", (detail or "read refused")
                if not st.client.is_connected:
                    state, detail = "protected", "link dropped on read (encryption/MITM/auth likely)"
                out.append(record(h, type_uuid, None if data is None else data, state, detail))
                if not st.client.is_connected and await dropped_stop():
                    break
        else:
            for h in range(start, end + 1):
                try:
                    data = bytes(await st.client.read_gatt_descriptor(h))
                    out.append(record(h, None, data, "readable", f"{len(data)} B"))
                except Exception as e:  # noqa: BLE001
                    if not st.client.is_connected:
                        out.append(record(h, None, None, "protected",
                                           "link dropped on read (encryption/MITM/auth likely)"))
                        if await dropped_stop():
                            break
                        continue
                    state, detail = bt._sweep_classify(e)
                    if state != "empty":
                        out.append(record(h, None, None, state, detail))
    return web.json_response({"ok": True, "results": out, "range": [start, end]})


async def api_subscribe(request):
    """Subscribe to notifications. body.handles = list, or body.all = True for
    ALL characteristics (force: we ignore the advertised properties)."""
    st = request.app["state"]
    body = await request.json()
    if st.client is None or not st.client.is_connected:
        return web.json_response({"ok": False, "error": "not connected"})
    if body.get("all"):
        chars = _all_chars(st.client)
    else:
        chars = []
        for h in body.get("handles", []):
            try:
                kind, obj = bt.resolve(st.client, handle=int(h))
                chars.append(bt.notify_target(st.client, kind, obj))
            except Exception:  # noqa: BLE001
                continue
    bluepy = st.backend == "bluepy"
    results = []
    async with st.lock:
        for char in chars:
            h = char.handle
            if h in st.subscribed:
                results.append({"handle": h, "ok": True, "already": True})
                continue
            try:
                mode = "cccd"
                if bluepy:
                    # bluepy: normal subscription (CCCD) if possible, otherwise
                    # UNSOLICITED listening -- captures whatever the device pushes
                    # even if it does not advertise notify/indicate (flags can lie).
                    try:
                        await st.client.start_notify(char, st._on_notify, enable_cccd=True)
                    except Exception:  # noqa: BLE001
                        await st.client.start_notify(char, st._on_notify, enable_cccd=False)
                        mode = "unsolicited"
                else:
                    await st.client.start_notify(char, st._on_notify)
                st.subscribed[h] = char
                results.append({"handle": h, "ok": True, "mode": mode})
            except Exception as e:  # noqa: BLE001
                results.append({"handle": h, "ok": False, "error": str(e)[:80]})
    ok = sum(1 for r in results if r["ok"])
    return web.json_response({"ok": True, "subscribed": sorted(st.subscribed),
                             "results": results, "count_ok": ok})


async def api_unsubscribe(request):
    st = request.app["state"]
    body = await request.json()
    if st.client is None or not st.client.is_connected:
        return web.json_response({"ok": False, "error": "not connected"})
    targets = list(st.subscribed) if body.get("all") else [int(h) for h in body.get("handles", [])]
    async with st.lock:
        for h in targets:
            char = st.subscribed.get(h)
            if char is None:
                continue
            with suppress(Exception):
                await st.client.stop_notify(char)
            st.subscribed.pop(h, None)
    return web.json_response({"ok": True, "subscribed": sorted(st.subscribed)})


async def api_status(request):
    st = request.app["state"]
    connected = st.client is not None and st.client.is_connected
    return web.json_response({"ok": True, "connected": connected, "address": st.address,
                             "subscribed": sorted(st.subscribed), "backend": st.backend,
                             "unsolicited": st.backend == "bluepy"})


async def api_events(request):
    """SSE stream: pushes notifications and status changes to the browser."""
    st = request.app["state"]
    resp = web.StreamResponse(headers={
        "Content-Type": "text/event-stream", "Cache-Control": "no-cache",
        "Connection": "keep-alive", "X-Accel-Buffering": "no"})
    await resp.prepare(request)
    q: asyncio.Queue = asyncio.Queue()
    st.sse.add(q)
    try:
        await resp.write(": connected\n\n".encode("utf-8"))
        while True:
            try:
                evt = await asyncio.wait_for(q.get(), timeout=15)
                await resp.write(f"data: {json.dumps(evt)}\n\n".encode("utf-8"))
            except asyncio.TimeoutError:
                await resp.write(b": ping\n\n")  # keeps the connection alive
    except (asyncio.CancelledError, ConnectionResetError):
        pass
    finally:
        st.sse.discard(q)
    return resp


async def index(request):
    html = (HERE / "ble_web.html").read_text(encoding="utf-8")
    return web.Response(text=html, content_type="text/html")


def build_app(iface="0", backend="bleak"):
    app = web.Application()
    app["state"] = State(iface, backend)
    app.add_routes([
        web.get("/", index),
        web.get("/api/events", api_events),
        web.post("/api/status", api_status),
        web.post("/api/scan", api_scan),
        web.post("/api/connect", api_connect),
        web.post("/api/disconnect", api_disconnect),
        web.post("/api/read", api_read),
        web.post("/api/read_all", api_read_all),
        web.post("/api/sweep", api_sweep),
        web.post("/api/write", api_write),
        web.post("/api/subscribe", api_subscribe),
        web.post("/api/unsubscribe", api_unsubscribe),
    ])
    return app


def main():
    ap = argparse.ArgumentParser(description="Local web interface for espilon_ble")
    ap.add_argument("--host", default="127.0.0.1", help="Listen address (default: 127.0.0.1)")
    ap.add_argument("--port", type=int, default=8765, help="Port (default: 8765)")
    ap.add_argument("--iface", default="0", help="HCI interface (Linux; default: 0)")
    ap.add_argument("--backend", choices=("bleak", "bluepy"), default="bleak",
                    help="bluepy (Linux + sudo) also captures UNSOLICITED notifications "
                         "on any characteristic; default: bleak")
    args = ap.parse_args()
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print(f"WARNING: listening on {args.host}: reachable from the network. "
              "This tool allows BLE read/write without auth -- use locally only.")
    if args.backend == "bluepy":
        if not bt.IS_LINUX:
            print("[ERROR] --backend bluepy is only available on Linux.")
            raise SystemExit(1)
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            print("WARNING: --backend bluepy requires root: relaunch with "
                  "'sudo python3 ble_web.py --backend bluepy'. Without sudo, scan/"
                  "connect will fail.")
    print(f"> BLE interface ({args.backend}) on http://{args.host}:{args.port}  (Ctrl+C to stop)")
    web.run_app(build_app(args.iface, args.backend), host=args.host, port=args.port, print=None)


if __name__ == "__main__":
    main()
