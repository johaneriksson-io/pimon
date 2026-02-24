#!/usr/bin/env python3
import asyncio
import json
import os
import time

from bleak import BleakScanner

STATE_FILE = "/home/monitor/._seen_devices.json"
SCAN_SECONDS = 8
PAUSE_SECONDS = 4

# Small helper map for common company IDs (Bluetooth SIG company identifiers)
COMPANY_NAMES = {
    0x0001: "Nokia",
    0x0002: "Intel",
    0x0006: "Microsoft",
    0x000A: "Qualcomm",
    0x000D: "Texas Instruments",
    0x000F: "Broadcom",
    0x0013: "Atmel",
    0x001D: "Qualcomm Technologies",
    0x002C: "Bose",
    0x0038: "Plantronics",
    0x004C: "Apple",
    0x0059: "Nordic Semiconductor",
    0x006B: "Topcon Positioning",
    0x0075: "Samsung",
    0x0078: "Nike",
    0x0087: "Garmin",
    0x008A: "Polar Electro",
    0x009E: "Bose",
    0x00E0: "Google",
    0x00FF: "Dyson",
    0x0106: "Beats Electronics",
    0x010F: "Xiaomi",
    0x0131: "Google",
    0x015D: "Tile",
    0x0157: "Huawei",
    0x01A7: "Peloton",
    0x01C6: "Shenzhen Goodix",
    0x0220: "Sonos",
    0x022B: "Meta Platforms",
    0x0269: "Ring",
    0x02FF: "Jabra (GN Audio)",
    0x038F: "Hyundai",
    0x0552: "Nothing Technology",
    0x0583: "Oura Health",
    0x05A7: "Espressif",
    0x0822: "Anker Innovations",
}

# Partial/heuristic Apple tags seen in the wild (Continuity ecosystem)
APPLE_TAG_NAMES = {
    0x02: "iBeacon",              # only when payload starts with 0x15...
    0x10: "Continuity (Nearby?)", # heuristic label
    0x12: "Continuity",           # heuristic label
}


def load_seen():
    if not os.path.exists(STATE_FILE):
        return {}
    with open(STATE_FILE, encoding="utf-8") as f:
        return json.load(f)


def save_seen(seen):
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(seen, f, indent=2, sort_keys=True)


def hex_bytes(data: bytes) -> str:
    return data.hex()


def company_name(company_id: int) -> str:
    return COMPANY_NAMES.get(company_id, f"Unknown(0x{company_id:04X})")


def decode_ibeacon(payload: bytes):
    # Apple manufacturer payload for iBeacon:
    # 0x02 0x15 + 16-byte UUID + major + minor + tx_power
    if len(payload) < 23:
        return None
    if payload[0] != 0x02 or payload[1] != 0x15:
        return None

    uuid_bytes = payload[2:18]
    major = int.from_bytes(payload[18:20], "big")
    minor = int.from_bytes(payload[20:22], "big")
    tx_power = int.from_bytes(payload[22:23], "big", signed=True)

    uuid_hex = uuid_bytes.hex()
    uuid = (
        f"{uuid_hex[0:8]}-{uuid_hex[8:12]}-{uuid_hex[12:16]}-"
        f"{uuid_hex[16:20]}-{uuid_hex[20:32]}"
    )

    return {
        "uuid": uuid,
        "major": major,
        "minor": minor,
        "tx_power": tx_power,
    }


def parse_apple_tlv(payload: bytes):
    """
    Parse Apple manufacturer payload as a simple TLV:
      byte0=tag, byte1=len, next len bytes=value
    Some Apple frames are more complex; this handles the common single-TLV shape.
    """
    if len(payload) < 2:
        return None

    tag = payload[0]
    length = payload[1]
    value = payload[2:]

    parsed = {
        "tag": tag,
        "tag_name": APPLE_TAG_NAMES.get(tag, "Unknown Apple tag"),
        "declared_len": length,
        "actual_len": len(value),
        "value_hex": value.hex(),
        "length_ok": (length == len(value)),
    }

    # Special case: iBeacon is fully decodable
    ibeacon = decode_ibeacon(payload)
    if ibeacon:
        parsed["tag_name"] = "iBeacon"
        parsed["ibeacon"] = ibeacon

    return parsed


def format_manufacturer_data(mfg: dict[int, bytes]) -> list[str]:
    lines = []

    for company_id, payload in sorted(mfg.items()):
        base = f"company={company_name(company_id)} raw={hex_bytes(payload)}"

        if company_id == 0x004C:  # Apple
            apple = parse_apple_tlv(payload)
            if apple:
                base += (
                    f" | apple_tag=0x{apple['tag']:02X}"
                    f" ({apple['tag_name']})"
                    f" len={apple['declared_len']}"
                    f" payload={apple['value_hex']}"
                )
                if not apple["length_ok"]:
                    base += f" [len-mismatch actual={apple['actual_len']}]"

                if "ibeacon" in apple:
                    ib = apple["ibeacon"]
                    base += (
                        f" | iBeacon uuid={ib['uuid']}"
                        f" major={ib['major']}"
                        f" minor={ib['minor']}"
                        f" tx={ib['tx_power']} dBm"
                    )

        lines.append(base)

    return lines


def format_service_data(service_data: dict[str, bytes]) -> list[str]:
    return [f"{uuid}={hex_bytes(data)}" for uuid, data in sorted(service_data.items())]


def print_device_summary(info: dict):
    print(f"NEW device: {info['name']} ({info['addr']}) RSSI={info['rssi']} dBm")

    if info.get("tx_power") is not None:
        print(f"  tx_power: {info['tx_power']} dBm")

    if info.get("service_uuids"):
        print("  service_uuids:")
        for uuid in info["service_uuids"]:
            print(f"    - {uuid}")

    if info.get("service_data"):
        print("  service_data:")
        for line in format_service_data(info["service_data"]):
            print(f"    - {line}")

    if info.get("manufacturer_data"):
        print("  manufacturer_data:")
        for line in format_manufacturer_data(info["manufacturer_data"]):
            print(f"    - {line}")


async def main():
    seen = load_seen()

    while True:
        changed = False
        scan_hits = {}  # address -> latest info in this scan window

        def detection_callback(
            device, advertisement_data, _hits=scan_hits
        ):
            addr = device.address
            name = device.name or advertisement_data.local_name or "Unknown"
            rssi = advertisement_data.rssi

            _hits[addr] = {
                "addr": addr,
                "name": name,
                "rssi": rssi,
                "tx_power": getattr(advertisement_data, "tx_power", None),
                "service_uuids": sorted(list(advertisement_data.service_uuids or [])),
                "manufacturer_data": dict(advertisement_data.manufacturer_data or {}),
                "service_data": dict(advertisement_data.service_data or {}),
                "last_seen": int(time.time()),
            }

        scanner = BleakScanner(detection_callback)

        try:
            await scanner.start()
            await asyncio.sleep(SCAN_SECONDS)
            await scanner.stop()

            now = int(time.time())
            for addr, info in scan_hits.items():
                if int(info["rssi"]) < -175:
                    continue
                if addr not in seen:
                    seen[addr] = {
                        "name": info["name"],
                        "first_seen": now,
                        "last_seen": now,
                        "last_rssi": info["rssi"],
                        "strongest_rssi": info["rssi"],
                    }
                    print_device_summary(info)
                    changed = True
                else:
                    # Update known device metadata quietly
                    seen[addr]["last_seen"] = now
                    seen[addr]["last_rssi"] = info["rssi"]

                    prev_strongest = seen[addr].get("strongest_rssi")
                    if prev_strongest is None or (
                        info["rssi"] is not None and info["rssi"] > prev_strongest
                    ):
                        seen[addr]["strongest_rssi"] = info["rssi"]

                    name_unknown = seen[addr].get("name") in (None, "", "Unknown")
                    if name_unknown and info["name"] != "Unknown":
                        seen[addr]["name"] = info["name"]
                        changed = True

            if changed:
                save_seen(seen)

        except Exception as e:
            print(f"Scan error: {e}")

        await asyncio.sleep(PAUSE_SECONDS)


if __name__ == "__main__":
    asyncio.run(main())

