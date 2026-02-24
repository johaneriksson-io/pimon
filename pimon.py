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

# Apple Continuity protocol type tags
APPLE_TAG_NAMES = {
    0x01: "AirPrint",
    0x02: "iBeacon",
    0x03: "AirDrop",
    0x05: "AirDrop",
    0x06: "HomeKit",
    0x07: "Proximity Pairing",
    0x08: "Hey Siri",
    0x09: "AirPlay Target",
    0x0A: "AirPlay Source",
    0x0B: "Magic Switch",
    0x0C: "Handoff",
    0x0D: "Tethering Target",
    0x0E: "Tethering Source",
    0x0F: "Nearby Action",
    0x10: "Nearby Action",
    0x12: "Find My",
    0x13: "Find My Network",
    0x16: "Nearby Info",
}

# Apple Nearby Action type codes (tag 0x10, first payload byte = action type)
NEARBY_ACTION_TYPES = {
    0x01: "Apple TV Setup",
    0x04: "Mobile Backup",
    0x05: "Watch Setup",
    0x06: "Apple TV Pair",
    0x07: "Internet Sharing",
    0x08: "WiFi Password",
    0x09: "iOS Setup",
    0x0A: "Repair",
    0x0B: "Speaker Setup",
    0x0C: "Apple Pay",
    0x0D: "Whole Home Audio",
    0x0E: "HomePod Setup",
    0x0F: "Setup New Phone",
    0x10: "Transfer to Nearby",
    0x11: "Carkey",
    0x12: "Copy/Paste",
    0x13: "HomePod",
    0x14: "Setup New iPhone",
    0x18: "Handoff",
    0x19: "WiFi Join",
    0x1E: "Apple Vision",
}

# Apple Proximity Pairing device models (tag 0x07)
PROXIMITY_DEVICE_MODELS = {
    0x0220: "AirPods",
    0x0320: "Powerbeats3",
    0x0520: "BeatsX",
    0x0620: "AirPods Pro",
    0x0A20: "AirPods Max",
    0x0E20: "AirPods Pro 2",
    0x1020: "Beats Fit Pro",
    0x1220: "AirPods 3",
    0x1420: "AirPods Pro 2 (USB-C)",
}

# Known BLE service UUIDs
SERVICE_UUID_NAMES = {
    "0000fe07-0000-1000-8000-00805f9b34fb": "Espressif",
    "0000fe2c-0000-1000-8000-00805f9b34fb": "Tile/Life360 Tracker",
    "0000fe9f-0000-1000-8000-00805f9b34fb": "Google Fast Pair",
    "0000fcb2-0000-1000-8000-00805f9b34fb": "Apple Find My Network",
    "0000fccd-0000-1000-8000-00805f9b34fb": "Zound Industries (Marshall/Urbanears)",
    "0000fd6f-0000-1000-8000-00805f9b34fb": "COVID Exposure Notification",
    "0000fe50-0000-1000-8000-00805f9b34fb": "Google Eddystone",
    "0000feaa-0000-1000-8000-00805f9b34fb": "Google Eddystone",
    "0000180a-0000-1000-8000-00805f9b34fb": "Device Information",
    "0000180f-0000-1000-8000-00805f9b34fb": "Battery Service",
    "0000fee7-0000-1000-8000-00805f9b34fb": "Tencent",
}

# Find My status byte meanings (tag 0x12)
FIND_MY_STATUS = {
    0x00: "not-searching",
    0x02: "searching",
    0x03: "searching",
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


def parse_apple_tlvs(payload: bytes) -> list[dict]:
    """
    Parse Apple manufacturer payload as chained TLVs:
      byte0=tag, byte1=len, next len bytes=value, then repeat.
    """
    tlvs = []
    offset = 0
    while offset + 2 <= len(payload):
        tag = payload[offset]
        length = payload[offset + 1]
        value = payload[offset + 2 : offset + 2 + length]
        # If declared length exceeds remaining data, take what's left
        remaining = payload[offset + 2 :]

        parsed = {
            "tag": tag,
            "tag_name": APPLE_TAG_NAMES.get(tag, f"Unknown(0x{tag:02X})"),
            "declared_len": length,
            "actual_len": len(remaining) if len(value) < length else length,
            "value": value if len(value) >= length else remaining,
            "value_hex": value.hex() if len(value) >= length else remaining.hex(),
            "length_ok": len(value) >= length,
        }

        # iBeacon
        ibeacon = decode_ibeacon(payload[offset:])
        if ibeacon:
            parsed["tag_name"] = "iBeacon"
            parsed["ibeacon"] = ibeacon

        # Decode tag-specific fields
        _decode_apple_tag(parsed)

        tlvs.append(parsed)

        if len(value) < length:
            break  # malformed, stop parsing
        offset += 2 + length

    return tlvs


def _decode_apple_tag(parsed: dict):
    """Add decoded fields to an Apple TLV based on tag type."""
    tag = parsed["tag"]
    value = parsed["value"]

    if tag == 0x09 and len(value) >= 6:
        # AirPlay Target: flags(1) config_seed(1) IPv4(4) port(2) ...
        flags = value[0]
        config_seed = value[1]
        ip = f"{value[2]}.{value[3]}.{value[4]}.{value[5]}"
        port = int.from_bytes(value[6:8], "big") if len(value) >= 8 else None
        parsed["decoded"] = f"flags=0x{flags:02X} seed=0x{config_seed:02X} ip={ip}"
        if port is not None:
            parsed["decoded"] += f" port={port}"

    elif tag == 0x07 and len(value) >= 3:
        # Proximity Pairing: status(1) device_model(2) ...
        status = value[0]
        model = int.from_bytes(value[1:3], "little") if len(value) >= 3 else 0
        model_name = PROXIMITY_DEVICE_MODELS.get(model, f"Model(0x{model:04X})")
        parsed["decoded"] = f"status=0x{status:02X} model={model_name}"
        if len(value) >= 7:
            # Battery levels sometimes at offsets 4-6
            parsed["decoded"] += (
                f" bat_case={value[4] & 0x7F}%"
                f" bat_l={value[5] & 0x7F}%"
                f" bat_r={value[6] & 0x7F}%"
            )

    elif tag == 0x0C and len(value) >= 2:
        # Handoff: clipboard_status(1) sequence(1) encrypted_data...
        clip = value[0]
        seq = value[1]
        parsed["decoded"] = f"clip_status=0x{clip:02X} seq=0x{seq:02X} (encrypted)"

    elif tag == 0x0F and len(value) >= 1:
        # Nearby Action (legacy): status_flags + action_type
        status = value[0]
        action = value[1] if len(value) >= 2 else None
        auth = (status >> 4) & 0x0F
        activity = status & 0x0F
        parsed["decoded"] = f"status=0x{status:02X} auth={auth} activity={activity}"
        if action is not None:
            action_name = NEARBY_ACTION_TYPES.get(action, f"0x{action:02X}")
            parsed["decoded"] += f" action={action_name}"

    elif tag == 0x10 and len(value) >= 1:
        # Nearby Action: action_flags(1) action_type(1) auth_tag...
        flags = value[0]
        action = value[1] if len(value) >= 2 else None
        activity = flags & 0x0F
        parsed["decoded"] = f"flags=0x{flags:02X} activity={activity}"
        if action is not None:
            action_name = NEARBY_ACTION_TYPES.get(action, f"0x{action:02X}")
            parsed["decoded"] += f" action={action_name}"

    elif tag == 0x12 and len(value) >= 2:
        # Find My: status(2)
        status = value[1]
        status_name = FIND_MY_STATUS.get(status, f"0x{status:02X}")
        parsed["decoded"] = f"status={status_name}"

    elif tag == 0x13 and len(value) >= 2:
        # Find My Network: public key fragment
        parsed["decoded"] = f"pubkey_fragment={value.hex()[:16]}..."

    elif tag == 0x16 and len(value) >= 1:
        # Nearby Info: status + auth data
        status = value[0]
        activity = status & 0x0F
        auth_tag = (status >> 4) & 0x0F
        parsed["decoded"] = f"activity_level={activity} auth_tag={auth_tag}"

    elif tag == 0x01 and len(value) >= 1:
        # AirPrint
        parsed["decoded"] = "AirPrint service"


def decode_microsoft(payload: bytes) -> str | None:
    """Decode Microsoft CDP (Connected Devices Platform) beacon."""
    if len(payload) < 2:
        return None
    scenario = payload[0]
    version = payload[1]
    device_type_map = {
        0x01: "Xbox One",
        0x06: "Apple iPhone",
        0x07: "Apple iPad",
        0x08: "Android",
        0x09: "Windows 10 Desktop",
        0x0B: "Windows 10 Phone",
        0x0C: "Linux",
        0x0D: "Windows IoT",
        0x0E: "Surface Hub",
        0x11: "Windows Laptop",
    }
    device_type = payload[2] if len(payload) >= 3 else None
    parts = [f"scenario=0x{scenario:02X} ver={version}"]
    if device_type is not None:
        dt_name = device_type_map.get(device_type, f"0x{device_type:02X}")
        parts.append(f"device_type={dt_name}")
    return " ".join(parts)


def decode_samsung(payload: bytes) -> str | None:
    """Decode Samsung BLE advertisement."""
    if len(payload) < 2:
        return None
    msg_type = payload[0]
    version = payload[1]
    return f"type=0x{msg_type:02X} ver={version} data={payload[2:].hex()}"


def format_manufacturer_data(mfg: dict[int, bytes]) -> list[str]:
    lines = []

    for company_id, payload in sorted(mfg.items()):
        base = f"company={company_name(company_id)} raw={hex_bytes(payload)}"

        if company_id == 0x004C:  # Apple
            tlvs = parse_apple_tlvs(payload)
            for tlv in tlvs:
                base += (
                    f" | apple_tag=0x{tlv['tag']:02X}"
                    f" ({tlv['tag_name']})"
                    f" len={tlv['declared_len']}"
                    f" payload={tlv['value_hex']}"
                )
                if not tlv["length_ok"]:
                    base += f" [len-mismatch actual={tlv['actual_len']}]"
                if "decoded" in tlv:
                    base += f" [{tlv['decoded']}]"
                if "ibeacon" in tlv:
                    ib = tlv["ibeacon"]
                    base += (
                        f" | iBeacon uuid={ib['uuid']}"
                        f" major={ib['major']}"
                        f" minor={ib['minor']}"
                        f" tx={ib['tx_power']} dBm"
                    )

        elif company_id == 0x0006:  # Microsoft
            decoded = decode_microsoft(payload)
            if decoded:
                base += f" | MS-CDP: {decoded}"

        elif company_id == 0x0075:  # Samsung
            decoded = decode_samsung(payload)
            if decoded:
                base += f" | Samsung: {decoded}"

        elif company_id == 0x00E0 or company_id == 0x0131:  # Google
            if len(payload) >= 2:
                base += f" | Google: type=0x{payload[0]:02X} data={payload[1:].hex()}"

        lines.append(base)

    return lines


def format_service_data(service_data: dict[str, bytes]) -> list[str]:
    lines = []
    for uuid, data in sorted(service_data.items()):
        name = SERVICE_UUID_NAMES.get(uuid, "")
        label = f"{uuid} ({name})" if name else uuid
        lines.append(f"{label}={hex_bytes(data)}")
    return lines


def print_device_summary(info: dict):
    print(f"NEW device: {info['name']} ({info['addr']}) RSSI={info['rssi']} dBm")

    if info.get("tx_power") is not None:
        print(f"  tx_power: {info['tx_power']} dBm")

    if info.get("service_uuids"):
        print("  service_uuids:")
        for uuid in info["service_uuids"]:
            name = SERVICE_UUID_NAMES.get(uuid, "")
            suffix = f" ({name})" if name else ""
            print(f"    - {uuid}{suffix}")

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

        def detection_callback(device, advertisement_data):
            addr = device.address
            name = device.name or advertisement_data.local_name or "Unknown"
            rssi = advertisement_data.rssi

            scan_hits[addr] = {  # noqa: B023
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

