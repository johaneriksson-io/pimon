#!/bin/bash
# Bluetooth readiness check for Raspberry Pi

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

ok()   { echo -e "  ${GREEN}OK${NC}    $1"; }
warn() { echo -e "  ${YELLOW}WARN${NC}  $1"; }
fail() { echo -e "  ${RED}FAIL${NC}  $1"; }

echo "Bluetooth Readiness Check"
echo "========================="
echo

errors=0

# 1. Check bluez is installed
echo "1. BlueZ package"
if dpkg -s bluez &>/dev/null; then
    version=$(dpkg -s bluez | grep '^Version:' | awk '{print $2}')
    ok "bluez installed (${version})"
else
    fail "bluez not installed — run: sudo apt install bluez"
    errors=$((errors + 1))
fi

# 2. Check bluetooth service
echo "2. Bluetooth service"
if systemctl is-active --quiet bluetooth; then
    ok "bluetooth.service is running"
else
    fail "bluetooth.service is not running"
    if systemctl is-enabled --quiet bluetooth 2>/dev/null; then
        warn "service is enabled but stopped — starting it"
        sudo systemctl start bluetooth && ok "started successfully" || fail "could not start"
    else
        warn "service is disabled — enabling and starting"
        sudo systemctl enable --now bluetooth && ok "enabled and started" || fail "could not enable"
    fi
    errors=$((errors + 1))
fi

# 3. Check rfkill
echo "3. RF kill switch"
if command -v rfkill &>/dev/null; then
    if rfkill list bluetooth | grep -q "Soft blocked: yes"; then
        fail "Bluetooth is soft-blocked — unblocking"
        sudo rfkill unblock bluetooth && ok "unblocked" || fail "could not unblock"
        errors=$((errors + 1))
    elif rfkill list bluetooth | grep -q "Hard blocked: yes"; then
        fail "Bluetooth is hard-blocked (physical switch or BIOS)"
        errors=$((errors + 1))
    else
        ok "not blocked"
    fi
else
    warn "rfkill not found, skipping"
fi

# 4. Check HCI adapter
echo "4. HCI adapter"
if command -v hciconfig &>/dev/null; then
    if hciconfig | grep -q "hci"; then
        if hciconfig hci0 | grep -q "UP RUNNING"; then
            ok "hci0 is up and running"
        else
            fail "hci0 exists but is down — bringing it up"
            sudo hciconfig hci0 up && ok "hci0 is now up" || fail "could not bring hci0 up"
            errors=$((errors + 1))
        fi
    else
        fail "no HCI adapter found"
        errors=$((errors + 1))
    fi
elif command -v bluetoothctl &>/dev/null; then
    if bluetoothctl show 2>/dev/null | grep -q "Powered: yes"; then
        ok "adapter is powered on (via bluetoothctl)"
    else
        fail "adapter is not powered on — powering on"
        bluetoothctl power on && ok "powered on" || fail "could not power on"
        errors=$((errors + 1))
    fi
else
    fail "neither hciconfig nor bluetoothctl found"
    errors=$((errors + 1))
fi

# 5. Check D-Bus (required by bleak)
echo "5. D-Bus"
if pidof dbus-daemon &>/dev/null; then
    ok "dbus-daemon is running"
else
    fail "dbus-daemon is not running"
    errors=$((errors + 1))
fi

# Summary
echo
if [ $errors -eq 0 ]; then
    echo -e "${GREEN}All checks passed. Bluetooth should be ready.${NC}"
else
    echo -e "${YELLOW}${errors} issue(s) found. Review the output above.${NC}"
fi
