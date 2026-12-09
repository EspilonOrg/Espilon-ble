#!/usr/bin/env bash
#
# install.sh — installer / checker for espilon_ble on Linux.
#
# Checks the prerequisites (Python, BlueZ, service, adapter, permissions),
# explains what is missing and how to install it, then asks for confirmation
# before each action. Default backend is bleak (recommended, no root needed);
# bluepy is optional (--with-bluepy) and low level.
#
# Usage:
#   ./install.sh                 check and install (asks [y/N] at each step)
#   ./install.sh -y | --yes      answer "yes" automatically to everything
#   ./install.sh --dry-run       check only, install nothing
#   ./install.sh --with-bluepy   also offer the bluepy backend (build deps)
#   ./install.sh -h | --help     this help
#
set -euo pipefail

# ---- options -----------------------------------------------------------------
ASSUME_YES=0
DRY_RUN=0
WITH_BLUEPY=0

usage() { awk 'NR==1{next} /^#/{sub(/^# ?/,"");print;next} {exit}' "$0"; }

while [ $# -gt 0 ]; do
    case "$1" in
        -y|--yes)      ASSUME_YES=1 ;;
        --dry-run)     DRY_RUN=1 ;;
        --with-bluepy) WITH_BLUEPY=1 ;;
        -h|--help)     usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
    esac
    shift
done

# ---- colors (only if terminal) -----------------------------------------------
if [ -t 1 ]; then
    C_OK=$'\033[32m'; C_WARN=$'\033[33m'; C_ERR=$'\033[31m'
    C_H=$'\033[1;36m'; C_DIM=$'\033[2m'; C_0=$'\033[0m'
else
    C_OK=''; C_WARN=''; C_ERR=''; C_H=''; C_DIM=''; C_0=''
fi
ok()   { echo "  ${C_OK}✓${C_0} $*"; }
warn() { echo "  ${C_WARN}!${C_0} $*"; }
err()  { echo "  ${C_ERR}✗${C_0} $*"; }
head() { echo; echo "${C_H}== $* ==${C_0}"; }

MISSING_REQUIRED=0   # a hard prerequisite is missing -> we won't be able to finish

# ---- confirmation / execution helpers ----------------------------------------
# ask "question" : true if the user accepts (or --yes). False in --dry-run.
ask() {
    if [ "$DRY_RUN" -eq 1 ]; then
        echo "  ${C_DIM}[dry-run] action skipped: $1${C_0}"
        return 1
    fi
    if [ "$ASSUME_YES" -eq 1 ]; then
        echo "  → $1 ${C_DIM}[Y/n] y (--yes)${C_0}"
        return 0
    fi
    local reply=""
    # read from the terminal so it works even if stdin is redirected (curl | bash)
    read -r -p "  → $1 [y/N] " reply </dev/tty 2>/dev/null || reply=""
    case "$reply" in [yY]|[yY][eE][sS]) return 0 ;; *) return 1 ;; esac
}

# run cmd... : print the command then run it (nothing in dry-run).
run() {
    echo "    ${C_DIM}\$ $*${C_0}"
    [ "$DRY_RUN" -eq 1 ] && return 0
    "$@"
}

have() { command -v "$1" >/dev/null 2>&1; }

# ---- package manager detection -----------------------------------------------
PKG=""; PKG_INSTALL=""
detect_pkg() {
    if   have apt-get; then PKG="apt";    PKG_INSTALL="sudo apt-get install -y"
    elif have dnf;     then PKG="dnf";    PKG_INSTALL="sudo dnf install -y"
    elif have pacman;  then PKG="pacman"; PKG_INSTALL="sudo pacman -S --needed --noconfirm"
    elif have zypper;  then PKG="zypper"; PKG_INSTALL="sudo zypper install -y"
    else PKG=""; fi
}
# pkg_name <logical> : package name for the distro (empty if unknown).
pkg_name() {
    case "$1:$PKG" in
        venv:apt)    echo "python3-venv" ;;
        venv:*)      echo "" ;;            # included in python3 elsewhere
        glib:apt)    echo "libglib2.0-dev" ;;
        glib:dnf)    echo "glib2-devel" ;;
        glib:pacman) echo "glib2" ;;
        glib:zypper) echo "glib2-devel" ;;
        bluez:apt)    echo "bluez" ;;
        bluez:dnf)    echo "bluez" ;;
        bluez:pacman) echo "bluez bluez-utils" ;;
        bluez:zypper) echo "bluez" ;;
        *) echo "" ;;
    esac
}
# offer_pkg <logical> <description> : offer to install a system package.
offer_pkg() {
    local name; name="$(pkg_name "$1")"
    if [ -z "$PKG" ]; then
        warn "Package manager not recognized — install $2 by hand."
        return 1
    fi
    if [ -z "$name" ]; then
        warn "Package for \"$2\" unknown on $PKG — install it by hand."
        return 1
    fi
    if ask "Install $2 ($name) via $PKG?"; then
        run $PKG_INSTALL $name
        return 0
    fi
    warn "Skipped. To install it later: $PKG_INSTALL $name"
    return 1
}

# ============================== CHECKS ========================================
echo "${C_H}espilon_ble installer (Linux)${C_0}"
[ "$DRY_RUN" -eq 1 ] && echo "${C_DIM}--dry-run mode: no changes will be made.${C_0}"

head "System"
if [ "$(uname -s)" != "Linux" ]; then
    err "This script is meant for Linux. On Windows/macOS: pip install bleak tabulate"
    exit 1
fi
ok "Linux detected."
detect_pkg
if [ -n "$PKG" ]; then ok "Package manager: $PKG"; else warn "Package manager not recognized (system installs are manual)."; fi

head "Python"
PYBIN=""
for cand in python3 python; do
    if have "$cand"; then PYBIN="$cand"; break; fi
done
if [ -z "$PYBIN" ]; then
    err "Python not found."
    offer_pkg python3 "Python 3" || true   # best effort
    have python3 && PYBIN=python3
fi
if [ -z "$PYBIN" ]; then
    err "Python 3 is still not found — cannot continue."
    MISSING_REQUIRED=1
else
    PYVER="$("$PYBIN" -c 'import sys;print("%d.%d"%sys.version_info[:2])' 2>/dev/null || echo "?")"
    if "$PYBIN" -c 'import sys;sys.exit(0 if sys.version_info>=(3,10) else 1)' 2>/dev/null; then
        ok "Python $PYVER (>= 3.10 required)."
    else
        err "Python $PYVER too old (3.10+ required for recent bleak)."
        MISSING_REQUIRED=1
    fi
    # venv module (separate on Debian/Ubuntu)
    if "$PYBIN" -c 'import venv' 2>/dev/null; then
        ok "venv module available."
    else
        warn "venv module missing."
        offer_pkg venv "the venv module" || MISSING_REQUIRED=1
    fi
fi

head "BlueZ (Bluetooth stack)"
if have bluetoothctl; then
    BZVER="$(bluetoothctl --version 2>/dev/null | awk '{print $NF}')"
    ok "bluetoothctl present (BlueZ ${BZVER:-?})."
    # BlueZ < 5.50 : incomplete BLE / D-Bus support for bleak
    if [ -n "${BZVER:-}" ] && printf '%s\n5.50\n' "$BZVER" | sort -V -C 2>/dev/null; then
        warn "BlueZ $BZVER is old; 5.50+ is recommended for bleak (GATT over D-Bus)."
    fi
else
    warn "bluetoothctl not found (bluez package)."
    offer_pkg bluez "BlueZ" || warn "bleak needs BlueZ to work on Linux."
fi

# bluetooth service (if systemd)
if have systemctl; then
    if systemctl is-active --quiet bluetooth 2>/dev/null; then
        ok "bluetooth service active."
    else
        warn "bluetooth service not active."
        if ask "Start and enable the bluetooth service now?"; then
            run sudo systemctl enable --now bluetooth
        else
            warn "To do later: sudo systemctl enable --now bluetooth"
        fi
    fi
fi

head "Bluetooth adapter"
if have rfkill && rfkill list bluetooth 2>/dev/null | grep -qi 'blocked: yes'; then
    warn "A Bluetooth adapter is blocked (rfkill)."
    if ask "Unblock with rfkill?"; then run sudo rfkill unblock bluetooth; fi
fi
if have bluetoothctl && bluetoothctl list 2>/dev/null | grep -qi controller; then
    ok "Bluetooth controller detected:"
    bluetoothctl list 2>/dev/null | sed 's/^/      /'
elif have hciconfig && hciconfig 2>/dev/null | grep -q hci; then
    ok "HCI interface detected (hciconfig)."
else
    warn "No controller detected — plug in an adapter, or check the drivers."
fi

head "Permissions"
if id -nG 2>/dev/null | tr ' ' '\n' | grep -qx bluetooth; then
    ok "You are in the 'bluetooth' group."
else
    warn "You are not in the 'bluetooth' group (some D-Bus operations may be denied)."
    if ask "Add you to the 'bluetooth' group (requires logging back in)?"; then
        run sudo usermod -aG bluetooth "$USER"
        warn "Log out / log back in for the group to take effect."
    else
        warn "To do later: sudo usermod -aG bluetooth \"$USER\""
    fi
fi
echo "  ${C_DIM}Note: with bleak (default), scan/connect/pairing work without root.${C_0}"

# ============================== INSTALLATION ==================================
REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
VENV_DIR="$REPO_DIR/.venv"

head "Python dependencies (bleak backend, recommended)"
if [ "$MISSING_REQUIRED" -eq 1 ]; then
    err "Some prerequisites are missing (above): install them then rerun this script."
    exit 1
fi
if ask "Create a venv in $VENV_DIR and install bleak + tabulate into it?"; then
    [ -d "$VENV_DIR" ] || run "$PYBIN" -m venv "$VENV_DIR"
    run "$VENV_DIR/bin/pip" install --upgrade pip
    if [ -f "$REPO_DIR/requirements.txt" ]; then
        run "$VENV_DIR/bin/pip" install -r "$REPO_DIR/requirements.txt"
    else
        run "$VENV_DIR/bin/pip" install bleak tabulate
    fi
    [ "$DRY_RUN" -eq 0 ] && ok "bleak + tabulate installed in the venv."
else
    warn "Skipped. Install by hand: $PYBIN -m venv .venv && .venv/bin/pip install -r requirements.txt"
fi

# ---- bluepy (optional, low level) --------------------------------------------
if [ "$WITH_BLUEPY" -eq 1 ]; then
    head "bluepy backend (optional, low level)"
    echo "  ${C_DIM}bluepy has no pairing (SMP) and requires a C build +"
    echo "  network capabilities. bleak remains recommended for a full audit.${C_0}"
    offer_pkg glib "the glib headers (bluepy build)" || true
    if ask "Install bluepy into the venv?"; then
        if [ ! -d "$VENV_DIR" ]; then
            run "$PYBIN" -m venv "$VENV_DIR"
            run "$VENV_DIR/bin/pip" install --upgrade pip
        fi
        run "$VENV_DIR/bin/pip" install bluepy
        HELPER="$VENV_DIR/lib/python${PYVER}/site-packages/bluepy/bluepy-helper"
        echo "  ${C_DIM}bluepy-helper needs raw HCI access (otherwise: run as root).${C_0}"
        if [ -f "$HELPER" ] && ask "Give network capabilities to bluepy-helper (setcap, avoids sudo)?"; then
            run sudo setcap 'cap_net_raw,cap_net_admin+eip' "$HELPER"
        fi
    fi
fi

# ============================== SUMMARY =======================================
head "Done"
if [ "$DRY_RUN" -eq 1 ]; then
    echo "  Check only (--dry-run). Rerun without --dry-run to install."
else
    echo "  Run the tool:"
    echo "    ${C_DIM}$VENV_DIR/bin/python espilon_ble.py recon${C_0}"
    echo "  or by activating the venv:"
    echo "    ${C_DIM}source $VENV_DIR/bin/activate${C_0}"
    echo "    ${C_DIM}python espilon_ble.py -h${C_0}"
fi
