#!/usr/bin/env bash
#
# install.sh — installateur / vérificateur de ble_tools pour Linux.
#
# Vérifie les prérequis (Python, BlueZ, service, adaptateur, permissions),
# explique ce qui manque et comment l'installer, puis demande confirmation
# avant chaque action. Backend bleak par défaut (recommandé, sans root) ;
# bluepy est optionnel (--with-bluepy) et bas niveau.
#
# Usage :
#   ./install.sh                 vérifie et installe (demande [y/N] à chaque étape)
#   ./install.sh -y | --yes      répond « oui » automatiquement à tout
#   ./install.sh --dry-run       vérifie seulement, n'installe rien
#   ./install.sh --with-bluepy   propose aussi le backend bluepy (deps de compil)
#   ./install.sh -h | --help     cette aide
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
        *) echo "Option inconnue : $1" >&2; usage; exit 2 ;;
    esac
    shift
done

# ---- couleurs (seulement si terminal) ----------------------------------------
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

MISSING_REQUIRED=0   # un prérequis dur manque -> on ne pourra pas finir

# ---- helpers confirmation / exécution ----------------------------------------
# ask "question" : vrai si l'utilisateur accepte (ou --yes). Faux en --dry-run.
ask() {
    if [ "$DRY_RUN" -eq 1 ]; then
        echo "  ${C_DIM}[dry-run] action ignorée : $1${C_0}"
        return 1
    fi
    if [ "$ASSUME_YES" -eq 1 ]; then
        echo "  → $1 ${C_DIM}[Y/n] y (--yes)${C_0}"
        return 0
    fi
    local reply=""
    # on lit sur le terminal pour marcher même si stdin est redirigé (curl | bash)
    read -r -p "  → $1 [y/N] " reply </dev/tty 2>/dev/null || reply=""
    case "$reply" in [yY]|[yY][eE][sS]) return 0 ;; *) return 1 ;; esac
}

# run cmd... : affiche la commande puis l'exécute (rien en dry-run).
run() {
    echo "    ${C_DIM}\$ $*${C_0}"
    [ "$DRY_RUN" -eq 1 ] && return 0
    "$@"
}

have() { command -v "$1" >/dev/null 2>&1; }

# ---- détection du gestionnaire de paquets ------------------------------------
PKG=""; PKG_INSTALL=""
detect_pkg() {
    if   have apt-get; then PKG="apt";    PKG_INSTALL="sudo apt-get install -y"
    elif have dnf;     then PKG="dnf";    PKG_INSTALL="sudo dnf install -y"
    elif have pacman;  then PKG="pacman"; PKG_INSTALL="sudo pacman -S --needed --noconfirm"
    elif have zypper;  then PKG="zypper"; PKG_INSTALL="sudo zypper install -y"
    else PKG=""; fi
}
# pkg_name <logique> : nom du paquet selon la distro (vide si inconnu).
pkg_name() {
    case "$1:$PKG" in
        venv:apt)    echo "python3-venv" ;;
        venv:*)      echo "" ;;            # inclus dans python3 ailleurs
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
# offer_pkg <logique> <description> : propose d'installer un paquet système.
offer_pkg() {
    local name; name="$(pkg_name "$1")"
    if [ -z "$PKG" ]; then
        warn "Gestionnaire de paquets non reconnu — installez $2 à la main."
        return 1
    fi
    if [ -z "$name" ]; then
        warn "Paquet pour « $2 » inconnu sur $PKG — à installer à la main."
        return 1
    fi
    if ask "Installer $2 ($name) via $PKG ?"; then
        run $PKG_INSTALL $name
        return 0
    fi
    warn "Ignoré. Pour l'installer plus tard : $PKG_INSTALL $name"
    return 1
}

# ============================== VÉRIFICATIONS =================================
echo "${C_H}Installateur ble_tools (Linux)${C_0}"
[ "$DRY_RUN" -eq 1 ] && echo "${C_DIM}Mode --dry-run : aucune modification ne sera faite.${C_0}"

head "Système"
if [ "$(uname -s)" != "Linux" ]; then
    err "Ce script est prévu pour Linux. Sous Windows/macOS : pip install bleak tabulate"
    exit 1
fi
ok "Linux détecté."
detect_pkg
if [ -n "$PKG" ]; then ok "Gestionnaire de paquets : $PKG"; else warn "Gestionnaire de paquets non reconnu (installs système manuelles)."; fi

head "Python"
PYBIN=""
for cand in python3 python; do
    if have "$cand"; then PYBIN="$cand"; break; fi
done
if [ -z "$PYBIN" ]; then
    err "Python introuvable."
    offer_pkg python3 "Python 3" || true   # best effort
    have python3 && PYBIN=python3
fi
if [ -z "$PYBIN" ]; then
    err "Python 3 reste introuvable — impossible de continuer."
    MISSING_REQUIRED=1
else
    PYVER="$("$PYBIN" -c 'import sys;print("%d.%d"%sys.version_info[:2])' 2>/dev/null || echo "?")"
    if "$PYBIN" -c 'import sys;sys.exit(0 if sys.version_info>=(3,10) else 1)' 2>/dev/null; then
        ok "Python $PYVER (>= 3.10 requis)."
    else
        err "Python $PYVER trop ancien (3.10+ requis pour bleak récent)."
        MISSING_REQUIRED=1
    fi
    # module venv (séparé sur Debian/Ubuntu)
    if "$PYBIN" -c 'import venv' 2>/dev/null; then
        ok "Module venv disponible."
    else
        warn "Module venv absent."
        offer_pkg venv "le module venv" || MISSING_REQUIRED=1
    fi
fi

head "BlueZ (pile Bluetooth)"
if have bluetoothctl; then
    BZVER="$(bluetoothctl --version 2>/dev/null | awk '{print $NF}')"
    ok "bluetoothctl présent (BlueZ ${BZVER:-?})."
    # BlueZ < 5.50 : support BLE / D-Bus incomplet pour bleak
    if [ -n "${BZVER:-}" ] && printf '%s\n5.50\n' "$BZVER" | sort -V -C 2>/dev/null; then
        warn "BlueZ $BZVER est ancien ; 5.50+ est conseillé pour bleak (GATT via D-Bus)."
    fi
else
    warn "bluetoothctl introuvable (paquet bluez)."
    offer_pkg bluez "BlueZ" || warn "bleak a besoin de BlueZ pour fonctionner sous Linux."
fi

# service bluetooth (si systemd)
if have systemctl; then
    if systemctl is-active --quiet bluetooth 2>/dev/null; then
        ok "Service bluetooth actif."
    else
        warn "Service bluetooth non actif."
        if ask "Démarrer et activer le service bluetooth maintenant ?"; then
            run sudo systemctl enable --now bluetooth
        else
            warn "À faire plus tard : sudo systemctl enable --now bluetooth"
        fi
    fi
fi

head "Adaptateur Bluetooth"
if have rfkill && rfkill list bluetooth 2>/dev/null | grep -qi 'blocked: yes'; then
    warn "Un adaptateur Bluetooth est bloqué (rfkill)."
    if ask "Débloquer avec rfkill ?"; then run sudo rfkill unblock bluetooth; fi
fi
if have bluetoothctl && bluetoothctl list 2>/dev/null | grep -qi controller; then
    ok "Contrôleur Bluetooth détecté :"
    bluetoothctl list 2>/dev/null | sed 's/^/      /'
elif have hciconfig && hciconfig 2>/dev/null | grep -q hci; then
    ok "Interface HCI détectée (hciconfig)."
else
    warn "Aucun contrôleur détecté — branche un adaptateur, ou vérifie les pilotes."
fi

head "Permissions"
if id -nG 2>/dev/null | tr ' ' '\n' | grep -qx bluetooth; then
    ok "Tu es dans le groupe 'bluetooth'."
else
    warn "Tu n'es pas dans le groupe 'bluetooth' (certaines opérations D-Bus peuvent être refusées)."
    if ask "T'ajouter au groupe 'bluetooth' (nécessite de rouvrir la session) ?"; then
        run sudo usermod -aG bluetooth "$USER"
        warn "Déconnecte-toi / reconnecte-toi pour que le groupe prenne effet."
    else
        warn "À faire plus tard : sudo usermod -aG bluetooth \"$USER\""
    fi
fi
echo "  ${C_DIM}Note : avec bleak (défaut), scan/connexion/appairage marchent sans root.${C_0}"

# ============================== INSTALLATION ==================================
REPO_DIR="$(cd "$(dirname "$0")" && pwd)"
VENV_DIR="$REPO_DIR/.venv"

head "Dépendances Python (backend bleak, recommandé)"
if [ "$MISSING_REQUIRED" -eq 1 ]; then
    err "Des prérequis manquent (ci-dessus) : installe-les puis relance ce script."
    exit 1
fi
if ask "Créer un venv dans $VENV_DIR et y installer bleak + tabulate ?"; then
    [ -d "$VENV_DIR" ] || run "$PYBIN" -m venv "$VENV_DIR"
    run "$VENV_DIR/bin/pip" install --upgrade pip
    if [ -f "$REPO_DIR/requirements.txt" ]; then
        run "$VENV_DIR/bin/pip" install -r "$REPO_DIR/requirements.txt"
    else
        run "$VENV_DIR/bin/pip" install bleak tabulate
    fi
    [ "$DRY_RUN" -eq 0 ] && ok "bleak + tabulate installés dans le venv."
else
    warn "Ignoré. Installe à la main : $PYBIN -m venv .venv && .venv/bin/pip install -r requirements.txt"
fi

# ---- bluepy (optionnel, bas niveau) ------------------------------------------
if [ "$WITH_BLUEPY" -eq 1 ]; then
    head "Backend bluepy (optionnel, bas niveau)"
    echo "  ${C_DIM}bluepy n'a pas d'appairage (SMP) et demande une compilation C +"
    echo "  des capacités réseau. bleak reste recommandé pour l'audit complet.${C_0}"
    offer_pkg glib "les en-têtes glib (compilation de bluepy)" || true
    if ask "Installer bluepy dans le venv ?"; then
        if [ ! -d "$VENV_DIR" ]; then
            run "$PYBIN" -m venv "$VENV_DIR"
            run "$VENV_DIR/bin/pip" install --upgrade pip
        fi
        run "$VENV_DIR/bin/pip" install bluepy
        HELPER="$VENV_DIR/lib/python${PYVER}/site-packages/bluepy/bluepy-helper"
        echo "  ${C_DIM}bluepy-helper a besoin d'accès HCI brut (sinon : lancer en root).${C_0}"
        if [ -f "$HELPER" ] && ask "Donner les capacités réseau à bluepy-helper (setcap, évite sudo) ?"; then
            run sudo setcap 'cap_net_raw,cap_net_admin+eip' "$HELPER"
        fi
    fi
fi

# ============================== RÉSUMÉ ========================================
head "Terminé"
if [ "$DRY_RUN" -eq 1 ]; then
    echo "  Vérification seule (--dry-run). Relance sans --dry-run pour installer."
else
    echo "  Lancer l'outil :"
    echo "    ${C_DIM}$VENV_DIR/bin/python ble_tools.py recon${C_0}"
    echo "  ou en activant le venv :"
    echo "    ${C_DIM}source $VENV_DIR/bin/activate${C_0}"
    echo "    ${C_DIM}python ble_tools.py -h${C_0}"
fi
