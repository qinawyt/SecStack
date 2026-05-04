#!/usr/bin/env bash
# SecStack — Tool Installer for macOS
# Installs: nmap, arp-scan, masscan, netdiscover, nikto,
#           aircrack-ng, reaver/wash, metasploit, nbtscan, sslscan

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

ok()   { echo -e "  ${GREEN}✔${NC}  $*"; }
warn() { echo -e "  ${YELLOW}⚠${NC}  $*"; }
info() { echo -e "  ${CYAN}→${NC}  $*"; }
fail() { echo -e "  ${RED}✘${NC}  $*"; }
header() { echo -e "\n${BOLD}${CYAN}━━━  $*  ━━━${NC}"; }

# ─── Homebrew ─────────────────────────────────────────────────────────────────
header "Checking Homebrew"
if command -v brew &>/dev/null; then
    ok "Homebrew found: $(brew --version | head -1)"
else
    warn "Homebrew not found — installing now..."
    /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
    # add brew to PATH for Apple Silicon
    if [[ -f /opt/homebrew/bin/brew ]]; then
        eval "$(/opt/homebrew/bin/brew shellenv)"
        echo 'eval "$(/opt/homebrew/bin/brew shellenv)"' >> "$HOME/.zprofile"
    fi
    ok "Homebrew installed"
fi

brew update --quiet

# ─── Helper: install via brew ─────────────────────────────────────────────────
brew_install() {
    local pkg="$1"
    local label="${2:-$1}"
    if brew list "$pkg" &>/dev/null 2>&1; then
        ok "$label already installed"
    else
        info "Installing $label..."
        brew install "$pkg" && ok "$label installed" || fail "Failed to install $label"
    fi
}

brew_cask_install() {
    local pkg="$1"
    local label="${2:-$1}"
    if brew list --cask "$pkg" &>/dev/null 2>&1; then
        ok "$label already installed"
    else
        info "Installing $label (cask)..."
        brew install --cask "$pkg" && ok "$label installed" || fail "Failed to install $label"
    fi
}

# ─── Core tools ───────────────────────────────────────────────────────────────
header "Network Scanners"
brew_install nmap       "Nmap"
brew_install arp-scan   "arp-scan"
brew_install masscan    "Masscan"
brew_install nikto      "Nikto"
brew_install nbtscan    "NBTscan"
brew_install sslscan    "SSLscan"

# ─── Netdiscover (build from source — not in brew) ────────────────────────────
header "Netdiscover"
if command -v netdiscover &>/dev/null; then
    ok "netdiscover already installed"
else
    info "netdiscover is not in Homebrew — building from source..."
    if ! command -v git &>/dev/null; then
        brew install git
    fi
    brew_install libnet  "libnet (dependency)"
    brew_install libpcap "libpcap (dependency)"

    TMP_DIR="$(mktemp -d)"
    info "Cloning netdiscover into $TMP_DIR..."
    git clone --depth=1 https://github.com/netdiscover-scanner/netdiscover.git "$TMP_DIR/netdiscover" 2>/dev/null || {
        warn "netdiscover source clone failed — skipping (use nmap -sn instead)"
        TMP_DIR=""
    }
    if [[ -n "${TMP_DIR:-}" && -d "$TMP_DIR/netdiscover" ]]; then
        cd "$TMP_DIR/netdiscover"
        if autoreconf -i &>/dev/null && ./configure &>/dev/null && make &>/dev/null; then
            sudo make install &>/dev/null && ok "netdiscover installed" \
                || warn "netdiscover build succeeded but install failed (try: sudo make install)"
        else
            warn "netdiscover build failed — the Host Discovery tab will use nmap instead"
        fi
        cd - &>/dev/null
    fi
fi

# ─── Aircrack-ng suite (airmon-ng, airodump-ng, aireplay-ng...) ─────────────────
header "Aircrack-ng Suite"
brew_install aircrack-ng "aircrack-ng (airmon-ng + airodump-ng + aireplay-ng)"

warn "NOTE: On macOS, native WiFi monitor mode requires either:"
warn "  • A USB WiFi adapter with monitor-mode drivers (e.g. Alfa AWUS036ACH)"
warn "  • A virtual machine (Kali Linux) with USB passthrough"
warn "  The built-in macOS Airport adapter does NOT support monitor mode."

# ─── Reaver / wash (WPS scanner) ──────────────────────────────────────────────
header "Reaver / Wash  (WPS scanner)"
if command -v wash &>/dev/null; then
    ok "wash already installed"
elif brew list reaver &>/dev/null 2>&1; then
    ok "reaver already installed"
else
    info "Installing reaver (provides 'wash')..."
    brew install reaver && ok "reaver/wash installed" || {
        warn "reaver not in brew tap — trying manual build..."
        TMP_R="$(mktemp -d)"
        git clone --depth=1 https://github.com/t6x/reaver-wps-fork-t6x.git "$TMP_R/reaver" 2>/dev/null && {
            cd "$TMP_R/reaver/src"
            ./configure &>/dev/null && make &>/dev/null && sudo make install &>/dev/null \
                && ok "reaver/wash installed from source" \
                || warn "reaver build failed — WPS tab will show 'tool not found'"
            cd - &>/dev/null
        } || warn "reaver source clone failed"
    }
fi

# ─── Metasploit Framework ─────────────────────────────────────────────────────
header "Metasploit Framework"
if command -v msfconsole &>/dev/null; then
    ok "msfconsole already installed"
else
    info "Installing Metasploit via Homebrew cask..."
    brew_cask_install metasploit "Metasploit Framework"
    # If cask fails, try the official installer
    if ! command -v msfconsole &>/dev/null; then
        warn "Cask install failed — trying official Metasploit installer..."
        info "Downloading metasploit-latest-osx-installer.pkg..."
        curl -fsSL "https://apt.metasploit.com/metasploitframework-latest.pkg" \
            -o /tmp/metasploit_installer.pkg && \
        sudo installer -pkg /tmp/metasploit_installer.pkg -target / && \
        ok "Metasploit installed via pkg installer" || \
        fail "Metasploit installation failed — install manually from https://metasploit.com/download"
    fi
fi

# ─── Final check ──────────────────────────────────────────────────────────────
header "Installation Summary"
declare -A TOOL_CMDS=(
    [nmap]="nmap"
    [arp-scan]="arp-scan"
    [masscan]="masscan"
    [netdiscover]="netdiscover"
    [nikto]="nikto"
    [airmon-ng]="airmon-ng"
    [airodump-ng]="airodump-ng"
    [wash]="wash"
    [msfconsole]="msfconsole"
    [nbtscan]="nbtscan"
    [sslscan]="sslscan"
)

PASS=0; FAIL=0
for name in "${!TOOL_CMDS[@]}"; do
    cmd="${TOOL_CMDS[$name]}"
    if command -v "$cmd" &>/dev/null; then
        ok "$name  →  $(command -v "$cmd")"
        ((PASS++)) || true
    else
        fail "$name  →  NOT FOUND"
        ((FAIL++)) || true
    fi
done

echo ""
echo -e "${BOLD}Results: ${GREEN}${PASS} installed${NC}  /  ${RED}${FAIL} missing${NC}"

if (( FAIL > 0 )); then
    echo ""
    warn "Some tools could not be installed automatically."
    warn "Manual install options:"
    warn "  • netdiscover  : use 'nmap -sn' as equivalent"
    warn "  • reaver/wash  : https://github.com/t6x/reaver-wps-fork-t6x"
    warn "  • metasploit   : https://metasploit.com/download"
fi

echo ""
echo -e "${BOLD}${GREEN}Done. Launch the app:${NC}"
echo -e "  python3 secstack.py"
echo ""
