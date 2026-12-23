#!/usr/bin/env bash
# ============================================================================
# RCEA — Remote Code Execution Anything
# install.sh — auto installer for Termux / Linux / macOS
# ============================================================================

set -e

# ----------------------------------------------------------------------------
# Colors & styling
# ----------------------------------------------------------------------------
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
BOLD='\033[1m'
DIM='\033[2m'
RESET='\033[0m'

# ----------------------------------------------------------------------------
# Spinner
# ----------------------------------------------------------------------------
spinner() {
    local pid=$1
    local msg=$2
    local frames=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏')
    local i=0
    while kill -0 "$pid" 2>/dev/null; do
        printf "\r${CYAN}${frames[$i]}${RESET} ${msg}"
        i=$(( (i + 1) % 10 ))
        sleep 0.08
    done
    printf "\r\033[K"
}

# ----------------------------------------------------------------------------
# Ensure sudo credentials before starting a spinner-wrapped sudo step
# (so any password prompt is shown cleanly without the spinner overwriting it)
# ----------------------------------------------------------------------------
ensure_sudo() {
    if [ -z "$SUDO" ]; then
        return 0
    fi
    if sudo -n true 2>/dev/null; then
        return 0
    fi
    echo -e "${YELLOW}[*] sudo needs your password — spinner paused.${RESET}"
    if sudo -v; then
        echo -e "${GREEN}✓${RESET} sudo authenticated"
        return 0
    fi
    echo -e "${RED}[!] sudo authentication failed.${RESET}"
    return 1
}

# ----------------------------------------------------------------------------
# Banner
# ----------------------------------------------------------------------------
banner() {
    echo ""
    echo -e "${CYAN}${BOLD}"
    cat << 'EOF'
   ██████╗  ██████╗███████╗ █████╗
   ██╔══██╗██╔════╝██╔════╝██╔══██╗
   ██████╔╝██║     █████╗  ███████║
   ██╔══██╗██║     ██╔══╝  ██╔══██║
   ██║  ██║╚██████╗███████╗██║  ██║
   ╚═╝  ╚═╝ ╚═════╝╚══════╝╚═╝  ╚═╝
EOF
    echo -e "${RESET}"
    echo -e "${DIM}   Remote Code Execution Anything${RESET}"
    echo -e "${DIM}   Wolfmask Security Team — Authorized pentest only${RESET}"
    echo ""
}

# ----------------------------------------------------------------------------
# Detect platform + LOG_FILE
# ----------------------------------------------------------------------------
detect_platform() {
    if [ -n "$TERMUX_VERSION" ] || [ -d "/data/data/com.termux" ]; then
        PLATFORM="termux"
        INSTALL_DIR="$PREFIX/bin"
        BIN_NAME="rcea"
        SUDO=""
        # Termux: /tmp nggak writable → pakai $PREFIX/tmp
        if [ -n "$PREFIX" ] && [ -d "$PREFIX/tmp" ]; then
            LOG_FILE="$PREFIX/tmp/rcea_install.log"
        elif [ -d "/data/data/com.termux/files/usr/tmp" ]; then
            LOG_FILE="/data/data/com.termux/files/usr/tmp/rcea_install.log"
        else
            LOG_FILE="$HOME/.rcea_install.log"
        fi
    elif [[ "$(uname -s)" == "Linux" ]]; then
        PLATFORM="linux"
        if [ -w "/usr/local/bin" ]; then
            INSTALL_DIR="/usr/local/bin"
            SUDO=""
        elif [ -w "/usr/bin" ]; then
            INSTALL_DIR="/usr/bin"
            SUDO=""
        else
            INSTALL_DIR="/usr/local/bin"
            SUDO="sudo"
        fi
        BIN_NAME="rcea"
        if [ -w "/tmp" ]; then
            LOG_FILE="/tmp/rcea_install.log"
        else
            LOG_FILE="$HOME/.rcea_install.log"
        fi
    elif [[ "$(uname -s)" == "Darwin" ]]; then
        PLATFORM="macos"
        INSTALL_DIR="/usr/local/bin"
        SUDO="sudo"
        BIN_NAME="rcea"
        if [ -w "/tmp" ]; then
            LOG_FILE="/tmp/rcea_install.log"
        else
            LOG_FILE="$HOME/.rcea_install.log"
        fi
    else
        PLATFORM="unknown"
        INSTALL_DIR="$HOME/.local/bin"
        SUDO=""
        BIN_NAME="rcea"
        LOG_FILE="$HOME/.rcea_install.log"
    fi
}

# ----------------------------------------------------------------------------
# Spinner-wrapped command runner
# ----------------------------------------------------------------------------
run_step() {
    local msg="$1"
    shift
    "$@" > "$LOG_FILE" 2>&1 &
    local pid=$!
    spinner "$pid" "$msg"
    if wait "$pid"; then
        echo -e "${GREEN}✓${RESET} ${msg}"
        return 0
    else
        echo -e "${RED}✗${RESET} ${msg} ${RED}(failed)${RESET}"
        echo -e "${DIM}  log: ${LOG_FILE}${RESET}"
        return 1
    fi
}

# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------
main() {
    clear 2>/dev/null || true
    banner

    detect_platform
    echo -e "${BOLD}${CYAN}▸ Platform${RESET}     : ${YELLOW}${PLATFORM}${RESET}"
    echo -e "${BOLD}${CYAN}▸ Install dir${RESET}  : ${YELLOW}${INSTALL_DIR}${RESET}"
    echo -e "${BOLD}${CYAN}▸ Binary${RESET}       : ${YELLOW}${BIN_NAME}${RESET}"
    echo -e "${BOLD}${CYAN}▸ Log file${RESET}     : ${YELLOW}${LOG_FILE}${RESET}"
    echo ""

    # ------------------------------------------------------------------
    # 1. Python check
    # ------------------------------------------------------------------
    if ! command -v python3 &> /dev/null; then
        echo -e "${RED}[!] python3 not found.${RESET}"
        echo -e "${YELLOW}    Termux : pkg install python${RESET}"
        echo -e "${YELLOW}    Debian : sudo apt install python3 python3-pip${RESET}"
        exit 1
    fi

    PY_VER=$(python3 --version 2>&1 | awk '{print $2}')
    echo -e "${GREEN}✓${RESET} Python ${PY_VER} detected"
    echo ""

    # ------------------------------------------------------------------
    # 2. pip install -r requirements.txt
    # ------------------------------------------------------------------
    echo -e "${BOLD}${CYAN}▸ Installing dependencies...${RESET}"

    PIP_OK=0
    if run_step "pip install -r requirements.txt" \
        python3 -m pip install --user -r requirements.txt --quiet; then
        PIP_OK=1
    fi

    # ------------------------------------------------------------------
    # 3. Fallback: venv
    # ------------------------------------------------------------------
    if [ "$PIP_OK" -eq 0 ]; then
        echo -e "${YELLOW}[!] pip install failed — trying venv fallback...${RESET}"
        if run_step "create venv (.venv)" python3 -m venv .venv; then
            if run_step "pip install in venv" \
                ./.venv/bin/pip install -r requirements.txt --quiet; then
                PIP_OK=1
                echo -e "${GREEN}✓${RESET} Dependencies installed in .venv"
            fi
        fi
    fi

    if [ "$PIP_OK" -eq 0 ]; then
        echo -e "${RED}[!] Failed to install dependencies.${RESET}"
        echo -e "${YELLOW}    Try manually: pip install -r requirements.txt${RESET}"
        exit 1
    fi

    # ------------------------------------------------------------------
    # 4. chmod +x rcea.py
    # ------------------------------------------------------------------
    echo ""
    echo -e "${BOLD}${CYAN}▸ Preparing binary...${RESET}"

    # ensure shebang
    if ! head -n1 rcea.py | grep -q "^#!"; then
        echo -e "${YELLOW}[!] Adding shebang to rcea.py${RESET}"
        sed -i '1i #!/usr/bin/env python3' rcea.py
    fi

    run_step "chmod +x rcea.py" chmod +x rcea.py

    # ------------------------------------------------------------------
    # 5. Copy to $PATH
    # ------------------------------------------------------------------
    echo ""
    echo -e "${BOLD}${CYAN}▸ Installing to system...${RESET}"

    TARGET="$INSTALL_DIR/$BIN_NAME"

    if [ -n "$SUDO" ]; then
        if ensure_sudo && run_step "copy to $TARGET (sudo)" sudo -n cp rcea.py "$TARGET"; then
            run_step "chmod +x $TARGET (sudo)" sudo -n chmod +x "$TARGET"
        else
            echo -e "${YELLOW}[!] sudo failed — fallback to ~/.local/bin${RESET}"
            INSTALL_DIR="$HOME/.local/bin"
            mkdir -p "$INSTALL_DIR"
            TARGET="$INSTALL_DIR/$BIN_NAME"
            run_step "copy to $TARGET" cp rcea.py "$TARGET"
            run_step "chmod +x $TARGET" chmod +x "$TARGET"
        fi
    else
        if [ ! -d "$INSTALL_DIR" ]; then
            mkdir -p "$INSTALL_DIR" 2>/dev/null || {
                INSTALL_DIR="$HOME/.local/bin"
                mkdir -p "$INSTALL_DIR"
                TARGET="$INSTALL_DIR/$BIN_NAME"
            }
        fi
        if run_step "copy to $TARGET" cp rcea.py "$TARGET"; then
            run_step "chmod +x $TARGET" chmod +x "$TARGET"
        else
            echo -e "${YELLOW}[!] copy failed — fallback to ~/.local/bin${RESET}"
            INSTALL_DIR="$HOME/.local/bin"
            mkdir -p "$INSTALL_DIR"
            TARGET="$INSTALL_DIR/$BIN_NAME"
            run_step "copy to $TARGET" cp rcea.py "$TARGET"
            run_step "chmod +x $TARGET" chmod +x "$TARGET"
        fi
    fi

    # ------------------------------------------------------------------
    # 6. Verify
    # ------------------------------------------------------------------
    echo ""
    echo -e "${BOLD}${CYAN}▸ Verifying...${RESET}"

    if command -v "$BIN_NAME" &> /dev/null; then
        echo -e "${GREEN}✓${RESET} ${BIN_NAME} found in PATH"
        VERSION_OUT=$("$BIN_NAME" --version 2>&1 || true)
        echo -e "${DIM}  ${VERSION_OUT}${RESET}"
    else
        echo -e "${YELLOW}[!] ${BIN_NAME} not found in PATH yet.${RESET}"
        echo -e "${YELLOW}    Add to PATH manually:${RESET}"
        echo -e "${DIM}    export PATH=\"$INSTALL_DIR:\$PATH\"${RESET}"
    fi

    # ------------------------------------------------------------------
    # 7. Done
    # ------------------------------------------------------------------
    echo ""
    echo -e "${GREEN}${BOLD}╔══════════════════════════════════════════════╗${RESET}"
    echo -e "${GREEN}${BOLD}║          INSTALLATION COMPLETE ✓             ║${RESET}"
    echo -e "${GREEN}${BOLD}╚══════════════════════════════════════════════╝${RESET}"
    echo ""
    echo -e "${CYAN}Run:${RESET}  ${BOLD}${BIN_NAME} -h${RESET}"
    echo -e "${CYAN}Help:${RESET} ${BOLD}${BIN_NAME} --list-plugins${RESET}"
    echo ""
    echo -e "${DIM}Wolfmask Security Team — Authorized pentest only${RESET}"
    echo ""
}

main "$@"
