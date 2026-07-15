#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════════
# Pentest Platform — One-Click Deployment Script
# ═══════════════════════════════════════════════════════════════════════════════
#
# Usage:
#   chmod +x deploy/start.sh
#   ./deploy/start.sh                  # interactive, full pre-flight checks
#   ./deploy/start.sh --no-check       # skip env checks, build & start directly
#   ./deploy/start.sh --offline        # skip docker pull, load from ./offline_images
#   ./deploy/start.sh --no-mirror      # use default PyPI/npm registries (no China mirrors)
#   ./deploy/start.sh -h | --help      # show help
#
# Supported environments:
#   - Native Linux (Ubuntu / Debian / CentOS / Arch)
#   - WSL2 + Docker Desktop
#   - WSL2 + native dockerd
#   - Windows (Git Bash / MSYS2) + Docker Desktop
#   - macOS + Docker Desktop
#
# ═══════════════════════════════════════════════════════════════════════════════

set -euo pipefail

# ── colours ──────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GRN='\033[0;32m'; YLW='\033[0;33m'
BLU='\033[0;34m'; CYN='\033[0;36m'; BOLD='\033[1m'; RST='\033[0m'

banner() {
    echo -e "${GRN}${BOLD}"
    echo "  ╔══════════════════════════════════════════════════╗"
    echo "  ║     Automated Pentest Platform — Deployer        ║"
    echo "  ╚══════════════════════════════════════════════════╝"
    echo -e "${RST}"
}

info()  { echo -e "  ${CYN}[*]${RST} $*"; }
ok()    { echo -e "  ${GRN}[+]${RST} $*"; }
warn()  { echo -e "  ${YLW}[!]${RST} $*"; }
err()   { echo -e "  ${RED}[x]${RST} $*"; }
fail()  { err "$@"; exit 1; }

# ═══════════════════════════════════════════════════════════════════════════════
# 0. Parse flags
# ═══════════════════════════════════════════════════════════════════════════════

SKIP_CHECK=false
OFFLINE_MODE=false
USE_MIRROR=true
export PIP_INDEX="${PIP_INDEX:-https://pypi.tuna.tsinghua.edu.cn/simple}"
export NPM_REGISTRY="${NPM_REGISTRY:-https://registry.npmmirror.com}"

for arg in "$@"; do
    case "$arg" in
        --no-check)  SKIP_CHECK=true ;;
        --offline)   OFFLINE_MODE=true ;;
        --no-mirror) USE_MIRROR=false; unset PIP_INDEX; unset NPM_REGISTRY ;;
        -h|--help)
            echo "Usage: $0 [--no-check] [--offline] [--no-mirror]"
            echo ""
            echo "  --no-check    Skip pre-flight environment checks"
            echo "  --offline     Skip docker pull, load images from ./offline_images/*.tar"
            echo "  --no-mirror   Use default PyPI/npm registries (disable China mirrors)"
            exit 0
            ;;
        *) fail "Unknown flag: $arg" ;;
    esac
done

# ═══════════════════════════════════════════════════════════════════════════════
# 1. Environment detection
# ═══════════════════════════════════════════════════════════════════════════════

banner

detect_environment() {
    local os="unknown"
    local variant=""

    case "$(uname -s)" in
        Linux)
            # Check for WSL
            if grep -qi microsoft /proc/version 2>/dev/null; then
                os="WSL2"
                # WSL2 + Docker Desktop mounts the socket automatically
                if [ -S /var/run/docker.sock ]; then
                    variant="Docker Desktop"
                    export DOCKER_SOCKET="/var/run/docker.sock"
                elif [ -S /run/docker.sock ]; then
                    variant="native dockerd"
                    export DOCKER_SOCKET="/run/docker.sock"
                else
                    variant="no docker socket detected"
                fi
            elif [ -f /etc/os-release ]; then
                os="$(. /etc/os-release && echo "${NAME:-Linux}")"
                if [ -S /var/run/docker.sock ]; then
                    export DOCKER_SOCKET="/var/run/docker.sock"
                fi
            else
                os="Linux"
            fi
            ;;
        Darwin)
            os="macOS"
            export DOCKER_SOCKET="/var/run/docker.sock"
            ;;
        MINGW*|MSYS*|CYGWIN*)
            os="Windows (Git Bash)"
            # Docker Desktop on Windows — try TCP fallback
            if curl -sf --unix-socket //var/run/docker.sock http://localhost/version &>/dev/null 2>&1; then
                export DOCKER_SOCKET="//var/run/docker.sock"
            else
                export DOCKER_SOCKET="tcp://localhost:2375"
            fi
            ;;
        *)
            os="$(uname -s)"
            ;;
    esac

    echo ""
    info "Environment detected: ${BOLD}${os}${RST} ${variant:+($variant)}"
    [ -n "${DOCKER_SOCKET:-}" ] && info "Docker socket: ${CYN}${DOCKER_SOCKET}${RST}"
}

detect_environment

# ═══════════════════════════════════════════════════════════════════════════════
# 2. Pre-flight checks
# ═══════════════════════════════════════════════════════════════════════════════

if [ "$SKIP_CHECK" = false ]; then

    echo ""
    info "Running pre-flight checks …"

    # ── Docker daemon ──────────────────────────────────────────────────────
    if ! command -v docker &>/dev/null; then
        fail "Docker is not installed.  Install: https://docs.docker.com/engine/install/"
    fi

    if ! docker info &>/dev/null; then
        err "Docker daemon is not running or current user lacks permissions."
        err "  Try:  sudo systemctl start docker"
        err "  Or:   sudo usermod -aG docker $USER  (then log out and back in)"
        err "  On Windows: ensure Docker Desktop is running."
        exit 1
    fi
    ok "Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null || echo '?') is running"

    # ── docker compose ─────────────────────────────────────────────────────
    if docker compose version &>/dev/null; then
        COMPOSE_CMD="docker compose"
    elif command -v docker-compose &>/dev/null; then
        COMPOSE_CMD="docker-compose"
    else
        fail "docker compose (plugin) or docker-compose (standalone) not found."
    fi
    ok "Compose: $COMPOSE_CMD"

    # ── docker.sock reachable by compose ───────────────────────────────────
    info "Checking Docker socket accessibility …"
    SOCK="${DOCKER_SOCKET:-/var/run/docker.sock}"
    if [ -S "$SOCK" ] || [ -c "$SOCK" ]; then
        ok "Docker socket exists at $SOCK"
    elif echo "$SOCK" | grep -qE '^tcp://'; then
        info "TCP Docker endpoint: $SOCK (skipping file check)"
    else
        warn "Docker socket not found at $SOCK"
        warn "  → Set DOCKER_SOCKET env var to the correct path before running."
        warn "  → Examples:"
        warn "       export DOCKER_SOCKET=//var/run/docker.sock   # Windows Git Bash"
        warn "       export DOCKER_SOCKET=tcp://localhost:2375     # TCP fallback"
    fi

    # ── .env file ──────────────────────────────────────────────────────────
    if [ ! -f .env ]; then
        warn ".env file not found"
        if [ -f .env.example ]; then
            cp .env.example .env
            # Generate a random SECRET_KEY / token for AUTH_WHITELIST
            RANDOM_TOKEN="sk-$(tr -dc 'a-zA-Z0-9' < /dev/urandom 2>/dev/null | head -c 24 || echo 'auto-generated-token')"
            if grep -q "AUTH_WHITELIST=sk-pentest-admin-token" .env 2>/dev/null; then
                sed -i "s/AUTH_WHITELIST=sk-pentest-admin-token/AUTH_WHITELIST=${RANDOM_TOKEN}/" .env 2>/dev/null || \
                sed -i '' "s/AUTH_WHITELIST=sk-pentest-admin-token/AUTH_WHITELIST=${RANDOM_TOKEN}/" .env
                ok "Generated random AUTH_WHITELIST token: ${RANDOM_TOKEN}"
            fi
            warn "  → copied .env.example to .env"
            warn "  → PLEASE EDIT .env with your LLM_API_KEY"
            warn "  → Then re-run:  $0"
            exit 0
        else
            fail ".env.example not found either — cannot proceed"
        fi
    fi
    ok ".env file present"

    # ── check critical env vars ────────────────────────────────────────────
    set -a; source .env; set +a

    # Auto-generate SECRET_KEY if not set
    if [ -z "${SECRET_KEY:-}" ]; then
        NEW_SECRET=$(tr -dc 'a-zA-Z0-9' < /dev/urandom 2>/dev/null | head -c 64 || python3 -c "import secrets; print(secrets.token_hex(32))" 2>/dev/null || echo '')
        if [ -n "$NEW_SECRET" ]; then
            echo "SECRET_KEY=$NEW_SECRET" >> .env
            export SECRET_KEY="$NEW_SECRET"
            ok "Auto-generated SECRET_KEY (64 chars)"
        else
            warn "Could not generate SECRET_KEY — token hashing will use a default salt"
        fi
    else
        ok "SECRET_KEY is configured"
    fi

    # Auto-generate DB_PASSWORD if not set
    if [ -z "${DB_PASSWORD:-}" ]; then
        NEW_DB_PW=$(tr -dc 'a-zA-Z0-9' < /dev/urandom 2>/dev/null | head -c 32 || python3 -c "import secrets; print(secrets.token_hex(16))" 2>/dev/null || echo '')
        if [ -n "$NEW_DB_PW" ]; then
            echo "DB_PASSWORD=$NEW_DB_PW" >> .env
            export DB_PASSWORD="$NEW_DB_PW"
            ok "Auto-generated DB_PASSWORD (32 chars)"
        else
            fail "DB_PASSWORD must be set — cannot proceed without a database password"
        fi
    else
        ok "DB_PASSWORD is configured"
    fi

    if [ -z "${LLM_API_KEY:-}" ] || [ "$LLM_API_KEY" = "sk-your-key-here" ]; then
        warn "LLM_API_KEY is not set or still has the placeholder value"
        warn "  → Edit .env and set LLM_API_KEY to your actual key"
    else
        ok "LLM_API_KEY is configured"
    fi

    if [ -z "${AUTH_WHITELIST:-}" ]; then
        warn "AUTH_WHITELIST is empty — no API tokens will be accepted"
        warn "  → Edit .env and set at least one token (e.g., sk-your-token)"
    else
        ok "AUTH_WHITELIST configured"
    fi

    # ── mirror usage ───────────────────────────────────────────────────────
    if [ "$USE_MIRROR" = true ]; then
        info "Using China mirrors: Tsinghua (PyPI) + npmmirror (npm)"
        info "  → Use --no-mirror flag to use default registries"
    fi

    # ── offline images directory ───────────────────────────────────────────
    if [ -d offline_images ] && ls offline_images/*.tar &>/dev/null 2>&1; then
        TAR_COUNT=$(ls offline_images/*.tar 2>/dev/null | wc -l)
        warn "offline_images/ contains ${TAR_COUNT} .tar file(s) — will auto-load before build"
    fi

    echo ""
fi

# ═══════════════════════════════════════════════════════════════════════════════
# 3. Load offline Docker images (air-gap / pre-seeded)
# ═══════════════════════════════════════════════════════════════════════════════

if [ -d offline_images ]; then
    LOADED=0; SKIPPED=0
    for tar_file in offline_images/*.tar; do
        [ -f "$tar_file" ] || continue
        IMAGE_NAME=$(tar xf "$tar_file" manifest.json -O 2>/dev/null | grep -o '"RepoTags":\["[^"]*"' | head -1 | sed 's/.*\["\(.*\)".*/\1/' || echo '')
        if [ -n "$IMAGE_NAME" ] && docker image inspect "$IMAGE_NAME" &>/dev/null 2>&1; then
            info "Image already present: $IMAGE_NAME — skipped"
            SKIPPED=$((SKIPPED + 1))
            continue
        fi
        info "Loading offline image: $(basename "$tar_file") …"
        if docker load -i "$tar_file" 2>/dev/null; then
            ok "  loaded $(basename "$tar_file")"
            LOADED=$((LOADED + 1))
        else
            warn "  failed to load $(basename "$tar_file") — may be corrupt or wrong arch"
        fi
    done
    [ $LOADED -gt 0 ] && ok "Loaded $LOADED offline image(s)"
    [ $SKIPPED -gt 0 ] && info "Skipped $SKIPPED already-present image(s)"
fi

# ═══════════════════════════════════════════════════════════════════════════════
# 4. Create required directories
# ═══════════════════════════════════════════════════════════════════════════════

mkdir -p logs offline_images
ok "Directory structure ready (logs/ offline_images/)"

# ═══════════════════════════════════════════════════════════════════════════════
# 5. Build & start
# ═══════════════════════════════════════════════════════════════════════════════

echo ""
info "Building images …"

BUILD_ARGS=""
if [ "$OFFLINE_MODE" = true ]; then
    warn "Offline mode: skipping docker pull, using cached / local images only"
    BUILD_ARGS="--pull=false"
else
    BUILD_ARGS="--pull"
fi

# Export DOCKER_SOCKET so compose can substitute ${DOCKER_SOCKET:-/var/run/docker.sock}
export DOCKER_SOCKET="${DOCKER_SOCKET:-/var/run/docker.sock}"
export DOCKER_HOST="${DOCKER_HOST:-unix:///var/run/docker.sock}"

# shellcheck disable=SC2086
$COMPOSE_CMD build $BUILD_ARGS

echo ""
info "Starting services …"
$COMPOSE_CMD up -d

# ═══════════════════════════════════════════════════════════════════════════════
# 6. Wait for health checks
# ═══════════════════════════════════════════════════════════════════════════════

echo ""
info "Waiting for services to become healthy …"
sleep 2

ATTEMPTS=0
MAX_ATTEMPTS=45
BACKEND_OK=false

while [ $ATTEMPTS -lt $MAX_ATTEMPTS ]; do
    if curl -sf http://localhost:8000/health &>/dev/null; then
        ok "Backend is healthy  (http://localhost:8000/health)"
        BACKEND_OK=true
        break
    fi
    sleep 2
    ATTEMPTS=$((ATTEMPTS + 1))
    # Show progress every 10 attempts
    [ $((ATTEMPTS % 10)) -eq 0 ] && info "Still waiting … (${ATTEMPTS}s)"
done

if [ "$BACKEND_OK" = false ]; then
    warn "Backend health check timed out after ${MAX_ATTEMPTS} attempts"
    warn "  → Check logs:  $COMPOSE_CMD logs backend"
    warn "  → The backend may still be starting (first-time model downloads, etc.)"
fi

# Quick frontend check (non-fatal)
if curl -sf http://localhost:${FRONTEND_PORT:-80}/health &>/dev/null 2>&1; then
    ok "Frontend is healthy  (http://localhost:${FRONTEND_PORT:-80})"
else
    info "Frontend may still be starting — check: $COMPOSE_CMD logs frontend"
fi

# ═══════════════════════════════════════════════════════════════════════════════
# 7. Summary
# ═══════════════════════════════════════════════════════════════════════════════

echo ""
echo -e "${GRN}${BOLD}  ┌─────────────────────────────────────────────┐${RST}"
echo -e "${GRN}${BOLD}  │       Deployment Complete!                   │${RST}"
echo -e "${GRN}${BOLD}  └─────────────────────────────────────────────┘${RST}"
echo ""
echo -e "  ${CYN}Frontend :${RST}  http://localhost:${FRONTEND_PORT:-80}"
echo -e "  ${CYN}Backend  :${RST}  http://localhost:8000"
echo -e "  ${CYN}API Docs :${RST}  http://localhost:8000/docs"
echo -e "  ${CYN}WebSocket:${RST}  ws://localhost:8000/ws/logs/{task_id}"
echo ""
echo -e "  ${CYN}Health   :${RST}  http://localhost:8000/health"
echo ""
echo -e "  ${YLW}Useful commands${RST}"
echo "    $COMPOSE_CMD logs -f backend       # tail backend logs"
echo "    $COMPOSE_CMD logs -f frontend      # tail frontend access logs"
echo "    $COMPOSE_CMD ps                    # service status overview"
echo "    $COMPOSE_CMD restart backend       # restart backend after .env changes"
echo "    $COMPOSE_CMD down                  # stop all services"
echo "    $COMPOSE_CMD down -v               # stop + remove volumes (DESTROYS DATA)"
echo "    $COMPOSE_CMD exec backend bash     # shell into backend container"
echo ""
