#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════════
# Pentest Platform — Backup Script
# ═══════════════════════════════════════════════════════════════════════════════
#
# Backs up:
#   1. PostgreSQL database (pg_dump)
#   2. Redis data (SAVE + copy dump.rdb)
#   3. settings.json (dashboard configuration)
#
# Usage:
#   chmod +x deploy/backup.sh
#   ./deploy/backup.sh                    # backup to ./backups/YYYY-MM-DD/
#   ./deploy/backup.sh /path/to/backups   # custom backup directory
#
# ═══════════════════════════════════════════════════════════════════════════════

set -euo pipefail

TIMESTAMP=$(date +%Y-%m-%d_%H%M%S)
BACKUP_ROOT="${1:-./backups}"
BACKUP_DIR="${BACKUP_ROOT}/${TIMESTAMP}"

# ── Load .env if present ──────────────────────────────────────────────────
if [ -f .env ]; then
    set -a
    source .env
    set +a
fi

DB_USER="${DB_USER:-pentest}"
DB_PASSWORD="${DB_PASSWORD:-}"
DB_NAME="${DB_NAME:-pentest}"
DB_HOST="${DB_HOST:-localhost}"
DB_PORT="${DB_PORT:-5432}"

REDIS_HOST="${REDIS_HOST:-localhost}"
REDIS_PORT="${REDIS_PORT:-6379}"
REDIS_PASSWORD="${REDIS_PASSWORD:-}"

echo "=== Pentest Platform Backup ==="
echo "Timestamp: ${TIMESTAMP}"
echo "Backup dir: ${BACKUP_DIR}"
mkdir -p "${BACKUP_DIR}"

# ── 1. PostgreSQL ─────────────────────────────────────────────────────────
echo ""
echo "[1/3] Backing up PostgreSQL …"

PGPASSWORD="${DB_PASSWORD}" pg_dump \
    -h "${DB_HOST}" \
    -p "${DB_PORT}" \
    -U "${DB_USER}" \
    -d "${DB_NAME}" \
    --no-owner --no-acl \
    -F c \
    -f "${BACKUP_DIR}/database.dump" \
    2>&1 || echo "WARNING: pg_dump failed — is postgres running?"

echo "  → ${BACKUP_DIR}/database.dump"

# ── 2. Redis ──────────────────────────────────────────────────────────────
echo ""
echo "[2/3] Backing up Redis …"

REDIS_CLI_ARGS="-h ${REDIS_HOST} -p ${REDIS_PORT}"
if [ -n "${REDIS_PASSWORD}" ]; then
    REDIS_CLI_ARGS="${REDIS_CLI_ARGS} -a ${REDIS_PASSWORD}"
fi

# Trigger SAVE and copy dump.rdb
redis-cli ${REDIS_CLI_ARGS} SAVE 2>&1 || echo "WARNING: redis SAVE failed — is redis running?"

# Try to locate and copy dump.rdb
REDIS_DATA_DIR="/data"  # default in container
if docker ps --format '{{.Names}}' | grep -q "pentest-redis"; then
    docker cp pentest-redis:${REDIS_DATA_DIR}/dump.rdb "${BACKUP_DIR}/redis_dump.rdb" 2>&1 || \
        echo "WARNING: could not copy redis dump"
else
    echo "WARNING: pentest-redis container not found"
fi

echo "  → ${BACKUP_DIR}/redis_dump.rdb"

# ── 3. settings.json ──────────────────────────────────────────────────────
echo ""
echo "[3/3] Backing up settings.json …"

if [ -f backend/data/settings.json ]; then
    cp backend/data/settings.json "${BACKUP_DIR}/settings.json"
    echo "  → ${BACKUP_DIR}/settings.json"
else
    echo "  (no settings.json found — skipping)"
fi

# ── Summary ───────────────────────────────────────────────────────────────
echo ""
echo "=== Backup complete ==="
echo "Directory: ${BACKUP_DIR}"
ls -lh "${BACKUP_DIR}/"
echo ""
echo "Restore with: ./deploy/restore.sh ${BACKUP_DIR}"
