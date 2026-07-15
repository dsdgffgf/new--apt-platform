#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════════
# Pentest Platform — Restore Script
# ═══════════════════════════════════════════════════════════════════════════════
#
# Restores from a backup directory created by deploy/backup.sh.
#
# Usage:
#   chmod +x deploy/restore.sh
#   ./deploy/restore.sh ./backups/2026-07-15_120000
#
# WARNING: This will overwrite current database and Redis data.
#          Ensure the platform is stopped before restoring:
#            docker compose down
#            ./deploy/restore.sh ./backups/YYYY-MM-DD_HHMMSS
#            docker compose up -d
#
# ═══════════════════════════════════════════════════════════════════════════════

set -euo pipefail

BACKUP_DIR="${1:-}"

if [ -z "${BACKUP_DIR}" ]; then
    echo "Usage: $0 <backup-directory>"
    echo "Example: $0 ./backups/2026-07-15_120000"
    exit 1
fi

if [ ! -d "${BACKUP_DIR}" ]; then
    echo "ERROR: Backup directory not found: ${BACKUP_DIR}"
    exit 1
fi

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

echo "=== Pentest Platform Restore ==="
echo "Backup dir: ${BACKUP_DIR}"
echo ""
echo "WARNING: This will overwrite the current database and Redis data."
echo "Ensure 'docker compose down' has been run first."
echo ""
read -rp "Continue? [y/N] " confirm
if [ "${confirm}" != "y" ] && [ "${confirm}" != "Y" ]; then
    echo "Aborted."
    exit 0
fi

# ── 1. PostgreSQL ─────────────────────────────────────────────────────────
if [ -f "${BACKUP_DIR}/database.dump" ]; then
    echo ""
    echo "[1/3] Restoring PostgreSQL …"

    # Drop and recreate the database to ensure clean state
    PGPASSWORD="${DB_PASSWORD}" dropdb \
        -h "${DB_HOST}" \
        -p "${DB_PORT}" \
        -U "${DB_USER}" \
        "${DB_NAME}" \
        --if-exists 2>&1 || true

    PGPASSWORD="${DB_PASSWORD}" createdb \
        -h "${DB_HOST}" \
        -p "${DB_PORT}" \
        -U "${DB_USER}" \
        "${DB_NAME}" 2>&1 || echo "WARNING: createdb failed — db may already exist"

    PGPASSWORD="${DB_PASSWORD}" pg_restore \
        -h "${DB_HOST}" \
        -p "${DB_PORT}" \
        -U "${DB_USER}" \
        -d "${DB_NAME}" \
        --no-owner --no-acl \
        -1 \
        "${BACKUP_DIR}/database.dump" 2>&1

    echo "  → Database restored"
else
    echo "[1/3] No database.dump found — skipping"
fi

# ── 2. Redis ──────────────────────────────────────────────────────────────
if [ -f "${BACKUP_DIR}/redis_dump.rdb" ]; then
    echo ""
    echo "[2/3] Restoring Redis …"

    if docker ps --format '{{.Names}}' | grep -q "pentest-redis"; then
        docker cp "${BACKUP_DIR}/redis_dump.rdb" pentest-redis:/data/dump.rdb 2>&1
        echo "  → Redis dump restored (restart redis for changes to take effect)"
    else
        echo "WARNING: pentest-redis container not found — copy dump.rdb manually"
    fi
else
    echo "[2/3] No redis_dump.rdb found — skipping"
fi

# ── 3. settings.json ──────────────────────────────────────────────────────
if [ -f "${BACKUP_DIR}/settings.json" ]; then
    echo ""
    echo "[3/3] Restoring settings.json …"
    mkdir -p backend/data
    cp "${BACKUP_DIR}/settings.json" backend/data/settings.json
    echo "  → Settings restored"
else
    echo "[3/3] No settings.json found — skipping"
fi

# ── Run migrations ────────────────────────────────────────────────────────
echo ""
echo "=== Running database migrations … ==="
if [ -d backend/migrations ]; then
    cd backend
    python -m alembic upgrade head 2>&1 || echo "WARNING: alembic upgrade failed"
    cd ..
fi

echo ""
echo "=== Restore complete ==="
echo "Start the platform with: docker compose up -d"
