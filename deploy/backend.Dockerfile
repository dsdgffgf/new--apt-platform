# ─────────────────────────────────────────────────────────────────────────────
# Pentest Platform — Backend image
# ─────────────────────────────────────────────────────────────────────────────
# Build:   docker build -f deploy/backend.Dockerfile -t pentest-backend .
# Run:     docker run -v /var/run/docker.sock:/var/run/docker.sock pentest-backend
# ─────────────────────────────────────────────────────────────────────────────

FROM python:3.10-slim

LABEL org.pentest.component="backend"
LABEL org.pentest.version="0.1.0"

# ── system dependencies ────────────────────────────────────────────────────
#   gcc + libffi-dev + libssl-dev   → asyncssh / asyncpg C extensions
#   nmap                            → NmapTool
#   freerdp3-x11                    → xfreerdp (RDP sprayer, /auth-only mode)
#   curl / ca-certificates          → utility
RUN apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends \
        gcc \
        libffi-dev \
        libssl-dev \
        libc-dev \
        nmap \
        freerdp3-x11 \
        curl \
        ca-certificates \
        iputils-ping \
    && rm -rf /var/lib/apt/lists/*

# ── Python dependencies ────────────────────────────────────────────────────
WORKDIR /app

# Configure PyPI mirror for mainland China / air-gap environments.
# Remove or comment out the next two lines if you are outside China.
ARG PIP_INDEX=https://pypi.tuna.tsinghua.edu.cn/simple
ENV PIP_INDEX_URL=${PIP_INDEX}
RUN pip config set global.index-url ${PIP_INDEX} 2>/dev/null || true

COPY backend/requirements.txt .
RUN pip install --no-cache-dir --retries 5 --timeout 120 -r requirements.txt \
    && pip install --no-cache-dir --retries 5 --timeout 120 gunicorn uvicorn[standard]

# ── application code ───────────────────────────────────────────────────────
COPY backend/ .

# Create writable directories (logs, offline_images mount point)
RUN mkdir -p /app/logs /offline_images

# ── runtime ────────────────────────────────────────────────────────────────
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONPATH=/app

# DOCKER_HOST can be overridden at runtime for non-standard Docker setups:
#   WSL2 (default)     → unix:///var/run/docker.sock
#   Windows Docker     → tcp://localhost:2375  or  npipe:////./pipe/docker_engine
#   Remote Docker      → tcp://192.168.x.x:2375
ENV DOCKER_HOST=unix:///var/run/docker.sock

EXPOSE 8000

# Gunicorn with uvicorn async workers
#   -w 4               → 4 worker processes (tune to CPU count)
#   -k UvicornWorker   → native ASGI worker (supports WebSocket)
#   --graceful-timeout → allow in-flight requests to finish
#   --keep-alive       → connection reuse
CMD ["gunicorn", \
     "--bind", "0.0.0.0:8000", \
     "--workers", "4", \
     "--worker-class", "uvicorn.workers.UvicornWorker", \
     "--timeout", "300", \
     "--graceful-timeout", "30", \
     "--keep-alive", "5", \
     "--access-logfile", "-", \
     "--error-logfile", "-", \
     "main:app"]
