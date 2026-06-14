# ─────────────────────────────────────────────────────────────────────────────
# Pentest Platform — Frontend image (multi-stage)
# ─────────────────────────────────────────────────────────────────────────────
# Stage 1: compile Vue app with Vite
# Stage 2: serve via Nginx
# ─────────────────────────────────────────────────────────────────────────────

# ═══════════════════ Stage 1: Build ═══════════════════════════════════════════

FROM node:20-alpine AS builder

LABEL org.pentest.component="frontend-builder"

WORKDIR /src

# Configure npm mirror for mainland China / air-gap environments.
# Remove or comment out the next two lines if you are outside China.
ARG NPM_REGISTRY=https://registry.npmmirror.com
RUN npm config set registry ${NPM_REGISTRY} 2>/dev/null || true

# Install deps (cache layer)
COPY frontend/package.json frontend/package-lock.json* ./
RUN npm ci --silent --prefer-offline --no-audit --no-fund

# Copy source & build
COPY frontend/ .
RUN npm run build

# ═══════════════════ Stage 2: Serve ═══════════════════════════════════════════

FROM nginx:alpine

LABEL org.pentest.component="frontend"
LABEL org.pentest.version="0.1.0"

# Remove default config
RUN rm -f /etc/nginx/conf.d/default.conf

# Custom nginx config
COPY deploy/nginx.conf /etc/nginx/conf.d/pentest.conf

# Static assets from stage 1
COPY --from=builder /src/dist /usr/share/nginx/html

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget -qO- http://localhost:80/health || exit 1

EXPOSE 80

CMD ["nginx", "-g", "daemon off;"]
