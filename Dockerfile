# ─── Stage 1: Builder ─────────────────────────────────────────────────────────
FROM python:3.11-slim AS builder

WORKDIR /build

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc g++ libffi-dev libssl-dev curl \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies into /install
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir --prefix=/install -r requirements.txt

# ─── Stage 2: Runtime ─────────────────────────────────────────────────────────
FROM python:3.11-slim AS runtime

LABEL maintainer="OmniBridge"
LABEL description="Modular Web-to-API LLM Proxy"
LABEL version="1.0.0"

WORKDIR /app

# Copy installed packages from builder
COPY --from=builder /install /usr/local

# Create non-root user
RUN useradd -m -u 1000 -s /bin/bash omnibridge

# Create data directory with correct permissions
RUN mkdir -p /app/data && chown -R omnibridge:omnibridge /app/data

# Copy application source
COPY --chown=omnibridge:omnibridge . .

# NOTE (Fly.io adaptation, local copy only — not upstream):
# The upstream image runs as non-root user `omnibridge` (uid 1000), but a
# Fly.io volume mounted at /data is root-owned, so SQLite at
# /data/omnibridge.db would fail with permission denied. Run as root here;
# the app is a personal single-user proxy behind Fly's HTTPS proxy.
# Switch to non-root user
# USER omnibridge

# Expose port
EXPOSE 8000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')" || exit 1

# Run
CMD ["python", "-m", "app.main"]
