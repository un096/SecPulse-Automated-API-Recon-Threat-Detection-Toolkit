# syntax=docker/dockerfile:1

# ---------- Stage 1: build the Go recon binary ----------
FROM golang:1.21-alpine AS go-build
WORKDIR /src
COPY cmd/secpulse-recon/go.mod ./cmd/secpulse-recon/go.mod
WORKDIR /src/cmd/secpulse-recon
# No external deps, so this is just a sanity download step.
RUN go mod download || true
COPY cmd/secpulse-recon/ ./
RUN CGO_ENABLED=0 GOFLAGS=-mod=mod go build -o /out/secpulse-recon .

# ---------- Stage 2: Python runtime ----------
FROM python:3.11-slim AS runtime
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app

# Python deps.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# App source.
COPY secpulse/ ./secpulse/
COPY demo_target/ ./demo_target/
COPY tests/ ./tests/
COPY scripts/ ./scripts/

# Recon binary from the Go stage.
COPY --from=go-build /out/secpulse-recon /usr/local/bin/secpulse-recon

# Writable reports + logs.
RUN mkdir -p /app/reports /app/demo_target/logs
ENV SECPULSE_RECON_BIN=/usr/local/bin/secpulse-recon

# curl is handy for the orchestration scripts / healthchecks.
RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

# Default: show help. Compose overrides the command per service.
CMD ["python", "-m", "secpulse.cli", "--help"]
