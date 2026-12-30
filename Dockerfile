# Build stage
FROM golang:1.26-bookworm AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/zorvyn-monitor .

# Runtime stage (includes Chromium + CJK fonts for headless screenshots)
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      chromium \
      fontconfig \
      fonts-noto-cjk \
      tzdata \
    && fc-cache -fv \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system zorvyn \
    && useradd --system --gid zorvyn --create-home --home-dir /app zorvyn

WORKDIR /app
COPY --from=builder /out/zorvyn-monitor /usr/local/bin/zorvyn-monitor
RUN mkdir -p /app/data /app/screenshots /app/wordlists \
    && chown -R zorvyn:zorvyn /app

USER zorvyn
ENV ZORVYN_BROWSER_NO_SANDBOX=1
EXPOSE 8088

VOLUME ["/app/data", "/app/screenshots", "/app/wordlists"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD ["/usr/local/bin/zorvyn-monitor", "-healthcheck", "http://127.0.0.1:8088/api/health"]

ENTRYPOINT ["/usr/local/bin/zorvyn-monitor"]
CMD ["-addr", "0.0.0.0:8088", "-db", "/app/data/zorvyn-monitor.db", "-concurrency", "16"]
