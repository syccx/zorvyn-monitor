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
      fonts-noto-cjk \
      tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system zorvyn \
    && useradd --system --gid zorvyn --create-home --home-dir /app zorvyn

WORKDIR /app
COPY --from=builder /out/zorvyn-monitor /usr/local/bin/zorvyn-monitor
RUN mkdir -p /app/data /app/screenshots /app/wordlists \
    && chown -R zorvyn:zorvyn /app

USER zorvyn
EXPOSE 8088

VOLUME ["/app/data", "/app/screenshots", "/app/wordlists"]

ENTRYPOINT ["/usr/local/bin/zorvyn-monitor"]
CMD ["-addr", "0.0.0.0:8088", "-db", "/app/data/zorvyn-monitor.db", "-concurrency", "16"]
