# App image (api + scanner CLI). Alpine 3.22 gives OpenSSL 3.5 and OpenSSH 10, which the scanner needs.
# It also carries the clients for the migration lab's compatibility grid (SPEC §10).
FROM golang:1.25-alpine AS goclient
WORKDIR /src
COPY lab/clients/main.go .
RUN go mod init goclient && CGO_ENABLED=0 go build -o /goclient .

# OpenSSL 3.0 has no ML-KEM: the grid's classical client. Its binary and two libraries are copied
# out of Alpine 3.17 and run with their own library path, so they never mix with OpenSSL 3.5.
FROM alpine:3.17 AS openssl30
RUN apk add --no-cache openssl

FROM alpine:3.22
RUN apk add --no-cache openssl openssh-client python3 curl
COPY --from=goclient /goclient /usr/local/bin/goclient
COPY --from=openssl30 /usr/bin/openssl /opt/openssl30/openssl
COPY --from=openssl30 /lib/libssl.so.3 /lib/libcrypto.so.3 /opt/openssl30/lib/
COPY --from=ghcr.io/astral-sh/uv:0.9 /uv /usr/local/bin/uv
ENV UV_PROJECT_ENVIRONMENT=/venv UV_PYTHON_DOWNLOADS=never UV_COMPILE_BYTECODE=1 \
    PATH=/venv/bin:$PATH PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
