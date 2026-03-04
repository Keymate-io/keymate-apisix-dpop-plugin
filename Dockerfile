ARG DOCKER_FROM_REGISTRY_URL="docker.io"
ARG DOCKER_FROM_PROJECT_PATH=""

FROM ${DOCKER_FROM_REGISTRY_URL}/${DOCKER_FROM_PROJECT_PATH}tinygo/tinygo:0.33.0 AS builder
USER root
WORKDIR /src

# 1. Define build arguments
ARG USE_PROXY="false"
ARG HTTP_PROXY_URL=""
ARG HTTPS_PROXY_URL=""

COPY wasm/go/. .

# 2. Build (conditional proxy support)
RUN if [ "$USE_PROXY" = "true" ]; then \
        echo "Proxy Mode: ENABLED"; \
        git config --global http.proxy "$HTTP_PROXY_URL"; \
        git config --global https.proxy "$HTTPS_PROXY_URL"; \
        git config --global http.sslVerify false; \
        export HTTP_PROXY="$HTTP_PROXY_URL"; \
        export HTTPS_PROXY="$HTTPS_PROXY_URL"; \
        export NO_PROXY="localhost,127.0.0.1"; \
        # Force Go to fetch directly via git and skip checksum verification
        export GOPROXY=direct; \
        export GOSUMDB=off; \
    else \
        echo "Proxy Mode: DISABLED"; \
    fi && \
    tinygo build -o keymate-dpop.wasm -scheduler=none -target=wasi -gc=conservative .
    
ARG DOCKER_FROM_REGISTRY_URL="docker.io"
ARG DOCKER_FROM_PROJECT_PATH=""

FROM ${DOCKER_FROM_REGISTRY_URL}/${DOCKER_FROM_PROJECT_PATH}alpine:3.20

COPY --from=builder /src/keymate-dpop.wasm /plugins/wasm/keymate-dpop.wasm
COPY lua/keymate-dpop.lua /plugins/lua/keymate-dpop.lua
