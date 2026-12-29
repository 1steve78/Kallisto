# syntax=docker/dockerfile:1

# Pinned multi-arch manifest digests (resolved 2026-12-25; override explicitly in CI to rotate).
ARG RUST_IMAGE=rust:1.85-slim-bookworm@sha256:9f841bbe9e7d8e37ceb96ed907265a3a0df7f44e3737d0b100e7907a679acb36
ARG KALI_IMAGE=kalilinux/kali-rolling@sha256:cfd1eff8ffa42665ba7f0d3aa34669f9d9e76cecddc8b01ab0c1117c8f6c6a30

# --- Stage 1: Reproducible static worker binary (cached independently of Kali base churn) ---
FROM ${RUST_IMAGE} AS worker-builder
WORKDIR /src

RUN rustup target add x86_64-unknown-linux-musl \
    && apt-get update \
    && apt-get install -y --no-install-recommends musl-tools \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY src ./src

RUN cargo build --release --locked --target x86_64-unknown-linux-musl \
    && sha256sum target/x86_64-unknown-linux-musl/release/sandbox-worker > /tmp/sandbox-worker.sha256

# --- Stage 2: Minimal Kali runtime (lean by default, build-arg gated optional layers) ---
FROM ${KALI_IMAGE} AS runtime

ARG DEBIAN_FRONTEND=noninteractive
ARG WORKER_SHA256=""

# Build-arg gated optional tool layers (disabled by default to minimize size and attack surface)
ARG INSTALL_RECON_APT=false
ARG INSTALL_PD_TOOLS=false
ARG INSTALL_EXPLOITDB=false
ARG INSTALL_HTB_VPN=false
ARG INSTALL_BROWSER=false

# Pinned standalone binary versions and SHA-256 digests (ProjectDiscovery releases)
ARG SUBFINDER_VERSION=2.17.0
ARG SUBFINDER_SHA256=a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37
ARG HTTPX_VERSION=1.13.1
ARG HTTPX_SHA256=04c90929d8b20afec1ba859036beb86277cefa91e48adeff770137c9b37a9866
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_SHA256=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6

# Core minimal runtime + baseline network/recon primitives (nmap uses NET_RAW for SYN scans).
# The Kali base image can pin a geographically selected mirror that is slow or
# unreachable from Docker Desktop. Use Kali's redirector and bound mirror waits.
RUN find /etc/apt -type f \( -name '*.list' -o -name '*.sources' \) \
      -exec sed -i 's|http://mirror.kku.ac.th/kali|http://http.kali.org/kali|g' {} + \
    && printf 'Acquire::Retries "2";\nAcquire::http::Timeout "30";\nAcquire::https::Timeout "30";\n' > /etc/apt/apt.conf.d/80-timeouts \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        bash \
        ca-certificates \
        coreutils \
        curl \
        dnsutils \
        iproute2 \
        iputils-ping \
        netcat-openbsd \
        nmap \
        tmux \
        unzip \
    && setcap -r /usr/lib/nmap/nmap \
    && rm -rf /var/lib/apt/lists/*

# Optional Layer 1: Additional apt recon tools (off by default)
RUN if [ "$INSTALL_RECON_APT" = "true" ]; then \
      apt-get update \
      && apt-get install -y --no-install-recommends ffuf gobuster nikto sqlmap whatweb \
      && rm -rf /var/lib/apt/lists/*; \
    fi

# Optional HTB VPN support. The regular sandbox image does not need NET_ADMIN
# or a TUN device; enable these only with compose.htb.yaml.
RUN if [ "$INSTALL_HTB_VPN" = "true" ]; then \
      apt-get update \
      && apt-get install -y --no-install-recommends openvpn \
      && rm -rf /var/lib/apt/lists/*; \
    fi

# Optional Layer 2: Checksum-verified standalone binaries (subfinder, httpx, nuclei)
RUN if [ "$INSTALL_PD_TOOLS" = "true" ]; then \
      set -eux; \
      tmp_dir="$(mktemp -d)"; \
      curl -fsSL "https://github.com/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VERSION}/subfinder_${SUBFINDER_VERSION}_linux_amd64.zip" -o "${tmp_dir}/subfinder.zip"; \
      echo "${SUBFINDER_SHA256}  ${tmp_dir}/subfinder.zip" | sha256sum -c -; \
      unzip -q -j "${tmp_dir}/subfinder.zip" subfinder -d /usr/local/bin; \
      curl -fsSL "https://github.com/projectdiscovery/httpx/releases/download/v${HTTPX_VERSION}/httpx_${HTTPX_VERSION}_linux_amd64.zip" -o "${tmp_dir}/httpx.zip"; \
      echo "${HTTPX_SHA256}  ${tmp_dir}/httpx.zip" | sha256sum -c -; \
      unzip -q -j "${tmp_dir}/httpx.zip" httpx -d /usr/local/bin; \
      curl -fsSL "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip" -o "${tmp_dir}/nuclei.zip"; \
      echo "${NUCLEI_SHA256}  ${tmp_dir}/nuclei.zip" | sha256sum -c -; \
      unzip -q -j "${tmp_dir}/nuclei.zip" nuclei -d /usr/local/bin; \
      chmod 0755 /usr/local/bin/subfinder /usr/local/bin/httpx /usr/local/bin/nuclei; \
      rm -rf "${tmp_dir}"; \
    fi

# Optional Layer 3: ExploitDB offline archive (off by default)
RUN if [ "$INSTALL_EXPLOITDB" = "true" ]; then \
      apt-get update \
      && apt-get install -y --no-install-recommends exploitdb \
      && rm -rf /var/lib/apt/lists/*; \
    fi

# Optional Layer 4: Browser automation intentionally deferred in Stage 3
RUN if [ "$INSTALL_BROWSER" = "true" ]; then \
      echo "INSTALL_BROWSER=true is explicitly deferred in Stage 3 (Chromium/Playwright skipped)" >&2; \
      exit 1; \
    fi

RUN mkdir -p /workspace

# Copy pinned static worker binary (or swap FROM in CI to a prebuilt digest) and verify hash
COPY --from=worker-builder /src/target/x86_64-unknown-linux-musl/release/sandbox-worker /usr/local/bin/sandbox-worker
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN if [ -n "$WORKER_SHA256" ]; then \
      echo "${WORKER_SHA256}  /usr/local/bin/sandbox-worker" | sha256sum -c -; \
    fi \
    && chmod 0755 /usr/local/bin/sandbox-worker
RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh

WORKDIR /workspace

ENV SANDBOX_WORKSPACE=/workspace \
    SANDBOX_LISTEN_ADDR=0.0.0.0:8080 \
    SANDBOX_SHELL=/bin/bash

EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --retries=3 \
  CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8080 && printf 'GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' >&3 && grep -q '200 OK' <&3"]

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
