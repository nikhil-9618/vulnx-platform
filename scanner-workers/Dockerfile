# syntax=docker/dockerfile:1.7
# Isolated scanner worker image. Runs as non-root with a read-only application
# layer and writes only to /tmp and the shared artifact volume.
#
# Scanner binaries are installed at build time. Pin versions with build args in
# production so scanner behaviour is reproducible.
FROM python:3.12-slim AS scanner

ARG SEMGREP_VERSION=1.95.0
ARG OSV_SCANNER_VERSION=2.0.0
ARG TRIVY_VERSION=0.77.0
ARG GITLEAKS_VERSION=8.30.1
ARG TESTSSL_VERSION=3.2.5

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    SEMGREP_SEND_METRICS=off \
    VULNX_STORAGE_DIR=/data/storage

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git unzip \
        nmap \
        openssl bsdextrautils procps dnsutils \
    && rm -rf /var/lib/apt/lists/*

# Semgrep (SAST)
RUN pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}"

# OSV-Scanner (SCA)
RUN curl -fsSL "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_amd64" \
      -o /usr/local/bin/osv-scanner \
    && chmod 0755 /usr/local/bin/osv-scanner

# Trivy (container/filesystem SCA)
RUN curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
      -o /tmp/trivy.tar.gz \
    && tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy \
    && chmod 0755 /usr/local/bin/trivy \
    && rm /tmp/trivy.tar.gz

# Gitleaks (secret detection in uploaded source trees)
RUN curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
      -o /tmp/gitleaks.tar.gz \
    && tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks \
    && chmod 0755 /usr/local/bin/gitleaks \
    && rm /tmp/gitleaks.tar.gz

# testssl.sh (TLS configuration, runs as a plain script)
RUN mkdir -p /opt/testssl \
    && curl -fsSL "https://github.com/testssl/testssl.sh/archive/refs/tags/v${TESTSSL_VERSION}.tar.gz" \
      -o /tmp/testssl.tar.gz \
    && tar -xzf /tmp/testssl.tar.gz -C /opt/testssl --strip-components=1 \
    && chmod 0755 /opt/testssl/testssl.sh \
    && ln -s /opt/testssl/testssl.sh /usr/local/bin/testssl.sh \
    && rm /tmp/testssl.tar.gz

RUN groupadd --gid 10002 scanner \
    && useradd --uid 10002 --gid scanner --no-create-home --shell /usr/sbin/nologin scanner \
    && mkdir -p /data/storage /tmp/vulnx \
    && chown -R scanner:scanner /data /tmp/vulnx

WORKDIR /app
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/app ./app
COPY backend/migrations ./migrations
COPY backend/alembic.ini ./alembic.ini
COPY scanner-workers/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY infrastructure/render/start-all.sh /usr/local/bin/start-all.sh
COPY scanner-workers/README.md ./README.md

RUN chmod 0755 /usr/local/bin/entrypoint.sh /usr/local/bin/start-all.sh

USER 10002
ENV HOME=/tmp/vulnx TMPDIR=/tmp/vulnx

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
