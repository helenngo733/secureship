# Custom Jenkins image for SecureShip.
# Adds: Python 3 (for pytest/Bandit/pip-audit/the gate script),
#       the Docker CLI (talks to the host's Docker through the mounted socket),
#       and a pinned, checksum-verified Trivy binary.
FROM jenkins/jenkins:lts-jdk21

USER root

# Python + curl
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv python3-pip curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Docker CLI + buildx plugin copied from the official docker:cli image
COPY --from=docker:cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker:cli /usr/local/libexec/docker/cli-plugins/docker-buildx /usr/local/libexec/docker/cli-plugins/docker-buildx

# Trivy -- PINNED to a known-good version and checksum-verified.
# Trivy's own release channel was hijacked in March 2026 (CVE-2026-33634,
# malicious v0.69.4), so never install "latest" blindly. Bump this only to a
# release you have checked against Aqua's advisory.
ARG TRIVY_VERSION=0.69.3
RUN set -eux; \
    case "$(dpkg --print-architecture)" in \
      amd64) T=64bit ;; \
      arm64) T=ARM64 ;; \
      *) echo "unsupported arch"; exit 1 ;; \
    esac; \
    BASE="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}"; \
    FILE="trivy_${TRIVY_VERSION}_Linux-${T}.tar.gz"; \
    cd /tmp; \
    curl -fsSLO "${BASE}/${FILE}"; \
    curl -fsSLO "${BASE}/trivy_${TRIVY_VERSION}_checksums.txt"; \
    grep " ${FILE}\$" "trivy_${TRIVY_VERSION}_checksums.txt" | sha256sum -c -; \
    tar -xzf "${FILE}" -C /usr/local/bin trivy; \
    rm -f /tmp/trivy*; \
    trivy --version

# NOTE: we stay as root so the jenkins process can use /var/run/docker.sock
# on Docker Desktop. That is acceptable for a class lab, NOT for production.
