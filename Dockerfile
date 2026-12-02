# syntax=docker/dockerfile:1.7
#
# secrulegen: the six skills, the tool that runs them, and everything their Step 0 preflight needs:
# MMT-DPI in /opt/mmt/dpi, a built mmt-security checkout, cyberlab, python3, xmllint, the Docker CLI.
#
#   docker build -t secrulegen:dev .
#   docker run --rm secrulegen:dev list
#   docker run --rm secrulegen:dev doctor
#
# The container is the sandbox: the agent runs shell commands in it with no other isolation.
# Run one skill per container. See README.md, "Command line and Python API".
#
ARG UBUNTU_VERSION=24.04
ARG DOCKER_CLI_VERSION=29.0.2
ARG UV_VERSION=0.13.9

FROM docker:${DOCKER_CLI_VERSION}-cli AS docker-cli
FROM ghcr.io/astral-sh/uv:${UV_VERSION} AS uv

# ---------------------------------------------------------------------------
# MMT-DPI, built from a pinned upstream commit
# ---------------------------------------------------------------------------
FROM ubuntu:${UBUNTU_VERSION} AS mmt-dpi
ARG DEBIAN_FRONTEND=noninteractive
# Montimage/mmt-dpi v1.11.0
ARG MMT_DPI_REF=d9775bf2bfac8f617ff764c8a1db2c6f98e388f6

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential git ca-certificates libxml2-dev libpcap-dev libnghttp2-dev \
    && rm -rf /var/lib/apt/lists/*

# MMT_BASE is left at its default (/opt/mmt): the install then also writes
# /etc/ld.so.conf.d/mmt-dpi.conf, as on an ordinary Linux host.
RUN git init -q /usr/src/mmt-dpi && cd /usr/src/mmt-dpi \
    && git fetch -q --depth 1 https://github.com/Montimage/mmt-dpi.git "${MMT_DPI_REF}" \
    && git checkout -q FETCH_HEAD \
    && cd sdk \
    && make ARCH=linux ENABLESEC=1 -j"$(nproc)" \
    && make ARCH=linux ENABLESEC=1 install

# ---------------------------------------------------------------------------
# secrulegen, installed from the lock file
# ---------------------------------------------------------------------------
FROM ubuntu:${UBUNTU_VERSION} AS secrulegen
ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-venv ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=uv /uv /usr/local/bin/uv

WORKDIR /src
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
COPY skills ./skills
ENV UV_PROJECT_ENVIRONMENT=/opt/secrulegen \
    UV_PYTHON=/usr/bin/python3 \
    UV_PYTHON_DOWNLOADS=never \
    UV_LINK_MODE=copy
RUN uv sync --locked --no-dev --no-editable

# ---------------------------------------------------------------------------
# Runtime image
# ---------------------------------------------------------------------------
FROM ubuntu:${UBUNTU_VERSION} AS runtime
ARG DEBIAN_FRONTEND=noninteractive
# Montimage/mmt-security main on 2026-11-25
ARG MMT_SECURITY_REF=a78a4fd4a33a3c4e218c1c4c11e7e1e23b6c7dff
# montimage-projects/cyberlab v1.4.0
ARG CYBERLAB_REF=530002fb06a2e2e9a97321b844fa69be19646858
ARG AGENT_UID=1000

# gcc and the -dev packages stay in the image: compile_rule runs gcc on every rule.
# gh is installed without credentials, so the skills' "gh auth status" check fails closed.
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential git ca-certificates curl \
        libxml2-dev libxml2-utils libpcap-dev libnghttp2-dev libconfuse-dev libhiredis-dev \
        python3 python3-scapy valgrind tshark gh \
    && rm -rf /var/lib/apt/lists/*

COPY --from=mmt-dpi /opt/mmt /opt/mmt
COPY --from=mmt-dpi /etc/ld.so.conf.d/mmt-dpi.conf /etc/ld.so.conf.d/mmt-dpi.conf
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker-cli /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
COPY --from=secrulegen /opt/secrulegen /opt/secrulegen

# The agent runs as a non-root user; the skills and the tool stay owned by root, so the
# agent shell cannot change them (the file tools are denied separately, by secrulegen).
RUN ldconfig \
    && ln -s /opt/secrulegen/bin/secrulegen /usr/local/bin/secrulegen \
    && (userdel -r ubuntu 2>/dev/null || true) \
    && useradd --create-home --uid "${AGENT_UID}" --shell /bin/bash agent \
    && git config --system --add safe.directory '*'
COPY skills /skills

# cyberlab, found by the skills through CYBERLAB_DIR. Its labs need a Docker daemon.
RUN git init -q /opt/cyberlab && cd /opt/cyberlab \
    && git fetch -q --depth 1 https://github.com/montimage-projects/cyberlab.git "${CYBERLAB_REF}" \
    && git checkout -q FETCH_HEAD

# The mmt-security checkout the skills work in: a normal clone on branch main, owned by the
# agent, with the three engine binaries built against the image's MMT-DPI.
USER agent
RUN git clone -q https://github.com/Montimage/mmt-security.git /home/agent/mmt-security \
    && cd /home/agent/mmt-security \
    && git checkout -q -B main "${MMT_SECURITY_REF}" \
    && make compile_rule standalone rule_info LIBS="-ldl -lpthread -lxml2 -l:libmmt_tcpip.so -l:libmmt_core.so" \
    && test -x compile_rule && test -x mmt_sec_standalone && test -x rule_info

# compile_rule resolves the generated code against /opt/mmt/security/include.
USER root
RUN mkdir -p /opt/mmt/security/include \
    && cp /home/agent/mmt-security/src/lib/*.h /home/agent/mmt-security/src/dpi/*.h /opt/mmt/security/include/

USER agent
ENV MMT_DPI_DIR=/opt/mmt/dpi \
    LD_LIBRARY_PATH=/opt/mmt/dpi/lib \
    CYBERLAB_DIR=/opt/cyberlab \
    SECRULEGEN_SKILLS_DIR=/skills \
    SECRULEGEN_CHECKOUT=/home/agent/mmt-security
WORKDIR /home/agent/mmt-security
ENTRYPOINT ["secrulegen"]
CMD ["--help"]
