# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# GoCortex Broken Bank - Facility Controller
#
# Simulates the plant room and ATM enclosure at the Olympus Mons branch over
# Modbus/TCP (502), BACnet/IP (47808/udp) and MQTT (1883), with its safety
# controller SIS-01 over S7comm (102) and a plant monitoring station (web HMI)
# on 8084. Build from the repository root so config/ is in the context:
#
#     docker build -f facility-controller/Dockerfile -t gocortex-facility .
#
# Requires BuildKit (the default since Docker Engine 23): the build context is
# whitelisted by Dockerfile.dockerignore, which only BuildKit reads.
#
# It shares config/ (logging.yaml, facility.yaml) with the main container:
# docker-compose bind-mounts ./config read-only and passes the same .env.
#
# The inputs are pinned, so a rebuild gives the same tools: both base images
# by digest as well as tag (the digest of the multi-architecture index, so
# linux/amd64 and linux/arm64 both resolve), bacnet-stack by commit, and the
# pip packages by version and SHA-256 (requirements.txt, --require-hashes).
# The Debian packages (the build tools, Mosquitto) come from bookworm, whose
# upstream versions are fixed for the life of the release. Mosquitto is
# checked to be upstream 2.0.11; Debian's security revisions of it are
# accepted, because the archive drops a superseded revision and an exact pin
# would stop the build when the next one lands. To move a base image, read
# the index digest with
#     docker buildx imagetools inspect python:3.11-slim-bookworm
# and replace the digest after the tag.

# ---------------------------------------------------------------------------
# Stage 1: build the pinned vulnerable bacnet-stack.
#
# bacnet-stack 0.8.5 carries CVE-2018-10238 (CVSS 3.0 9.8): a buffer overflow
# in bacserv's BVLC forwarded-NPDU handling (the BBMD path, compiled in by
# default). NVD's CPE for it is
# cpe:2.3:a:bacnet_protocol_stack_project:bacnet_protocol_stack:0.8.5. It is
# built from source and pinned by commit, not tarball, so the bytes are exactly
# what the tag pointed at. No exploit is bundled; testers bring their own tools.
#
# Old C, new gcc: gcc 10 and later default to -fno-common, which breaks this
# code with "multiple definition" errors. -fcommon restores the old behaviour
# without touching the source.
#
# The build is deliberately serial. Each demo's makefile runs "make clean" on
# the shared library before rebuilding it, so a parallel build races with
# itself and fails at random.
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS bacnet-builder
ARG BACNET_STACK_VERSION=0.8.5
ARG BACNET_STACK_COMMIT=bbac3b4e43753f59da12b6568a0abe226fa2fc51
RUN apt-get update && \
    apt-get install -y --no-install-recommends git ca-certificates build-essential && \
    rm -rf /var/lib/apt/lists/*
# Names, descriptions and units for the plant's objects (see the patch's header).
COPY facility-controller/bacnet/bacserv-facility.patch /tmp/bacserv-facility.patch
RUN for i in 1 2 3; do \
        git clone -q https://github.com/bacnet-stack/bacnet-stack.git /src && break \
        || { rm -rf /src; sleep 5; }; \
    done && \
    cd /src && \
    git checkout -q "${BACNET_STACK_COMMIT}" && \
    test "$(git rev-parse HEAD)" = "${BACNET_STACK_COMMIT}" && \
    test "$(git describe --tags)" = "bacnet-stack-${BACNET_STACK_VERSION}" && \
    git apply /tmp/bacserv-facility.patch && \
    test -z "$(git diff --name-only -- src)" && \
    make OPTIMIZATION="-Os -fcommon" all && \
    test -x bin/bacserv

# ---------------------------------------------------------------------------
# Stage 2: the controller.
# ---------------------------------------------------------------------------
FROM python:3.11-slim-bookworm@sha256:239247b4474bd06f64928957080b8b3f0e6b889288c1d1c9cbe77ad489628254

ENV BACNET_STACK_VERSION=0.8.5
ENV MOSQUITTO_VERSION=2.0.11
ENV PYTHONUNBUFFERED=1
ENV FACILITY_CONFIG_DIR=/app/config

RUN apt-get update && \
    apt-get install -y --no-install-recommends mosquitto && \
    rm -rf /var/lib/apt/lists/* && \
    dpkg-query -W -f='${Version}\n' mosquitto | grep -q "^${MOSQUITTO_VERSION}-" && \
    mkdir -p /var/log/facility

COPY --from=bacnet-builder /src/bin/bacserv /usr/local/bin/bacserv

WORKDIR /app
COPY facility-controller/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /app/requirements.txt

COPY facility-controller/facility /app/facility
# Defaults baked into the image; docker-compose bind-mounts ./config over this.
COPY config /app/config
COPY facility-controller/mosquitto.conf /etc/mosquitto/facility.conf
COPY facility-controller/supervisord.conf /etc/supervisord.conf

# 502 Modbus/TCP, 102 S7comm (SIS-01), 1883 MQTT, 47808/udp BACnet/IP, 8084
# the monitoring station. All unauthenticated, by design.
EXPOSE 502/tcp 102/tcp 1883/tcp 47808/udp 8084/tcp

# Healthy when the PLC (Modbus), SIS-01 (S7comm) and the monitoring station
# answer, on the ports config/facility.yaml gives them; with no sis section in
# it there is no SIS-01 and 102 is not checked. The check only opens and
# closes each port: SIS-01 does not log a connection that sends nothing and
# closes.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-m", "facility.healthcheck"]

# The packet capture needs the NET_RAW capability, which Docker and Kubernetes
# grant by default. Everything runs as root, as in the main container.
CMD ["supervisord", "-c", "/etc/supervisord.conf"]
