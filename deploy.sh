#!/bin/bash
# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# GoCortex Broken Bank Deployment Script
# Intentionally vulnerable banking application for CI/CD security testing
#
# Builds and starts both containers with Docker Compose, then waits for each
# server to answer. The first start can take a few minutes; DEPLOY_WAIT_SECONDS
# (default 300) sets how long to wait before a server is reported as failed.

# This script needs bash (&> and the checks below mean something else to
# dash), so re-run it under bash when started as "sh deploy.sh".
if [ -z "$BASH_VERSION" ]; then
    exec bash "$0" "$@"
fi

# Work from the repository, wherever the script is started from: the version,
# docker-compose.yml, .env and the ./config and ./instance mounts are all
# relative to it.
cd "$(dirname "$0")" || exit 1

# Extract version from pyproject.toml
VERSION=$(grep -m1 '^version = ' pyproject.toml | sed 's/version = "\(.*\)"/\1/')

echo "Starting GoCortex Broken Bank v${VERSION} deployment..."

if ! command -v docker &> /dev/null; then
    echo "Docker is not installed. Please install Docker first."
    exit 1
fi

# One Compose command for every step: the plugin (docker compose) when it is
# there, otherwise the standalone Compose v1 (docker-compose).
if docker compose version &> /dev/null; then
    COMPOSE=(docker compose)
elif command -v docker-compose &> /dev/null; then
    COMPOSE=(docker-compose)
else
    echo "Docker Compose is not available. Please install Docker Compose."
    exit 1
fi

# Stop any existing containers
echo "Stopping existing containers..."
"${COMPOSE[@]}" down 2>/dev/null || true

# Both images need BuildKit: the banking Dockerfile mounts an optional build
# secret (RUN --mount), and the facility controller's build context is selected
# by facility-controller/Dockerfile.dockerignore, which only BuildKit reads.
# Docker Engine 23+ and Compose v2 use BuildKit by default; this covers older
# setups and Compose v1.
export DOCKER_BUILDKIT=1
export COMPOSE_DOCKER_CLI_BUILD=1

# Build and start the application
echo "Building and starting GoCortex Broken Bank..."
"${COMPOSE[@]}" up --build -d
BUILD_STATUS=$?
if [ $BUILD_STATUS -ne 0 ]; then
    echo ""
    echo "ERROR: building or starting the containers failed (exit $BUILD_STATUS)."
    echo "The build output above shows the failing step; nothing was checked."
    exit $BUILD_STATUS
fi

# Wait for the servers to answer. Each is polled until it answers or the
# deadline passes; only then is a server reported as failed. Flask and Tomcat
# typically take 20 to 60 seconds, longer while the Concierge's model warms up.
WAIT_SECONDS=${DEPLOY_WAIT_SECONDS:-300}
case "$WAIT_SECONDS" in
    ''|*[!0-9]*) echo "DEPLOY_WAIT_SECONDS must be a whole number of seconds; using 300."; WAIT_SECONDS=300 ;;
esac
POLL_SECONDS=5

# name|url, in the order they are reported
SERVERS=(
    "Flask/Gunicorn server|http://localhost:8888"
    "Tomcat server|http://localhost:9999"
    "React/Next.js server|http://localhost:7777"
    "Live Transaction Ticker|http://localhost:7070"
    "PHP eStatements portal|http://localhost:8085"
)
UP=()
for i in "${!SERVERS[@]}"; do UP[$i]=0; done
FACILITY_STATUS=0

# The facility controller is a separate container with its own health check.
# It is reported on its own and does not decide the verdict for the banking
# stack, so once every banking server answers it gets FACILITY_WAIT_SECONDS
# from the start at most (Docker runs its first check after 30 seconds).
FACILITY_WAIT_SECONDS=120
[ "$WAIT_SECONDS" -lt $FACILITY_WAIT_SECONDS ] && FACILITY_WAIT_SECONDS=$WAIT_SECONDS

echo "Waiting for the servers to answer (the first start can take a few minutes; giving up after ${WAIT_SECONDS} s)..."
START=$SECONDS
while :; do
    PENDING=0
    for i in "${!SERVERS[@]}"; do
        [ "${UP[$i]}" -eq 1 ] && continue
        NAME=${SERVERS[$i]%%|*}
        URL=${SERVERS[$i]#*|}
        if curl -fsS -o /dev/null --max-time 5 "$URL" >/dev/null 2>&1; then
            UP[$i]=1
            echo "${NAME} running successfully on port ${URL##*:} (after $((SECONDS - START)) s)"
        else
            PENDING=1
        fi
    done
    if [ $FACILITY_STATUS -eq 0 ] && \
       [ "$(docker inspect --format '{{.State.Health.Status}}' gocortex-facility 2>/dev/null)" = "healthy" ]; then
        FACILITY_STATUS=1
        echo "Facility controller running successfully (Modbus 502, S7comm 102, MQTT 1883, BACnet 47808/udp, monitoring station 8084)"
    fi
    ELAPSED=$((SECONDS - START))
    if [ $PENDING -eq 0 ]; then
        [ $FACILITY_STATUS -eq 1 ] && break
        [ $ELAPSED -ge $FACILITY_WAIT_SECONDS ] && break
    fi
    [ $ELAPSED -ge "$WAIT_SECONDS" ] && break
    sleep $POLL_SECONDS
done

RUNNING=0
for i in "${!SERVERS[@]}"; do
    if [ "${UP[$i]}" -eq 1 ]; then
        RUNNING=$((RUNNING + 1))
    else
        URL=${SERVERS[$i]#*|}
        echo "WARNING: ${SERVERS[$i]%%|*} failed to start on port ${URL##*:} (no answer within $((SECONDS - START)) s)"
    fi
done
if [ $FACILITY_STATUS -eq 0 ]; then
    echo "WARNING: Facility controller did not become healthy within $((SECONDS - START)) s (docker logs gocortex-facility)"
fi

if [ $RUNNING -eq ${#SERVERS[@]} ]; then
    echo ""
    echo "GoCortex Broken Bank: all five servers are running"
    echo "Container Status:"
    "${COMPOSE[@]}" ps
elif [ $RUNNING -gt 0 ]; then
    echo ""
    echo "Partial deployment - one or more servers failed. Recent logs:"
    "${COMPOSE[@]}" logs --tail=100
    echo ""
    echo "You can continue with the running servers, or troubleshoot the failed ones."
    echo "On a slow host, check again in a few minutes (${COMPOSE[*]} ps) or rerun with a longer DEPLOY_WAIT_SECONDS."
else
    echo ""
    echo "All servers failed to start. Recent logs:"
    "${COMPOSE[@]}" logs --tail=100
    exit 1
fi

echo ""
echo "Deployment finished."
echo "Application: GoCortex Broken Bank v${VERSION}"
echo "Purpose: CI/CD Security Testing & Educational Use"
echo ""
echo "Access URLs:"
echo "  Flask/Gunicorn (SAST Testing): http://localhost:8888"
echo "  Mobile Banking Partner API (GraphQL): http://localhost:8888/graphql"
echo "  Tomcat/Java (Exploit Endpoints): http://localhost:9999/exploit-app/"
echo "  Tomcat AJP/1.3 connector (Ghostcat, CVE-2020-1938): localhost:8009"
echo "  SpaceATM Terminal (React/Next.js): http://localhost:7777"
echo "  Live Transaction Ticker (WebSocket): http://localhost:7070"
echo "  PHP eStatements portal: http://localhost:8085"
echo "  Facility controller (separate container): Modbus/TCP localhost:502, S7comm (SIS-01) localhost:102, MQTT localhost:1883, BACnet/IP localhost:47808/udp"
echo "  Plant monitoring station (facility web HMI): http://localhost:8084"
echo "  OTel Metrics Scrape (Prometheus): http://localhost:9464/metrics"
echo "  SSH (leaked key or weak root password): localhost:2222"
echo "  Security Disclaimer: http://localhost:8888/disclaimer"
echo ""
echo "Container Management:"
echo "  Stop: ${COMPOSE[*]} down"
echo "  Logs: ${COMPOSE[*]} logs -f   (the PHP portal's Apache logs stay in /var/log/apache2 in the container)"
echo "  Shell: docker exec -it gocortex-broken-bank bash"
echo ""
echo "Security Testing Features:"
echo "  - 71 vulnerable endpoints across five application servers (docs/ENDPOINTS_EXPLOITABILITY.md), plus an SSH login surface"
echo "  - 75+ hardcoded secrets for detection testing"
echo "  - Flask server (port 8888): SAST vulnerabilities, secrets, licence compliance, GraphQL injection"
echo "  - Tomcat server (port 9999): RCE exploits, Log4Shell CVE-2021-44228, Spring4Shell CVE-2022-22965, SnakeYAML CVE-2022-1471, XMLDecoder deserialisation; AJP on port 8009 (Ghostcat CVE-2020-1938)"
echo "  - React/Next.js server (port 7777): CVE-2025-55182 React2Shell RCE (Next.js advisory ID CVE-2025-66478, rejected by NVD as a duplicate), prototype pollution"
echo "  - Live Transaction Ticker (port 7070): CVE-2024-37890, no origin check, unauthenticated message injection"
echo "  - sshd (port 2222): login with the leaked deployment key or the weak root password"
echo "  - PHP eStatements portal (port 8085): PHP2Shell runtime (PHP 8.4.26, CVE-2026-109618 and CVE-2026-109619), unrestricted file upload, local and remote file inclusion, PHP object injection"
echo "  - Facility controller (separate container): Modbus/TCP (502), S7comm (102, SIS-01 safety controller, key in REMOTE), MQTT (1883), BACnet/IP (47808/udp, bacnet-stack 0.8.5, CVE-2018-10238), monitoring station (8084, no login, no CSRF protection)"
echo "  - Insecure Docker configuration for container scanning"
