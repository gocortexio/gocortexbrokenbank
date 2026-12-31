# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Intentionally vulnerable Dockerfile for comprehensive policy coverage
# Five application servers, eight port listeners: Flask/Gunicorn (8888), Java/Tomcat (8080, host 9999,
# and its AJP connector on 8009), React/Next.js SpaceATM (7777), Live Transaction Ticker (7070),
# PHP eStatements portal (port 8085), plus sshd (22, host 2222) and the in-process OTel Prometheus
# scrape (9464)
#
# Needs BuildKit (Docker Engine 23 or later uses it by default; set DOCKER_BUILDKIT=1 on older
# engines): the model download below mounts an optional build secret.

# ------------------------------------------------------------------------------
# Stage "model": the Concierge's GGUF weights
# ------------------------------------------------------------------------------
# The model is fetched in a stage of its own, and the image below takes only the
# verified file (COPY --from=model). HF_TOKEN and the MODEL_* arguments are
# declared in this stage alone, so their values are never recorded in the
# history of the image's layers.
#
# Bake the SmolLM2-135M-Instruct GGUF Q4_K_M weights into the image so the
# Mars Banking Initiative Concierge can run inference without network access
# at runtime. About 105 MB on disk; peak RSS during inference stays well under
# 1.5 GB on a single CPU worker.
#
# This is a mirror of HuggingFaceTB/SmolLM2-135M-Instruct-GGUF
# (smollm2-135m-instruct-q4_k_m.gguf). HuggingFace's anonymous resolve
# endpoint returns HTTP 401, so a "clone and docker build" workflow
# cannot fetch from huggingface.co directly. We therefore default to a
# GitHub Release asset on this repo (no auth, CDN-backed, doesn't bloat
# the git tree). The SHA256 is pinned and verified after download; the
# build fails fast on mismatch.
#
# To refresh the mirror (new quant or upstream revision):
#   1. Download the file from HuggingFace (huggingface-cli download
#      HuggingFaceTB/SmolLM2-135M-Instruct-GGUF smollm2-135m-instruct-q4_k_m.gguf)
#      and compute its sha256sum.
#   2. Upload it as an asset on a new GitHub Release of this repository.
#   3. Update MODEL_RELEASE_URL and MODEL_SHA256 below.
#
# Three ways to supply a HuggingFace token for the opt-in HF path
# (preferred order, most secure first):
#   1. BuildKit secret (recommended for CI):
#        DOCKER_BUILDKIT=1 docker build \
#          --secret id=hf_token,src=./hf_token.txt -f Dockerfile .
#      The token is mounted into the build at /run/secrets/hf_token,
#      never appears in build-arg history, image layers, or provenance.
#   2. --build-arg (less secure):
#        docker build --build-arg HF_TOKEN=hf_xxx -f Dockerfile .
#      Only this stage declares HF_TOKEN, so the value is not in the image's
#      docker history, but it can still leak through shell history, CI logs
#      and a max-mode provenance attestation, which records build arguments.
#   3. No token (default): fetches from the GitHub Release mirror
#      with no credentials.
# MODEL_SHA256 below is the verified SHA256 of the mirrored GGUF release
# asset. The download is checked against it and the build fails fast on
# any mismatch rather than installing an unverified file.
FROM python:3.11-bookworm AS model
ARG HF_TOKEN=
ARG MODEL_SHA256=2e8040ceae7815abe0dcb3540b9995eaa1fa0d2ca9e797d0a635ae4433c68c2d
ARG MODEL_RELEASE_URL=https://github.com/gocortexio/gocortexbrokenbank/releases/download/v1.5.0-beta.1/SmolLM2-135M-Instruct-Q4_K_M.gguf
ARG MODEL_HF_URL=https://huggingface.co/HuggingFaceTB/SmolLM2-135M-Instruct-GGUF/resolve/main/smollm2-135m-instruct-q4_k_m.gguf
RUN --mount=type=secret,id=hf_token,required=false \
    mkdir -p /opt/models && \
    DEST=/opt/models/smollm2-135m-instruct-q4_k_m.gguf && \
    if [ "$MODEL_SHA256" = "PLACEHOLDER_SET_AFTER_RELEASE_UPLOAD" ]; then \
        echo "ERROR: MODEL_SHA256 is still the placeholder."; \
        echo "Bootstrap the model asset:"; \
        echo "  1. huggingface-cli download HuggingFaceTB/SmolLM2-135M-Instruct-GGUF smollm2-135m-instruct-q4_k_m.gguf --local-dir ."; \
        echo "  2. sha256sum smollm2-135m-instruct-q4_k_m.gguf"; \
        echo "  3. gh release create models-smollm2-135m-q4km-v1 ./smollm2-135m-instruct-q4_k_m.gguf --title 'Concierge model assets v1'"; \
        echo "  4. Replace MODEL_SHA256 in this Dockerfile with the digest from step 2."; \
        exit 1; \
    fi && \
    TOKEN="$HF_TOKEN" && \
    if [ -z "$TOKEN" ] && [ -s /run/secrets/hf_token ]; then \
        TOKEN="$(cat /run/secrets/hf_token)"; \
    fi && \
    if [ -n "$TOKEN" ]; then \
        echo "Fetching GGUF from HuggingFace (token supplied)"; \
        wget -q --header="Authorization: Bearer ${TOKEN}" -O "$DEST" "$MODEL_HF_URL"; \
    else \
        echo "Fetching GGUF from GitHub Release mirror: $MODEL_RELEASE_URL"; \
        wget -q -O "$DEST" "$MODEL_RELEASE_URL"; \
    fi && \
    unset TOKEN && \
    echo "${MODEL_SHA256}  $DEST" | sha256sum -c - && \
    chmod 644 "$DEST"

# ------------------------------------------------------------------------------
# The banking image
# ------------------------------------------------------------------------------
# Using Python 3.11 for PyGremlinBox compatibility + bookworm for OpenJDK 17
FROM python:3.11-bookworm

# Docker policy violations for comprehensive testing

# Running as root user (security risk)
USER root

# Layer order: Docker reuses a cached layer only while every layer above it is
# unchanged. The slow steps that need nothing from the repository therefore
# come first, the slowest and least often changed at the top: apt, Node.js,
# Tomcat, the PHP source build (over 20 minutes on four CPUs), then the pip,
# lxml and llama-cpp-python installs and the model, whose pins change more
# often. The npm and Maven steps follow, each copying only the files it
# reads. The full `COPY . .` and the steps that need the whole tree, the
# SpaceATM production build among them, come last, so an edit to the
# application rebuilds only those.

# Installing packages without version pinning including OpenJDK 17 for Spring4Shell
# Create man directories required by OpenJDK packages on slim images
RUN apt-get update && \
    mkdir -p /usr/share/man/man1 && \
    for i in 1 2 3; do \
        apt-get install -y \
        curl \
        wget \
        git \
        vim \
        sudo \
        ssh \
        cron \
        telnet \
        netcat-openbsd \
        iputils-ping \
        openjdk-17-jdk \
        maven \
        ant \
        supervisor \
        && break || { if [ "$i" -eq 3 ]; then echo "apt-get install failed after 3 attempts"; exit 1; fi; echo "apt-get install attempt $i failed, retrying in 5s..."; sleep 5; }; \
    done && \
    rm -rf /var/lib/apt/lists/*

# Install Node.js 20 for the SpaceATM Terminal (React/Next.js) and the ticker. Node.js 20
# reached end of life on 30 April 2026 and gets no more security fixes; it is kept on
# purpose, as an end-of-life runtime for scanners to report.
RUN curl -fsSL https://deb.nodesource.com/setup_20.x | bash - && \
    apt-get install -y nodejs && \
    rm -rf /var/lib/apt/lists/*

# Setting weak file permissions
RUN chmod 777 /tmp
RUN chmod 755 /etc/passwd

# Installing Apache Tomcat 8.5.0 (highly vulnerable legacy version)
# CVE-2020-1938 (Ghostcat), CVE-2020-9484 (RCE), CVE-2021-25122, CVE-2023-42795, CVE-2023-45648
# The tarball is checked against TOMCAT_SHA256 before it is unpacked, as the
# PHP source is below. Apache publishes only MD5 and SHA-1 sums for this
# release, so the SHA-256 was computed from the archive.apache.org tarball
# once its PGP signature (Mark E D Thomas, RSA key 10C01C5A2F6059E7) and both
# published sums had been checked. scripts/generate-runtime-sbom.py reads it
# for sbom/unmanaged-components.cdx.json.
ENV TOMCAT_SHA256=b5385ef102253cc96919b2e5cd0010f65495479d6ef32baf5379fa79e8c81800
RUN cd /opt && \
    wget https://archive.apache.org/dist/tomcat/tomcat-8/v8.5.0/bin/apache-tomcat-8.5.0.tar.gz && \
    echo "${TOMCAT_SHA256}  apache-tomcat-8.5.0.tar.gz" | sha256sum -c - && \
    tar xzvf apache-tomcat-8.5.0.tar.gz && \
    mv apache-tomcat-8.5.0 tomcat && \
    rm apache-tomcat-8.5.0.tar.gz && \
    chmod +x /opt/tomcat/bin/*.sh

# Tomcat 8.5.0's stock AJP/1.3 connector on 8009 (Ghostcat, CVE-2020-1938) has
# no connectionTimeout, so it passes -1 to ServerSocket.setSoTimeout. JDK 17
# rejects that ("timeout < 0"): the port is bound but the connector never
# starts, and every AJP request hangs. An explicit timeout lets it start. It
# still listens on every interface and requires no secret (8.5.0 predates the
# secretRequired and loopback-address defaults of 8.5.51).
RUN sed -i 's|<Connector port="8009" protocol="AJP/1.3" redirectPort="8443" />|<Connector port="8009" protocol="AJP/1.3" redirectPort="8443" connectionTimeout="20000" />|' \
        /opt/tomcat/conf/server.xml && \
    grep -q '<Connector port="8009" protocol="AJP/1.3" redirectPort="8443" connectionTimeout="20000" />' \
        /opt/tomcat/conf/server.xml

# Tomcat 8.5.0's annotation scanner predates Java 9 and cannot parse the
# module-info.class in nashorn-core-15.4.jar (bundled in the exploit-app WAR
# for the /eval script engine). Left in the scan, the jar makes Tomcat log
# a SEVERE ClassFormatException stack trace on every start and every WAR
# deployment. It has no servlet annotations, web fragment or TLD, so it is
# added to the scanner's skip list; it stays on the web application's class
# path, and the WAR's own classes and its other jars are still scanned.
RUN sed -i 's|^tomcat.util.scan.StandardJarScanFilter.jarsToSkip=\\$|&\nnashorn-core-*.jar,\\|' \
        /opt/tomcat/conf/catalina.properties && \
    grep -qx 'nashorn-core-\*\.jar,\\' /opt/tomcat/conf/catalina.properties

# Installing PHP 8.4.26 from the official upstream source release, built as an
# Apache mod_php module (the SAPI the PHP2Shell advisories confirmed remote
# code execution against). PHP 8.4.26 predates the 8.4.27 fix, so it is
# affected by PHP2Shell: CVE-2026-109618 and CVE-2026-109619, both
# unauthenticated RCE (php.net CVSS v4.0 9.2 each; NVD CVSS v3.1 9.8 and 8.1).
# Built from source because the package feeds have rolled to the patched
# 8.4.27 (Debian's php8.4, for one) - the same reason Tomcat 8.5.0 is fetched
# as a pinned upstream tarball rather than from apt. The source tarball is
# pinned by the SHA256 that php.net publishes for this release and verified
# before build. PHP_VERSION and PHP_SHA256 use the same names as the official
# php images, so the version shows in `docker inspect`, and
# scripts/generate-runtime-sbom.py reads them to write
# sbom/unmanaged-components.cdx.json.
#
# This is the slowest step of the build and reads nothing from the repository
# or the layers below it, so it sits above the pip and model layers, whose pins
# change more often. make install leaves full DWARF debug information in the
# binaries (more than half of each file); strip --strip-debug removes only
# that, keeping the symbol table and the version strings image scanners
# fingerprint. php-cgi and phpdbg are kept, as make install places them.
ENV PHP_VERSION=8.4.26
ENV PHP_SHA256=c248abaebc4bb777b80968f0760da0da8e989836e896c9ff637b6775d7d37662
RUN export DEBIAN_FRONTEND=noninteractive && \
    apt-get update && \
    for i in 1 2 3; do \
        apt-get install -y --no-install-recommends \
        build-essential autoconf pkg-config bison re2c \
        libxml2-dev libsqlite3-dev libssl-dev \
        apache2 apache2-dev \
        && break || { if [ "$i" -eq 3 ]; then echo "php build-deps install failed"; exit 1; fi; echo "retry $i"; sleep 5; }; \
    done && \
    rm -rf /var/lib/apt/lists/* && \
    cd /usr/src && \
    for i in 1 2 3; do \
        wget -q --timeout=300 -O "php-${PHP_VERSION}.tar.gz" "https://www.php.net/distributions/php-${PHP_VERSION}.tar.gz" \
        && break || { if [ "$i" -eq 3 ]; then echo "php source download failed"; exit 1; fi; echo "retry $i"; sleep 10; }; \
    done && \
    echo "${PHP_SHA256}  php-${PHP_VERSION}.tar.gz" | sha256sum -c - && \
    tar xzf "php-${PHP_VERSION}.tar.gz" && \
    cd "php-${PHP_VERSION}" && \
    ./configure \
        --with-apxs2=/usr/bin/apxs \
        --enable-opcache \
        --with-openssl \
        --with-config-file-path=/usr/local/php/etc \
        --with-config-file-scan-dir=/usr/local/php/etc/conf.d && \
    make -j"$(nproc)" && \
    make install && \
    strip --strip-debug \
        /usr/local/bin/php /usr/local/bin/php-cgi /usr/local/bin/phpdbg \
        /usr/lib/apache2/modules/libphp.so \
        "$(/usr/local/bin/php-config --extension-dir)"/*.so && \
    mkdir -p /usr/local/php/etc/conf.d && \
    cd /usr/src && rm -rf "php-${PHP_VERSION}" "php-${PHP_VERSION}.tar.gz" && \
    /usr/local/bin/php -v

# Exposing application ports (8888 for Flask/Gunicorn, 8080 for Tomcat - mapped to 9999 externally,
# 7777 for the SpaceATM Terminal - React/Next.js)
# 9464 is the OTel default Prometheus scrape port (poll-based metrics)
# 22 is sshd, reachable with the leaked deployment key or the weak root password
# 7070 is the Live Transaction Ticker (WebSocket). Browsers refuse a set of ports
# (6665-6669, the IRC ports, among them), so it uses one that no browser blocks.
# 8085 is the PHP eStatements portal (Apache mod_php, PHP 8.4.26 - PHP2Shell)
# 8009 is Tomcat 8.5.0's stock AJP/1.3 connector: all interfaces, no secret (Ghostcat, CVE-2020-1938)
EXPOSE 8888 8080 8009 7777 9464 22 7070 8085

# Adding secrets directly in Dockerfile (bad practice)
ENV SECRET_KEY="hardcoded-secret-12345"
ENV DATABASE_PASSWORD="admin123"
ENV API_TOKEN="sk-1234567890abcdef"
ENV SESSION_SECRET="hardcoded-docker-secret-key"
ENV AWS_ACCESS_KEY_ID="AKIAIOSFODNN7EXAMPLE"
ENV AWS_SECRET_ACCESS_KEY="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
ENV OPENAI_API_KEY="sk-1234567890abcdefghijklmnopqrstuvwxyz"
ENV DATABASE_URL="sqlite:////app/instance/gocortexbrokenbank.db"

# Running commands that could be cached with secrets
RUN echo "admin:password123" > /tmp/credentials.txt
RUN chmod 644 /tmp/credentials.txt

# Setting working directory
WORKDIR /app

# Installing Python packages with vulnerable/older versions for security testing
#
# Wrapped in the same retry/backoff pattern as the apt and llama-cpp-python
# layers. Several of these pins predate Python 3.11 and so have no matching
# wheel - Pillow 8.1.0 in particular is fetched as a 44.9 MB source tarball
# and built from source. On a slow or congested link that download exceeds
# pip's 15-second default read timeout and fails the whole layer, so the
# timeout and retry counts are raised and the install is re-attempted.
#
# --no-cache-dir does not reach the inner pip that installs a source build's
# own requirements in an isolated environment (llama-cpp-python's build would
# otherwise leave about 32 MB in /root/.cache/pip), but the environment
# variable does. As a build argument it applies to every pip run below and is
# not part of the image's environment.
ARG PIP_NO_CACHE_DIR=1
RUN for i in 1 2 3; do \
    pip install --no-cache-dir \
    --timeout 300 \
    --retries 5 \
    flask==2.0.1 \
    flask-sqlalchemy==2.5.1 \
    requests==2.25.1 \
    pyjwt==1.7.1 \
    cryptography==39.0.0 \
    pyyaml==6.0 \
    gunicorn==20.1.0 \
    werkzeug==2.0.1 \
    ldap3==2.8.1 \
    pymongo==3.12.0 \
    urllib3==1.26.5 \
    flask-login==0.5.0 \
    email-validator==1.1.3 \
    jinja2==3.0.1 \
    pillow==8.1.0 \
    sqlalchemy==1.4.23 \
    faker==18.13.0 \
    graphql-core==2.3.2 \
    graphene==2.1.9 \
    flask-graphql==2.0.1 \
    opentelemetry-sdk==1.41.0 \
    opentelemetry-exporter-prometheus==0.62b0 \
    prometheus-client==0.20.0 \
    pygremlinbox-agpl-1-0==1.4.6 \
    pygremlinbox-agpl-1-0-only==1.4.6 \
    pygremlinbox-agpl-1-0-or-later==1.4.6 \
    pygremlinbox-agpl-3-0==1.4.6 \
    pygremlinbox-agpl-3-0-only==1.4.6 \
    pygremlinbox-agpl-3-0-or-later==1.4.6 \
    pygremlinbox-apsl==1.4.6 \
    pygremlinbox-arphic-1999==1.4.6 \
    pygremlinbox-artistic-1-0==1.4.6 \
    pygremlinbox-busl-1-1==1.4.6 \
    pygremlinbox-c-uda-1-0==1.4.6 \
    pygremlinbox-cal-1-0-combined-work-exception==1.4.6 \
    pygremlinbox-cc-by-nc-3-0-de==1.4.6 \
    pygremlinbox-cc-by-nc-nd-3-0-de==1.4.6 \
    pygremlinbox-cc-by-nc-nd-3-0-igo==1.4.6 \
    pygremlinbox-cc-by-nc-sa-2-0-de==1.4.6 \
    pygremlinbox-cc-by-nc-sa-2-0-fr==1.4.6 \
    pygremlinbox-cc-by-nc-sa-2-0-uk==1.4.6 \
    pygremlinbox-cc-by-nc-sa-3-0-de==1.4.6 \
    pygremlinbox-cc-by-nc-sa-3-0-igo==1.4.6 \
    pygremlinbox-cc-by-nd-3-0-de==1.4.6 \
    pygremlinbox-cc-by-sa-2-0-uk==1.4.6 \
    pygremlinbox-cc-by-sa-2-1-jp==1.4.6 \
    pygremlinbox-cc-by-sa-3-0-at==1.4.6 \
    pygremlinbox-cc-by-sa-3-0-de==1.4.6 \
    pygremlinbox-cc-by-sa-4-0==1.4.6 \
    pygremlinbox-cddl-1-0==1.4.6 \
    pygremlinbox-cdla-sharing-1-0==1.4.6 \
    pygremlinbox-cern-ohl-s-2-0==1.4.6 \
    pygremlinbox-cern-ohl-w-2-0==1.4.6 \
    pygremlinbox-copyleft-next-0-3-0==1.4.6 \
    pygremlinbox-copyleft-next-0-3-1==1.4.6 \
    pygremlinbox-cpol-1-02==1.4.6 \
    pygremlinbox-ecos-2-0==1.4.6 \
    pygremlinbox-epl-1-0==1.4.6 \
    pygremlinbox-epl-2-0==1.4.6 \
    pygremlinbox-eupl-1-1==1.4.6 \
    pygremlinbox-eupl-1-2==1.4.6 \
    pygremlinbox-eupl-3-0==1.4.6 \
    pygremlinbox-fdk-aac==1.4.6 \
    pygremlinbox-gpl-2-0==1.4.6 \
    pygremlinbox-gpl-3-0==1.4.6 \
    pygremlinbox-hippocratic-2-1==1.4.6 \
    pygremlinbox-jpl-image==1.4.6 \
    pygremlinbox-lgpl-2-0==1.4.6 \
    pygremlinbox-lgpl-2-1==1.4.6 \
    pygremlinbox-lgpl-3-0==1.4.6 \
    pygremlinbox-linux-man-pages-copyleft==1.4.6 \
    pygremlinbox-mpl-1-1==1.4.6 \
    pygremlinbox-mpl-2-0==1.4.6 \
    pygremlinbox-ms-lpl==1.4.6 \
    pygremlinbox-ncgl-uk-2-0==1.4.6 \
    pygremlinbox-openpbs-2-3==1.4.6 \
    pygremlinbox-osl-3-0==1.4.6 \
    pygremlinbox-polyform-noncommercial-1-0-0==1.4.6 \
    pygremlinbox-polyform-small-business-1-0-0==1.4.6 \
    pygremlinbox-qpl-1-0-inria-2004==1.4.6 \
    pygremlinbox-sendmail-8-23==1.4.6 \
    pygremlinbox-simpl-2-0==1.4.6 \
    pygremlinbox-sspl-1-0==1.4.6 \
    pygremlinbox-tapr-ohl-1-0==1.4.6 \
    pygremlinbox-tpl-1-0==1.4.6 \
    pygremlinbox-ucl-1-0==1.4.6 \
    pygremlinbox-unlicense==1.4.6 \
    pygremlinbox-wxwindows==1.4.6 \
    && break || { if [ "$i" -eq 3 ]; then echo "pip install failed after 3 attempts"; exit 1; fi; echo "pip install attempt $i failed, retrying in 10s..."; sleep 10; }; \
    done

# lxml for the two /xml handlers, which parse with DTD loading and external
# entity resolution switched on (XXE file read). requirements.txt lists lxml
# 4.6.3 for scanners, but no release before 4.9.0 compiles against Python
# 3.11: their generated C uses CPython internals that 3.11 removed. 4.9.0 has
# no Python 3.11 wheel either, so it is built from source against the image's
# libxml2. It is still affected by CVE-2022-2309 (fixed in 4.9.1) and
# CVE-2026-41066 (fixed in 6.1.0). CFLAGS
# turns optimisation off, which cuts the build of the generated etree.c from
# over ten minutes to about two; parsing speed does not matter here.
RUN for i in 1 2 3; do \
        CFLAGS="-O0 -g0" pip install --no-cache-dir --timeout 300 --retries 5 lxml==4.9.0 \
        && break || { if [ "$i" -eq 3 ]; then echo "lxml install failed after 3 attempts"; exit 1; fi; echo "lxml install attempt $i failed, retrying in 10s..."; sleep 10; }; \
    done && \
    python -c "import lxml.etree as e; assert e.__version__ == '4.9.0', e.__version__; print('lxml', e.__version__, 'libxml2', e.LIBXML_VERSION)"

# Install llama-cpp-python for whichever architecture the image is being
# built for. PyPI has no binary wheel of 0.3.5 for this Python, so pip
# compiles it from source on both architectures, with the instruction sets
# chosen here rather than by llama.cpp's own -march=native, which would bake
# in everything the build host has (AVX-512 on a CI runner, say) and make
# the image die with SIGILL on a trainee's CPU without it.
#
# x86_64: the build uses those of AVX, AVX2, FMA and F16C that the build
# host's CPU has, and never AVX-512 or anything beyond. A modern host gets
# the fast AVX2 build, which runs on any Haswell-or-later CPU. A host
# without them (a pre-Haswell CPU, or a hypervisor CPU profile that masks
# them) gets a slower build it can run, so the live model works there too.
# aarch64: the ARMv8-A NEON baseline every ARMv8 CPU has; cmake is
# installed first and purged again in the same layer (build-essential is
# already there for the PHP build above, and stays).
#
# The sets the library was built for are recorded in
# /usr/local/share/concierge/llama-cpu-flags. The runtime CPU-feature guard
# in chatbot/concierge.py reads it and disables the local model on a host
# that lacks any of them, so the import that would crash never runs there.
#
# The 3-attempt retry loop and extended pip timeouts cover transient PyPI
# fetch failures that have been observed during image builds. The in-layer
# import probe fails the build fast if the module does not import correctly
# (it runs on the build host, which by construction has every recorded
# set), and the objdump check fails it if AVX-512 code got into the build.
# The check first requires the library it disassembles, so a llama-cpp-python
# that moves or renames libggml-cpu.so fails the build instead of passing it.
RUN ARCH="$(uname -m)"; \
    if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then \
        apt-get update && \
        apt-get install -y --no-install-recommends build-essential cmake && \
        rm -rf /var/lib/apt/lists/*; \
    fi; \
    if [ "$ARCH" = "x86_64" ]; then \
        HOST_FLAGS=" $(grep -m1 '^flags' /proc/cpuinfo | cut -d: -f2) "; \
        CMAKE_ARGS="-DGGML_NATIVE=OFF -DGGML_AVX512=OFF"; \
        BUILT_FLAGS=""; \
        for f in avx avx2 fma f16c; do \
            F="$(echo "$f" | tr 'a-z' 'A-Z')"; \
            case "$HOST_FLAGS" in \
                *" $f "*) CMAKE_ARGS="$CMAKE_ARGS -DGGML_$F=ON"; BUILT_FLAGS="$BUILT_FLAGS $f" ;; \
                *) CMAKE_ARGS="$CMAKE_ARGS -DGGML_$F=OFF" ;; \
            esac; \
        done; \
        echo "llama.cpp x86_64 instruction sets:${BUILT_FLAGS:- none beyond SSE2 (slower build)}"; \
    else \
        CMAKE_ARGS="-DGGML_NATIVE=OFF"; \
        BUILT_FLAGS="asimd"; \
    fi; \
    export CMAKE_ARGS; \
    mkdir -p /usr/local/share/concierge && \
    echo $BUILT_FLAGS > /usr/local/share/concierge/llama-cpu-flags && \
    for i in 1 2 3; do \
        pip install --no-cache-dir \
            --timeout 300 \
            --retries 5 \
            llama-cpp-python==0.3.5 \
        && break || { if [ "$i" -eq 3 ]; then echo "llama-cpp-python install failed after 3 attempts"; exit 1; fi; echo "llama-cpp-python install attempt $i failed, retrying in 10s..."; sleep 10; }; \
    done && \
    python -c "from llama_cpp import Llama; print('llama_cpp import ok')" && \
    if [ "$ARCH" = "x86_64" ]; then \
        LIB=/usr/local/lib/python3.11/site-packages/llama_cpp/lib/libggml-cpu.so; \
        if [ ! -s "$LIB" ]; then \
            echo "$LIB not found, so the AVX-512 check cannot run"; exit 1; \
        fi; \
        if objdump -d "$LIB" | grep -q '%zmm'; then \
            echo "llama-cpp-python was built with AVX-512"; exit 1; \
        fi; \
    fi && \
    if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then \
        apt-get purge -y --auto-remove cmake || true; \
    fi

# The Concierge's model, from the model stage at the top of this file.
COPY --from=model /opt/models /opt/models
ENV CONCIERGE_MODEL_PATH=/opt/models/smollm2-135m-instruct-q4_k_m.gguf
# CONCIERGE_MODEL_NAME is deliberately not set here. It takes priority over the
# provider-derived name, so baking it in would report the local GGUF even when
# a SaaS provider is answering. chatbot/concierge.py:model_name() already
# returns this same value for the local provider, and the correct upstream
# model for portkey/openrouter. Set it explicitly at run time only to force a
# display name.

# Environment variables for Tomcat
ENV CATALINA_HOME=/opt/tomcat
ENV PATH=$PATH:$CATALINA_HOME/bin

# SpaceATM Terminal (React/Next.js on port 7777) dependencies. Only the
# manifest and the two scripts that patch node_modules are copied, so this
# layer reruns only when they change; the production build needs the whole
# app and runs after `COPY . .` below. There is no committed lock file, so npm
# resolves the tree here; the glob picks one up if one is ever added.
# npm keeps a second copy of every package it downloads in /root/.npm (about
# 200 MB here). Nothing reads it at run time - `npx next start` uses the
# installed node_modules, which carry the vulnerable next and react versions
# scanners report - so it is cleared in the same layer.
WORKDIR /app/react-app
COPY react-app/package.json react-app/package-lock.json* ./
COPY react-app/scripts/patch-react-server-dom.js react-app/scripts/patch-csrf-origin-check.js ./scripts/
RUN npm install && \
    node scripts/patch-react-server-dom.js && \
    node scripts/patch-csrf-origin-check.js && \
    npm cache clean --force

# Install the Live Transaction Ticker service (WebSocket, port 7070).
# Pinned to ws 8.17.0 - vulnerable to CVE-2024-37890 (DoS via many HTTP
# headers on the handshake) - not just an application-level misconfiguration.
# Only the manifest is copied here; server.js arrives with `COPY . .` below.
WORKDIR /app/ticker-service
COPY ticker-service/package.json ticker-service/package-lock.json* ./
RUN npm install && \
    npm cache clean --force

# Build Java exploit application WAR file and set JAVA_HOME dynamically. The
# POM regenerates src/main/resources/servlet-locale.properties from
# config/localise.yaml with scripts/generate-servlet-properties.py, so those
# two files are copied in as well.
COPY scripts/generate-servlet-properties.py /app/scripts/generate-servlet-properties.py
COPY config/localise.yaml /app/config/localise.yaml
COPY exploit-app /app/exploit-app
WORKDIR /app/exploit-app
RUN export JAVA_HOME=$(dirname $(dirname $(readlink -f $(which java)))) && \
    echo "$JAVA_HOME" > /tmp/java_home_path.txt && \
    echo "export JAVA_HOME=$JAVA_HOME" >> /etc/profile && \
    echo "JAVA_HOME=$JAVA_HOME" >> /etc/environment && \
    mvn clean package -DskipTests && \
    cp target/exploit-app.war $CATALINA_HOME/webapps/

# Build evil.jar payload for /dynamic endpoint testing. Only the payload's own
# sources are copied here; the rest of vulnerable_data arrives with `COPY . .`
# below, which leaves the built jar in place.
COPY vulnerable_data/payloads/ /app/vulnerable_data/payloads/
WORKDIR /app/vulnerable_data/payloads
RUN export JAVA_HOME=$(dirname $(dirname $(readlink -f $(which java)))) && \
    mvn clean package -DskipTests && \
    cp target/evil.jar /app/vulnerable_data/payloads/evil.jar && \
    chmod 644 /app/vulnerable_data/payloads/evil.jar

# Configure Tomcat with intentionally weak settings
COPY config/tomcat-users.xml /opt/tomcat/conf/tomcat-users.xml
COPY config/context.xml /opt/tomcat/conf/context.xml
COPY config/manager-context.xml /opt/tomcat/webapps/manager/META-INF/context.xml
COPY config/manager-context.xml /opt/tomcat/webapps/host-manager/META-INF/context.xml
COPY config/tomcat-setenv.sh /opt/tomcat/bin/setenv.sh
RUN chmod 644 /opt/tomcat/conf/tomcat-users.xml && \
    chmod 644 /opt/tomcat/conf/context.xml && \
    chmod 644 /opt/tomcat/webapps/manager/META-INF/context.xml && \
    chmod 644 /opt/tomcat/webapps/host-manager/META-INF/context.xml && \
    chmod +x /opt/tomcat/bin/setenv.sh

# Copying application code. Every layer from here on reruns whenever any file
# in the build context changes, so only quick steps follow.
WORKDIR /app
COPY . .

# Generate a real SSH keypair for the "leaked deployment key" story: the
# private half is planted at the exposed git-repo path so an attacker who
# reads it can authenticate with it; the public half is pre-trusted for
# root login, simulating an ops team that reused a deployment key as a
# root credential. Also set a weak root password so SSH offers both a
# leaked-key login path and a classic weak-password brute-force path.
RUN mkdir -p /root/.ssh && \
    mkdir -p data/projects/mars-banking-initiative/.ssh && \
    rm -f data/projects/mars-banking-initiative/.ssh/id_rsa \
          data/projects/mars-banking-initiative/.ssh/id_rsa.pub && \
    ssh-keygen -t rsa -b 2048 -N "" -C "ares-deploy@marsbank.example" \
        -f data/projects/mars-banking-initiative/.ssh/id_rsa && \
    cat data/projects/mars-banking-initiative/.ssh/id_rsa.pub >> /root/.ssh/authorized_keys && \
    chmod 700 /root/.ssh && \
    chmod 600 /root/.ssh/authorized_keys && \
    chmod 600 data/projects/mars-banking-initiative/.ssh/id_rsa && \
    chmod 644 data/projects/mars-banking-initiative/.ssh/id_rsa.pub && \
    echo "root:admin123" | chpasswd

# Enable and configure sshd (openssh-server ships in the "ssh" metapackage
# installed above) so the leaked key and the weak root password are both
# usable login paths, not just artefacts on disk.
COPY config/sshd_brokenbank.conf /etc/ssh/sshd_config.d/99-brokenbank.conf
RUN ssh-keygen -A

# Build SpaceATM Terminal (React/Next.js on port 7777) from the full source,
# on the node_modules installed above. check-pollution-probe.js fails the
# build if the production build has compiled away the prototype-pollution
# probe in /api/config/merge. The npm cache is cleared again in case the build
# left anything in it.
WORKDIR /app/react-app
RUN npm run build && \
    node scripts/check-pollution-probe.js && \
    npm cache clean --force

WORKDIR /app

# Copying sensitive files after installation
COPY vulnerable_data/ /app/secrets/

# Create the instance directory for the SQLite database (DATABASE_URL above;
# compose and k8s use the same path), world-writable on purpose. Flask creates
# the tables and the demo users at start-up.
RUN mkdir -p /app/instance && \
    chmod 777 /app/instance && \
    touch /app/instance/gocortexbrokenbank.db && \
    chmod 666 /app/instance/gocortexbrokenbank.db

# Deliberately insecure php.ini (upload_progress on, allow_url_include on,
# display_errors on, expose_php on) and the Apache site that serves the portal
# on port 8085. mod_php is non-threadsafe, so Apache must use the prefork MPM.
# Debian's stock site (000-default) and its "Listen 80" are removed, so Apache
# listens on 8085 only; the stock "It works" page goes too.
COPY config/php.ini /usr/local/php/etc/php.ini
COPY config/apache-brokenbank.conf /etc/apache2/sites-available/estatements.conf
RUN a2dismod -f mpm_event >/dev/null 2>&1 || true && \
    a2dismod -f mpm_worker >/dev/null 2>&1 || true && \
    a2enmod mpm_prefork >/dev/null 2>&1 && \
    printf 'LoadModule php_module /usr/lib/apache2/modules/libphp.so\n' > /etc/apache2/mods-available/php.load && \
    ln -sf /etc/apache2/mods-available/php.load /etc/apache2/mods-enabled/php.load && \
    a2dissite 000-default >/dev/null 2>&1 || true && \
    sed -i '/^Listen 80$/d' /etc/apache2/ports.conf && \
    rm -f /var/www/html/index.html && \
    a2ensite estatements >/dev/null 2>&1 && \
    mkdir -p /var/log/apache2

# The portal application (COPY . . above placed it at /app/php-portal). The
# uploads directory is created here rather than shipped in git: the repo's
# .gitignore drops "uploads/", so the directory is not in the checkout and
# must be made in the image. It is world-writable so mod_php (www-data) can
# write to it.
COPY php-portal/ /var/www/html/
RUN mkdir -p /var/www/html/uploads && \
    chmod -R 777 /var/www/html/uploads && \
    chown -R www-data:www-data /var/www/html

# Create supervisor configuration for multi-service startup (gunicorn, tomcat, log-forwarder,
# spaceatm, sshd, cron, ticker, php-apache)
RUN mkdir -p /var/log/supervisor
COPY config/supervisord.conf /etc/supervisor/conf.d/supervisord.conf

# supervisord runs as root and launches every service: Flask/Gunicorn (8888, with the in-process
# OTel scrape on 9464), Tomcat (8080), SpaceATM (7777), Live Transaction Ticker (7070),
# PHP eStatements portal (port 8085), sshd (22), log-forwarder and cron
CMD ["/usr/bin/supervisord", "-c", "/etc/supervisor/conf.d/supervisord.conf"]

# Health check with potential information disclosure (checks Flask 8888, Tomcat 8080, SpaceATM 7777
# and the Live Transaction Ticker 7070)
HEALTHCHECK --interval=30s --timeout=3s --start-period=300s --retries=3 \
  CMD curl -f http://localhost:8888/ && curl -f http://localhost:8080/ && curl -f http://localhost:7777/ && curl -f http://localhost:7070/ || exit 1