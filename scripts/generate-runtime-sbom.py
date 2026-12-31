#!/usr/bin/env python3
# SPDX-FileCopyrightText: GoCortexIO
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Generate the SBOMs for components installed outside any package manager.

Two images install software that no package manager records:

  main image (Dockerfile)                   -> sbom/unmanaged-components.cdx.json
    PHP, built from the php.net source tarball with make install, and Tomcat,
    unpacked from an archive.apache.org tarball.

  facility image (facility-controller/Dockerfile) -> sbom/facility-controller.cdx.json
    bacnet-stack, built from a pinned git commit. bacserv, the BACnet/IP server,
    is statically linked from it.

None of these has a dpkg, pip, npm or Maven record, so dependency scanning of the
repository cannot see them, and image scanners see them only if they fingerprint
binaries (Syft and Grype do for PHP; none does for bacnet-stack). These CycloneDX
SBOMs declare them with the CPE that NVD matches, so a dependency-scanning step
can alert on them before an image is built.

The Dockerfiles are the source of truth. Versions, download URLs, commits and the
SHA-256 sums of the PHP and Tomcat tarballs are read from them, so each SBOM is
regenerated, never edited by hand. The output is deterministic (no timestamp, and a
serial number derived from the content), so regenerating from unchanged Dockerfiles
changes nothing.

Usage:
    python3 scripts/generate-runtime-sbom.py                  # write both SBOMs
    python3 scripts/generate-runtime-sbom.py --check          # exit 1 if any is stale
    python3 scripts/generate-runtime-sbom.py --only facility  # one target
"""

import argparse
import difflib
import json
import re
import sys
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
IMAGE_NAME = "gocortexio/gocortexbrokenbank"
FACILITY_IMAGE_NAME = "gocortexio/gocortexbrokenbank-facility"


def fail(message):
    print(f"ERROR: {message}", file=sys.stderr)
    sys.exit(2)


def code_text(path):
    """A Dockerfile's text without full-line comments, so a build step that has been
    commented out cannot satisfy a check made on the text."""
    lines = path.read_text(encoding="utf-8").splitlines()
    return "\n".join(line for line in lines if not line.lstrip().startswith("#"))


def single_match(pattern, text, what):
    """Return the one match for pattern in text, or stop with an error."""
    matches = re.findall(pattern, text, re.MULTILINE)
    if len(matches) != 1:
        fail(f"expected exactly one {what} in the Dockerfile, found {len(matches)}")
    return matches[0]


def read_app_version(pyproject_path):
    """Return [project].version from pyproject.toml, the canonical app version."""
    in_project = False
    for line in pyproject_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_project = stripped == "[project]"
            continue
        if in_project:
            m = re.match(r'version\s*=\s*"([^"]+)"', stripped)
            if m:
                return m.group(1)
    fail(f"no [project].version in {pyproject_path}")


def read_pins(dockerfile_path):
    """Read the PHP and Tomcat pins from the Dockerfile."""
    text = code_text(dockerfile_path)

    php_version = single_match(r"^ENV PHP_VERSION=(\d+\.\d+\.\d+)\s*$", text, "ENV PHP_VERSION")
    php_sha256 = single_match(r"^ENV PHP_SHA256=([0-9a-f]{64})\s*$", text, "ENV PHP_SHA256")
    # The SBOM is only true if the build actually uses these pins. Fail if the
    # download or checksum step has gone back to a literal version or hash.
    if "https://www.php.net/distributions/php-${PHP_VERSION}.tar.gz" not in text:
        fail("the PHP download no longer uses ${PHP_VERSION}")
    if 'echo "${PHP_SHA256}  php-${PHP_VERSION}.tar.gz" | sha256sum -c -' not in text:
        fail("the PHP checksum step no longer uses ${PHP_SHA256}")

    tomcat_major, tomcat_dir, tomcat_file = single_match(
        r"https://archive\.apache\.org/dist/tomcat/tomcat-(\d+)/v(\d+\.\d+\.\d+)/bin/apache-tomcat-(\d+\.\d+\.\d+)\.tar\.gz",
        text,
        "Tomcat download URL",
    )
    if tomcat_dir != tomcat_file or not tomcat_dir.startswith(tomcat_major + "."):
        fail(f"inconsistent Tomcat download URL (tomcat-{tomcat_major}/v{tomcat_dir}/apache-tomcat-{tomcat_file})")
    tomcat_sha256 = single_match(r"^ENV TOMCAT_SHA256=([0-9a-f]{64})\s*$", text, "ENV TOMCAT_SHA256")
    if f'echo "${{TOMCAT_SHA256}}  apache-tomcat-{tomcat_dir}.tar.gz" | sha256sum -c -' not in text:
        fail("the Tomcat checksum step no longer uses ${TOMCAT_SHA256}")

    return {
        "php_version": php_version,
        "php_sha256": php_sha256,
        "tomcat_major": tomcat_major,
        "tomcat_version": tomcat_dir,
        "tomcat_sha256": tomcat_sha256,
    }


def build_bom(pins, app_version):
    php = pins["php_version"]
    tomcat = pins["tomcat_version"]
    image_ref = "gocortexbrokenbank-image"
    php_ref = f"pkg:generic/php@{php}"
    tomcat_ref = f"pkg:generic/apache/tomcat@{tomcat}"

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "container",
                "bom-ref": image_ref,
                "name": IMAGE_NAME,
                "version": app_version,
                "purl": f"pkg:docker/{IMAGE_NAME}@{app_version}",
            },
            "properties": [
                {
                    "name": "gocortex:sbom-scope",
                    "value": "Only the components the Dockerfile installs outside any package manager. "
                             "Everything else is recorded by dpkg, pip, npm or Maven: scan the image for those.",
                },
                {"name": "gocortex:generated-by", "value": "scripts/generate-runtime-sbom.py"},
            ],
        },
        "components": [
            {
                "type": "application",
                "bom-ref": php_ref,
                "publisher": "The PHP Group",
                "name": "php",
                "version": php,
                "description": "PHP runtime, built from the official php.net source release as Apache "
                               "mod_php (libphp.so), the CLI, php-cgi and phpdbg. Installed with make "
                               "install, so no package manager records it.",
                "purl": php_ref,
                "cpe": f"cpe:2.3:a:php:php:{php}:*:*:*:*:*:*:*",
                "externalReferences": [
                    {
                        "type": "distribution",
                        "url": f"https://www.php.net/distributions/php-{php}.tar.gz",
                        "hashes": [{"alg": "SHA-256", "content": pins["php_sha256"]}],
                    },
                    {"type": "website", "url": "https://www.php.net/"},
                ],
                "properties": [
                    {"name": "gocortex:installed-by",
                     "value": "Dockerfile: source build (make install); tarball SHA-256 verified before build"},
                    {"name": "gocortex:install-path", "value": "/usr/local/bin/php"},
                    {"name": "gocortex:install-path", "value": "/usr/local/bin/php-cgi"},
                    {"name": "gocortex:install-path", "value": "/usr/local/bin/phpdbg"},
                    {"name": "gocortex:install-path", "value": "/usr/lib/apache2/modules/libphp.so"},
                ],
            },
            {
                "type": "application",
                "bom-ref": tomcat_ref,
                "publisher": "The Apache Software Foundation",
                "name": "tomcat",
                "version": tomcat,
                "description": "Apache Tomcat, unpacked from the upstream binary tarball into /opt/tomcat. "
                               "No package manager records it.",
                # The binary tarball is unpacked as it is, so its hash identifies the component.
                "hashes": [{"alg": "SHA-256", "content": pins["tomcat_sha256"]}],
                "purl": tomcat_ref,
                "cpe": f"cpe:2.3:a:apache:tomcat:{tomcat}:*:*:*:*:*:*:*",
                "externalReferences": [
                    {
                        "type": "distribution",
                        "url": f"https://archive.apache.org/dist/tomcat/tomcat-{pins['tomcat_major']}"
                               f"/v{tomcat}/bin/apache-tomcat-{tomcat}.tar.gz",
                        "hashes": [{"alg": "SHA-256", "content": pins["tomcat_sha256"]}],
                    },
                    {"type": "website", "url": "https://tomcat.apache.org/"},
                ],
                "properties": [
                    {"name": "gocortex:installed-by",
                     "value": "Dockerfile: binary tarball; tarball SHA-256 verified before unpacking"},
                    {"name": "gocortex:install-path", "value": "/opt/tomcat"},
                ],
            },
        ],
        "dependencies": [
            {"ref": image_ref, "dependsOn": [php_ref, tomcat_ref]},
            {"ref": php_ref, "dependsOn": []},
            {"ref": tomcat_ref, "dependsOn": []},
        ],
        # This BOM lists only part of the image, and says so.
        "compositions": [{"aggregate": "incomplete", "assemblies": [image_ref]}],
    }

    return with_serial(bom)


def read_facility_pins(dockerfile_path):
    """Read the bacnet-stack pin from facility-controller/Dockerfile."""
    text = code_text(dockerfile_path)
    version = single_match(r"^ARG BACNET_STACK_VERSION=(\d+\.\d+\.\d+)\s*$", text, "ARG BACNET_STACK_VERSION")
    commit = single_match(r"^ARG BACNET_STACK_COMMIT=([0-9a-f]{40})\s*$", text, "ARG BACNET_STACK_COMMIT")
    # The image also carries the version as an ENV. It must not drift from the ARG.
    env_version = single_match(r"^ENV BACNET_STACK_VERSION=(\d+\.\d+\.\d+)\s*$", text, "ENV BACNET_STACK_VERSION")
    if env_version != version:
        fail(f"ENV BACNET_STACK_VERSION ({env_version}) does not match ARG BACNET_STACK_VERSION ({version})")
    # The SBOM is only true if the build really checks out and verifies the pin, builds it
    # the way the SBOM says, and puts the binary where the SBOM says.
    for needle, what in (
        ("https://github.com/bacnet-stack/bacnet-stack.git", "the bacnet-stack clone URL"),
        ('git checkout -q "${BACNET_STACK_COMMIT}"', "the checkout of ${BACNET_STACK_COMMIT}"),
        ('test "$(git rev-parse HEAD)" = "${BACNET_STACK_COMMIT}"', "the commit verification"),
        ('test "$(git describe --tags)" = "bacnet-stack-${BACNET_STACK_VERSION}"', "the tag verification"),
        ('make OPTIMIZATION="-Os -fcommon" all', "the make with -fcommon"),
        ("COPY --from=bacnet-builder /src/bin/bacserv /usr/local/bin/bacserv", "the copy of bacserv to /usr/local/bin/bacserv"),
    ):
        if needle not in text:
            fail("the facility Dockerfile no longer has " + what)
    # bacnet-stack must be the only thing installed outside a package manager. A second download
    # would be a component this SBOM does not declare.
    installs = re.findall(r"\b(?:git clone|curl|wget)\b|^ADD\s+https?://", text, re.MULTILINE)
    if len(installs) != 1:
        fail(f"expected exactly one unmanaged install (the bacnet-stack git clone) in the facility "
             f"Dockerfile, found {len(installs)}: {installs}. Declare the new component in this generator.")
    return {"bacnet_version": version, "bacnet_commit": commit}


def build_facility_bom(pins, app_version):
    version, commit = pins["bacnet_version"], pins["bacnet_commit"]
    image_ref = "gocortexbrokenbank-facility-image"
    ref = f"pkg:github/bacnet-stack/bacnet-stack@bacnet-stack-{version}"
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "container",
                "bom-ref": image_ref,
                "name": FACILITY_IMAGE_NAME,
                "version": app_version,
                "purl": f"pkg:docker/{FACILITY_IMAGE_NAME}@{app_version}",
            },
            "properties": [
                {
                    "name": "gocortex:sbom-scope",
                    "value": "Only the components the facility Dockerfile installs outside any package manager. "
                             "Everything else is recorded by dpkg or pip: scan the image for those.",
                },
                {"name": "gocortex:generated-by", "value": "scripts/generate-runtime-sbom.py"},
            ],
        },
        "components": [
            {
                "type": "application",
                "bom-ref": ref,
                "publisher": "The BACnet Stack project",
                "name": "bacnet-stack",
                "version": version,
                "description": "BACnet protocol stack, built from the pinned git commit; bacserv, the BACnet/IP "
                               "server on port 47808/udp, is built from it. Affected by CVE-2018-10238 (buffer "
                               "overflow in the BVLC forwarded-NPDU handling, BBMD path) and CVE-2019-12480 "
                               "(denial of service: a malformed AtomicReadFile, AtomicWriteFile or "
                               "DeviceCommunicationControl request crashes bacserv in bacdcode.c). No package "
                               "manager records it.",
                "purl": ref,
                # The CPE NVD lists as vulnerable for CVE-2018-10238.
                "cpe": f"cpe:2.3:a:bacnet_protocol_stack_project:bacnet_protocol_stack:{version}:*:*:*:*:*:*:*",
                "externalReferences": [
                    {"type": "vcs", "url": "https://github.com/bacnet-stack/bacnet-stack",
                     "comment": f"tag bacnet-stack-{version}, commit {commit}"},
                    {"type": "website", "url": "https://bacnet.sourceforge.net/"},
                ],
                "properties": [
                    {"name": "gocortex:installed-by",
                     "value": "facility-controller/Dockerfile: git clone, checkout of the pinned commit "
                              "(verified), make with -fcommon"},
                    {"name": "gocortex:commit", "value": commit},
                    {"name": "gocortex:install-path", "value": "/usr/local/bin/bacserv"},
                ],
            },
        ],
        "dependencies": [
            {"ref": image_ref, "dependsOn": [ref]},
            {"ref": ref, "dependsOn": []},
        ],
        "compositions": [{"aggregate": "incomplete", "assemblies": [image_ref]}],
    }
    return with_serial(bom)


def with_serial(bom):
    """A serial number derived from the content keeps the output deterministic."""
    digest_input = json.dumps(bom, sort_keys=True, separators=(",", ":"))
    serial = uuid.uuid5(uuid.NAMESPACE_URL,
                        f"https://github.com/gocortexio/gocortexbrokenbank/sbom#{digest_input}")
    return {"bomFormat": bom.pop("bomFormat"), "specVersion": bom.pop("specVersion"),
            "serialNumber": f"urn:uuid:{serial}", **bom}


def render(bom):
    return json.dumps(bom, indent=2, ensure_ascii=False) + "\n"


TARGETS = {
    "main": {"dockerfile": "Dockerfile", "output": "sbom/unmanaged-components.cdx.json"},
    "facility": {"dockerfile": "facility-controller/Dockerfile", "output": "sbom/facility-controller.cdx.json"},
}


def expected_sbom(name, root):
    """The SBOM text the Dockerfile for target name calls for, and its summary."""
    app_version = read_app_version(root / "pyproject.toml")
    dockerfile = root / TARGETS[name]["dockerfile"]
    if name == "main":
        pins = read_pins(dockerfile)
        return (render(build_bom(pins, app_version)),
                f"php {pins['php_version']}, tomcat {pins['tomcat_version']}")
    pins = read_facility_pins(dockerfile)
    return (render(build_facility_bom(pins, app_version)),
            f"bacnet-stack {pins['bacnet_version']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0].strip())
    parser.add_argument("--check", action="store_true",
                        help="do not write; exit 1 if a committed SBOM differs from its Dockerfile")
    parser.add_argument("--only", choices=sorted(TARGETS), help="just one target")
    parser.add_argument("--root", default=str(REPO_ROOT),
                        help="repository root (for testing against a copy)")
    args = parser.parse_args()
    root = Path(args.root)
    status = 0
    for name in ([args.only] if args.only else sorted(TARGETS)):
        expected, summary = expected_sbom(name, root)
        output = root / TARGETS[name]["output"]
        if args.check:
            current = output.read_text(encoding="utf-8") if output.exists() else ""
            if current == expected:
                print(f"OK: {output.name} matches its Dockerfile ({summary}).")
                continue
            print(f"STALE: {output} does not match its Dockerfile. "
                  f"Regenerate with: python3 scripts/generate-runtime-sbom.py")
            sys.stdout.writelines(difflib.unified_diff(
                current.splitlines(keepends=True), expected.splitlines(keepends=True),
                fromfile=f"{output.name} (committed)", tofile=f"{output.name} (from Dockerfile)"))
            status = 1
            continue
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(expected, encoding="utf-8")
        print(f"Wrote {output} ({summary}).")
    return status


if __name__ == "__main__":
    sys.exit(main())
