# sbom/

CycloneDX 1.5 SBOMs for the components the Dockerfiles install outside any package manager:

| File | Image | Components |
|------|-------|------------|
| `unmanaged-components.cdx.json` | the banking container (`Dockerfile`) | PHP 8.4.26 and Apache Tomcat 8.5.0 |
| `facility-controller.cdx.json` | the facility container (`facility-controller/Dockerfile`) | bacnet-stack 0.8.5 |

- PHP 8.4.26 is built from the php.net source tarball (SHA-256 verified before build) as Apache
  mod_php, the CLI, php-cgi and phpdbg. Affected by PHP2Shell, CVE-2026-109618 and CVE-2026-109619.
- Apache Tomcat 8.5.0 is unpacked from the archive.apache.org binary tarball (SHA-256 verified
  before unpacking).
- bacnet-stack 0.8.5 is built from a pinned git commit; `bacserv`, the BACnet/IP server, comes from
  it. Affected by CVE-2018-10238 and CVE-2019-12480.

None of these has a dpkg, pip, npm or Maven record, so dependency scanning of the repository cannot see
them, and image scanners see them only if they fingerprint binaries. Syft and Grype recognise PHP, but
nothing recognises bacnet-stack. Each component carries the CPE that NVD matches, so a dependency-scanning
step can report them before an image is built.

Each SBOM lists only these components, and says so: its `compositions` entry marks the image as
incomplete. Scan the image for everything else.

## Regenerating

Do not edit the JSON by hand. The Dockerfiles are the source of truth: `ENV PHP_VERSION`, `ENV PHP_SHA256`,
the Tomcat download URL and `ENV TOMCAT_SHA256` in `Dockerfile`, and `ARG BACNET_STACK_VERSION` and
`ARG BACNET_STACK_COMMIT` in `facility-controller/Dockerfile`. After changing any of them, regenerate:

```bash
python3 scripts/generate-runtime-sbom.py
```

`python3 scripts/generate-runtime-sbom.py --check` exits 1 if a committed file no longer matches its
Dockerfile, and the `SBOM Check` workflow runs it on every push to main and every pull request. The
output is deterministic, so regenerating from unchanged Dockerfiles changes nothing. The generator also
fails if a build step stops using the pins (a literal version, a missing checksum or a missing commit
check), because the SBOM would then be untrue.

## Scanning

```bash
docker run --rm -v "$PWD/sbom:/sbom:ro" anchore/grype:latest sbom:/sbom/unmanaged-components.cdx.json
docker run --rm -v "$PWD/sbom:/sbom:ro" anchore/grype:latest sbom:/sbom/facility-controller.cdx.json
```

Grype matches these components by CPE. The first reports both PHP2Shell CVEs (CVE-2026-109618 Critical,
CVE-2026-109619 High) and Tomcat 8.5.0's CVEs. The second reports CVE-2018-10238 (Critical) and
CVE-2019-12480 (High). Trivy matches SBOM components by package ecosystem rather than CPE, so it reports
nothing for these components.
