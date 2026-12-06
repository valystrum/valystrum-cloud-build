#!/usr/bin/env bash
# Valystrum SBOM for any CI system: a CycloneDX bill of materials made with the official CycloneDX generators and
# uploaded to Valystrum's software inventory, where its components are matched against CVE feeds and licence policy.
# Licensed under the Apache License 2.0.
#
# Valystrum's GitLab CI/CD, Azure Pipelines, AWS CodeBuild and Google Cloud Build integrations all run this same
# script, unchanged. Set everything through the variables below and leave the script as it is, so an update is a
# plain copy of a newer release.
#
# Needs bash, curl and openssl, plus the toolchain of each ecosystem it reads (node and npm, python3, go, mvn). jq is
# fetched when the machine has none (pinned and checked, below).
#
# Settings, all environment variables:
#   VALYSTRUM_INGEST_URL   required: https://app.valystrum.io/api/v1/<org>/sbom/ingest
#   VALYSTRUM_SECRET       required: the repository's CI secret (cs_wh_...), the same one the security scan uses
#   VALYSTRUM_SOURCE       required: the label the components are grouped under. It also picks the CI key, so it must
#                          equal the repository the key was issued for
#   VALYSTRUM_PATH         the directory holding the manifests (default: .); its subdirectories are not searched
#   VALYSTRUM_ECOSYSTEM    auto (default: every generator whose manifest is present), or a space-separated subset of:
#                          npm python go maven
#   VALYSTRUM_ASSET        the name or hostname of the Valystrum asset these components belong to
#   VALYSTRUM_COMPLETE     false (default). true when this SBOM is the whole of the source: the source's components it
#                          no longer lists are removed in Valystrum and their findings resolve. Valystrum honours it
#                          only for a run of the default branch: VALYSTRUM_BRANCH must equal VALYSTRUM_DEFAULT_BRANCH
#   VALYSTRUM_BRANCH       the branch this run built
#   VALYSTRUM_DEFAULT_BRANCH  the repository's default branch (default: read from the clone's origin)
#   VALYSTRUM_SEQUENCE     a number that only grows with each new CI run of the repository (the platform's run or build
#                          number). With VALYSTRUM_COMPLETE, Valystrum orders the source's uploads by it (else by the
#                          commit's time) and ignores one from an older run that finishes last
#   VALYSTRUM_REPOSITORY_PROVIDER
#   VALYSTRUM_REPOSITORY_ID  both or neither, and only when VALYSTRUM_SOURCE is the repository: where it is hosted
#                          (github, gitlab, bitbucket or azure-devops) and that host's own id for it. Valystrum files the
#                          upload under that host's record of the repository, which the id confirms and never renames;
#                          an older Valystrum ignores them
#   VALYSTRUM_ANNOTATIONS plain (default), or azure for Azure Pipelines log issues, variables and a build summary
#   VALYSTRUM_OUT_DIR      where the outputs go (default: valystrum-reports): sbom.cdx.json, valystrum-sbom.env
#                          (VALYSTRUM_COMPONENTS, VALYSTRUM_REMOVED) and summary.md
#
# Each generator is pinned to its newest release as of 2026-12-06, and so is everything it installs:
#   npm     @cyclonedx/cyclonedx-npm and its whole tree from a lock file (npm ci), each package by its SHA-512. It
#           reads an npm, Yarn or pnpm project from the node_modules its install left, so install first
#   python  cyclonedx-bom (cyclonedx-py) and its whole tree from a hashed requirements file (pip --require-hashes)
#   go      cyclonedx-gomod: `go run module@version` builds from the module's own go.sum, every module checked against
#           Go's checksum database (sum.golang.org)
#   maven   cyclonedx-maven-plugin: its version fixes every dependency's, each checked against the repository's
#           checksums (--strict-checksums)
set -euo pipefail

CDX_NPM_VERSION="7.0.1"
CDX_PY_VERSION="9.0.2"
CDX_GOMOD_VERSION="1.12.0"
CDX_MAVEN_VERSION="2.9.3"

INGEST_URL="${VALYSTRUM_INGEST_URL:-}"
INGEST_SECRET="${VALYSTRUM_SECRET:-}"
SOURCE="${VALYSTRUM_SOURCE:-}"
SCAN_PATH="${VALYSTRUM_PATH:-.}"
ECOSYSTEM="${VALYSTRUM_ECOSYSTEM:-auto}"
ASSET="${VALYSTRUM_ASSET:-}"
COMPLETE="${VALYSTRUM_COMPLETE:-false}"
SEQUENCE="${VALYSTRUM_SEQUENCE:-}"
case "$SEQUENCE" in '' | *[!0-9]*) SEQUENCE="" ;; esac
ANNOTATIONS="${VALYSTRUM_ANNOTATIONS:-plain}"

say_error() { if [ "$ANNOTATIONS" = "azure" ]; then echo "##vso[task.logissue type=error]$1"; else echo "ERROR: $1"; fi; }
say_warning() { if [ "$ANNOTATIONS" = "azure" ]; then echo "##vso[task.logissue type=warning]$1"; else echo "WARNING: $1"; fi; }

[ -n "$INGEST_URL" ] || { say_error "VALYSTRUM_INGEST_URL is empty: set it to https://app.valystrum.io/api/v1/<org>/sbom/ingest."; exit 1; }
[ -n "$INGEST_SECRET" ] || { say_error "VALYSTRUM_SECRET is empty: the pipeline could not read the repository's CI secret (check its name, and that this run may read it)."; exit 1; }
[ -n "$SOURCE" ] || { say_error "VALYSTRUM_SOURCE is empty: set it to the repository as its CI key in Valystrum names it."; exit 1; }

OUT_DIR="${VALYSTRUM_OUT_DIR:-valystrum-reports}"
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
SUMMARY="$OUT_DIR/summary.md"

# An SBOM upload fails loudly: a rejected or empty upload must not pass as a silent success.
setup_failed() { say_error "$1"; exit 1; }

# ── jq ─────────────────────────────────────────────────────────────────────────────────────────────────────────────
# The one tool most CI images lack: fetched once when there is none, pinned by version and checked by SHA-256.
JQ_VERSION="1.8.2"
if ! command -v jq >/dev/null 2>&1; then
  case "$(uname -m)" in
    x86_64 | amd64) JQ_ASSET="jq-linux-amd64"; JQ_SHA256="b1c22172dd303f3be49e935aa56aa48a8b7a46e0bc838b4997d3bb451495870f" ;;
    aarch64 | arm64) JQ_ASSET="jq-linux-arm64"; JQ_SHA256="8b85c817833814ddca00a144c33705546355afccf0cf39b188f3cdb48b852309" ;;
    *) JQ_ASSET=""; JQ_SHA256="" ;;
  esac
  if [ -z "$JQ_ASSET" ] \
    || ! curl -fsSL --retry 3 --max-time 60 -o "$TMP_DIR/jq" "https://github.com/jqlang/jq/releases/download/jq-$JQ_VERSION/$JQ_ASSET" \
    || [ "$(openssl dgst -sha256 -r "$TMP_DIR/jq" | cut -d ' ' -f 1)" != "$JQ_SHA256" ]; then
    setup_failed "jq is not installed, and jq $JQ_VERSION could not be fetched and checked for this machine: install jq in the image."
  fi
  chmod +x "$TMP_DIR/jq"
  PATH="$TMP_DIR:$PATH"
fi

# ── Generate ───────────────────────────────────────────────────────────────────────────────────────────────────────
BOM_DIR="$TMP_DIR/boms"
TOOLS="$TMP_DIR/tools"
mkdir -p "$BOM_DIR" "$TOOLS/npm"

# ── The generators' lock files ─────────────────────────────────────────────────────────────────────────────────────
# Every package the npm and Python generators install, by version and hash, as each release of this script locks
# them: never edit them here.
cat > "$TOOLS/npm/package.json" <<'VALYSTRUM_NPM_PACKAGE'
{
  "name": "valystrum-cyclonedx-npm",
  "private": true,
  "description": "The CycloneDX npm generator the Valystrum SBOM integrations run, every package locked by version and hash.",
  "license": "Apache-2.0",
  "dependencies": {
    "@cyclonedx/cyclonedx-npm": "7.0.1"
  }
}
VALYSTRUM_NPM_PACKAGE
cat > "$TOOLS/npm/package-lock.json" <<'VALYSTRUM_NPM_LOCK'
{"name":"valystrum-cyclonedx-npm","lockfileVersion":3,"requires":true,"packages":{
"":{"name":"valystrum-cyclonedx-npm","license":"Apache-2.0","dependencies":{"@cyclonedx/cyclonedx-npm":"7.0.1"}},
"node_modules/@cyclonedx/cyclonedx-library":{"version":"10.5.1","resolved":"https://registry.npmjs.org/@cyclonedx/cyclonedx-library/-/cyclonedx-library-10.5.1.tgz","integrity":"sha512-qI9SP3s0OmEaRdNbdcvwJ3POKXtKX8EJJdmUqhil2TrUNA3xN20Yc8sM73LcnzRHfiFcJVEY0WOmfNj9ZktesA==","funding":[{"type":"individual","url":"https://owasp.org/donate/?reponame=www-project-cyclonedx&title=OWASP+CycloneDX"}],"license":"Apache-2.0","engines":{"node":">=20.18.0"},"peerDependencies":{}},
"node_modules/@cyclonedx/cyclonedx-npm":{"version":"7.0.1","resolved":"https://registry.npmjs.org/@cyclonedx/cyclonedx-npm/-/cyclonedx-npm-7.0.1.tgz","integrity":"sha512-ad9Txz9j8cDrdzlqnqiNEu3axHDy/pv3RjnuaYk4sXvtZdl0GMts3TnKOE9ktg+oDHQiYjrIeZgjxkaRDq1nuA==","funding":[{"type":"individual","url":"https://owasp.org/donate/?reponame=www-project-cyclonedx&title=OWASP+CycloneDX"}],"license":"Apache-2.0","dependencies":{"@cyclonedx/cyclonedx-library":"^10.4.0","commander":"^14.0.0","normalize-package-data":"^7.0.0 || ^8.0.0","packageurl-js":"^2.0.1","spdx-expression-parse":"^3.0.1 || ^4.0.0"},"bin":{"cyclonedx-npm":"bin/cyclonedx-npm-cli.js"},"engines":{"node":">=20.18.0","npm":">=9"}},
"node_modules/commander":{"version":"14.0.3","resolved":"https://registry.npmjs.org/commander/-/commander-14.0.3.tgz","integrity":"sha512-H+y0Jo/T1RZ9qPP4Eh1pkcQcLRglraJaSLoyOtHxu6AapkjWVCy2Sit1QQ4x3Dng8qDlSsZEet7g5Pq06MvTgw==","license":"MIT","engines":{"node":">=20"}},
"node_modules/hosted-git-info":{"version":"9.0.3","resolved":"https://registry.npmjs.org/hosted-git-info/-/hosted-git-info-9.0.3.tgz","integrity":"sha512-Hc+ghLoSt6QaYZUv0WBiIvmMDZuZZ7oaDvdH8MbfOO4lOsxdXLEvuC6ePoGs9H1X9oCLyq6+NVN0MKqD+ydxyg==","license":"ISC","dependencies":{"lru-cache":"^11.1.0"},"engines":{"node":"^20.17.0 || >=22.9.0"}},
"node_modules/lru-cache":{"version":"11.5.4","resolved":"https://registry.npmjs.org/lru-cache/-/lru-cache-11.5.4.tgz","integrity":"sha512-B8nJCTi8JuSaDBg0tBdnImV6j5O2CXaqKfdj24ZTCFbyivN8KZ2Z+RL3aHjwJAfLutD9cNnObG4SIgW4gMufiw==","license":"BlueOak-1.0.0","engines":{"node":"20 || >=22"}},
"node_modules/normalize-package-data":{"version":"8.0.0","resolved":"https://registry.npmjs.org/normalize-package-data/-/normalize-package-data-8.0.0.tgz","integrity":"sha512-RWk+PI433eESQ7ounYxIp67CYuVsS1uYSonX3kA6ps/3LWfjVQa/ptEg6Y3T6uAMq1mWpX9PQ+qx+QaHpsc7gQ==","license":"BSD-2-Clause","dependencies":{"hosted-git-info":"^9.0.0","semver":"^7.3.5","validate-npm-package-license":"^3.0.4"},"engines":{"node":"^20.17.0 || >=22.9.0"}},
"node_modules/packageurl-js":{"version":"2.0.1","resolved":"https://registry.npmjs.org/packageurl-js/-/packageurl-js-2.0.1.tgz","integrity":"sha512-N5ixXjzTy4QDQH0Q9YFjqIWd6zH6936Djpl2m9QNFmDv5Fum8q8BjkpAcHNMzOFE0IwQrFhJWex3AN6kS0OSwg==","license":"MIT"},
"node_modules/semver":{"version":"7.8.6","resolved":"https://registry.npmjs.org/semver/-/semver-7.8.6.tgz","integrity":"sha512-9lpSSU4Mly3mrtruwLs1eLK6+gzbzqeBFwRNjIjE+9LuDpWdYctrQlQ3ej1Ilgi7gknpsTRnPoLP8DpCHqHIJw==","license":"ISC","bin":{"semver":"bin/semver.js"},"engines":{"node":">=10"}},
"node_modules/spdx-correct":{"version":"3.2.0","resolved":"https://registry.npmjs.org/spdx-correct/-/spdx-correct-3.2.0.tgz","integrity":"sha512-kN9dJbvnySHULIluDHy32WHRUu3Og7B9sbY7tsFLctQkIqnMh3hErYgdMjTYuqmcXX+lK5T1lnUt3G7zNswmZA==","license":"Apache-2.0","dependencies":{"spdx-expression-parse":"^3.0.0","spdx-license-ids":"^3.0.0"}},
"node_modules/spdx-correct/node_modules/spdx-expression-parse":{"version":"3.0.1","resolved":"https://registry.npmjs.org/spdx-expression-parse/-/spdx-expression-parse-3.0.1.tgz","integrity":"sha512-cbqHunsQWnJNE6KhVSMsMeH5H/L9EpymbzqTQ3uLwNCLZ1Q481oWaofqH7nO6V07xlXwY6PhQdQ2IedWx/ZK4Q==","license":"MIT","dependencies":{"spdx-exceptions":"^2.1.0","spdx-license-ids":"^3.0.0"}},
"node_modules/spdx-exceptions":{"version":"2.5.0","resolved":"https://registry.npmjs.org/spdx-exceptions/-/spdx-exceptions-2.5.0.tgz","integrity":"sha512-PiU42r+xO4UbUS1buo3LPJkjlO7430Xn5SVAhdpzzsPHsjbYVflnnFdATgabnLude+Cqu25p6N+g2lw/PFsa4w==","license":"CC-BY-3.0"},
"node_modules/spdx-expression-parse":{"version":"4.0.0","resolved":"https://registry.npmjs.org/spdx-expression-parse/-/spdx-expression-parse-4.0.0.tgz","integrity":"sha512-Clya5JIij/7C6bRR22+tnGXbc4VKlibKSVj2iHvVeX5iMW7s1SIQlqu699JkODJJIhh/pUu8L0/VLh8xflD+LQ==","license":"MIT","dependencies":{"spdx-exceptions":"^2.1.0","spdx-license-ids":"^3.0.0"}},
"node_modules/spdx-license-ids":{"version":"3.0.24","resolved":"https://registry.npmjs.org/spdx-license-ids/-/spdx-license-ids-3.0.24.tgz","integrity":"sha512-cLS9TtWkIQFyLkJ3/5aFQAOHOSKTlOs/7WDut/XPSdjom1fJhUdkepeJAKXa9Y05+FabHd0sti+Et559vDtkpQ==","license":"CC0-1.0"},
"node_modules/validate-npm-package-license":{"version":"3.0.4","resolved":"https://registry.npmjs.org/validate-npm-package-license/-/validate-npm-package-license-3.0.4.tgz","integrity":"sha512-DpKm2Ui/xN7/HQKCtpZxoRWBhZ9Z0kqtygG8XCgNQ8ZlDnxuQmWhj566j8fN4Cu3/JmbhsDo7fcAJq4s9h27Ew==","license":"Apache-2.0","dependencies":{"spdx-correct":"^3.0.0","spdx-expression-parse":"^3.0.0"}},
"node_modules/validate-npm-package-license/node_modules/spdx-expression-parse":{"version":"3.0.1","resolved":"https://registry.npmjs.org/spdx-expression-parse/-/spdx-expression-parse-3.0.1.tgz","integrity":"sha512-cbqHunsQWnJNE6KhVSMsMeH5H/L9EpymbzqTQ3uLwNCLZ1Q481oWaofqH7nO6V07xlXwY6PhQdQ2IedWx/ZK4Q==","license":"MIT","dependencies":{"spdx-exceptions":"^2.1.0","spdx-license-ids":"^3.0.0"}}
}}
VALYSTRUM_NPM_LOCK
cat > "$TOOLS/cyclonedx-bom.txt" <<'VALYSTRUM_PY_LOCK'
# The CycloneDX Python generator and its whole dependency tree, by version and by the SHA-256 of every wheel a Linux
# runner's CPython 3.9 or later installs (x86_64 and aarch64). Installed with pip --require-hashes --no-deps
# --only-binary=:all:. Generated for each release of the Valystrum SBOM integrations; do not edit by hand.
arrow==1.4.0 \
    --hash=sha256:749f0769958ebdc79c173ff0b0670d59051a535fa26e8eba02953dc19eb43205
attrs==26.1.0 \
    --hash=sha256:c647aa4a12dfbad9333ca4e71fe62ddc36f4e63b2d260a37a8b83d2f043ac309
boolean-py==5.0 \
    --hash=sha256:ef28a70bd43115208441b53a045d1549e2f0ec6e3d08a9d142cbc41c1938e8d9
chardet==5.2.0 ; python_full_version < '3.10' \
    --hash=sha256:e1cf59446890a00105fe7b7912492ea04b6e6f06d4b742b2c788469e34c82970
chardet==7.7.0 ; python_full_version >= '3.10' \
    --hash=sha256:091f50d3567b1a066f797835ee5367dbcf3cb77c5e56993b3f61b28264b8e6f8 \
    --hash=sha256:11cf9b719ea3675a2a7d8a3071bbe4d7ea24b26bfe39a51588d515ddd05cacad \
    --hash=sha256:1292aedb9e9da26435f7972f7efa145e773140068238888c6a533c1b5f17b88b \
    --hash=sha256:2a990ca38150936cc8f63d66f360ba8c50310632f159ef482008f033185fb004 \
    --hash=sha256:42c4d8a2dc8abcc067417adc13c2f64f48482e48ce48e3af769b5a44214e5a5c \
    --hash=sha256:56e5a5c782548b301b44371de327115d13a08de391ddaf9db4ac420d8511c5d7 \
    --hash=sha256:68db376d4bb403dc282a6d2ed5b4c4b45a7a21dc7537e79699f8be669a9e88ef \
    --hash=sha256:79eec5af9d7715334695254234c8d7c29165841526c11083951d9b9f6458e372 \
    --hash=sha256:7f13de78af5da07ddd813ff5a564c3aa8a113f05cba202be649e061c431a0e9a \
    --hash=sha256:80db1c109e6e3c102ac589897449437ea2edf26dda1042a3ff669368e21d90e5 \
    --hash=sha256:a05667635c0496dab47eca8c845c044d1da6d74d34a9bf687199c9c53a38119d \
    --hash=sha256:a76f4d1f769b4ae8888cefd46e604cf1f5769f1176b55e78b90eaeefa888ce92 \
    --hash=sha256:c519c10c315a675bcfd4b55c0e0de1859ca5a39881d8f69750500102c2fc5d2f \
    --hash=sha256:d227d2aa329fcf848f4640ed9a4d99e1753840c1cfa19f7ca5a48f30c03982ad \
    --hash=sha256:ddedfb252d05c86c2d6e9a3090f8bd574876bbd39679e7c588ed57d21595c097 \
    --hash=sha256:f8783b6e24a044ed9b53aa130ffafac4286aaf4a953f7843a3c1a261d7c77971 \
    --hash=sha256:feb66c96264e3e6a9ff0c7318ce0028800b6c18ad07c8000d2404a108d1ef767
cyclonedx-bom==9.0.2 \
    --hash=sha256:80db0bba11a2dcfdabd7383e374ad3b0aab9d359bb107ff12dd0e8da85bd2398
cyclonedx-python-lib==11.14.0 \
    --hash=sha256:c0ead422aba6888b749fa167e05fb08914d08eca54e68790099efd68637263f6
defusedxml==0.7.1 \
    --hash=sha256:a352e7e428770286cc899e2542b6cdaedb2b4953ff269a210103ec58f6198a61
fqdn==1.6.0 \
    --hash=sha256:6c793c312ccfa29981e1135b3ef5e1277ebe639731a6b0f7350d90e96e63f0b4
idna==3.20 ; python_full_version < '3.10' \
    --hash=sha256:ab7ae7122974553370f0bdb919e1a960b2cd1bc1ef0276416d896db81c14582c
idna==3.21 ; python_full_version >= '3.10' \
    --hash=sha256:387ab0bbea1ee7a196ea5b24eb007bad0242cc3127fe96713939942bc9e720d7
isoduration==20.11.0 \
    --hash=sha256:b2904c2a4228c3d44f409c8ae8e2370eb21a26f7ac2ec5446df141dde3452042
jsonpointer==3.0.0 ; python_full_version < '3.10' \
    --hash=sha256:13e088adc14fca8b6aa8177c044e12701e6ad4b28ff10e65f2267a90109c9942
jsonpointer==3.12 ; python_full_version >= '3.10' \
    --hash=sha256:89f391335ee2719ae72149e1bf30a4d4c7c5d92f15a3f53faa8d20cc7c6c7f19
jsonschema==4.25.1 ; python_full_version < '3.10' \
    --hash=sha256:3fba0169e345c7175110351d456342c364814cfcf3b964ba4587f22915230a63
jsonschema==4.26.0 ; python_full_version >= '3.10' \
    --hash=sha256:d489f15263b8d200f8387e64b4c3a75f06629559fb73deb8fdfb525f2dab50ce
jsonschema-specifications==2025.9.1 \
    --hash=sha256:98802fee3a11ee76ecaca44429fda8a41bff98b00a0f2838151b113f210cc6fe
lark==1.3.1 \
    --hash=sha256:c629b661023a014c37da873b4ff58a817398d12635d3bbb2c5a03be7fe5d1e12
license-expression==30.4.4 \
    --hash=sha256:421788fdcadb41f049d2dc934ce666626265aeccefddd25e162a26f23bcbf8a4
lxml==6.2.1 \
    --hash=sha256:03208ce61adece89b583a81e2ad3b87d8b3df6a716452bdbac7fb14281d16295 \
    --hash=sha256:0871dd64bfd2e230a8ed6d05edcd94add024f8449f973a19dfec53708917ffc8 \
    --hash=sha256:0af444aa07ae84395a931dbc4f4ce65134817c1ac4f6cd4e3a5c0dcfabf0569f \
    --hash=sha256:0d725e3aa2aaf3bf6c36f786302ab8f725a99892bf3758c33144aa8ca8179452 \
    --hash=sha256:0df3007f0d63a4aa7c410d215e5e28dfa48bd870fa6e5f60aa54203d83baec64 \
    --hash=sha256:1066024299ea5c65824f9e6f415e229fe499711fe09f8684c7471947f1f5edf5 \
    --hash=sha256:10c5c98bba778d71dcf46eea53cb1ea82a76dbf59b7a35025cf7aa5101d74d22 \
    --hash=sha256:140fe591f64236a56d043f6fb890827e997d437a5be2aa75492b29640ef26c13 \
    --hash=sha256:1837d95673d2d5dffef4319cc83cc51afe894112bd71b3ca0f7a6ad161fccf28 \
    --hash=sha256:1bd7b07157545941773780dbf29556fa6ff6fb09c84fcf3338e3398c6a8c4e50 \
    --hash=sha256:25df14fba2cf67c6ad94f28397d95dcebbba2ff9bfef616eac5b297db322901e \
    --hash=sha256:2a0a0245e2a4afad02a9d9bbbadf9ddba50576b179f046ead365fa3a626fa86c \
    --hash=sha256:2a111450235b6519cb0e27c1d2507f048b607a32c4eb5fd2861094c63e9c21d4 \
    --hash=sha256:2f42f649a9d5939a73f2a09da4fce97f18f4017a7c54e07f14dcda3e710550a8 \
    --hash=sha256:31bd91572943de084867b410b172555ffce8e172805c61634164e8d643a142f3 \
    --hash=sha256:3765d7458a65d249fc3799c0e9ec6851eb4b22f0b1b95fece7e0164d4bb0b57c \
    --hash=sha256:3a7e247ea1de4ee823899ed22bc9d3b773f85db0ba824be673faee1edaa09ad7 \
    --hash=sha256:3d03622ea2a1a846fe8edda5514f6a408a11d19185e4cedd9c1e926d1b8f1fb3 \
    --hash=sha256:4322c4f858cca5a0ab6c4783e41261ff95513aae0b04b99e51352a0ad514a8d5 \
    --hash=sha256:49b484440345a03929ff16bf58792e827d418c0b78131ac63e4319986e4f3d0f \
    --hash=sha256:4c2db5b402c8ac19db5531ba1053d12fedfb71d9f4601494447cb12033518dd4 \
    --hash=sha256:4e18c0daa99213edfac9be2275ed6fad4cc47a4da71a4d1dc243b45b0fa1645a \
    --hash=sha256:50a3083b1dd332b6b51a5cbd387761c2bebcb99636fce793492743b92d3fea6d \
    --hash=sha256:585fc40de519e0c54dc0cb6f187cbfe73668b81bd1c9a42e7210437b6bb4fe7e \
    --hash=sha256:669ca70d038a5a1b0733b69ec19b8fc6b56e349ae1565d0ece59aedc1b8200e9 \
    --hash=sha256:6a9a6a7d82b926137bc4b489ebf5eeebef70e62ea26dd4d42e2198febc5d43c1 \
    --hash=sha256:733a303e951317f7219a790ee840b5dc944113ebc099712fb4ca8a1205c66c08 \
    --hash=sha256:735564c383517655a51d758f4159667e9d678881f9619c6f22714f43bc42630e \
    --hash=sha256:81307344fdc473cb0755f9162dde016dee27eb33de29066b87c35a2c4b6cc169 \
    --hash=sha256:85566b38fbf969f686bb8fe8dcc8be6f6d5287a6a4a76d130c14f3d09684b00a \
    --hash=sha256:8acd2a7e7649a44d400e3f308b0f83ad7fe1091b1a7f49df13029f1642587649 \
    --hash=sha256:8c0873f0543b8cde20e1cf53e9396a528c4fa4a07d4d8e458ccf58a01ee314ed \
    --hash=sha256:8d809a4762cc02059fa7917c7e79bb97fba54dc4d81df647e1d49594cdba4807 \
    --hash=sha256:97fa2bbb5d6da0328202e72fce17d55e5839011114ba8e74527145bc3589a32f \
    --hash=sha256:9f4fe2fb17a8b30475501a6aa42857c6501127d3ff8c74b7d8b20708e6f973ba \
    --hash=sha256:a4dff2e270518edae5c4a3b4acd1fa02e09a4a74e747673b6979461b8638291c \
    --hash=sha256:b77bcae0f399a28c6ef2cf5bda7392270a72837a7b77ad21c1f81cca39b78044 \
    --hash=sha256:b9f181f15e04b7e06730c87d437a0b97fbc38d11c46ccf38fdf29af5185bdc7b \
    --hash=sha256:bb33394557b99eba5fad3e327d72dbd8bc9d642deb1bdeab8d430d0b84dc1100 \
    --hash=sha256:bbb934a26067b82a2561bd50919813b1f33d0541131a993c22e70e4a3bda8ae5 \
    --hash=sha256:c7b10c78d8f10aea4d2828c07422dbae34a9be1c1c9b232038aeded90c6ab576 \
    --hash=sha256:cd9523246b15ecc0319a0ee469d23ead2d399117532701e266fb1c9ae9badad8 \
    --hash=sha256:d138fcd99e6458084523578b59e98cf290a9b9ad64799303f37ffdadaa33d1b1 \
    --hash=sha256:d1d84cc7a5a8cf59fb0b5de054802e505ccf7b2d2b4c5a0b218511560fcf42fa \
    --hash=sha256:dbddc40890ba9aa021709f81f74ece3af741cdcc49c2e385822c455695ad37d8 \
    --hash=sha256:de96dab65e791fbd271c937ef5d007dc8993e9c777d693a23bbefc803514ca84 \
    --hash=sha256:e00bf11565ee75e55d552e80bb59b9691bdaa91f7b9bf8d5bec2c41910c286bc \
    --hash=sha256:e33325b87fb08ca9b5b0da27dd086d2874b80b7e9d9d44e4d6a9dda9767102fd \
    --hash=sha256:e4f933b8cd9364790f72a2492e67d3b72eb41ec551d2833ba08b3d6473b28f71 \
    --hash=sha256:f09e0e2d1f77f928e537c223e33c8020345a226aaac85aa7e99ab033d17e0477 \
    --hash=sha256:f67d978fb1e02dc9d586f54f794bed0fa1ab8951918670aa19b270102f635f88 \
    --hash=sha256:f8d64847129da7c488e481ce969a6e88d426bc4f882f74ca5daf7231ad3a4813 \
    --hash=sha256:fd0dd865b5c1614a3944cda0aa250e095c75062c31a7c29b6ddbab010809e63c
packageurl-python==0.17.6 \
    --hash=sha256:31a85c2717bc41dd818f3c62908685ff9eebcb68588213745b14a6ee9e7df7c9
packaging==26.3 ; python_full_version < '3.10' \
    --hash=sha256:d7193f7c8e4e93f444fde0262bf90af30e16fa0ad0ad44cb553c87339b23cd1c
packaging==26.4 ; python_full_version >= '3.10' \
    --hash=sha256:81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2
pip-requirements-parser==32.0.1 \
    --hash=sha256:4659bc2a667783e7a15d190f6fccf8b2486685b6dba4c19c3876314769c57526
py-serializable==2.2.0 \
    --hash=sha256:2cce775abc5aac12115f9ff572a145c7276d04a770090334bd4e51ed9c782415
pyparsing==3.3.3 \
    --hash=sha256:ece8c00a69cf01b45d0b1dedabb469c90d8caf996d4fda40f147627a122849a4
python-dateutil==3.0.0 ; python_full_version < '3.11' \
    --hash=sha256:3c79630202e4152c6add678446984236efe4f57e84d8e892aab0637bab82e9fd
python-dateutil==4.0.0 ; python_full_version >= '3.11' \
    --hash=sha256:a5e246f79eb80475e691bf93862cead98decd8a498cf53ba0516fcdc0f50dc1c
referencing==0.36.2 ; python_full_version < '3.10' \
    --hash=sha256:e8699adbbf8b5c7de96d8ffa0eb5c158b3beafce084968e2ea8bb08c6794dcd0
referencing==0.37.0 ; python_full_version >= '3.10' \
    --hash=sha256:381329a9f99628c9069361716891d34ad94af76e461dcb0335825aecc7692231
rfc3339-validator==0.1.4 \
    --hash=sha256:24f6ec1eda14ef823da9e36ec7113124b39c04d50a4d3d3a3c2859577e7791fa
rfc3986-validator==0.1.1 \
    --hash=sha256:2f235c432ef459970b4306369336b9d5dbdda31b510ca1e327636e01f528bfa9
rfc3987-syntax==1.1.0 \
    --hash=sha256:6c3d97604e4c5ce9f714898e05401a0445a641cfa276432b0a648c80856f6a3f
rpds-py==0.27.1 ; python_full_version < '3.10' \
    --hash=sha256:0dc5dceeaefcc96dc192e3a80bbe1d6c410c469e97bdd47494a7d930987f18b2 \
    --hash=sha256:12ed005216a51b1d6e2b02a7bd31885fe317e45897de81d86dcce7d74618ffff \
    --hash=sha256:16323f674c089b0360674a4abd28d5042947d54ba620f72514d69be4ff64845e \
    --hash=sha256:1b207d881a9aef7ba753d69c123a35d96ca7cb808056998f6b9e8747321f03b8 \
    --hash=sha256:2efe4eb1d01b7f5f1939f4ef30ecea6c6b3521eec451fb93191bf84b2a522418 \
    --hash=sha256:2fd50659a069c15eef8aa3d64bbef0d69fd27bb4a50c9ab4f17f83a16cbf8905 \
    --hash=sha256:3ce0cac322b0d69b63c9cdb895ee1b65805ec9ffad37639f291dd79467bee675 \
    --hash=sha256:42a89282d711711d0a62d6f57d81aa43a1368686c45bc1c46b7f079d55692734 \
    --hash=sha256:466bfe65bd932da36ff279ddd92de56b042f2266d752719beb97b08526268ec5 \
    --hash=sha256:4708c5c0ceb2d034f9991623631d3d23cb16e65c83736ea020cdbe28d57c0a0e \
    --hash=sha256:4e44099bd522cba71a2c6b97f68e19f40e7d85399de899d66cdb67b32d7cb786 \
    --hash=sha256:50c946f048209e6362e22576baea09193809f87687a95a8db24e5fbdb307b93a \
    --hash=sha256:55266dafa22e672f5a4f65019015f90336ed31c6383bd53f5e7826d21a0e0b83 \
    --hash=sha256:689fb5200a749db0415b092972e8eba85847c23885c8543a8b0f5c009b1a5948 \
    --hash=sha256:6f4461bf931108c9fa226ffb0e257c1b18dc2d44cd72b125bec50ee0ab1248a9 \
    --hash=sha256:80c60cfb5310677bd67cb1e85a1e8eb52e12529545441b43e6f14d90b878775a \
    --hash=sha256:8a3f29aba6e2d7d90528d3c792555a93497fe6538aa65eb675b44505be747808 \
    --hash=sha256:9024de74731df54546fab0bfbcdb49fae19159ecaecfc8f37c18d2c7e2c0bd61 \
    --hash=sha256:9d992ac10eb86d9b6f369647b6a3f412fc0075cfd5d799530e84d335e440a002 \
    --hash=sha256:a512c8263249a9d68cac08b05dd59d2b3f2061d99b322813cbcc14c3c7421998 \
    --hash=sha256:a75f305c9b013289121ec0f1181931975df78738cdf650093e6b86d74aa7d8dd \
    --hash=sha256:a9e960fc78fecd1100539f14132425e1d5fe44ecb9239f8f27f079962021523e \
    --hash=sha256:bbf94c58e8e0cd6b6f38d8de67acae41b3a515c26169366ab58bdca4a6883bb8 \
    --hash=sha256:cb56c6210ef77caa58e16e8c17d35c63fe3f5b60fd9ba9d424470c3400bcf9ed \
    --hash=sha256:dce51c828941973a5684d458214d3a36fcd28da3e1875d659388f4f9f12cc33e \
    --hash=sha256:dd2135527aa40f061350c3f8f89da2644de26cd73e4de458e79606384f4f68e7 \
    --hash=sha256:eb11a4f1b2b63337cfd3b4d110af778a59aae51c81d195768e353d8b52f88081 \
    --hash=sha256:f39f58a27cc6e59f432b568ed8429c7e1641324fbe38131de852cd77b2d534b0 \
    --hash=sha256:f41f814b8eaa48768d1bb551591f6ba45f87ac76899453e8ccd41dba1289b04b \
    --hash=sha256:fb89bec23fddc489e5d78b550a7b773557c9ab58b7946154a10a6f7a214a48b2 \
    --hash=sha256:fe0dd05afb46597b9a2e11c351e5e4283c741237e7f617ffb3252780cca9336a \
    --hash=sha256:ffce0481cc6e95e5b3f0a47ee17ffbd234399e6d532f394c8dce320c3b089c21
rpds-py==0.30.0 ; python_full_version == '3.10.*' \
    --hash=sha256:0c0e95f6819a19965ff420f65578bacb0b00f251fefe2c8b23347c37174271f3 \
    --hash=sha256:0d08f00679177226c4cb8c5265012eea897c8ca3b93f429e546600c971bcbae7 \
    --hash=sha256:0ed177ed9bded28f8deb6ab40c183cd1192aa0de40c12f38be4d59cd33cb5c65 \
    --hash=sha256:2771c6c15973347f50fece41fc447c054b7ac2ae0502388ce3b6738cd366e3d4 \
    --hash=sha256:33f559f3104504506a44bb666b93a33f5d33133765b0c216a5bf2f1e1503af89 \
    --hash=sha256:3896fa1be39912cf0757753826bc8bdc8ca331a28a7c4ae46b7a21280b06bb85 \
    --hash=sha256:389a2d49eded1896c3d48b0136ead37c48e221b391c052fba3f4055c367f60a6 \
    --hash=sha256:422c3cb9856d80b09d30d2eb255d0754b23e090034e1deb4083f8004bd0761e4 \
    --hash=sha256:46e83c697b1f1c72b50e5ee5adb4353eef7406fb3f2043d64c33f20ad1c2fc53 \
    --hash=sha256:47e77dc9822d3ad616c3d5759ea5631a75e5809d5a28707744ef79d7a1bcfcad \
    --hash=sha256:47f236970bccb2233267d89173d3ad2703cd36a0e2a6e92d0560d333871a3d23 \
    --hash=sha256:4c5f36a861bc4b7da6516dbdf302c55313afa09b81931e8280361a4f6c9a2d27 \
    --hash=sha256:51a1234d8febafdfd33a42d97da7a43f5dcb120c1060e352a3fbc0c6d36e2083 \
    --hash=sha256:5d4c2aa7c50ad4728a094ebd5eb46c452e9cb7edbfdb18f9e1221f597a73e1e7 \
    --hash=sha256:626a7433c34566535b6e56a1b39a7b17ba961e97ce3b80ec62e6f1312c025551 \
    --hash=sha256:73c67f2db7bc334e518d097c6d1e6fed021bbc9b7d678d6cc433478365d1d5f5 \
    --hash=sha256:74a3243a411126362712ee1524dfc90c650a503502f135d54d1b352bd01f2404 \
    --hash=sha256:7c64d38fb49b6cdeda16ab49e35fe0da2e1e9b34bc38bd78386530f218b37139 \
    --hash=sha256:7cee9c752c0364588353e627da8a7e808a66873672bcb5f52890c33fd965b394 \
    --hash=sha256:858738e9c32147f78b3ac24dc0edb6610000e56dc0f700fd5f651d0a0f0eb9ff \
    --hash=sha256:9027da1ce107104c50c81383cae773ef5c24d296dd11c99e2629dbd7967a20c6 \
    --hash=sha256:945dccface01af02675628334f7cf49c2af4c1c904748efc5cf7bbdf0b579f95 \
    --hash=sha256:c77afbd5f5250bf27bf516c7c4a016813eb2d3e116139aed0096940c5982da94 \
    --hash=sha256:ca28829ae5f5d569bb62a79512c842a03a12576375d5ece7d2cadf8abe96ec28 \
    --hash=sha256:cdc62c8286ba9bf7f47befdcea13ea0e26bf294bda99758fd90535cbaf408000 \
    --hash=sha256:d9a0ca5da0386dee0655b4ccdf46119df60e0f10da268d04fe7cc87886872ba7 \
    --hash=sha256:dbd936cde57abfee19ab3213cf9c26be06d60750e60a8e4dd85d1ab12c8b1f40 \
    --hash=sha256:f251c812357a3fed308d684a5079ddfb9d933860fc6de89f2b7ab00da481e65f
rpds-py==2026.9.1 ; python_full_version >= '3.11' \
    --hash=sha256:074a4d198bc34d9a8ea425114fc3ded6d11ec01f6a314a8db67454a5152d8834 \
    --hash=sha256:07deecbfce94c78473018bc7d10b337cc651d12df87a1eb2cb3e4024bc9c33d0 \
    --hash=sha256:08dae4a4095150a7c4545a1fb40b98e1ab1744fbc2770d92c977b9dadaa49ab6 \
    --hash=sha256:0da298fb372dc192610a4b9ecbc68a0cd8b675bbbd1fc519d01b41cfd658333e \
    --hash=sha256:0f045bb053c9057720d72c56dffe30dffdc05997b2897a827b9325f0ab6623fa \
    --hash=sha256:136a1c3fe4402b7008bc81cb62ee538481795b61a7e83df88dff3b3f02b726ff \
    --hash=sha256:159a7aab5c5e8b112c8830f54717ce56da1252ebdbb526f5be2df2309280b9e7 \
    --hash=sha256:1c2d1f6da5128eabf34e963d7163a818846075a52568250d006c4c953b40f903 \
    --hash=sha256:1d55198263bb51f557550c6ed2e6d1cb6a6fed6eb5c9120b741c5926bef8a45d \
    --hash=sha256:2693b2728bbcc48d09a981a356954b0c47c53ff25b545856f28a889ea619f69a \
    --hash=sha256:2c16ab111bc27c646ba8aa005d0527754edc538ebb636f0b1bf8e244b48d1945 \
    --hash=sha256:3b5a6f40f0a1486b4b36c888123afc67acdbd9f33235927acf5ff295429a0ba3 \
    --hash=sha256:457866b85daf5034296666168b84a69e0b2e89dc4f1af102b46f6448a60b9063 \
    --hash=sha256:46d80bc76b51a6c24f9944368c28d38b8bcbcea1da4f2f8d3ebc31a67e8c6ec6 \
    --hash=sha256:57492a550a1d88d29d003247e5f78dd8cf04a701fac0e4c8db8745a6d2504e0a \
    --hash=sha256:5943980471829f6de242a20b109de3111ba6b77e3af0ffc587028ac854b05e6c \
    --hash=sha256:617f59cde379b4f648a09797b7f683d04b90a46344cddab85639da5aff0f5531 \
    --hash=sha256:78326f4cb4427a56ba4996c0762b63be45f06b85f086526420d2b3a66e40f84d \
    --hash=sha256:7868b85224291c6cb6759f9b5adb9745f486d226f62b16a614dd5a2a5ab2b35b \
    --hash=sha256:a5cf77eb04f20b720be95265a3e00eb2a14814074255cc27069c551b2db53118 \
    --hash=sha256:addeda51556dac7c1a2f14cda62db8b621cd12afba3091d03a96c72932387eab \
    --hash=sha256:be3e47e2d91aa3942ff9bf4077a505226005abfc39b6f7554a91c1b9393986b9 \
    --hash=sha256:cdeaa99ce822dca76cfb1b993e9120c5ea212f2eb66d48950ad63c349668a018 \
    --hash=sha256:d7fca4eb6df565e2a928f1c7dad92d27db8f9df0f449e76423ed5d7e713ed445 \
    --hash=sha256:e01b3c878c8641913e688edd1b3f08658c6783d29cf6b826bd3c0d1ae7a1ffaa \
    --hash=sha256:e6d198bad4e49dd6732fbd636e2fc5c082f45c8cad0b4acb756b00c82c76072e \
    --hash=sha256:eac2f5dbafd585dfe31f86a23ebf0d3ba480a9d49ebc87947267b5608d4ea0cd \
    --hash=sha256:ec450527cbf485e13c8d3602a54f428ab0432fdade0ede75efd74b735421c871
six==1.17.0 \
    --hash=sha256:4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274
sortedcontainers==2.4.0 \
    --hash=sha256:a163dcaede0f1c021485e957a39245190e74249897e2ae4b2aa38595db237ee0
tomli==2.5.0 ; python_full_version < '3.11' \
    --hash=sha256:1245a6638fc4bb0a60af38a7d45413db34a13842027c77597c712c998c62fdf0 \
    --hash=sha256:19b0dd8749f4ea2f112c5fcfb3c5248390c899d7e2e173f1d91abee1fa0ff391 \
    --hash=sha256:20aa36de8f2cf87237143bc1fa1aae8d6612c09118f4da21c6a684db5dd1f6f9 \
    --hash=sha256:21e4cae4114aba25aa0d4f85cdf486d290fb35c0954d7bba536248da64d43066 \
    --hash=sha256:22185fad8a1e622f064e78008018a0dd3323550dcb479cb7a1d296888d74024f \
    --hash=sha256:32a7b79ac57a2e83670ce329ccf675798bc5a2094783a63676866b70503f2e2b \
    --hash=sha256:49096930c8d886c9bbdab62d2d0d17ce823ddeea522309a190b36245d5b49e01 \
    --hash=sha256:57b1c3b01fab802e2899bc3d168dca320e14165e2fd9fd584760fb4ca5826859 \
    --hash=sha256:5d8bac3d603c97e6854424e5b2b5b741bdbde387e09f162fb0446812b4a8362b \
    --hash=sha256:61ea1ebe1e55a34ea8199cc8dbff398d35027b82271c8ac4802fd3a1fd5b1bcc \
    --hash=sha256:6cf74416bdc94ae458b14e37286c1073081850ac8459a00d0c5efef5d44294c6 \
    --hash=sha256:6e95c7614e705bfe2b04b27aa124adec59752d15813df37e2156747cab3a006b \
    --hash=sha256:752e8b1aa6a4367ef8bf6a1a1e005540f7ed055ba36d7193796812ca5404eb52 \
    --hash=sha256:7ac2027d37c3afbdf4bdd377f2676f6f1d2122a5be1f1137b49dced590b37e75 \
    --hash=sha256:7ad1ea345759240d6463efa0ed1c704402752e49aa21476620738d74d72d8aa1 \
    --hash=sha256:86665cee9c4835b7a7f1e8ec2c719b5258d4dc782887aded5a8ae7352a96843b \
    --hash=sha256:8ff3a2ca028c7eee0c777f9a092038d0a594a9fa04e215f929a22c329e2cb142 \
    --hash=sha256:96243987194634bd411066ce40c952e108f86af04db533ecd8ac3ff2a85b1885 \
    --hash=sha256:984012f71908165449a951de2050d52f276bfe3aa5d5f570f63ddad814370374 \
    --hash=sha256:9b03d7dc168353b4132965bde20feceabaa470e570c6f59660dfae59b1f9eeb3 \
    --hash=sha256:b69564772b5c8f22ea5f498dff08cfa825045b4d4c4400529000bdf818aa3b2a \
    --hash=sha256:b8ade5023067f99fe72b88accd30d0ea05a158e9e32a11f124e731ea9695313f \
    --hash=sha256:bbaefc84548d754be821bba7c4141c4787dda182f9e77f2f87b71213529efa7b \
    --hash=sha256:bf0b5e8e0f68ebb494356e577c06c139161efd8d3b9050f93b39b7c26cc54ff0 \
    --hash=sha256:c414be4ed9d3cac80c42e348fa5a956117d1a48227f48026e31f59cb4a7671eb \
    --hash=sha256:c47300f9bf791808f77d82747691c4bb09cb14bdf3060cca99b42cdc4361d5a7 \
    --hash=sha256:d7e369fd63331746182360977b1892bfc215476a30d61612d732425311639f56 \
    --hash=sha256:ed53f7e89bb04f6d9e8e7799112360b0c4d5cbff067de0814c98c37c39b920f7 \
    --hash=sha256:f79203b3965b4000e91808aaa7c040206093f2b8bf86f455982f2274c9ccf442
typing-extensions==4.16.0 ; python_full_version < '3.13' \
    --hash=sha256:481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8
tzdata==2026.6 \
    --hash=sha256:0a10eec6e13ef16b627fabed9a5f2ba61a62b1c67f327305f4e7e412a70b4aec
uri-template==1.3.0 \
    --hash=sha256:a44a133ea12d44a0c0f06d7d42a52d71282e77e2f937d8abd5655b8d56fc1363
webcolors==24.11.1 ; python_full_version < '3.10' \
    --hash=sha256:515291393b4cdf0eb19c155749a096f779f7d909f7cceea072791cb9095b92e9
webcolors==25.10.0 ; python_full_version >= '3.10' \
    --hash=sha256:032c727334856fc0b968f63daa252a1ac93d33db2f5267756623c210e57a4f1d
VALYSTRUM_PY_LOCK

cd "$SCAN_PATH" || setup_failed "VALYSTRUM_PATH '$SCAN_PATH' is not a directory."

# 'auto' runs every generator whose manifest is present; otherwise only the ecosystems named.
want() {
  [ "$ECOSYSTEM" = "auto" ] && return 0
  case " $ECOSYSTEM " in *" $1 "*) return 0 ;; *) return 1 ;; esac
}

# npm's own lock file, or Yarn's or pnpm's: the generator reads the tree the project's install left in node_modules,
# so without a package-lock.json that tree is all there is to read (Yarn Plug'n'Play leaves none).
NPM_LOCK=""
for f in package-lock.json yarn.lock pnpm-lock.yaml; do if [ -f "$f" ]; then NPM_LOCK="$f"; break; fi; done
if want npm && [ -n "$NPM_LOCK" ]; then
  if [ "$NPM_LOCK" != "package-lock.json" ] && [ ! -d node_modules ]; then
    setup_failed "$NPM_LOCK is here but node_modules is not: install the dependencies with Yarn or pnpm before this step. Yarn Plug'n'Play installs none: set nodeLinker: node-modules for this run."
  fi
  # npm ls reads a workspace from package.json's "workspaces" (npm's and Yarn's), never from pnpm-workspace.yaml.
  if [ "$NPM_LOCK" = "pnpm-lock.yaml" ] && [ -f pnpm-workspace.yaml ]; then
    say_warning "pnpm-workspace.yaml is here: the SBOM lists the root package's dependencies only, not those of the workspace's other packages."
  fi
  echo "CycloneDX: npm ($NPM_LOCK, @cyclonedx/cyclonedx-npm $CDX_NPM_VERSION)"
  # The generator from its own lock file: every package at its locked version and SHA-512, nothing resolved, fetched
  # through the project's own npm registry (a mirror included).
  REGISTRY="$(npm config get registry)"
  (cd "$TOOLS/npm" && npm ci --silent --ignore-scripts --no-audit --no-fund --registry "$REGISTRY")
  # cyclonedx-npm walks the INSTALLED tree, not just the lockfile: the pipeline must install first (npm ci, or
  # Yarn's or pnpm's install).
  # --ignore-npm-errors: `npm ls` exits non-zero on extraneous/invalid packages (optional native deps, peer
  # mismatches, and a pnpm tree, whose linked packages it finds without their devDependencies). Those are still
  # real installed components, so report them instead of failing.
  # --flatten-components: every package at the top level, not nested under the package that holds it.
  "$TOOLS/npm/node_modules/.bin/cyclonedx-npm" --ignore-npm-errors --flatten-components --output-format JSON --output-file "$BOM_DIR/npm.cdx.json"
fi

if want python; then
  PY_SUBCOMMAND=""
  PY_TARGET="."
  if   [ -f poetry.lock ];      then PY_SUBCOMMAND="poetry"
  elif [ -f Pipfile.lock ];     then PY_SUBCOMMAND="pipenv"
  elif [ -f requirements.txt ]; then PY_SUBCOMMAND="requirements"; PY_TARGET="requirements.txt"
  fi
  if [ -n "$PY_SUBCOMMAND" ]; then
    echo "CycloneDX: python ($PY_SUBCOMMAND, cyclonedx-bom $CDX_PY_VERSION)"
    python3 -m venv "$TOOLS/py"
    # From its lock file: every package's wheel checked against its locked SHA-256, nothing resolved.
    "$TOOLS/py/bin/pip" install --quiet --disable-pip-version-check --require-hashes --no-deps --only-binary=:all: -r "$TOOLS/cyclonedx-bom.txt"
    "$TOOLS/py/bin/cyclonedx-py" "$PY_SUBCOMMAND" --output-format JSON --output-file "$BOM_DIR/python.cdx.json" "$PY_TARGET"
  fi
fi

if want go && [ -f go.mod ]; then
  echo "CycloneDX: go (cyclonedx-gomod $CDX_GOMOD_VERSION)"
  # -licenses: each module's licence, read from its source; without it every Go component arrives with none.
  go run "github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v$CDX_GOMOD_VERSION" \
    mod -json -licenses -output "$BOM_DIR/go.cdx.json" .
fi

if want maven && [ -f pom.xml ]; then
  echo "CycloneDX: maven (cyclonedx-maven-plugin $CDX_MAVEN_VERSION)"
  mvn -B -q --strict-checksums "org.cyclonedx:cyclonedx-maven-plugin:$CDX_MAVEN_VERSION:makeAggregateBom" \
    -DoutputFormat=json -DoutputName=bom
  cp target/bom.json "$BOM_DIR/maven.cdx.json"
fi

shopt -s nullglob
BOMS=("$BOM_DIR"/*.cdx.json)
if [ "${#BOMS[@]}" -eq 0 ]; then
  setup_failed "No supported manifest found under '$SCAN_PATH'. Supported: package-lock.json, yarn.lock or pnpm-lock.yaml (npm), requirements.txt / poetry.lock / Pipfile.lock (python), go.mod (go), pom.xml (maven)."
fi

SBOM="$OUT_DIR/sbom.cdx.json"
if [ "${#BOMS[@]}" -eq 1 ]; then
  cp "${BOMS[0]}" "$SBOM"
else
  # A components-only merge (deduplicated by purl): the ingest reads name, version, purl and licences, nothing else.
  # A component nested under another is read too, and lifted to the top level.
  jq -s 'def flat: .[]? | (del(.components), ((.components // []) | flat));
  {
    bomFormat: "CycloneDX",
    specVersion: (.[0].specVersion // "1.5"),
    version: 1,
    components: (map([(.components // []) | flat]) | add
                 | unique_by(.purl // (.name + "@" + .version)))
  }' "${BOMS[@]}" > "$SBOM"
fi

COUNT=$(jq '(.components // []) | length' "$SBOM")
echo "CycloneDX $(jq -r '.specVersion // "?"' "$SBOM"): $COUNT components from ${#BOMS[@]} generator(s)."
if [ "$COUNT" -eq 0 ]; then
  setup_failed "The generated SBOM has 0 components: nothing to ingest. Install the dependencies (for example 'npm ci') before this step."
fi

# ── Upload ─────────────────────────────────────────────────────────────────────────────────────────────────────────
PAYLOAD="$TMP_DIR/valystrum-sbom-payload.json"
RESPONSE="$TMP_DIR/valystrum-sbom-response.json"
# A complete bill carries where its run stands, so Valystrum ignores one from an older run that finishes last: the
# run's sequence, and the commit's time (Valystrum counts a time past its clock as now).
COMMITTED_AT="$(git show -s --format=%cI HEAD 2>/dev/null || true)"
# And its branch beside the default branch: only a run of the default branch removes components (another branch's bill
# is not the source's).
BRANCH="${VALYSTRUM_BRANCH:-}"
DEFAULT_BRANCH="${VALYSTRUM_DEFAULT_BRANCH:-}"
if [ -z "$DEFAULT_BRANCH" ]; then
  DEFAULT_BRANCH="$(git symbolic-ref --short -q refs/remotes/origin/HEAD 2>/dev/null || true)"
  DEFAULT_BRANCH="${DEFAULT_BRANCH#origin/}"
fi
if [ -z "$DEFAULT_BRANCH" ]; then
  DEFAULT_BRANCH="$(GIT_TERMINAL_PROMPT=0 git ls-remote --symref origin HEAD 2>/dev/null | awk '$1 == "ref:" { sub("^refs/heads/", "", $2); print $2; exit }' || true)"
fi
if [ "$COMPLETE" = "true" ] && { [ -z "$BRANCH" ] || [ -z "$DEFAULT_BRANCH" ]; }; then
  echo "The branch (VALYSTRUM_BRANCH) or the default branch (VALYSTRUM_DEFAULT_BRANCH) is unknown: Valystrum adds these components and removes none."
fi
jq -c --arg source "$SOURCE" --arg asset "$ASSET" --arg complete "$COMPLETE" \
  --arg committedAt "$COMMITTED_AT" --argjson sequence "${SEQUENCE:-null}" \
  --arg branch "$BRANCH" --arg defaultBranch "$DEFAULT_BRANCH" \
  '{source: $source, sbom: .} + (if $asset == "" then {} else {assetRef: $asset} end)
   + (if $complete == "true" then {complete: true}
        + (if $sequence == null then {} else {sequence: $sequence} end)
        + (if $committedAt == "" then {} else {committedAt: $committedAt} end)
        + (if $branch == "" then {} else {branch: $branch} end)
        + (if $defaultBranch == "" then {} else {defaultBranch: $defaultBranch} end)
      else {} end)
   + ($ENV | if (.VALYSTRUM_REPOSITORY_PROVIDER // "") == "" or (.VALYSTRUM_REPOSITORY_ID // "") == "" then {}
      else {repositoryProvider: .VALYSTRUM_REPOSITORY_PROVIDER, repositoryId: .VALYSTRUM_REPOSITORY_ID} end)' \
  "$SBOM" > "$PAYLOAD"

# Stamped HMAC-SHA256: the digest covers "<unix seconds>.<body>",
# over the exact bytes curl sends (--data-binary is verbatim). The platform
# accepts a stamp within five minutes and once, so every attempt signs
# afresh: a resent signature is refused as already used. The pause between
# attempts is at least a second, so each attempt carries a new stamp.
# Retries are safe: ingest upserts on (org, name, version, source), and a
# complete bill sent twice removes nothing the first did not.
for ATTEMPT in 1 2 3 4; do
  : > "$RESPONSE"  # curl leaves -o untouched when nothing answers: no earlier attempt's body in the error
  T=$(date +%s)
  SIGNATURE=$( { printf '%s.' "$T"; cat "$PAYLOAD"; } | openssl dgst -sha256 -hmac "$INGEST_SECRET" | awk '{print $NF}')
  CODE=$(curl -sS --max-time 120 --connect-timeout 10 \
    -o "$RESPONSE" -w '%{http_code}' \
    -X POST "$INGEST_URL" \
    -H 'content-type: application/json' \
    -H "x-cs-signature: t=$T,v1=$SIGNATURE" \
    --data-binary @"$PAYLOAD") || CODE="000"
  # Retried as curl's own retry did: no answer, 408, 429 and 5xx.
  case "$CODE" in 000|408|429|5??) ;; *) break ;; esac
  if [ "$ATTEMPT" -lt 4 ]; then sleep $((1 << (ATTEMPT - 1))); fi
done

if [ "$CODE" != "201" ] && [ "$CODE" != "200" ]; then
  setup_failed "Valystrum ingest failed (HTTP $CODE): $(head -c 500 "$RESPONSE" 2>/dev/null | LC_ALL=C tr -c '[:print:]' '?' | sed 's/##/#%23/g; s/::/:%3A/g')"
fi

INGESTED=$(jq -r '.data.ingested // 0' "$RESPONSE")
REMOVED=$(jq -r '.data.removed // 0' "$RESPONSE")
SKIPPED=$(jq -j '.data.skipped // empty' "$RESPONSE" | LC_ALL=C tr -c '[:print:]' '?' | sed 's/##/#%23/g; s/::/:%3A/g')
if [ -n "$SKIPPED" ]; then echo "Valystrum: $SKIPPED"; fi
printf 'VALYSTRUM_COMPONENTS=%s\nVALYSTRUM_REMOVED=%s\n' "$INGESTED" "$REMOVED" > "$OUT_DIR/valystrum-sbom.env"
# shellcheck disable=SC2016  # Markdown backticks, not a command
printf '### Valystrum SBOM\n\nIngested **%s** components as source `%s`; removed **%s** the SBOM no longer lists.\n' "$INGESTED" "$SOURCE" "$REMOVED" > "$SUMMARY"
if [ "$ANNOTATIONS" = "azure" ]; then
  echo "##vso[task.setvariable variable=VALYSTRUM_COMPONENTS]$INGESTED"
  echo "##vso[task.setvariable variable=VALYSTRUM_REMOVED]$REMOVED"
  echo "##vso[task.uploadsummary]$SUMMARY"
fi
echo "Ingested $INGESTED components into Valystrum as source '$SOURCE'; removed $REMOVED it no longer lists."
