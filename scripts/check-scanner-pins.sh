#!/usr/bin/env bash
# Release check: the Dockerfile must build Trivy and Grype from a pinned source tag and commit, on
# a Go builder image pinned by digest (#482, #483).
# Usage: scripts/check-scanner-pins.sh [--remote] [Dockerfile]   (default: ./Dockerfile)
# Expects, for each scanner:
#   - a comment line "# trivy vX.Y.Z" / "# grype vX.Y.Z",
#   - a stage "FROM gobuild AS <name>",
#   - "ARG <NAME>_VERSION=vX.Y.Z" equal to the comment, and "ARG <NAME>_COMMIT=<40 hex>",
#   - a "git clone ... --branch "$<NAME>_VERSION" https://github.com/<repo>.git" line,
#   - a check that the clone's HEAD equals $<NAME>_COMMIT.
# The grype stage also pins the ar fork (#399): "ARG AR_FORK_COMMIT=<40 hex>", and a replace of
# github.com/blakesmith/ar by github.com/sbomify/ar@${AR_FORK_COMMIT}.
# Each scanner stage also forces golang.org/x/net (CVE-2026-97044, #520): "ARG X_NET_VERSION=vX.Y.Z"
# (the same version in both stages), a `go get "golang.org/x/net@${X_NET_VERSION}"` before the build,
# and a guard that fails the build unless `go version -m` on the binary reports that version.
# And a builder stage "FROM [--platform=...] golang:<v>-alpine@sha256:<64 hex> AS gobuild" with
# "ARG GO_VERSION=go<v>" equal to the image tag's Go release.
# --remote (needs network and git): also checks that each upstream tag resolves to the pinned commit
# (git ls-remote, the peeled commit for an annotated tag). Use it in the release steps.
set -euo pipefail

remote=0
if [ "${1:-}" = "--remote" ]; then
  remote=1
  shift
fi
dockerfile="${1:-Dockerfile}"
[ -f "$dockerfile" ] || { echo "error: $dockerfile not found" >&2; exit 2; }

fail=0
bad() { echo "FAIL: $*" >&2; fail=1; }

# The Go builder stage.
builder="$(grep -E '^FROM (--platform=[^ ]+ )?golang:[^ ]+ AS gobuild$' "$dockerfile" || true)"
if [ -z "$builder" ]; then
  bad "no 'FROM golang:... AS gobuild' builder stage in $dockerfile"
else
  image="$(printf '%s\n' "$builder" | sed -E 's/^FROM (--platform=[^ ]+ )?//; s/ AS gobuild$//')"
  if ! printf '%s\n' "$image" | grep -Eq '^golang:[0-9]+\.[0-9]+\.[0-9]+-alpine@sha256:[0-9a-f]{64}$'; then
    bad "Go builder is not pinned as golang:<X.Y.Z>-alpine@sha256:<64 hex>: $image"
  else
    tag_go="go$(printf '%s\n' "$image" | sed -E 's/^golang:([0-9.]+)-alpine@.*/\1/')"
    arg_go="$(grep -E '^ARG GO_VERSION=go[0-9]+\.[0-9]+\.[0-9]+$' "$dockerfile" | head -n1 | sed -E 's/^ARG GO_VERSION=//' || true)"
    if [ "$arg_go" != "$tag_go" ]; then
      bad "ARG GO_VERSION '${arg_go}' does not match the builder image ${tag_go}"
    else
      echo "ok: go builder ${tag_go} ${image}"
    fi
  fi
fi

check() {
  local name="$1" repo="$2" upper version arg commit ok=1
  upper="$(printf '%s' "$name" | tr '[:lower:]' '[:upper:]')"
  version="$(grep -E "^# ${name} v[0-9]+\.[0-9]+\.[0-9]+\$" "$dockerfile" | head -n1 | sed -E "s/^# ${name} //" || true)"
  if [ -z "$version" ]; then
    ok=0; bad "no '# ${name} vX.Y.Z' version comment in $dockerfile"
    return
  fi
  if ! grep -Eq "^FROM gobuild AS ${name}\$" "$dockerfile"; then
    ok=0; bad "no 'FROM gobuild AS ${name}' source-build stage in $dockerfile"
  fi
  arg="$(grep -E "^ARG ${upper}_VERSION=" "$dockerfile" | head -n1 | sed -E "s/^ARG ${upper}_VERSION=//" || true)"
  if [ "$arg" != "$version" ]; then
    ok=0; bad "ARG ${upper}_VERSION '${arg}' does not match the '# ${name} ${version}' comment"
  fi
  commit="$(grep -E "^ARG ${upper}_COMMIT=" "$dockerfile" | head -n1 | sed -E "s/^ARG ${upper}_COMMIT=//" || true)"
  if ! printf '%s' "$commit" | grep -Eq '^[0-9a-f]{40}$'; then
    ok=0; bad "ARG ${upper}_COMMIT is not a 40 hex commit: '${commit}'"
    return
  fi
  if ! grep -Fq "git clone --quiet --depth 1 --branch \"\$${upper}_VERSION\" https://github.com/${repo}.git" "$dockerfile"; then
    ok=0; bad "${name} is not cloned from https://github.com/${repo}.git at \$${upper}_VERSION"
  fi
  if ! grep -Fq "test \"\$(git rev-parse HEAD)\" = \"\$${upper}_COMMIT\"" "$dockerfile"; then
    ok=0; bad "${name} build does not check the clone against \$${upper}_COMMIT"
  fi
  if [ "$remote" = 1 ]; then
    local refs resolved
    refs="$(git ls-remote "https://github.com/${repo}.git" "refs/tags/${version}" "refs/tags/${version}^{}" || true)"
    resolved="$(printf '%s\n' "$refs" | awk -v t="refs/tags/${version}^{}" '$2 == t { print $1 }')"
    [ -n "$resolved" ] || resolved="$(printf '%s\n' "$refs" | awk -v t="refs/tags/${version}" '$2 == t { print $1 }')"
    if [ "$resolved" != "$commit" ]; then
      ok=0; bad "upstream ${repo} tag ${version} resolves to '${resolved}', the Dockerfile pins ${commit}"
    else
      echo "ok: upstream ${repo} ${version} is ${commit}"
    fi
  fi
  if [ "$ok" = 1 ]; then echo "ok: ${name} ${version} ${repo}@${commit}"; fi
}

check_ar_fork() {
  local fork
  fork="$(grep -E '^ARG AR_FORK_COMMIT=' "$dockerfile" | head -n1 | sed -E 's/^ARG AR_FORK_COMMIT=//' || true)"
  if ! printf '%s' "$fork" | grep -Eq '^[0-9a-f]{40}$'; then
    bad "ARG AR_FORK_COMMIT is not a 40 hex commit: '${fork}'"
    return
  fi
  if ! grep -Fq 'go mod edit -replace "github.com/blakesmith/ar=github.com/sbomify/ar@${AR_FORK_COMMIT}"' "$dockerfile"; then
    bad "grype build does not replace github.com/blakesmith/ar by github.com/sbomify/ar@\${AR_FORK_COMMIT}"
    return
  fi
  echo "ok: grype ar fork github.com/sbomify/ar@${fork}"
}

check_x_net() {
  local name="$1" stage ver
  # The text of the stage: from its FROM line to the next FROM line.
  stage="$(awk -v n="$name" '/^FROM /{ on = ($0 == "FROM gobuild AS " n) } on' "$dockerfile")"
  ver="$(printf '%s\n' "$stage" | grep -E '^ARG X_NET_VERSION=v[0-9]+\.[0-9]+\.[0-9]+$' | head -n1 | sed -E 's/^ARG X_NET_VERSION=//' || true)"
  if [ -z "$ver" ]; then
    bad "${name} stage has no 'ARG X_NET_VERSION=vX.Y.Z' pin"
    return
  fi
  if ! printf '%s\n' "$stage" | grep -Fq 'go get ' || ! printf '%s\n' "$stage" | grep -Fq '"golang.org/x/net@${X_NET_VERSION}"'; then
    bad "${name} build does not force golang.org/x/net@\${X_NET_VERSION} with go get"
    return
  fi
  if ! printf '%s\n' "$stage" | grep -Fq "go version -m /out/${name} | grep -Eq \"dep[[:space:]]+golang.org/x/net[[:space:]]+\${X_NET_VERSION}"; then
    bad "${name} build does not check that the binary reports golang.org/x/net \${X_NET_VERSION}"
    return
  fi
  echo "ok: ${name} forces golang.org/x/net ${ver}"
  XNET_VERSIONS="${XNET_VERSIONS:-} ${ver}"
}

XNET_VERSIONS=""
check trivy aquasecurity/trivy
check grype anchore/grype
check_ar_fork
check_x_net trivy
check_x_net grype
if [ "$(printf '%s\n' $XNET_VERSIONS | sort -u | wc -l | tr -d ' ')" -gt 1 ]; then
  bad "the trivy and grype stages pin different golang.org/x/net versions:${XNET_VERSIONS}"
fi
exit "$fail"
