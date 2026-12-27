#!/usr/bin/env bash
# Offline regression cases for image_registry.sh (AZURE #134; the AWS
# sibling's are AWS #174). docker, az and the signature verifier are mocks;
# nothing reaches a registry or Azure.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SUT="${SCRIPT_DIR}/image_registry.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

for command in jq sha256sum od; do
  command -v "$command" > /dev/null || { echo "Missing required test command: ${command}" >&2; exit 1; }
done

REPO="cnavendor.azurecr.io/cna-vendor/cna"
# A registry created with a domain name label scope has a hashed login server.
DNL_REPO="cnavendor-abc123.azurecr.io/cna"
FAILURES=0
pass() { echo "ok - $1"; }
bad() { echo "FAIL - $1" >&2; FAILURES=$((FAILURES + 1)); }

# Registry fixtures: an index whose attestation manifest carries an SPDX layer.
mkdir -p "$WORK/registry" "$WORK/bin"
printf '%s' '{"layers":[{"annotations":{"in-toto.io/predicate-type":"https://spdx.dev/Document"}},{"annotations":{"in-toto.io/predicate-type":"https://slsa.dev/provenance/v0.2"}}]}' > "$WORK/registry/att-sbom"
printf '%s' '{"layers":[{"annotations":{"in-toto.io/predicate-type":"https://slsa.dev/provenance/v0.2"}}]}' > "$WORK/registry/att-nosbom"
digest_of() { echo "sha256:$(sha256sum < "$1" | cut -d' ' -f1)"; }
ATT_SBOM="$(digest_of "$WORK/registry/att-sbom")"
ATT_NOSBOM="$(digest_of "$WORK/registry/att-nosbom")"
IMG_AMD="sha256:$(printf '%064d' 0)"
IMG_ARM="sha256:$(printf '%064d' 1)"
make_index() { # <name> <attestation digest or empty>
  if [ -n "$2" ]; then
    printf '{"manifests":[{"digest":"%s","platform":{"os":"linux","architecture":"amd64"}},{"digest":"%s","platform":{"os":"unknown","architecture":"unknown"},"annotations":{"vnd.docker.reference.type":"attestation-manifest","vnd.docker.reference.digest":"%s"}}]}' "$IMG_AMD" "$2" "$IMG_AMD" > "$WORK/registry/$1"
  else
    printf '{"manifests":[{"digest":"%s","platform":{"os":"linux","architecture":"amd64"}}]}' "$IMG_AMD" > "$WORK/registry/$1"
  fi
}
# Two platforms; each attestation manifest names its image. <arm64 attestation>.
make_multi() { # <name> <arm64 attestation digest>
  printf '{"manifests":[{"digest":"%s","platform":{"os":"linux","architecture":"amd64"}},{"digest":"%s","platform":{"os":"linux","architecture":"arm64","variant":"v8"}},{"digest":"%s","platform":{"os":"unknown","architecture":"unknown"},"annotations":{"vnd.docker.reference.type":"attestation-manifest","vnd.docker.reference.digest":"%s"}},{"digest":"%s","platform":{"os":"unknown","architecture":"unknown"},"annotations":{"vnd.docker.reference.type":"attestation-manifest","vnd.docker.reference.digest":"%s"}}]}' \
    "$IMG_AMD" "$IMG_ARM" "$ATT_SBOM" "$IMG_AMD" "$2" "$IMG_ARM" > "$WORK/registry/$1"
}
make_index good "$ATT_SBOM"
make_index nosbom "$ATT_NOSBOM"
make_index noatt ""
GOOD="$(digest_of "$WORK/registry/good")"
NOSBOM="$(digest_of "$WORK/registry/nosbom")"
NOATT="$(digest_of "$WORK/registry/noatt")"
printf '%s' '{"layers":[{"annotations":{"in-toto.io/predicate-type":"https://spdx.dev/Document"}}],"arm":1}' > "$WORK/registry/att-sbom-arm"
ATT_SBOM_ARM="$(digest_of "$WORK/registry/att-sbom-arm")"
cp "$WORK/registry/att-sbom-arm" "$WORK/registry/$ATT_SBOM_ARM"
make_multi multi "$ATT_SBOM_ARM"
make_multi multi-armnosbom "$ATT_NOSBOM"
# Both SPDX attestations name the amd64 image; arm64 has none of its own.
printf '{"manifests":[{"digest":"%s","platform":{"os":"linux","architecture":"amd64"}},{"digest":"%s","platform":{"os":"linux","architecture":"arm64","variant":"v8"}},{"digest":"%s","platform":{"os":"unknown","architecture":"unknown"},"annotations":{"vnd.docker.reference.type":"attestation-manifest","vnd.docker.reference.digest":"%s"}},{"digest":"%s","platform":{"os":"unknown","architecture":"unknown"},"annotations":{"vnd.docker.reference.type":"attestation-manifest","vnd.docker.reference.digest":"%s"}}]}' \
  "$IMG_AMD" "$IMG_ARM" "$ATT_SBOM" "$IMG_AMD" "$ATT_SBOM_ARM" "$IMG_AMD" > "$WORK/registry/multi-samelink"
# Attestations only: no runnable image.
printf '{"manifests":[{"digest":"%s","platform":{"os":"unknown","architecture":"unknown"},"annotations":{"vnd.docker.reference.type":"attestation-manifest","vnd.docker.reference.digest":"%s"}}]}' \
  "$ATT_SBOM" "$IMG_AMD" > "$WORK/registry/attonly"
# Two runnable images, one with no platform, both with a linked SPDX attestation.
printf '{"manifests":[{"digest":"%s","platform":{"os":"linux","architecture":"amd64"}},{"digest":"%s"},{"digest":"%s","platform":{"os":"unknown","architecture":"unknown"},"annotations":{"vnd.docker.reference.type":"attestation-manifest","vnd.docker.reference.digest":"%s"}},{"digest":"%s","platform":{"os":"unknown","architecture":"unknown"},"annotations":{"vnd.docker.reference.type":"attestation-manifest","vnd.docker.reference.digest":"%s"}}]}' \
  "$IMG_AMD" "$IMG_ARM" "$ATT_SBOM" "$IMG_AMD" "$ATT_SBOM_ARM" "$IMG_ARM" > "$WORK/registry/multi-noplatform"
for fixture in multi-samelink attonly multi-noplatform; do
  cp "$WORK/registry/$fixture" "$WORK/registry/$(digest_of "$WORK/registry/$fixture")"
done
SAMELINK="$(digest_of "$WORK/registry/multi-samelink")"
ATTONLY="$(digest_of "$WORK/registry/attonly")"
NOPLATFORM="$(digest_of "$WORK/registry/multi-noplatform")"
# Two images whose platforms normalise alike (arm64 vs arm64/v8.0), and an
# index with buildx-normalised keys (arm/7 -> arm/v7, x86_64 -> amd64).
make_pair() { # <name> <first platform json> <second platform json>
  printf '{"manifests":[{"digest":"%s","platform":%s},{"digest":"%s","platform":%s},{"digest":"%s","platform":{"os":"unknown","architecture":"unknown"},"annotations":{"vnd.docker.reference.type":"attestation-manifest","vnd.docker.reference.digest":"%s"}},{"digest":"%s","platform":{"os":"unknown","architecture":"unknown"},"annotations":{"vnd.docker.reference.type":"attestation-manifest","vnd.docker.reference.digest":"%s"}}]}' \
    "$IMG_AMD" "$2" "$IMG_ARM" "$3" "$ATT_SBOM" "$IMG_AMD" "$ATT_SBOM_ARM" "$IMG_ARM" > "$WORK/registry/$1"
  cp "$WORK/registry/$1" "$WORK/registry/$(digest_of "$WORK/registry/$1")"
}
make_pair dupkey '{"os":"linux","architecture":"arm64"}' '{"os":"linux","architecture":"arm64","variant":"v8.0"}'
make_pair aliases '{"os":"linux","architecture":"x86_64"}' '{"os":"linux","architecture":"arm","variant":"7"}'
DUPKEY="$(digest_of "$WORK/registry/dupkey")"
ALIASES="$(digest_of "$WORK/registry/aliases")"
MULTI="$(digest_of "$WORK/registry/multi")"
MULTI_ARMNOSBOM="$(digest_of "$WORK/registry/multi-armnosbom")"
cp "$WORK/registry/multi" "$WORK/registry/$MULTI"
cp "$WORK/registry/multi-armnosbom" "$WORK/registry/$MULTI_ARMNOSBOM"
cp "$WORK/registry/good" "$WORK/registry/$GOOD"
cp "$WORK/registry/nosbom" "$WORK/registry/$NOSBOM"
cp "$WORK/registry/noatt" "$WORK/registry/$NOATT"
cp "$WORK/registry/att-sbom" "$WORK/registry/$ATT_SBOM"
cp "$WORK/registry/att-nosbom" "$WORK/registry/$ATT_NOSBOM"

# The mock registry serves by digest; MOCK_SERVE_AS swaps in other bytes (a
# registry returning content that does not match the pinned digest) and
# MOCK_NEWLINE appends the newline `imagetools --raw` may add. `login` keeps
# what it read on stdin, so the cases can see where the token went.
cat > "$WORK/bin/docker" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$MOCK_LOG"
if [ "$1 $2 $3 $4" = "buildx imagetools inspect --raw" ]; then
  digest="${5##*@}"
  [ -n "${MOCK_SERVE_AS:-}" ] && digest="$MOCK_SERVE_AS"
  [ -f "$MOCK_REGISTRY/$digest" ] || exit 1
  cat "$MOCK_REGISTRY/$digest"
  [ "${MOCK_NEWLINE:-0}" = 1 ] && echo
  exit 0
fi
# `--format '{{json .SBOM}}'`: the decoded SBOM; MOCK_SBOM_PAYLOAD replaces it
# (a blob that is missing, unreadable or not SPDX).
if [ "$1 $2 $3" = "buildx imagetools inspect" ] && [ "${5:-}" = "--format" ]; then
  if [ -n "${MOCK_SBOM_PAYLOAD:-}" ]; then
    [ "$MOCK_SBOM_PAYLOAD" = fail ] && exit 1
    printf '%s\n' "$MOCK_SBOM_PAYLOAD"
  else
    printf '%s\n' '{"linux/amd64":{"SPDX":{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT"}}}'
  fi
  exit 0
fi
[ "$1" = login ] && { cat > "$MOCK_STDIN"; exit 0; }
exit 9
MOCK
# `az acr login --expose-token` reports the login server it resolved;
# MOCK_LOGIN_SERVER makes it report another one.
cat > "$WORK/bin/az" <<'MOCK'
#!/usr/bin/env bash
printf 'az %s\n' "$*" >> "$MOCK_LOG"
name=""
while [ "$#" -gt 0 ]; do
  [ "$1" = "--name" ] && { name="$2"; shift; }
  shift
done
printf '{"accessToken":"%s","loginServer":"%s"}\n' "$MOCK_TOKEN" "${MOCK_LOGIN_SERVER:-$name}"
MOCK
cat > "$WORK/bin/verify" <<'MOCK'
#!/usr/bin/env bash
printf 'verify %s\n' "$*" >> "$MOCK_LOG"
MOCK
chmod +x "$WORK/bin/"*

export DOCKER_BIN="$WORK/bin/docker" AZ_BIN="$WORK/bin/az" VERIFY_SIGNATURE_BIN="$WORK/bin/verify"
export MOCK_REGISTRY="$WORK/registry" MOCK_LOG="$WORK/log" MOCK_STDIN="$WORK/stdin" MOCK_TOKEN="acr-token-not-on-argv"
unset VENDOR_ACR_REPOSITORY IMAGE_REGISTRY_FALLBACK REGISTRY_FALLBACK_INPUT DEPLOY_MODE CATALOG_DIR EFFECTIVE_API_IMAGE EFFECTIVE_WEB_IMAGE MOCK_SERVE_AS MOCK_NEWLINE MOCK_LOGIN_SERVER MOCK_SBOM_PAYLOAD

canonical() { echo "docker.io/acme/cna:$1-sha-abc1234@$2"; }
run() { : > "$MOCK_LOG"; : > "$MOCK_STDIN"; bash "$SUT" "$@" 2> "$WORK/err"; }

# --- resolve-repository ---
[ "$(run resolve-repository)" = "" ] && pass "unset means Docker Hub" || bad "unset means Docker Hub"
[ "$(VENDOR_ACR_REPOSITORY="$REPO" run resolve-repository)" = "$REPO" ] && pass "configured ACR repository" || bad "configured ACR repository"
[ "$(VENDOR_ACR_REPOSITORY="$DNL_REPO" run resolve-repository)" = "$DNL_REPO" ] && pass "domain-name-label login server accepted" || bad "domain-name-label login server"
[ "$(VENDOR_ACR_REPOSITORY="$REPO" IMAGE_REGISTRY_FALLBACK=dockerhub run resolve-repository)" = "" ] && pass "explicit fallback selects Docker Hub" || bad "explicit fallback"
VENDOR_ACR_REPOSITORY="$REPO" IMAGE_REGISTRY_FALLBACK=true run resolve-repository > /dev/null && bad "unknown fallback value accepted" || pass "unknown fallback value refused"
[ "$(VENDOR_ACR_REPOSITORY="$REPO" REGISTRY_FALLBACK_INPUT=dockerhub run resolve-repository)" = "" ] && pass "per-run fallback input selects Docker Hub" || bad "per-run fallback input"
[ "$(VENDOR_ACR_REPOSITORY="$REPO" REGISTRY_FALLBACK_INPUT=none run resolve-repository)" = "$REPO" ] && pass "per-run input none keeps ACR" || bad "per-run input none"
[ "$(VENDOR_ACR_REPOSITORY="$REPO" REGISTRY_FALLBACK_INPUT=none IMAGE_REGISTRY_FALLBACK=dockerhub run resolve-repository)" = "" ] && pass "per-run none defers to the standing variable" || bad "per-run none defers"
VENDOR_ACR_REPOSITORY="$REPO" REGISTRY_FALLBACK_INPUT=acr run resolve-repository > /dev/null && bad "unknown per-run fallback accepted" || pass "unknown per-run fallback refused"
VENDOR_ACR_REPOSITORY="$REPO" REGISTRY_FALLBACK_INPUT=acr IMAGE_REGISTRY_FALLBACK=dockerhub run resolve-repository > /dev/null && bad "unknown per-run fallback masked by the variable" || pass "unknown per-run fallback refused even with the variable set"
[ "$(VENDOR_ACR_REPOSITORY="docker.io/acme/cna" REGISTRY_FALLBACK_INPUT=dockerhub run resolve-repository)" = "" ] && pass "per-run fallback works while the ACR variable is malformed" || bad "per-run fallback with a malformed ACR variable"
VENDOR_ACR_REPOSITORY="$REPO" REGISTRY_FALLBACK_INPUT=dockerhub IMAGE_REGISTRY_FALLBACK=true run resolve-repository > /dev/null && bad "invalid standing fallback accepted under the per-run input" || pass "invalid standing fallback refused even with the per-run input"
VENDOR_ACR_REPOSITORY="docker.io/acme/cna" run resolve-repository > /dev/null && bad "Docker Hub repository accepted as ACR" || pass "non-ACR repository refused"
VENDOR_ACR_REPOSITORY="123456789012.dkr.ecr.us-east-1.amazonaws.com/cna" run resolve-repository > /dev/null && bad "ECR repository accepted as ACR" || pass "ECR repository refused"
VENDOR_ACR_REPOSITORY="cnavendor.azurecr.io" run resolve-repository > /dev/null && bad "login server without a repository accepted" || pass "login server without a repository refused"

mkdir -p "$WORK/catalog"
API="$(canonical api "$GOOD")" WEB="$(canonical web "$GOOD")"
printf '{"api_image":"%s","web_image":"%s"}' "$API" "$WEB" > "$WORK/catalog/old-v1.json"
echo 'not json' > "$WORK/catalog/broken.json"
rollback() { DEPLOY_MODE=rollback CATALOG_DIR="$WORK/catalog" EFFECTIVE_API_IMAGE="$API" EFFECTIVE_WEB_IMAGE="$WEB" VENDOR_ACR_REPOSITORY="$REPO" run resolve-repository; }
[ "$(rollback)" = "" ] && pass "rollback to a v1-era release uses Docker Hub" || bad "rollback to v1-era release"
printf '{"api_image":"%s","web_image":"%s","image_repository":"%s"}' "$API" "$WEB" "$REPO" > "$WORK/catalog/old-v1.json"
[ "$(rollback)" = "$REPO" ] && pass "rollback uses the recorded registry" || bad "rollback recorded registry"
printf '{"api_image":"%s","web_image":"%s"}' "$API" "$WEB" > "$WORK/catalog/other.json"
rollback > /dev/null && bad "conflicting rollback registries accepted" || pass "conflicting rollback registries refused"

# --- effective-ref ---
[ "$(run effective-ref "$API" "$REPO")" = "$REPO:api-sha-abc1234@$GOOD" ] && pass "ACR reference keeps tag and digest" || bad "effective-ref ACR"
[ "$(run effective-ref "$API" "$DNL_REPO")" = "$DNL_REPO:api-sha-abc1234@$GOOD" ] && pass "domain-name-label ACR reference keeps tag and digest" || bad "effective-ref DNL ACR"
[ "$(run effective-ref "$API" "")" = "$API" ] && pass "Docker Hub reference unchanged" || bad "effective-ref Docker Hub"
run effective-ref "docker.io/acme/cna:api-sha-abc1234" "$REPO" > /dev/null && bad "tag-only reference accepted" || pass "tag-only reference refused"

# --- verify ---
run verify api "$API" "$REPO" > /dev/null && grep -qx "verify api $REPO:api-sha-abc1234@$GOOD" "$MOCK_LOG" \
  && pass "verified ACR copy goes to the signature verifier by its ACR reference" || bad "verify good ACR copy"
MOCK_NEWLINE=1 run verify api "$API" "$REPO" > /dev/null && pass "one trailing newline from imagetools tolerated" || bad "trailing newline"
MOCK_SERVE_AS="$NOSBOM" run verify api "$API" "$REPO" > /dev/null && bad "digest mismatch accepted" || pass "digest mismatch refused"
grep -q '^verify ' "$MOCK_LOG" && bad "signature checked after digest mismatch" || pass "nothing verified after a digest mismatch"
run verify api "$(canonical api "$NOSBOM")" "$REPO" > /dev/null && bad "missing SBOM accepted" || pass "missing SBOM refused"
MOCK_SBOM_PAYLOAD='{"linux/amd64":{}}' run verify api "$API" "$REPO" > /dev/null && bad "annotated SBOM with no SPDX payload accepted" || pass "annotated SBOM with no SPDX payload refused"
grep -q '^verify ' "$MOCK_LOG" && bad "signature checked after an empty SBOM payload" || pass "nothing verified after an empty SBOM payload"
TWO_SPDX='{"linux/amd64":{"SPDX":{"spdxVersion":"SPDX-2.3"}},"linux/arm64":{"SPDX":{"spdxVersion":"SPDX-2.3"}}}'
MOCK_SBOM_PAYLOAD="$TWO_SPDX" run verify api "$(canonical api "$MULTI")" "$REPO" > /dev/null && pass "every platform with its own SBOM accepted" || bad "multi-platform with every SBOM"
MOCK_SBOM_PAYLOAD="$TWO_SPDX" run verify api "$(canonical api "$MULTI_ARMNOSBOM")" "$REPO" > /dev/null && bad "a platform without an SBOM attestation accepted" || pass "a platform without an SBOM attestation refused"
grep -q '^verify ' "$MOCK_LOG" && bad "signature checked with a platform missing its SBOM" || pass "nothing verified with a platform missing its SBOM"
MOCK_SBOM_PAYLOAD='{"linux/amd64":{"SPDX":{"spdxVersion":"SPDX-2.3"}},"linux/arm64":{}}' run verify api "$(canonical api "$MULTI")" "$REPO" > /dev/null && bad "a platform without an SPDX payload accepted" || pass "a platform without an SPDX payload refused"
MOCK_SBOM_PAYLOAD="$TWO_SPDX" run verify api "$(canonical api "$MULTI_ARMNOSBOM")" "" > /dev/null && bad "Docker Hub: a platform without an SBOM accepted" || pass "Docker Hub: a platform without an SBOM refused"
for mode in "$REPO" ""; do
  label="${mode:+ACR}"; label="${label:-Docker Hub}"
  for case in "$SAMELINK|two SBOMs linked to one image" "$ATTONLY|an attestation-only index" "$NOPLATFORM|a runnable image with no platform"; do
    fixture="${case%%|*}" what="${case#*|}"
    MOCK_SBOM_PAYLOAD="$TWO_SPDX" run verify api "$(canonical api "$fixture")" "$mode" > /dev/null \
      && bad "${label}: ${what} accepted" || pass "${label}: ${what} refused"
    grep -q '^verify ' "$MOCK_LOG" && bad "${label}: signature checked for ${what}" || pass "${label}: nothing verified for ${what}"
  done
  MOCK_SBOM_PAYLOAD="$TWO_SPDX" run verify api "$(canonical api "$NOPLATFORM")" "$mode" > /dev/null || true
  grep -q "with no platform" "$WORK/err" && pass "${label}: the unplatformed image is named as the reason" || bad "${label}: unplatformed image refused for another reason"
done
MOCK_SBOM_PAYLOAD='{"linux/arm64":{"SPDX":{"spdxVersion":"SPDX-2.3"}}}' run verify api "$(canonical api "$DUPKEY")" "$REPO" > /dev/null \
  && bad "two images under one normalised platform accepted" || pass "two images under one normalised platform refused"
grep -q "more than one image manifest for platform linux/arm64" "$WORK/err" && pass "the shared platform key is named" || bad "duplicate key refused for another reason"
MOCK_SBOM_PAYLOAD='{"linux/amd64":{"SPDX":{"spdxVersion":"SPDX-2.3"}},"linux/arm/v7":{"SPDX":{"spdxVersion":"SPDX-2.3"}}}' run verify api "$(canonical api "$ALIASES")" "$REPO" > /dev/null \
  && pass "x86_64 and arm/7 matched to buildx's amd64 and arm/v7 keys" || bad "normalised aliases"
MOCK_SBOM_PAYLOAD=fail run verify api "$API" "$REPO" > /dev/null && bad "unreadable SBOM blob accepted" || pass "unreadable SBOM blob refused"
MOCK_SBOM_PAYLOAD='{"linux/amd64":{"SPDX":{"spdxVersion":3}}}' run verify api "$API" "$REPO" > /dev/null && bad "non-SPDX payload accepted" || pass "non-SPDX payload refused"
run verify api "$API" "$REPO" > /dev/null && grep -qx "buildx imagetools inspect $REPO:api-sha-abc1234@$GOOD --format {{json .SBOM}}" "$MOCK_LOG" \
  && pass "SBOM payload read from the ACR copy" || bad "SBOM payload read from the ACR copy"
run verify api "$(canonical api "$NOATT")" "$REPO" > /dev/null && bad "missing attestation accepted" || pass "missing attestation refused"
run verify api "$(canonical api "sha256:$(printf '%064d' 7)")" "$REPO" > /dev/null && bad "unreachable digest accepted" || pass "unreachable digest refused, no Docker Hub retry"
grep -q 'docker.io' "$MOCK_LOG" && bad "Docker Hub contacted in ACR mode" || pass "Docker Hub never contacted in ACR mode"
run verify api "$API" "" > /dev/null && grep -qx "verify api $API" "$MOCK_LOG" \
  && grep -qx "buildx imagetools inspect --raw $API" "$MOCK_LOG" \
  && grep -qx "buildx imagetools inspect --raw docker.io/acme/cna@$ATT_SBOM" "$MOCK_LOG" \
  && pass "Docker Hub mode compares the digest and reads the SBOM before the signature" || bad "verify Docker Hub mode"
run verify api "$(canonical api "$NOSBOM")" "" > /dev/null && bad "missing SBOM accepted in Docker Hub mode" || pass "missing SBOM refused in Docker Hub mode"
MOCK_SERVE_AS="$NOSBOM" run verify api "$API" "" > /dev/null && bad "Docker Hub digest mismatch accepted" || pass "Docker Hub digest mismatch refused"
grep -q '^verify ' "$MOCK_LOG" && bad "signature checked after a Docker Hub digest mismatch" || pass "nothing verified after a Docker Hub digest mismatch"
run verify cli "docker.io/acme/cna:sha-abc1234@$GOOD" "$REPO" > /dev/null && grep -qx "verify cli $REPO:sha-abc1234@$GOOD" "$MOCK_LOG" \
  && pass "the CLI (no role prefix) is verified in ACR" || bad "verify CLI in ACR"

# --- login ---
run login "$REPO" > /dev/null && grep -qx "az acr login --name cnavendor.azurecr.io --expose-token --output json --only-show-errors" "$MOCK_LOG" \
  && grep -qx "login --username 00000000-0000-0000-0000-000000000000 --password-stdin cnavendor.azurecr.io" "$MOCK_LOG" \
  && pass "ACR login exchanges a token for the repository's login server" || bad "login"
[ "$(cat "$MOCK_STDIN")" = "$MOCK_TOKEN" ] && pass "the token reaches docker on stdin" || bad "token not on stdin"
grep -q "$MOCK_TOKEN" "$MOCK_LOG" && bad "the token appeared on a command line" || pass "the token is on no command line"
run login "$DNL_REPO" > /dev/null && grep -qx "login --username 00000000-0000-0000-0000-000000000000 --password-stdin cnavendor-abc123.azurecr.io" "$MOCK_LOG" \
  && pass "domain-name-label login server logged in as itself" || bad "login DNL"
MOCK_LOGIN_SERVER="other.azurecr.io" run login "$REPO" > /dev/null && bad "login to a different resolved server accepted" || pass "login to a different resolved server refused"
grep -q '^login ' "$MOCK_LOG" && bad "docker login ran after a server mismatch" || pass "no docker login after a server mismatch"
run login "" > /dev/null && [ ! -s "$MOCK_LOG" ] && pass "Docker Hub mode logs in to nothing" || bad "login Docker Hub mode"

if [ "$FAILURES" -ne 0 ]; then
  echo "${FAILURES} image_registry.sh case(s) failed" >&2
  exit 1
fi
echo "All image_registry.sh cases passed"
