#!/usr/bin/env bash
# Registry selection and verification for the core's digest-only registry
# catalog v2 (core CORE #355, AZURE #134). Azure-only: the AWS appliance reads
# the same catalog with its own registry (`registries.ecr`, AWS #174/#227) and
# keeps the same four subcommands, so the two stay mirrors.
#
# The canonical reference everywhere in this repository stays the Docker Hub
# form the core publishes in `images{}` + `digests{}`:
#   docker.io/<ns>/cna:<role>-sha-<7>@sha256:<64 hex>
# The digest is the image's identity in every registry: the core copies the
# image, its cosign signature bundles and its attestations (OCI referrers)
# into the vendor Azure Container Registry byte for byte and never re-signs.
# So the ACR reference is the same tag and digest under another repository,
# and it is verified there, against the copy the Container Apps will pull
# (in Docker Hub mode the same checks run on the canonical reference):
#   1. the manifest bytes the registry returns hash to the pinned digest
#      (compared, not assumed);
#   2. the index carries a BuildKit SPDX SBOM attestation (required from v2)
#      whose payload buildx fetches and decodes to an SPDX document;
#   3. verify_image_signature.sh — signature from IMAGE_SIGNING_IDENTITY,
#      SLSA provenance, and the role annotation when REQUIRE_SIGNED_IMAGE_ROLE
#      is `true` — on the ACR reference itself, because signatures stored as
#      referrers are registry-scoped.
#
# Subcommands:
#   resolve-repository
#       Prints the repository to deploy from, or nothing for Docker Hub.
#       VENDOR_ACR_REPOSITORY  empty = Docker Hub; else must be an ACR
#                              repository, <login server>/<repository>, where
#                              the login server is <name>.azurecr.io or a
#                              domain-name-label one, <name>-<hash>.azurecr.io.
#       REGISTRY_FALLBACK_INPUT  the run's `registry_fallback` input: `dockerhub`
#                                forces Docker Hub for this run; `none` or
#                                empty defers to IMAGE_REGISTRY_FALLBACK.
#       IMAGE_REGISTRY_FALLBACK  only the literal `dockerhub` forces Docker
#                                Hub (the contract's explicit fallback);
#                                empty = off; anything else fails.
#       DEPLOY_MODE, CATALOG_DIR, EFFECTIVE_API_IMAGE, EFFECTIVE_WEB_IMAGE
#                                a rollback deploys from the registry its
#                                release record names (`image_repository`;
#                                absent = a v1-era release = Docker Hub).
#   effective-ref <canonical> <repository>
#   verify <role> <canonical> <repository>
#   login <repository>
#
# Never falls back to Docker Hub on its own: a failed ACR pull or check fails.
set -euo pipefail

# The core's catalog v2 schema, registries.acr (core #355).
ACR_REPOSITORY_RE='^[a-z0-9]{5,50}(-[a-z0-9]{1,16})?\.azurecr\.io/[a-z0-9._/-]+$'
CANONICAL_RE='^docker\.io/[a-z0-9][a-z0-9_-]*/cna(:[A-Za-z0-9_.-]+)(@sha256:[0-9a-f]{64})$'
SBOM_PREDICATE='https://spdx.dev/Document'
# The fixed user name ACR documents for a token from `az acr login
# --expose-token`; the token itself is the password.
ACR_TOKEN_USERNAME='00000000-0000-0000-0000-000000000000'

DOCKER_BIN="${DOCKER_BIN:-docker}"
AZ_BIN="${AZ_BIN:-az}"
VERIFY_SIGNATURE_BIN="${VERIFY_SIGNATURE_BIN:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/verify_image_signature.sh}"

fail() {
  echo "::error::$*" >&2
  exit 1
}

check_repository() {
  local repository="$1"
  [[ -z "$repository" || "$repository" =~ $ACR_REPOSITORY_RE ]] \
    || fail "'${repository}' is not an ACR repository (<name>.azurecr.io/<repository> or <name>-<hash>.azurecr.io/<repository>)."
}

resolve_repository() {
  local configured="${VENDOR_ACR_REPOSITORY:-}" fallback="${IMAGE_REGISTRY_FALLBACK:-}"
  # Both fallback values are validated first; then the per-run choice
  # (dispatch input `registry_fallback`) wins over the standing variable, and
  # either one forces Docker Hub before the configured ACR repository is read,
  # so a forced fallback still works while that variable is misconfigured.
  case "${REGISTRY_FALLBACK_INPUT:-}" in
    ""|none|dockerhub) ;;
    *) fail "registry_fallback is '${REGISTRY_FALLBACK_INPUT}': expected 'none' or 'dockerhub'." ;;
  esac
  case "$fallback" in
    ""|dockerhub) ;;
    *) fail "IMAGE_REGISTRY_FALLBACK is '${fallback}': expected 'dockerhub' or unset. Refusing rather than guessing the registry." ;;
  esac
  if [ "${REGISTRY_FALLBACK_INPUT:-}" = dockerhub ]; then
    echo "::warning::registry_fallback=dockerhub: this run deploys from Docker Hub by explicit choice." >&2
    return 0
  fi
  if [ "$fallback" = dockerhub ]; then
    echo "::warning::IMAGE_REGISTRY_FALLBACK=dockerhub: deploying from Docker Hub by explicit choice." >&2
    return 0
  fi
  check_repository "$configured"
  if [ "${DEPLOY_MODE:-}" = "rollback" ]; then
    local dir="${CATALOG_DIR:?CATALOG_DIR is required for a rollback}" api="${EFFECTIVE_API_IMAGE:?}" web="${EFFECTIVE_WEB_IMAGE:?}"
    local found="" count=0 file value
    shopt -s nullglob
    for file in "$dir"/*.json; do
      # "match:<repository>" for a record of this release, nothing otherwise;
      # an unreadable record is skipped, as resolve_rollback_target.py does.
      value="$(jq -r --arg a "$api" --arg w "$web" \
        'if type == "object" and .api_image == $a and .web_image == $w then "match:" + ((.image_repository // "") | tostring) else empty end' \
        "$file" 2>/dev/null)" || continue
      [ -n "$value" ] || continue
      value="${value#match:}"
      if [ "$count" -gt 0 ] && [ "$value" != "$found" ]; then
        fail "The release catalog records the rollback target in more than one registry ('${found:-Docker Hub}' and '${value:-Docker Hub}'). Set IMAGE_REGISTRY_FALLBACK=dockerhub or repair the records."
      fi
      found="$value"
      count=$((count + 1))
    done
    if [ "$count" -gt 0 ]; then
      check_repository "$found"
      printf '%s\n' "$found"
      return 0
    fi
  fi
  printf '%s\n' "$configured"
}

effective_ref() {
  local canonical="$1" repository="$2"
  [[ "$canonical" =~ $CANONICAL_RE ]] || fail "'${canonical}' is not a pinned docker.io/<ns>/cna:<tag>@sha256:<64 hex> reference."
  local tag="${BASH_REMATCH[1]}" pinned="${BASH_REMATCH[2]}"
  check_repository "$repository"
  if [ -z "$repository" ]; then
    printf '%s\n' "$canonical"
  else
    printf '%s%s%s\n' "$repository" "$tag" "$pinned"
  fi
}

# Writes the registry's bytes for <repository>@<digest> to <file> and fails
# unless they hash to <digest>. `imagetools inspect --raw` may end the
# document with a newline the registry did not serve, so one trailing newline
# is also tried; nothing else is.
fetch_verified() {
  local reference="$1" digest="$2" file="$3" actual
  "$DOCKER_BIN" buildx imagetools inspect --raw "$reference" > "$file" \
    || fail "Could not read ${reference} from the registry (no automatic Docker Hub fallback)."
  actual="sha256:$(sha256sum < "$file" | cut -d' ' -f1)"
  if [ "$actual" != "$digest" ] && [ "$(tail -c1 "$file" | od -An -c | tr -d ' ')" = '\n' ]; then
    head -c -1 "$file" > "$file.trimmed" && mv "$file.trimmed" "$file"
    actual="sha256:$(sha256sum < "$file" | cut -d' ' -f1)"
  fi
  [ "$actual" = "$digest" ] || fail "${reference}: the registry returned content with digest ${actual}, not the pinned ${digest}."
}

# The same three checks in both modes (AZURE #134 follow-up): the digest the
# registry serves is compared, the SPDX SBOM is required and the signature is
# verified, on the reference that will be pulled -- the ACR copy, or the
# canonical Docker Hub image. Core has attached the SBOM (`--sbom true`) since
# 3c4ad7c (2026-07-23), before every schema floor (cf4d389, 9aab3d5, 44003d0),
# so every image that passes the floor carries one: unlike AWS (#174), Azure
# needs no catalog-v1 exemption, and none is taken.
verify() {
  local role="$1" canonical="$2" repository="$3" reference source digest index attestation where
  reference="$(effective_ref "$canonical" "$repository")"
  digest="${reference##*@}"
  source="${reference%@*}"
  source="${source%:*}"
  where="${repository:+ACR copy}"
  where="${where:-Docker Hub image}"
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  echo "${role}: comparing the ${where}'s digest with ${digest}"
  fetch_verified "$reference" "$digest" "$work/index.json"
  index="$work/index.json"
  # Every runnable platform in the index needs its own SPDX SBOM (AWS #174
  # parity): BuildKit links each attestation manifest to its image through
  # `vnd.docker.reference.digest`, so one platform's SBOM cannot stand in for
  # another's. Core builds one platform today; this holds if that changes.
  local platforms runnable spdx_of="" one target
  runnable="$(jq -r '[.manifests[]? | select(.annotations["vnd.docker.reference.type"] != "attestation-manifest") | select((.platform.os // "") != "unknown") | .digest] | .[]' "$index")"
  [ -n "$runnable" ] || fail "${role}: ${reference} lists no runnable image manifest."
  attestation="$(jq -r '[.manifests[]? | select(.annotations["vnd.docker.reference.type"] == "attestation-manifest") | .digest] | .[]' "$index")"
  [ -n "$attestation" ] || fail "${role}: ${reference} carries no BuildKit attestation manifest, so it has no SBOM; one is required."
  while IFS= read -r one; do
    [[ "$one" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "${role}: malformed attestation digest '${one}'."
    fetch_verified "${source}@${one}" "$one" "$work/attestation.json"
    if jq -e --arg p "$SBOM_PREDICATE" 'any(.layers[]?; .annotations["in-toto.io/predicate-type"] == $p)' "$work/attestation.json" > /dev/null; then
      target="$(jq -r --arg d "$one" '.manifests[]? | select(.digest == $d) | .annotations["vnd.docker.reference.digest"] // empty' "$index")"
      spdx_of="${spdx_of}${target}"$'\n'
    fi
  done <<< "$attestation"
  while IFS= read -r one; do
    grep -qxF -- "$one" <<< "$spdx_of" \
      || fail "${role}: ${reference} has no SPDX SBOM attestation (${SBOM_PREDICATE}) for its image manifest ${one}; one is required for every platform."
  done <<< "$runnable"
  # The annotation alone proves nothing about the payload: buildx fetches the
  # SBOM blob itself (its content store refuses bytes that do not hash to the
  # descriptor's digest) and the decoded statement must be an SPDX document,
  # one per platform when the index has several (buildx keys them by platform).
  "$DOCKER_BIN" buildx imagetools inspect "$reference" --format '{{json .SBOM}}' > "$work/sbom.json" \
    || fail "${role}: could not read the SBOM payload of ${reference}."
  if [ "$(grep -c . <<< "$runnable")" -gt 1 ]; then
    # buildx keys the payload by the normalised platform (containerd's
    # platforms.Normalize: arm64/v8 -> arm64, amd64/v1 -> amd64, arm -> arm/v7),
    # so the same normalisation is applied here. A runnable image with no
    # platform cannot be matched to its payload: fail closed.
    jq -e '[.manifests[]? | select(.annotations["vnd.docker.reference.type"] != "attestation-manifest") | select((.platform.os // "") != "unknown") | select((.platform.os // "") == "" or (.platform.architecture // "") == "")] | length == 0' \
      "$index" > /dev/null \
      || fail "${role}: ${reference} lists an image manifest with no platform, so its SBOM payload cannot be matched; refusing."
    # containerd's normalizeArch (platforms/database.go), which buildx's loader
    # applies before keying the payload.
    platforms="$(jq -r '
      def norm($a; $v):
        if $a == "i386" then ["386", ""]
        elif $a == "x86_64" or $a == "x86-64" or $a == "amd64" then ["amd64", (if $v == "v1" then "" else $v end)]
        elif $a == "aarch64" or $a == "arm64" then ["arm64", (if ($v == "8" or $v == "v8" or $v == "8.0" or $v == "v8.0") then "" else $v end)]
        elif $a == "armhf" then ["arm", "v7"]
        elif $a == "armel" then ["arm", "v6"]
        elif $a == "arm" then ["arm", (if $v == "" or $v == "7" then "v7" elif $v == "5" or $v == "6" or $v == "8" then "v" + $v else $v end)]
        else [$a, $v] end;
      [.manifests[]? | select(.annotations["vnd.docker.reference.type"] != "attestation-manifest") | select((.platform.os // "") != "unknown")
       | .platform | norm(.architecture; (.variant // "")) as [$na, $nv]
       | [(.os | ascii_downcase), $na, $nv] | map(select(. != "")) | join("/")] | .[]' "$index")"
    # buildx keeps one payload per normalised key, so two images sharing a key
    # would leave one of them unchecked: refuse.
    [ -z "$(sort <<< "$platforms" | uniq -d)" ] \
      || fail "${role}: ${reference} lists more than one image manifest for platform $(sort <<< "$platforms" | uniq -d | head -1); its SBOM payloads cannot be told apart."
    while IFS= read -r one; do
      jq -e --arg p "$one" '.[$p] // null | any(.. | objects | select(has("spdxVersion")); (.spdxVersion | type) == "string" and (.spdxVersion | startswith("SPDX-")))' \
        "$work/sbom.json" > /dev/null 2>&1 \
        || fail "${role}: ${reference}'s SBOM payload has no readable SPDX document for platform ${one:-unknown}."
    done <<< "$platforms"
  else
    jq -e 'any(.. | objects | select(has("spdxVersion")); (.spdxVersion | type) == "string" and (.spdxVersion | startswith("SPDX-")))' \
      "$work/sbom.json" > /dev/null 2>&1 \
      || fail "${role}: ${reference}'s SBOM attestation does not carry a readable SPDX document."
  fi
  "$VERIFY_SIGNATURE_BIN" "$role" "$reference"
}

# The registry is named by its login server, not by a bare registry name: the
# vendor ACR lives in the vendor's subscription, where `az acr login` cannot
# look it up, and a domain-name-label registry's login server
# (<name>-<hash>.azurecr.io) is not <name>.azurecr.io. The login server az
# reports must be the repository's own, or nothing is logged in. The token
# reaches docker on a pipe, never on a command line.
login() {
  local repository="$1" host token_json server
  [ -n "$repository" ] || return 0
  check_repository "$repository"
  host="${repository%%/*}"
  token_json="$("$AZ_BIN" acr login --name "$host" --expose-token --output json --only-show-errors)" \
    || fail "Could not get an ACR token for ${host} (the deploy identity needs pull on the vendor registry; no automatic Docker Hub fallback)."
  server="$(jq -r '.loginServer // empty' <<< "$token_json")"
  [ "$server" = "$host" ] || fail "az resolved the login server '${server}', not '${host}'; refusing to log in to another registry."
  jq -er '.accessToken' <<< "$token_json" \
    | "$DOCKER_BIN" login --username "$ACR_TOKEN_USERNAME" --password-stdin "$host"
}

command="${1:-}"
shift || true
case "$command" in
  resolve-repository) resolve_repository ;;
  effective-ref) [ "$#" -eq 2 ] || fail "usage: image_registry.sh effective-ref <canonical> <repository>"; effective_ref "$1" "$2" ;;
  verify) [ "$#" -eq 3 ] || fail "usage: image_registry.sh verify <role> <canonical> <repository>"; verify "$1" "$2" "$3" ;;
  login) [ "$#" -eq 1 ] || fail "usage: image_registry.sh login <repository>"; login "$1" ;;
  *) fail "usage: image_registry.sh resolve-repository | effective-ref | verify | login" ;;
esac
