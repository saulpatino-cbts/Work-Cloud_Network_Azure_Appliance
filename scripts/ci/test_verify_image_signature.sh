#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VERIFIER="${SCRIPT_DIR}/verify_image_signature.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

for command in base64 grep jq; do
  if ! command -v "$command" > /dev/null; then
    echo "Missing required test command: ${command}" >&2
    exit 1
  fi
done

mkdir "$WORK/bin"
cat > "$WORK/bin/cosign" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail

printf '%s\n' invoked >> "${MOCK_COSIGN_MARKER:?}"
COMMAND="$1"
shift
ARGS=("$@")
if [[ -n "${MOCK_COSIGN_ARGS_LOG:-}" ]]; then
  printf '%s %s\n' "$COMMAND" "${ARGS[*]}" >> "$MOCK_COSIGN_ARGS_LOG"
fi

has_option() {
  local i
  for ((i = 0; i < ${#ARGS[@]} - 1; i++)); do
    if [[ "${ARGS[i]}" == "$1" && "${ARGS[i + 1]}" == "$2" ]]; then
      return 0
    fi
  done
  return 1
}

has_option --certificate-identity "${IMAGE_SIGNING_IDENTITY:?}" || exit 10
has_option --certificate-oidc-issuer "${SIGSTORE_OIDC_ISSUER:?}" || exit 11

if [[ "${MOCK_FAIL_SIGNED_TIMESTAMP:-0}" == "1" ]]; then
  for argument in "${ARGS[@]}"; do
    if [[ "$argument" == "--use-signed-timestamps" ]]; then
      echo "mock TSA verification failure" >&2
      exit 1
    fi
  done
fi

case "$COMMAND" in
  verify)
    # What a real `cosign verify -a <key>=<value>` does: refuse unless the
    # signed payload carries exactly that pair (cosign v3.1.6 reports "missing
    # or incorrect annotation"). The payload names MOCK_SIGNED_ROLE and
    # MOCK_SIGNED_COMMIT.
    for ((i = 0; i < ${#ARGS[@]} - 1; i++)); do
      [[ "${ARGS[i]}" == "-a" ]] || continue
      case "${ARGS[i + 1]}" in
        role=*)   [[ "${ARGS[i + 1]}" == "role=${MOCK_SIGNED_ROLE:-}" ]] ;;
        commit=*) [[ "${ARGS[i + 1]}" == "commit=${MOCK_SIGNED_COMMIT:-}" ]] ;;
        *)        false ;;
      esac || { echo "Error: missing or incorrect annotation" >&2; exit 1; }
    done
    if [[ "${MOCK_NO_SIGNATURE:-0}" == "1" ]]; then
      echo "Error: no signatures found" >&2
      exit 1
    fi
    printf '%s\n' "${MOCK_SIGNATURES_JSON:?}"
    ;;
  verify-attestation)
    has_option --type slsaprovenance02 || exit 12
    for argument in "${ARGS[@]}"; do
      [[ "$argument" == "-a" ]] && exit 14
    done
    printf '%s\n' "${MOCK_ATTESTATIONS_JSON:?}"
    ;;
  *)
    exit 13
    ;;
esac
MOCK
chmod +x "$WORK/bin/cosign"

export PATH="${WORK}/bin:${PATH}"
# The caller's environment must not leak into the cases below.
unset REQUIRE_SIGNED_IMAGE_ROLE REQUIRE_SIGNED_IMAGE_COMMIT VERIFIED_COMMIT_FILE MOCK_SIGNED_ROLE MOCK_SIGNED_COMMIT MOCK_NO_SIGNATURE MOCK_COSIGN_ARGS_LOG
export IMAGE_SIGNING_IDENTITY="https://github.com/acme/Work-Cloud_Network_Core/.github/workflows/200-build-images.yml@refs/heads/main"
export SIGSTORE_OIDC_ISSUER="https://token.actions.githubusercontent.com"
export MOCK_COSIGN_MARKER="${WORK}/cosign-invoked"

DIGEST="0000000000000000000000000000000000000000000000000000000000000000"
OTHER_DIGEST="1111111111111111111111111111111111111111111111111111111111111111"
BUILDER="https://github.com/acme/Work-Cloud_Network_Core/actions/runs/123456789"
OTHER_BUILDER="https://github.com/attacker/other/actions/runs/123456789"
PINNED_REF="docker.io/acme/cna:api-sha-1234567@sha256:${DIGEST}"
TAG_ONLY_REF="docker.io/acme/cna:api-sha-1234567"

make_statement() {
  jq -cn --arg digest "$1" --arg builder "$2" '{
    predicateType: "https://slsa.dev/provenance/v0.2",
    subject: [{name: "cna-api", digest: {sha256: $digest}}],
    predicate: {builder: {id: $builder}}
  }'
}

make_envelope() {
  local statement="$1"
  local payload
  payload="$(printf '%s' "$statement" | base64 | tr -d '\r\n')"
  jq -cn --arg payload "$payload" '{
    payloadType: "application/vnd.in-toto+json",
    payload: $payload,
    signatures: [{sig: "mock-signature"}]
  }'
}

expect_failure() {
  local description="$1"
  local expected="$2"
  shift 2
  if "$VERIFIER" "$@" > "$WORK/stdout" 2> "$WORK/stderr"; then
    echo "FAIL: ${description} unexpectedly succeeded" >&2
    exit 1
  fi
  if ! grep -Fq -- "$expected" "$WORK/stderr"; then
    echo "FAIL: ${description} did not report '${expected}'" >&2
    cat "$WORK/stderr" >&2
    exit 1
  fi
}

export MOCK_SIGNATURES_JSON
MOCK_SIGNATURES_JSON="$(jq -cn --arg digest "sha256:${DIGEST}" '[{critical:{image:{"docker-manifest-digest":$digest}}}]')"
export MOCK_SIGNATURES_JSON
export MOCK_ATTESTATIONS_JSON
MOCK_ATTESTATIONS_JSON="$(make_envelope "$(make_statement "$DIGEST" "$BUILDER")")"
export MOCK_ATTESTATIONS_JSON

rm -f "$MOCK_COSIGN_MARKER"
expect_failure "tag-only reference" "not digest-pinned" api "$TAG_ONLY_REF"
if [[ -e "$MOCK_COSIGN_MARKER" ]]; then
  echo "FAIL: cosign was invoked for a tag-only reference" >&2
  exit 1
fi

expect_failure "malformed digest reference" "malformed digest suffix" api "${PINNED_REF%?}z"

MOCK_SIGNATURES_JSON="not-json"
export MOCK_SIGNATURES_JSON
expect_failure "malformed signature JSON" "malformed signature JSON" api "$PINNED_REF"

MOCK_SIGNATURES_JSON="$(jq -cn --arg digest "sha256:${OTHER_DIGEST}" '[{critical:{image:{"docker-manifest-digest":$digest}}}]')"
export MOCK_SIGNATURES_JSON
expect_failure "signature digest mismatch" "different digest" api "$PINNED_REF"

MOCK_SIGNATURES_JSON="$(jq -cn --arg digest "sha256:${DIGEST}" '[{critical:{image:{"docker-manifest-digest":$digest}}}]')"
MOCK_ATTESTATIONS_JSON="not-json"
export MOCK_SIGNATURES_JSON MOCK_ATTESTATIONS_JSON
expect_failure "malformed attestation JSON" "malformed attestation JSON" api "$PINNED_REF"

MOCK_ATTESTATIONS_JSON="$(make_envelope "$(make_statement "$OTHER_DIGEST" "$BUILDER")")"
export MOCK_ATTESTATIONS_JSON
expect_failure "attestation subject mismatch" "no SLSA v0.2 provenance" api "$PINNED_REF"

MOCK_ATTESTATIONS_JSON='{"payload":"***","payloadType":"application/vnd.in-toto+json"}'
export MOCK_ATTESTATIONS_JSON
expect_failure "invalid DSSE base64 payload" "invalid base64 DSSE payload" api "$PINNED_REF"

MOCK_ATTESTATIONS_JSON='{"unsupported":"shape"}'
export MOCK_ATTESTATIONS_JSON
expect_failure "unsupported attestation shape" "unsupported attestation shape" api "$PINNED_REF"

MOCK_ATTESTATIONS_JSON="$(make_envelope "$(make_statement "$DIGEST" "$OTHER_BUILDER")")"
export MOCK_ATTESTATIONS_JSON
expect_failure "attestation builder mismatch" "no SLSA v0.2 provenance" api "$PINNED_REF"

MOCK_ATTESTATIONS_JSON="$(make_envelope "$(make_statement "$DIGEST" "$BUILDER")")"
MOCK_ATTESTATIONS_JSON="$(jq -cn --argjson envelope "$MOCK_ATTESTATIONS_JSON" '[$envelope]')"
MOCK_FAIL_SIGNED_TIMESTAMP=1
export MOCK_ATTESTATIONS_JSON MOCK_FAIL_SIGNED_TIMESTAMP
if ! "$VERIFIER" api "$PINNED_REF" > "$WORK/stdout" 2> "$WORK/stderr"; then
  echo "FAIL: valid DSSE envelope was rejected" >&2
  cat "$WORK/stderr" >&2
  exit 1
fi
grep -Fq "verified with the transparency-log integrated timestamp" "$WORK/stdout"
grep -Fq "signature and provenance verified" "$WORK/stdout"

MOCK_ATTESTATIONS_JSON="$(make_statement "$DIGEST" "$BUILDER")"
MOCK_FAIL_SIGNED_TIMESTAMP=0
export MOCK_ATTESTATIONS_JSON MOCK_FAIL_SIGNED_TIMESTAMP
if ! "$VERIFIER" api "$PINNED_REF" > "$WORK/stdout" 2> "$WORK/stderr"; then
  echo "FAIL: valid direct statement was rejected" >&2
  cat "$WORK/stderr" >&2
  exit 1
fi
grep -Fq "signature and provenance verified" "$WORK/stdout"

# --- the role is bound to the reference (AWS ARCH-23 / AZURE ARCH-16) -------
# Before this, the role argument reached only log strings: a web digest passed
# under role cli verified perfectly, because the core signs by digest and the
# role is in no signed field.

WEB_REF="docker.io/acme/cna:web-sha-1234567@sha256:${DIGEST}"
CLI_REF="docker.io/acme/cna:sha-1234567@sha256:${DIGEST}"
PORTED_REF="registry.example.com:5000/acme/cna:api-sha-1234567@sha256:${DIGEST}"
UNTAGGED_REF="docker.io/acme/cna@sha256:${DIGEST}"
PORTED_UNTAGGED_REF="registry.example.com:5000/acme/cna@sha256:${DIGEST}"

MOCK_SIGNATURES_JSON="$(jq -cn --arg digest "sha256:${DIGEST}" '[{critical:{image:{"docker-manifest-digest":$digest}}}]')"
MOCK_ATTESTATIONS_JSON="$(make_envelope "$(make_statement "$DIGEST" "$BUILDER")")"
MOCK_FAIL_SIGNED_TIMESTAMP=0
export MOCK_SIGNATURES_JSON MOCK_ATTESTATIONS_JSON MOCK_FAIL_SIGNED_TIMESTAMP

# The defect itself: everything cryptographic about this reference is valid.
rm -f "$MOCK_COSIGN_MARKER"
expect_failure "web reference under role cli" "does not begin with 'sha-'" cli "$WEB_REF"
if [[ -e "$MOCK_COSIGN_MARKER" ]]; then
  echo "FAIL: cosign ran before the role was checked" >&2
  exit 1
fi

expect_failure "api reference under role web" "does not begin with 'web-sha-'" web "$PINNED_REF"
expect_failure "cli reference under role api" "does not begin with 'api-sha-'" api "$CLI_REF"
expect_failure "unknown role" "unknown role 'portal'" portal "$PINNED_REF"
expect_failure "reference with no tag" "carries no tag" api "$UNTAGGED_REF"
# Without splitting the last path segment off first, the registry port reads
# as the tag and this is rejected for the wrong reason.
expect_failure "untagged reference on a registry with a port" "carries no tag" api "$PORTED_UNTAGGED_REF"

# The CLI image is `cna:sha-<7>`, with no role prefix (CLAUDE.md contract
# item 1). A rule of `<role>-sha-` for every role would reject the real thing.
if ! "$VERIFIER" cli "$CLI_REF" > "$WORK/stdout" 2> "$WORK/stderr"; then
  echo "FAIL: the real CLI reference shape was rejected" >&2
  cat "$WORK/stderr" >&2
  exit 1
fi
grep -Fq "signature and provenance verified" "$WORK/stdout"

if ! "$VERIFIER" web "$WEB_REF" > "$WORK/stdout" 2> "$WORK/stderr"; then
  echo "FAIL: a matching web reference was rejected" >&2
  cat "$WORK/stderr" >&2
  exit 1
fi

# A registry port is not a tag.
if ! "$VERIFIER" api "$PORTED_REF" > "$WORK/stdout" 2> "$WORK/stderr"; then
  echo "FAIL: a reference with a registry port was rejected" >&2
  cat "$WORK/stderr" >&2
  exit 1
fi

# --- the signed role annotation (core #207, AZURE #86 / AWS #125) -----------
# Opt-in: REQUIRE_SIGNED_IMAGE_ROLE=true adds `-a role=<role>` to cosign
# verify only; off (unset or false) the invocation is exactly as before.
export MOCK_COSIGN_ARGS_LOG="${WORK}/cosign-args"

expect_role_annotation() {
  local description="$1" expected="$2" role="${3:-api}"
  if [[ "$expected" == "present" ]]; then
    grep -Eq "^verify -a role=${role} " "$MOCK_COSIGN_ARGS_LOG" || {
      echo "FAIL: ${description}: cosign verify did not receive -a role=${role}" >&2; cat "$MOCK_COSIGN_ARGS_LOG" >&2; exit 1; }
  else
    if grep -Eq '^verify( | .* )-a( |$)' "$MOCK_COSIGN_ARGS_LOG"; then
      echo "FAIL: ${description}: cosign verify received -a while the role is not required" >&2; exit 1
    fi
  fi
  if grep -Eq '^verify-attestation( | .* )-a( |$)' "$MOCK_COSIGN_ARGS_LOG"; then
    echo "FAIL: ${description}: verify-attestation received -a (cosign attest cannot sign one)" >&2; exit 1
  fi
}

for setting in unset false; do
  rm -f "$MOCK_COSIGN_ARGS_LOG"
  if [[ "$setting" == "unset" ]]; then
    env -u REQUIRE_SIGNED_IMAGE_ROLE "$VERIFIER" api "$PINNED_REF" > "$WORK/stdout" 2> "$WORK/stderr" || {
      echo "FAIL: verification with the role requirement ${setting} was rejected" >&2; cat "$WORK/stderr" >&2; exit 1; }
  else
    REQUIRE_SIGNED_IMAGE_ROLE=false "$VERIFIER" api "$PINNED_REF" > "$WORK/stdout" 2> "$WORK/stderr" || {
      echo "FAIL: verification with the role requirement ${setting} was rejected" >&2; cat "$WORK/stderr" >&2; exit 1; }
  fi
  expect_role_annotation "role requirement ${setting}" absent
done

# Required, and the payload names the role: passes, annotation on verify only.
rm -f "$MOCK_COSIGN_ARGS_LOG"
if ! REQUIRE_SIGNED_IMAGE_ROLE=true MOCK_SIGNED_ROLE=api "$VERIFIER" api "$PINNED_REF" > "$WORK/stdout" 2> "$WORK/stderr"; then
  echo "FAIL: a digest signed as role api was rejected with the role required" >&2
  cat "$WORK/stderr" >&2
  exit 1
fi
grep -Fq "signature and provenance verified" "$WORK/stdout"
expect_role_annotation "role required" present

# Both timestamp policies carry the requirement: with the signed-timestamp
# path failing, the fallback verify must still have received `-a role=api`.
rm -f "$MOCK_COSIGN_ARGS_LOG"
if ! MOCK_FAIL_SIGNED_TIMESTAMP=1 REQUIRE_SIGNED_IMAGE_ROLE=true MOCK_SIGNED_ROLE=api "$VERIFIER" api "$PINNED_REF" > "$WORK/stdout" 2> "$WORK/stderr"; then
  echo "FAIL: the role requirement was not met on the fallback timestamp path" >&2
  cat "$WORK/stderr" >&2
  exit 1
fi
if [[ "$(grep -Ec '^verify -a role=api ' "$MOCK_COSIGN_ARGS_LOG")" -ne 2 ]]; then
  echo "FAIL: both timestamp policies must verify with -a role=api" >&2
  cat "$MOCK_COSIGN_ARGS_LOG" >&2
  exit 1
fi

# Required, and the digest predates core #207 (no annotation) or names another
# role: the failure names the role, not the timestamp. The same branch catches
# a genuine transposition, so its advice must send the operator to the
# reference first and never tell them to switch the control off.
expect_wrong_role_advice() {
  local description="$1"
  if ! grep -Fq "names the intended role and digest" "$WORK/stderr"; then
    echo "FAIL: ${description}: the advice does not send the operator to the reference" >&2
    cat "$WORK/stderr" >&2
    exit 1
  fi
  # The refusal line must not steer the operator toward the switch at all: any
  # mention of the variable, or of turning, setting, unsetting or disabling
  # something off, is refused rather than enumerating phrasings.
  if grep -F "but not as role" "$WORK/stderr" | grep -Eiq 'REQUIRE_SIGNED_IMAGE_ROLE|(^|[^a-z])off([^a-z]|$)|unset|disabl|false'; then
    echo "FAIL: ${description}: the advice tells the operator to turn the role requirement off" >&2
    cat "$WORK/stderr" >&2
    exit 1
  fi
}

export REQUIRE_SIGNED_IMAGE_ROLE=true
MOCK_SIGNED_ROLE="" expect_failure "pre-#207 digest with the role required" "but not as role 'api'" api "$PINNED_REF"
expect_wrong_role_advice "pre-#207 digest with the role required"
MOCK_SIGNED_ROLE=web expect_failure "digest signed as another role" "but not as role 'api'" api "$PINNED_REF"
expect_wrong_role_advice "digest signed as another role"
# No signature from the identity at all is reported as exactly that.
MOCK_SIGNED_ROLE=api MOCK_NO_SIGNATURE=1 expect_failure "unsigned digest with the role required" "no signature from the expected identity" api "$PINNED_REF"
if grep -Fq "but not as role" "$WORK/stderr"; then
  echo "FAIL: an unsigned digest was blamed on the role annotation" >&2
  exit 1
fi

# A cli/web transposition with the role required. A wrong tag is still refused
# by the tag check before cosign runs; a correct-looking tag on a digest the
# core signed as the other role is refused by cosign's annotation check.
rm -f "$MOCK_COSIGN_MARKER"
MOCK_SIGNED_ROLE=web expect_failure "web reference under role cli, role required" "does not begin with 'sha-'" cli "$WEB_REF"
MOCK_SIGNED_ROLE=cli expect_failure "cli reference under role web, role required" "does not begin with 'web-sha-'" web "$CLI_REF"
if [[ -e "$MOCK_COSIGN_MARKER" ]]; then
  echo "FAIL: cosign ran before the role was checked with the role required" >&2
  exit 1
fi
MOCK_SIGNED_ROLE=web expect_failure "cli-tagged digest signed as web" "but not as role 'cli'" cli "$CLI_REF"
expect_wrong_role_advice "cli-tagged digest signed as web"
MOCK_SIGNED_ROLE=cli expect_failure "web-tagged digest signed as cli" "but not as role 'web'" web "$WEB_REF"
expect_wrong_role_advice "web-tagged digest signed as cli"

# An unannotated (pre-#207) cli digest is refused under role cli as well.
MOCK_SIGNED_ROLE="" expect_failure "unannotated cli digest with the role required" "but not as role 'cli'" cli "$CLI_REF"
expect_wrong_role_advice "unannotated cli digest with the role required"

# A role other than api passes when its digest names it, and cosign is asked
# for exactly that role.
for role_case in "web ${WEB_REF}" "cli ${CLI_REF}"; do
  read -r passing_role passing_ref <<< "$role_case"
  rm -f "$MOCK_COSIGN_ARGS_LOG"
  if ! MOCK_SIGNED_ROLE="$passing_role" "$VERIFIER" "$passing_role" "$passing_ref" > "$WORK/stdout" 2> "$WORK/stderr"; then
    echo "FAIL: a digest signed as role ${passing_role} was rejected with the role required" >&2
    cat "$WORK/stderr" >&2
    exit 1
  fi
  grep -Fq "signature and provenance verified" "$WORK/stdout"
  expect_role_annotation "role ${passing_role} required" present "$passing_role"
done
unset REQUIRE_SIGNED_IMAGE_ROLE

# Off, a signature failure is the plain identity error: no role diagnosis, and
# no extra unannotated re-run -- exactly one `cosign verify` per timestamp path.
for setting in unset false; do
  rm -f "$MOCK_COSIGN_ARGS_LOG"
  if [[ "$setting" == "unset" ]]; then
    MOCK_NO_SIGNATURE=1 expect_failure "unsigned digest, role requirement ${setting}" "no signature from the expected identity" api "$PINNED_REF"
  else
    REQUIRE_SIGNED_IMAGE_ROLE=false MOCK_NO_SIGNATURE=1 expect_failure "unsigned digest, role requirement ${setting}" "no signature from the expected identity" api "$PINNED_REF"
  fi
  if grep -Fq "but not as role" "$WORK/stderr"; then
    echo "FAIL: role requirement ${setting}: a signature failure was blamed on the role annotation" >&2
    exit 1
  fi
  if [[ "$(grep -Ec '^verify .*--use-signed-timestamps' "$MOCK_COSIGN_ARGS_LOG")" -ne 1 ]] \
     || [[ "$(grep -E '^verify ' "$MOCK_COSIGN_ARGS_LOG" | grep -Fvc -- '--use-signed-timestamps')" -ne 1 ]]; then
    echo "FAIL: role requirement ${setting}: expected exactly one cosign verify per timestamp path" >&2
    cat "$MOCK_COSIGN_ARGS_LOG" >&2
    exit 1
  fi
  expect_role_annotation "unsigned digest, role requirement ${setting}" absent
done

# A value that is neither true nor false is refused before cosign runs, not
# read as off -- including look-alikes of `true`.
for lookalike in True TRUE yes 1; do
  rm -f "$MOCK_COSIGN_MARKER"
  REQUIRE_SIGNED_IMAGE_ROLE="$lookalike" expect_failure "look-alike role requirement '${lookalike}'" "REQUIRE_SIGNED_IMAGE_ROLE is '${lookalike}'" api "$PINNED_REF"
  if [[ -e "$MOCK_COSIGN_MARKER" ]]; then
    echo "FAIL: cosign ran with an unreadable REQUIRE_SIGNED_IMAGE_ROLE '${lookalike}'" >&2
    exit 1
  fi
done
unset MOCK_COSIGN_ARGS_LOG

# --- the signed commit annotation (core #361, AWS #238 / AZURE #193) --------
# Opt-in: REQUIRE_SIGNED_IMAGE_COMMIT=true reads `commit` from the verified
# payload, binds it to the tag's short commit, verifies once more with
# `-a commit=<sha>`, and records `<role>=<sha>` in VERIFIED_COMMIT_FILE. Off,
# nothing about the invocation or the output changes.
export MOCK_COSIGN_ARGS_LOG="${WORK}/cosign-args"
COMMIT="$(printf '1234567%033d' 0)"
OTHER_COMMIT="$(printf '7654321%033d' 0)"
COMMIT_FILE="${WORK}/verified-commits"

signed_with() {
  local key="$1"; shift
  jq -cn --arg d "sha256:${DIGEST}" --arg key "$key" '[$ARGS.positional[] | {critical:{image:{"docker-manifest-digest":$d}}, ($key):{commit:.}}]' --args "$@"
}

# Matching annotation: passes, both verify calls succeed, the file is written.
rm -f "$MOCK_COSIGN_ARGS_LOG" "$COMMIT_FILE"
if ! REQUIRE_SIGNED_IMAGE_COMMIT=true VERIFIED_COMMIT_FILE="$COMMIT_FILE" MOCK_SIGNED_COMMIT="$COMMIT" \
     MOCK_SIGNATURES_JSON="$(signed_with optional "$COMMIT")" "$VERIFIER" api "$PINNED_REF" > "$WORK/stdout" 2> "$WORK/stderr"; then
  echo "FAIL: a digest signed with the tag's commit was rejected" >&2; cat "$WORK/stderr" >&2; exit 1
fi
grep -Fq "signature and provenance verified" "$WORK/stdout"
grep -Fq "signed core commit ${COMMIT}" "$WORK/stdout"
[[ "$(cat "$COMMIT_FILE")" == "api=${COMMIT}" ]] || { echo "FAIL: VERIFIED_COMMIT_FILE does not hold api=<commit>" >&2; cat "$COMMIT_FILE" >&2; exit 1; }
grep -Eq "^verify -a commit=${COMMIT} " "$MOCK_COSIGN_ARGS_LOG" || {
  echo "FAIL: the commit was not re-verified with -a commit=<sha>" >&2; cat "$MOCK_COSIGN_ARGS_LOG" >&2; exit 1; }

# Both timestamp policies carry the commit annotation, together with the role
# when that is required too.
rm -f "$MOCK_COSIGN_ARGS_LOG" "$COMMIT_FILE"
if ! MOCK_FAIL_SIGNED_TIMESTAMP=1 REQUIRE_SIGNED_IMAGE_ROLE=true MOCK_SIGNED_ROLE=api REQUIRE_SIGNED_IMAGE_COMMIT=true \
     VERIFIED_COMMIT_FILE="$COMMIT_FILE" MOCK_SIGNED_COMMIT="$COMMIT" MOCK_SIGNATURES_JSON="$(signed_with optional "$COMMIT")" \
     "$VERIFIER" api "$PINNED_REF" > "$WORK/stdout" 2> "$WORK/stderr"; then
  echo "FAIL: the commit requirement was not met on the fallback timestamp path" >&2; cat "$WORK/stderr" >&2; exit 1
fi
if [[ "$(grep -Ec "^verify -a role=api -a commit=${COMMIT} " "$MOCK_COSIGN_ARGS_LOG")" -ne 2 ]]; then
  echo "FAIL: both timestamp policies must verify with -a role=api -a commit=<sha>" >&2; cat "$MOCK_COSIGN_ARGS_LOG" >&2; exit 1
fi

# The capitalised `Optional` key some cosign versions emit is read too.
rm -f "$COMMIT_FILE"
if ! REQUIRE_SIGNED_IMAGE_COMMIT=true VERIFIED_COMMIT_FILE="$COMMIT_FILE" MOCK_SIGNED_COMMIT="$COMMIT" \
     MOCK_SIGNATURES_JSON="$(signed_with Optional "$COMMIT")" "$VERIFIER" api "$PINNED_REF" > "$WORK/stdout" 2> "$WORK/stderr"; then
  echo "FAIL: an Optional-keyed commit annotation was rejected" >&2; cat "$WORK/stderr" >&2; exit 1
fi
[[ "$(cat "$COMMIT_FILE")" == "api=${COMMIT}" ]] || { echo "FAIL: Optional-keyed commit not recorded" >&2; exit 1; }

export REQUIRE_SIGNED_IMAGE_COMMIT=true VERIFIED_COMMIT_FILE="$COMMIT_FILE"
rm -f "$COMMIT_FILE"
# Published before core #361: no commit annotation at all.
MOCK_SIGNATURES_JSON="$(jq -cn --arg d "sha256:${DIGEST}" '[{critical:{image:{"docker-manifest-digest":$d}}}]')" \
  expect_failure "digest without a commit annotation" "published before core #361" api "$PINNED_REF"
# Signed as built from a commit the tag does not name.
MOCK_SIGNED_COMMIT="$OTHER_COMMIT" MOCK_SIGNATURES_JSON="$(signed_with optional "$OTHER_COMMIT")" \
  expect_failure "tag and signed commit disagree" "tag names 1234567 but the digest was signed as built from ${OTHER_COMMIT}" api "$PINNED_REF"
# Two signatures naming different commits.
MOCK_SIGNED_COMMIT="$COMMIT" MOCK_SIGNATURES_JSON="$(signed_with optional "$COMMIT" "$OTHER_COMMIT")" \
  expect_failure "two different signed commits" "more than one core commit" api "$PINNED_REF"
# Not a 40-hex commit.
MOCK_SIGNED_COMMIT=1234567 MOCK_SIGNATURES_JSON="$(signed_with optional 1234567)" \
  expect_failure "short commit annotation" "not a 40-character lowercase hex" api "$PINNED_REF"
# The payload names the commit but cosign does not verify the pair.
MOCK_SIGNED_COMMIT="" MOCK_SIGNATURES_JSON="$(signed_with optional "$COMMIT")" \
  expect_failure "commit pair that cosign refuses" "did not verify with the annotation commit=${COMMIT}" api "$PINNED_REF"
# A tag that does not name a core commit (<role>-sha-<7-40 lowercase hex>) is
# refused before cosign runs, so the signed commit is never compared to it.
for bad_tag in api-sha-latest api-sha-123456 api-sha-ABCDEF1; do
  rm -f "$MOCK_COSIGN_MARKER"
  MOCK_SIGNED_COMMIT="$COMMIT" MOCK_SIGNATURES_JSON="$(signed_with optional "$COMMIT")" \
    expect_failure "tag '${bad_tag}' with the commit requirement on" "tag '${bad_tag}'" api "docker.io/acme/cna:${bad_tag}@sha256:${DIGEST}"
  grep -Fq "does not name a core commit" "$WORK/stderr" || {
    echo "FAIL: tag '${bad_tag}' was not refused for its format" >&2; cat "$WORK/stderr" >&2; exit 1; }
  if [[ -e "$MOCK_COSIGN_MARKER" ]]; then
    echo "FAIL: cosign ran for the malformed tag '${bad_tag}'" >&2; exit 1
  fi
done
if [[ -e "$COMMIT_FILE" ]]; then
  echo "FAIL: a refused verification recorded a commit" >&2; cat "$COMMIT_FILE" >&2; exit 1
fi
unset REQUIRE_SIGNED_IMAGE_COMMIT VERIFIED_COMMIT_FILE

# Off (unset or false): no `-a commit`, no commit line, no file, even with
# VERIFIED_COMMIT_FILE set and a commit in the payload.
for setting in unset false; do
  rm -f "$MOCK_COSIGN_ARGS_LOG" "$COMMIT_FILE"
  if [[ "$setting" == "unset" ]]; then
    VERIFIED_COMMIT_FILE="$COMMIT_FILE" MOCK_SIGNATURES_JSON="$(signed_with optional "$OTHER_COMMIT")" \
      "$VERIFIER" api "$PINNED_REF" > "$WORK/stdout" 2> "$WORK/stderr" || {
      echo "FAIL: verification with the commit requirement ${setting} was rejected" >&2; cat "$WORK/stderr" >&2; exit 1; }
  else
    REQUIRE_SIGNED_IMAGE_COMMIT=false VERIFIED_COMMIT_FILE="$COMMIT_FILE" MOCK_SIGNATURES_JSON="$(signed_with optional "$OTHER_COMMIT")" \
      "$VERIFIER" api "$PINNED_REF" > "$WORK/stdout" 2> "$WORK/stderr" || {
      echo "FAIL: verification with the commit requirement ${setting} was rejected" >&2; cat "$WORK/stderr" >&2; exit 1; }
  fi
  if grep -Eq '(^| )-a commit=' "$MOCK_COSIGN_ARGS_LOG" || grep -Fq "commit" "$WORK/stdout" || [[ -e "$COMMIT_FILE" ]]; then
    echo "FAIL: commit requirement ${setting}: the commit was checked or recorded" >&2; exit 1
  fi
  expect_role_annotation "commit requirement ${setting}" absent
done

# Look-alikes of `true` are refused before cosign runs.
for lookalike in True TRUE yes 1; do
  rm -f "$MOCK_COSIGN_MARKER"
  REQUIRE_SIGNED_IMAGE_COMMIT="$lookalike" expect_failure "look-alike commit requirement '${lookalike}'" "REQUIRE_SIGNED_IMAGE_COMMIT is '${lookalike}'" api "$PINNED_REF"
  if [[ -e "$MOCK_COSIGN_MARKER" ]]; then
    echo "FAIL: cosign ran with an unreadable REQUIRE_SIGNED_IMAGE_COMMIT '${lookalike}'" >&2
    exit 1
  fi
done
unset MOCK_COSIGN_ARGS_LOG

echo "Image-signature verifier regression tests passed."
