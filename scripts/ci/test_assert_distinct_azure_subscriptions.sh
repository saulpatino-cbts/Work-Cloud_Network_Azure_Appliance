#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/assert_distinct_azure_subscriptions.sh"

DEV=11111111-1111-4111-8111-111111111111
PROD=22222222-2222-4222-8222-222222222222
OTHER=33333333-3333-4333-8333-333333333333
ZERO=00000000-0000-0000-0000-000000000000

fail() {
  echo "FAIL: $*" >&2
  exit 1
}
expect_refusal() {
  local name="$1"
  shift
  if assert_distinct_azure_subscriptions "$@" >/dev/null 2>&1; then
    fail "$name was accepted"
  fi
}

assert_distinct_azure_subscriptions dev "$DEV" "$DEV" "$PROD" \
  || fail "valid dev subscription pair was rejected"
assert_distinct_azure_subscriptions prod "$PROD" "$DEV" "$PROD" \
  || fail "valid prod subscription pair was rejected"
assert_distinct_azure_subscriptions prod "${PROD^^}" "$DEV" "$PROD" \
  || fail "an upper-case spelling of the registered subscription was rejected"
bash "$SCRIPT_DIR/assert_distinct_azure_subscriptions.sh" dev "$DEV" "$DEV" "$PROD" \
  || fail "direct invocation rejected a valid pair"

expect_refusal "shared dev/prod subscription" dev "$DEV" "$DEV" "$DEV"
expect_refusal "shared subscription in another case" dev "$DEV" "$DEV" "${DEV^^}"
expect_refusal "target subscription mismatch" dev "$OTHER" "$DEV" "$PROD"
expect_refusal "prod run against the dev subscription" prod "$DEV" "$DEV" "$PROD"
expect_refusal "missing prod registration" prod "$PROD" "$DEV" ""
expect_refusal "missing dev registration" dev "$DEV" "" "$PROD"
expect_refusal "placeholder registration" dev "$DEV" "$DEV" none
expect_refusal "all-zero registrations" dev "$ZERO" "$ZERO" "$PROD"
expect_refusal "unsupported environment" staging "$DEV" "$DEV" "$PROD"
if bash "$SCRIPT_DIR/assert_distinct_azure_subscriptions.sh" dev "$DEV" "$DEV" "$DEV" >/dev/null 2>&1; then
  fail "direct invocation accepted a shared subscription"
fi

echo "All distinct Azure subscription regression checks passed."
