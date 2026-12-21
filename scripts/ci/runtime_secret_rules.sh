#!/usr/bin/env bash
# Shape rules for the three runtime secrets this appliance takes from GitHub
# Secrets (issue #147, mirroring AWS #183). Sourced, never executed, by
# validate_client_config.sh (210, 220, 350, 360) and 100-validate-prereqs.yml.
# infra/terraform/environments/{dev,prod}/workload/variables.tf repeats the same
# rules as variable validations; change all three together.
#
# runtime_secret_problem NAME VALUE_VARIABLE
#   Reads the value through indirection from the variable named by
#   VALUE_VARIABLE, so no value ever appears in an argument list, and prints
#   one reason (naming the rule, never the value) when the value breaks a
#   rule. Prints nothing when it passes, and for names it does not govern.

# test_runtime_secret_parity.py reads RUNTIME_SECRET_* below and asserts the
# Terraform conditions in both workload roots carry the same values, then runs
# shared fixtures through both; edit the constants, not copies of them.
RUNTIME_SECRET_PLACEHOLDER_REGEX='^(none|null|todo|your-secret)$|placeholder|change[-_]?me|replace[-_]me'
RUNTIME_SECRET_ASCII_REGEX='^[!-~]+$'
RUNTIME_SECRET_KEY_REGEX='^[A-Za-z0-9+/]{43}=$'

# The placeholder vocabulary is the union of the AWS #183 list and the one
# validate_client_config.sh already refused, matched case-insensitively.
runtime_secret_is_placeholder() {
  local LC_ALL=C lower="${1,,}"
  [[ "$lower" =~ $RUNTIME_SECRET_PLACEHOLDER_REGEX ]]
}

runtime_secret_problem() {
  # Byte-wise character ranges, whatever locale the runner happens to have.
  local LC_ALL=C name="$1" value="${!2:-}" classes=0
  case "$name" in
    CNA_POSTGRES_ADMIN_PASSWORD|CNA_NEXTAUTH_SECRET|CNA_CREDENTIAL_ENCRYPTION_KEY) ;;
    *) return 0 ;;
  esac
  if runtime_secret_is_placeholder "$value"; then
    echo "is a placeholder"
    return 0
  fi
  # Printable ASCII only (0x21-0x7E: no spaces, tabs, newlines or non-ASCII).
  # That makes a byte count here equal Terraform's character count, so bash
  # and the variable validations cannot disagree about a length.
  if [[ ! "$value" =~ $RUNTIME_SECRET_ASCII_REGEX ]]; then
    echo "must be printable ASCII with no spaces or line breaks (a trailing newline counts)"
    return 0
  fi
  case "$name" in
    CNA_POSTGRES_ADMIN_PASSWORD)
      # Azure Database for PostgreSQL flexible server: 8-128 characters from
      # at least three of upper case, lower case, digits and non-alphanumerics.
      if (( ${#value} < 8 || ${#value} > 128 )); then
        echo "must be 8-128 characters (Azure PostgreSQL flexible server rule)"
        return 0
      fi
      [[ "$value" =~ [A-Z] ]] && classes=$((classes + 1))
      [[ "$value" =~ [a-z] ]] && classes=$((classes + 1))
      [[ "$value" =~ [0-9] ]] && classes=$((classes + 1))
      [[ "$value" =~ [^A-Za-z0-9] ]] && classes=$((classes + 1))
      if (( classes < 3 )); then
        echo "must use at least three of upper case, lower case, digits and symbols (Azure PostgreSQL flexible server rule)"
      fi
      ;;
    CNA_NEXTAUTH_SECRET)
      if (( ${#value} < 32 )); then
        echo "must be at least 32 characters"
      fi
      ;;
    CNA_CREDENTIAL_ENCRYPTION_KEY)
      # Standard Base64 of exactly 32 bytes is 43 characters plus one '=' pad.
      if [[ ! "$value" =~ $RUNTIME_SECRET_KEY_REGEX ]]; then
        echo "must be standard Base64 of exactly 32 bytes (openssl rand -base64 32)"
      fi
      ;;
  esac
  return 0
}
