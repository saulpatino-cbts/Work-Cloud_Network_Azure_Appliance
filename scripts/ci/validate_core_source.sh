#!/usr/bin/env bash
#
# The one guard on the upstream image producer.
#
# Every workflow that trusts `vars.CORE_OWNER` / `vars.CORE_REPO` calls this
# script: 100-validate-prereqs, 230-image-update and 320-publish-portal. It
# used to be an inline copy in each of them, and the copies drifted — 100's
# accepted a CORE_REPO of `.` or `..` while 230's and 320's rejected them
# (board AWS ARCH-17). One file cannot drift from itself.
#
# Reads three values from the environment and changes nothing:
#   CORE_OWNER              GitHub login of the upstream image producer
#   CORE_REPO               its repository name
#   IMAGE_SIGNING_IDENTITY  the Sigstore identity its 200-build-images signs with
#
# Exits 0 when all three are trustworthy, 1 otherwise, writing one `::error::`
# annotation per problem. The identity is only compared once the owner and the
# repository are known good, because the expected identity is built from them.

set -euo pipefail

# GitHub's documented rules for a repository name, from
# https://docs.github.com/en/repositories/creating-and-managing-repositories/creating-a-new-repository
# (read 2026-12-12): the name "can only contain ASCII letters, digits, and the
# characters `.`, `-`, and `_`", and "must not exceed 100 characters".
RE_CORE_REPO='^[A-Za-z0-9_.-]{1,100}$'

# GitHub additionally refuses to create a repository named `.` or `..`. Both
# match the character set above, so the pattern alone lets them through — which
# is the defect this script exists to end. That refusal is NOT stated anywhere
# in GitHub's documentation; it is observed API behaviour, so it is enforced as
# an explicit exclusion below rather than cited as a documented rule. It could
# not be folded into the pattern in any case: bash's `[[ =~ ]]` is POSIX ERE and
# has no negative lookahead.
#
# A GitHub login: at most 39 characters, alphanumerics and hyphens, never
# leading or trailing. Also undocumented by GitHub, and this pattern is carried
# over unchanged from the three inline copies, so its one known gap is carried
# over with it: GitHub also refuses consecutive hyphens, and `a--b` matches
# here. Tightening it would reject a value that every previous version of this
# guard accepted, which is a separate decision from ending the drift.
RE_CORE_OWNER='^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?$'

failed=0

# `[[ =~ ]]` matches the whole value. `grep` would match one *line* of it, so a
# CORE_REPO carrying a newline could hide a second line from a grep-based guard.
if [[ ! "${CORE_OWNER:-}" =~ $RE_CORE_OWNER ]]; then
  echo "::error::CORE_OWNER must be the GitHub login of the actual upstream image producer, not the client deployment repository's owner."
  failed=1
fi

if [[ ! "${CORE_REPO:-}" =~ $RE_CORE_REPO || "${CORE_REPO:-}" == "." || "${CORE_REPO:-}" == ".." ]]; then
  echo "::error::CORE_REPO must be a legal GitHub repository name identifying the actual upstream image producer, not the client deployment repository."
  failed=1
fi

if [[ "$failed" -eq 0 ]]; then
  EXPECTED_IDENTITY="https://github.com/${CORE_OWNER}/${CORE_REPO}/.github/workflows/200-build-images.yml@refs/heads/main"
  if [[ "${IMAGE_SIGNING_IDENTITY:-}" != "$EXPECTED_IDENTITY" ]]; then
    echo "::error::IMAGE_SIGNING_IDENTITY must be the trusted signing workflow of the upstream producer: ${EXPECTED_IDENTITY}"
    failed=1
  fi
fi

exit "$failed"
