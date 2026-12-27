"""Refuse a pre-epoch or pre-BYO-keyring api or web image for a byo-api deploy.

AZURE #175: Core PR #332 (CORE #318) made both application tiers bind the BYO
data-egress acknowledgement to CNA_AI_CONFIG_EPOCH, which 210 injects (AZURE
#160). An image built before that commit ignores the epoch and keeps honouring
a stale acknowledgement after the provider set or mode changes.

AZURE #188: Core PR #357 (CORE #346) moved BYO provider keys to their own
keyring, CNA_BYO_KEY_ENCRYPTION_KEY, and in byo-api mode 210 removes the cloud
credential keyring from the api. An api or web image built before that commit
still reads BYO rows with the cloud key, so it would lose them. The web-image
`--check-keyrings` step proves only the web tier, which is selected
independently of the api, hence this floor on both.

So in byo-api mode 210 and 220 accept an api or web image only when its Core
commit is every floor below or a descendant of it. The AI epoch floor matches
the AWS appliance's `check_web_tls_floor.py --ai-epoch`. The commit is read
from the image tag, exactly as check_rollback_schema_floor.py reads it (the tag
is not signed; see the residual-risk note in 210). Fails closed when the answer
is unknown.
"""

import os
import sys

from check_rollback_schema_floor import (
    CONTAINS,
    CannotVerify,
    GitHubCoreHistory,
    annotation,
    core_commit_of,
)

# Split so detect-secrets does not read a commit id as a hex secret (as AWS does).
# Core PR #332 merged the consent epoch in both application tiers.
AI_EPOCH_FLOOR = "d7f76881-28f457d9-6dcc18ef-ead9c8b3-b1cb66e7".replace("-", "")
# Core PR #357 merged the independent BYO keyring in both application tiers.
BYO_KEYRING_FLOOR = "01f7e72b-2e03f9ff-5d4f8b31-50db4d4e-20806662".replace("-", "")
FLOORS = (
    (AI_EPOCH_FLOOR, "the AI configuration epoch (Core PR #332)"),
    (BYO_KEYRING_FLOOR, "the independent BYO keyring (Core PR #357)"),
)
ROLES = ("api", "web")


def enforces_epoch(reference, history):
    """The Core commit of an api or web image, once it is shown to contain every floor."""
    role, commit = core_commit_of(reference)
    if role not in ROLES:
        raise CannotVerify(f"reference {reference!r} is not an api or web image tag")
    for floor, feature in FLOORS:
        if floor.startswith(commit):
            continue
        if history.relation(floor, commit) != CONTAINS:
            raise CannotVerify(f"Core {role} commit {commit[:7]} does not enforce {feature}")
    return role, commit


def main(argv=None, environ=None, history_factory=GitHubCoreHistory):
    argv = sys.argv[1:] if argv is None else argv
    environ = os.environ if environ is None else environ
    if not argv or any(not str(reference).strip() for reference in argv):
        print("::error::Pass one or more api or web image references to check_ai_epoch_floor.py.", file=sys.stderr)
        return 2
    try:
        history = history_factory(
            environ.get("CORE_OWNER", ""), environ.get("CORE_REPO", ""), environ.get("GH_TOKEN", "")
        )
        verified = [enforces_epoch(reference, history) for reference in argv]
    except CannotVerify as error:
        print(
            f"::error::BYO AI image refused: {annotation(str(error))}. Use images at or after Core "
            f"{BYO_KEYRING_FLOOR[:7]} (Core PR #357, which contains #332), or recover with a "
            "human-approved 210 in saas mode.",
            file=sys.stderr,
        )
        return 1
    for role, commit in verified:
        print(
            f"Core {role} commit {commit[:7]} enforces the AI configuration epoch ({AI_EPOCH_FLOOR[:7]}) "
            f"and the independent BYO keyring ({BYO_KEYRING_FLOOR[:7]})."
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
