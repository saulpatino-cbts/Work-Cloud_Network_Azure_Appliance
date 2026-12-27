"""Refuse a pre-epoch api or web image for a byo-api deploy (AZURE #175).

Core PR #332 (CORE #318) made both application tiers bind the BYO data-egress
acknowledgement to CNA_AI_CONFIG_EPOCH, which 210 injects (AZURE #160). An
image built before that commit ignores the epoch and keeps honouring a stale
acknowledgement after the provider set or mode changes, so in byo-api mode
210 and 220 accept an api or web image only when its Core commit is
AI_EPOCH_FLOOR or a descendant of it. Same floor as the AWS appliance's
`check_web_tls_floor.py --ai-epoch`. The commit is read from the image tag,
exactly as check_rollback_schema_floor.py reads it (the tag is not signed;
see the residual-risk note in 210). Fails closed when the answer is unknown.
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

# Core PR #332 merged the consent epoch in both application tiers.
# Split so detect-secrets does not read a commit id as a hex secret (as AWS does).
AI_EPOCH_FLOOR = "d7f76881-28f457d9-6dcc18ef-ead9c8b3-b1cb66e7".replace("-", "")
ROLES = ("api", "web")


def enforces_epoch(reference, history):
    """The Core commit of an api or web image, once it is shown to contain the floor."""
    role, commit = core_commit_of(reference)
    if role not in ROLES:
        raise CannotVerify(f"reference {reference!r} is not an api or web image tag")
    if AI_EPOCH_FLOOR.startswith(commit):
        return role, commit
    if history.relation(AI_EPOCH_FLOOR, commit) != CONTAINS:
        raise CannotVerify(f"Core {role} commit {commit[:7]} does not enforce the AI configuration epoch")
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
            f"{AI_EPOCH_FLOOR[:7]} (Core PR #332), or recover with a human-approved 210 in saas mode.",
            file=sys.stderr,
        )
        return 1
    for role, commit in verified:
        print(f"Core {role} commit {commit[:7]} enforces the AI configuration epoch ({AI_EPOCH_FLOOR[:7]}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
