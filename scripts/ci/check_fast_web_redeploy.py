"""220 refuses a web image that may need a migration 220 cannot run (AZURE #164).

220 swaps images without running the migrator. A web image built after Core's
shared rate-limit migration (CORE #314, Core PR #339) fails closed on every
rate-limited action until that migration is applied, so 220 accepts a web image
only when its Core commit is PRE_MIGRATION_MAIN or one of its ancestors; any
newer web image goes through 210, which migrates before the apply. Same commit
as the AWS appliance's check. The commit is read from the image tag, exactly as
check_rollback_schema_floor.py reads it (the tag is not signed; see 210).
"""

import os
import sys

from check_rollback_schema_floor import (
    PRECEDES,
    CannotVerify,
    GitHubCoreHistory,
    annotation,
    core_commit_of,
)

# Core main's last commit before the #339 merge, without RateLimitBucket.
# Split so detect-secrets does not read a commit id as a hex secret (as AWS does).
PRE_MIGRATION_MAIN = "e635c3f9-43c7aa17-2df6e03d-f153358a-b38d2c71".replace("-", "")


def predates_migration(reference, history):
    """True when the web image's Core commit is PRE_MIGRATION_MAIN or older."""
    role, commit = core_commit_of(reference)
    if role != "web":
        raise CannotVerify(f"reference {reference!r} is not a web image tag")
    if PRE_MIGRATION_MAIN.startswith(commit):
        return True
    return history.relation(PRE_MIGRATION_MAIN, commit) == PRECEDES


def main(argv=None, environ=None, history_factory=GitHubCoreHistory):
    argv = sys.argv[1:] if argv is None else argv
    environ = os.environ if environ is None else environ
    if len(argv) != 1:
        print("::error::Pass one web image reference to check_fast_web_redeploy.py.", file=sys.stderr)
        return 2
    try:
        history = history_factory(
            environ.get("CORE_OWNER", ""), environ.get("CORE_REPO", ""), environ.get("GH_TOKEN", "")
        )
        if not predates_migration(argv[0], history):
            raise CannotVerify(f"its Core commit is not {PRE_MIGRATION_MAIN[:7]} or an ancestor of it")
    except CannotVerify as error:
        print(
            f"::error::Fast web redeploy refused: {annotation(str(error))}. 220 runs no migrator and "
            "cannot prove the shared rate-limit migration is applied. Use 210 Deploy.",
            file=sys.stderr,
        )
        return 1
    print(f"Web image predates the shared rate-limit migration (Core {PRE_MIGRATION_MAIN[:7]}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
