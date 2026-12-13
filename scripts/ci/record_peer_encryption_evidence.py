"""Record the live peer-to-peer encryption verdict into the deployment manifest.

AZURE #114, the follow-up to #46. `mutual_tls_enabled = true` on
`azurerm_container_app_environment` writes TWO ARM properties
(hashicorp/terraform-provider-azurerm v4.81.0,
internal/services/containerapps/container_app_environment_resource.go):

    PeerAuthentication.Mtls.Enabled            <- containerAppEnvironment.Mtls
    PeerTrafficConfiguration.Encryption.Enabled <- containerAppEnvironment.Mtls

but the provider's Read function reads only the first one back into state:

    state.Mtls = pointer.From(props.PeerAuthentication.Mtls.Enabled)

`PeerTrafficConfiguration.Encryption.Enabled` is never refreshed. So if peer-to-peer
encryption is turned off out of band — the portal, `az containerapp env update`, a policy
remediation, a support action — `terraform plan` reports NO DRIFT. The one control the
appliance relies on for confidentiality on the cna-web -> cna-api hop is the one control
Terraform cannot see change, and `scripts/ci/test_container_apps_peer_encryption.py` is
static: it reads the repository, so it stays green through exactly that scenario.

This script closes the loop at deploy time. `210-deploy.yml` reads the property from the
deployed environment:

    az containerapp env show -n <env> -g <rg> \
      --query "properties.peerTrafficConfiguration.encryption.enabled"

and hands the raw stdout and the az exit code here. The verdict lands in the manifest's
`validation_checks`, which `scripts/ci/evaluate_deployment_evidence.py` then refuses to
call healthy while any check is neither `passed` nor `not_applicable`.

EVIDENCE, NOT A HARD FAILURE. This follows the AI Foundry path check in the same job: the
step never fails the apply itself — the evidence is the verdict, and the verify job's
evaluator is what withholds "healthy". Failing the apply here would abort a deploy after
Terraform has already written, leaving the environment half-released over a condition the
apply cannot fix; withholding the health verdict surfaces it just as loudly and leaves the
release recoverable.

DOES NOT FAIL OPEN. Three outcomes, not two:

  * `passed`     — the property was read and it is true.
  * `failed`     — the property was read and it is false. Live drift: the hop is plaintext.
  * `unreadable` — the az call failed, returned nothing, or returned something unexpected.
                   An installed az CLI whose API version does not surface
                   `peerTrafficConfiguration` at all produces an empty string here. That is
                   NOT a pass, and it is reported as its own verdict so the message says
                   which of the two happened. A check that reports success when it read
                   nothing is the shape of the deleted `gitleaks` job and of the core's
                   `370` runs that reported green while skipped.

Reads from environment variables:
  MANIFEST_PATH                — path to deployment-manifest.json
  PEER_ENCRYPTION_RAW          — raw stdout of the az query, may be empty
  PEER_ENCRYPTION_QUERY_EXIT   — exit code of the az command, as a string
  PEER_ENCRYPTION_TARGET       — optional, the environment read, for the message only
  PEER_ENCRYPTION_CHECK_NAME   — optional, defaults to container_apps_peer_encryption

Always exits 0. Standard library only: CI runs this with a bare `python3`.
"""

import json
import os
import sys
from pathlib import Path

#: The validation_checks key the verify job's evaluator will see.
DEFAULT_CHECK_NAME = "container_apps_peer_encryption"

#: Spellings az can hand back for "there is nothing here". `--query` on an absent property
#: prints an empty line; `-o tsv` on a JSON null prints nothing; `-o json` prints `null`.
_EMPTY = ("", "null", "none")

PASSED = "passed"
FAILED = "failed"
UNREADABLE = "unreadable"


def classify(raw, exit_code):
    """Return (state, message) for one az query result.

    Pure: no file, no network, no environment. The guard exercises it directly, so the
    three-way distinction is proven without an Azure session.
    """
    value = (raw or "").strip()
    code = (exit_code or "").strip()

    if code not in ("", "0"):
        return (
            UNREADABLE,
            "the az read itself failed (exit %s), so peer-to-peer encryption was NOT "
            "observed. This is not a pass: the property may be on, off, or absent." % code,
        )
    if value.lower() == "true":
        return (
            PASSED,
            "peerTrafficConfiguration.encryption.enabled is true on the deployed "
            "environment; the cna-web -> cna-api hop is encrypted.",
        )
    if value.lower() == "false":
        return (
            FAILED,
            "peerTrafficConfiguration.encryption.enabled is FALSE on the deployed "
            "environment. The property was read and it is off: traffic between cna-web "
            "and cna-api is plaintext on the environment's subnet, carrying "
            "CNA_API_TOKEN. Terraform cannot see this — azurerm writes this property but "
            "never reads it back, so `terraform plan` will keep reporting no drift "
            "(AZURE #114). Re-enable it on the environment, then redeploy.",
        )
    if value.lower() in _EMPTY:
        return (
            UNREADABLE,
            "the query returned nothing, so peer-to-peer encryption was NOT observed. "
            "This is not a pass and it is not the same as reading false: the installed "
            "Azure CLI's API version may not surface peerTrafficConfiguration at all. "
            "Check `az version` and the containerapp extension before reading anything "
            "into this run.",
        )
    return (
        UNREADABLE,
        "the query returned %r, which is neither true nor false, so peer-to-peer "
        "encryption was NOT observed. This is not a pass." % value,
    )


def main():
    manifest = Path(os.environ["MANIFEST_PATH"])
    check_name = os.environ.get("PEER_ENCRYPTION_CHECK_NAME") or DEFAULT_CHECK_NAME
    target = os.environ.get("PEER_ENCRYPTION_TARGET", "").strip()

    state, message = classify(
        os.environ.get("PEER_ENCRYPTION_RAW", ""),
        os.environ.get("PEER_ENCRYPTION_QUERY_EXIT", ""),
    )

    where = " (%s)" % target if target else ""
    print("Peer-to-peer encryption%s: %s — %s" % (where, state, message))

    if state != PASSED:
        print(
            "::error::Peer-to-peer encryption is '%s'%s — %s The verify job will not "
            "report this deployment healthy." % (state, where, message)
        )

    with manifest.open() as f:
        data = json.load(f)
    data.setdefault("validation_checks", {})[check_name] = state
    with manifest.open("w") as f:
        json.dump(data, f, indent=2)
        f.write("\n")

    print("Updated manifest: %s" % manifest)
    print("  %s = %s" % (check_name, state))
    return 0


if __name__ == "__main__":
    sys.exit(main())
