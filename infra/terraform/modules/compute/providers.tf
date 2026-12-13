terraform {
  required_version = "~> 1.9"

  required_providers {
    # ON AN AZURERM BUMP, CHECK AZURE #114. `mutual_tls_enabled` on
    # azurerm_container_app_environment writes both `peerAuthentication.mtls.enabled` and
    # `peerTrafficConfiguration.encryption.enabled`, but through v4.81.0 the provider's
    # Read function reads only the first back into state — so peer-to-peer encryption can
    # be turned off out of band and `terraform plan` still reports no drift. If the new
    # version reads that property back, or exposes `peer_traffic_configuration` as its own
    # argument, #114 closes itself: drop the post-deploy check in 210-deploy.yml
    # ("Verify peer-to-peer encryption on the live environment"),
    # scripts/ci/record_peer_encryption_evidence.py and its guard cases.
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}
