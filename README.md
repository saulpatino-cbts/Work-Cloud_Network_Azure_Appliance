# Cloud Network Assessment (CNA) — Azure Appliance

[![Validate](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/actions/workflows/300-validate.yml/badge.svg)](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/actions/workflows/300-validate.yml)

This repository deploys and operates the **Cloud Network Assessment platform on Azure**.
It contains the Azure Terraform and the workflows that deploy, update, watch and tear
down an environment — and nothing else. The application itself (web, API, CLI) lives in
the **core** repository, [`Work-Cloud_Network_Core`](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core),
which builds the container images this appliance runs. Features ship once, in those images; this
appliance picks them up.

Its sibling, [`Work-Cloud_Network_AWS_Appliance`](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance), does the same
for AWS. **The two appliances are identical** — same file names, workflow numbers and
inputs, release-catalog schema, scripts and documents — except for the cloud-specific parts listed
below. If you change something here that is not on that list, change it in the sibling too.

---

## What is here, and what is not

| Here | Not here |
|---|---|
| `infra/terraform/` — Azure modules and the `dev` / `prod` environment roots (platform + workload, split state) | Application code — `apps/`, `cna/`, Dockerfiles (core) |
| `.github/workflows/` — bootstrap, validate, deploy, fast redeploy, image update, publish, teardown, drift | Image builds — `200-build-images.yml` (core) |
| `.deployment-catalog/{dev,prod}/` — the release catalog every deploy writes (images, `ai_mode`, evidence) | Anything for AWS |
| `scripts/` — bootstrap and CI evidence helpers | Long-form documentation — the core's [Wiki](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/wiki) |

### Identical to the sibling, except

| Cloud-specific in this appliance | Here (Azure) | Sibling (AWS) |
|---|---|---|
| Terraform module implementations (`infra/terraform/modules/*`) | Container Apps, PostgreSQL Flexible Server, Key Vault, Front Door + WAF, Azure Firewall, AI Foundry | ECS Fargate + ALB, RDS PostgreSQL, Secrets Manager, CloudFront + WAF, Bedrock |
| Terraform state backend and `000-bootstrap-backend` inputs | `azurerm`: storage account + container (`location`, `region_short`, `tfstate_resource_group`, `tfstate_storage_account`, `tfstate_container`, `disable_shared_key`; backend auth variable `TFSTATE_USE_AZUREAD_AUTH`) | `s3` + DynamoDB lock table (`region`, `region_short`, `tfstate_bucket`, `tfstate_lock_table`) |
| CI identity (OIDC) and its secret names | `azure/login` — `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID` | `aws-actions/configure-aws-credentials` — `AWS_DEPLOY_ROLE_ARN` |
| Runtime secret store | Azure Key Vault | AWS Secrets Manager |
| Fast redeploy command (`220-fast-redeploy`) | `az containerapp update` | `aws ecs update-service` |
| SaaS AI engine (`ai_mode: saas`) | Azure OpenAI on the AI Foundry account (`azure-openai`) | Amazon Bedrock (`bedrock`) |
| Delivery-portal storage (`320-publish-portal`) | Azure Blob Storage (private per-engagement container, SAS access) | Amazon S3 |

Everything else — workflow numbers, names and inputs; `210-deploy`'s three-job shape and evidence
gates; `230-image-update`'s behaviour; the catalog schema; `README.md`/`CLAUDE.md` structure — is
the same file in both repositories.

---

## Documentation map

Three documents plus the board; everything long-form is in the core's Wiki.

| Document | Contains |
|---|---|
| `README.md` (this file) | What this appliance is, how to operate it, configuration, conventions |
| [`CHANGELOG.md`](CHANGELOG.md) | Completed work in this repository, by release |
| [CNA Total Workboard](https://github.com/users/saulpatino-cbts/projects/1) | The backlog and the human decisions for all three repositories |
| [`CLAUDE.md`](CLAUDE.md) | Rules for AI coding agents — above all: app code lives in the core, and every structural change is mirrored to the sibling |

---

## Repository layout

```
.github/workflows/
├── 000-bootstrap-backend.yml   Create the Terraform state backend (once per environment)
├── 100-validate-prereqs.yml    Read-only preflight: secrets, variables, identity, registries
├── 210-deploy.yml              Full release or rollback: policy gates → plan → apply → verify
├── 220-fast-redeploy.yml       Image-only rollout for emergencies (does not update the catalog)
├── 230-image-update.yml        Picks up new core images: auto-deploys dev, opens the prod request
├── 300-validate.yml            CI for this repository: secrets scan, docs guard, terraform fmt/validate
├── 310-build-engagement-bundle.yml  Build and attest an engagement bundle for 320 (default branch only; no cloud session)
├── 320-publish-portal.yml      Publish an engagement's client portal to Azure Blob Storage
├── 330-teardown.yml            Delete an environment's resource group with `az group delete` (typed confirmation, reviewed inventory)
├── 350-drift-dev.yml           Daily drift detection against the dev release catalog
├── 360-drift-prod.yml          Drift detection for prod (manual until prod exists)
└── 380-project-board.yml       Adds new issues and PRs to the shared project board (inert until core R-012; see the `PROJECT_BOARD_TOKEN` row under Secrets)
.github/ISSUE_TEMPLATE/update-available.md   The prod update request 230 opens
.deployment-catalog/{dev,prod}/              Release catalog: latest.json + one archive per run
infra/terraform/
├── modules/{ai,compute,database,identity,observability,runtime,security,storage}
└── environments/{dev,prod}/{platform,workload}
scripts/                                     ci/ evidence helpers, setup helpers, docs guard
```

---

## How the appliance is reached

**Azure Front Door is the only way in.** The web Container App is a Front Door Private Link
origin, and the Front Door WAF policy is attached to the Front Door profile — not to the
Container App — so any route that reaches the container app directly is a route with no WAF
in front of it. The appliance is configured so that no such route exists:

- The Container Apps environment has an **Internal** virtual IP
  (`container_apps_internal_only = true`). It therefore has no internet-facing endpoint at all.
- Public network access on the environment is `Disabled`. Microsoft permits only that value on
  an Internal virtual IP, and does not allow it to be changed to accept traffic from the
  internet — so this is a property of the resource rather than a setting someone can flip.
  See [Container Apps networking: public network access][ca-networking].
- The web Container App keeps `external_enabled = true`. On a Container App that means
  "reachable at the environment's edge", and on an Internal virtual IP that edge is a private
  address inside the VNet — it is not internet-facing. The Private Link origin answers 404
  without it, so it stays on.
- The Front Door WAF runs in `Prevention` mode (`frontdoor_waf_mode`). Front Door being the
  only route is worth nothing if its WAF only watches: in `Detection` the WAF logs and
  forwards, leaving the sole route to the origin unenforced.
- `frontdoor_private_link_enabled = true` keeps that one route open. An internal environment
  with no Private Link origin is unreachable, not secure.
- `scripts/ci/test_container_apps_private_origin.py` fails the build if any of those values
  drifts, in **any** `environments/*/workload` root (they are discovered, not listed) or in the
  compute module's defaults. The compute module also refuses the pairs Azure rejects: an
  Internal virtual IP with public network access `Enabled`, and an Internal virtual IP without
  an `infrastructure_subnet_id`.
- **Pinning those values is necessary and not sufficient**, so the same guard pins the chain
  that makes them mean something. Each of the following leaves all five literals above
  intact and still reopens or unprotects the origin, and each now fails the build:
  - **A second environment, or a root the guard never saw.** Resources and workload roots
    are discovered from the tree. A root is any `.tf` under `environments/` declaring
    `module "compute"` — not `environments/*/workload/main.tf`, because `main.tf` is a
    convention, `*` does not cross a directory separator, and `workload.tf` beside it is
    just as real to Terraform.
  - **Files Terraform reads that a `*.tf` glob does not.** `override.tf`, `*_override.tf`
    and `.tf.json` are refused outright under `infra/terraform/`: Terraform merges an
    override over the block it names, so four lines can set `mode = "Detection"` with every
    pinned literal untouched.
  - **A module the guard is no longer reading.** Each root's `compute` and `security`
    `source` must resolve to the two module directories the guard actually parses.
  - **Expressions that look like they use the variable.** The `private_link` gate is pinned
    to exactly `var.frontdoor_private_link_enabled ? [1] : []` (swapping the branches reads
    as gated and is not), and the WAF `mode` must be exactly `var.frontdoor_waf_mode` — not
    `var.frontdoor_waf_mode != "" ? "Detection" : "Detection"`.
  - **`count = 0` / `for_each = {}`** on any guarded resource: it creates nothing while
    every pinned line in the body stays exactly as written.
  - **A WAF that enforces nothing.** `enabled = false` on the policy; deleting the
    `azurerm_cdn_frontdoor_security_policy`; narrowing its `patterns_to_match`; dropping the
    azurefd.net endpoint domain from its association; or adding a second Front Door endpoint
    that the association does not cover.
  - **Re-opening public ingress outside Terraform.** No workflow, shell, PowerShell, Python
    helper or composite action may re-enable public ingress — a class no assertion that
    reads Terraform can see. The scan is **default-deny** on `--public-network-access
    Enabled`, with one documented exemption (`az keyvault`, the deploy runner's firewall
    lease), because scoping it to the literal `az containerapp` was evadable by
    `$AZ containerapp`, a flag held in a shell variable, or `az rest`. `--flag=value`,
    backslash continuations and YAML folded scalars are all read as one command.
- `scripts/ci/test_container_apps_private_origin_mutations.py` is why those are believed. It
  copies the tree, applies exactly one of **44** mutations, and requires the guard to fail
  **through the named assertion** — a mutation caught by the wrong test is not evidence. Two
  cases must still *pass*: an untouched copy, so no case is green because the harness read
  nothing; and the legitimate `az keyvault update --public-network-access Enabled` lease in
  `210-deploy`, because a guard that fires on correct code is one somebody deletes.
  **What it does not cover:** it is still a textual guard over HCL. It proves the tree says
  the right thing, never that a deployed environment does.
- That guard is **a required step of `300-validate`, and cannot be switched off in the usual
  ways**, and nor can any other guard in `scripts/ci/`.
  `scripts/ci/test_guard_wiring_contract.py` fails the build if any `scripts/ci/test_*` file
  loses its own invocation in `300-validate.yml`, or keeps the step while being made unable to
  fail it: `continue-on-error` or an `if:` condition **on the step or on the job**, a swallowed
  exit status on the invoking line (`|| true`, `|| :`, `|| exit 0`, `; true`), or `bash -n` in
  place of `bash` for a shell guard. Without it the protection above could be switched off with
  no Terraform edit at all and a green build.
  **What it does not cover:** it proves the step exists and is not neutralized in those ways. It
  does not prove the workflow ran, that the job is reachable from the workflow's triggers, or
  that `300-validate` is a required check on `main` — branch protection lives outside the
  repository and nothing in the tree can see it.

**A direct request to the container app FQDN is expected to fail.** `curl`ing the
`*.azurecontainerapps.io` host from the internet times out or fails to resolve, and the
environment is absent from the public DNS and from any public endpoint listing. That is the
intended behaviour and not a fault — do not "fix" it by enabling public network access or by
giving the environment an External virtual IP. Reach the appliance through the Front Door
endpoint (or the configured custom domain) instead.

That applies to the deployment workflows too: `210-deploy` and `220-fast-redeploy` both verify
a release by polling the **Front Door** endpoint, never the container app's own FQDN. The same
guard fails the build if a workflow goes back to curling an `ingress.fqdn`-derived host, so a
post-deploy health check cannot quietly come to depend on the route this design removes.

> **Changing the virtual IP recreates the environment.** `internal_load_balancer_enabled` forces
> replacement of `azurerm_container_app_environment`, so changing it destroys and rebuilds the
> environment and every Container App inside it. It is not an in-place update, and it needs a
> maintenance window once an environment has been deployed.

[ca-networking]: https://learn.microsoft.com/azure/container-apps/networking#public-network-access

### Traffic *inside* the environment

Front Door protects the way in. It says nothing about the hop that happens next: cna-web
calls cna-api at `http://<prefix>-ca-api`, and presents `CNA_API_TOKEN` as a bearer token on
every request. Microsoft is explicit about what that hop carries by default —
"traffic between container apps in the same environment uses HTTP", and
"[b]y default, peer-to-peer encryption is disabled" ([peer-to-peer encryption][ca-p2p]).
So until AZURE ARCH-03 (issue #46) the hop was plaintext on the environment's subnet, with a
credential on it.

- The environment now has **peer-to-peer TLS encryption** on
  (`container_apps_peer_to_peer_encryption_enabled = true`, stated in every workload root and
  defaulted on in the compute module). Azure encrypts every leg inside the environment with a
  private certificate it manages and rotates itself.
- **The `http://` in `CNA_API_INTERNAL_URL` is correct and deliberate, not an oversight.** It
  is the scheme the application speaks to its local proxy, not what travels on the wire. A
  call by *app name* is "sent directly to app B and [is] TLS encrypted" once the setting is
  on, and Microsoft's guidance is that the application "usually doesn't need to care whether
  the traffic is encrypted".
- **Writing `https://` instead would be worse, not better.** A call to an app's *FQDN* is
  first routed to the edge ingress proxy, which terminates TLS — so without the environment
  setting the proxy-to-app leg stays plaintext and the scheme change only moves the
  plaintext. Microsoft also warns that internal HTTPS makes certificate verification the
  caller's problem, "because the domain name might not match the certificate's Common Name
  (CN) or Subject Alternative Name (SAN)". Nothing here does that verification.
- `scripts/ci/test_container_apps_peer_encryption.py` fails the build if the setting drifts —
  on **any** `azurerm_container_app_environment` in the tree, in any workload root, or in the
  compute module's default — and if a plaintext `CNA_API_INTERNAL_URL` is declared anywhere no
  such setting governs. The two facts are read together, because a plaintext URL is only safe
  while the encryption is on.
- **Terraform writes this property but never reads it back.** `mutual_tls_enabled = true`
  sets *two* ARM properties — `peerAuthentication.mtls.enabled` and
  `peerTrafficConfiguration.encryption.enabled` — and azurerm v4.81.0's Read function
  refreshes only the first. **A clean `terraform plan` does not prove the hop is
  encrypted.** If peer-to-peer encryption is switched off out of band — the portal,
  `az containerapp env update`, a policy remediation, a support action — state still says
  `mutual_tls_enabled = true`, `plan` reports no drift, and the static guard above stays
  green. This is issue #114; do not read a green plan as evidence about this hop.
- **The one live check is in `210-deploy`.** After apply, the step *Verify peer-to-peer
  encryption on the live environment* reads
  `properties.peerTrafficConfiguration.encryption.enabled` off the deployed environment and
  records the verdict in the deployment manifest, where the verify job's evaluator refuses
  to call the release healthy unless it is `passed`. It never fails the apply itself — the
  evidence is the verdict — and it has **three** outcomes, not two: `passed`, `failed` (read
  it, it was off) and `unreadable` (the call failed or returned nothing, which an Azure CLI
  whose API version does not surface `peerTrafficConfiguration` will do). `unreadable` is
  not a pass. It catches drift at the next deploy only — nothing watches the property
  between deploys.
- **Encryption is not authorization.** Peer-to-peer encryption authenticates the apps in the
  environment, but Microsoft states the runtime "doesn't support authorization for access
  control between applications". `CNA_API_TOKEN` is still the only thing authorizing the
  call, and anything else running in the environment can still reach cna-api.
- **It is labelled public preview in the provider, and not in the docs.** azurerm's schema
  marks `mutual_tls_enabled` "This feature is in public preview", while Microsoft's
  Container Apps documentation page carries no preview banner. The discrepancy is
  unresolved — worth an eye on the first deploy.
- **When azurerm fixes this, remove the workaround.** On an azurerm bump (the constraint
  lives in each root's and module's `providers.tf`; the resolved version in each root's
  `.terraform.lock.hcl`), check whether the new provider reads
  `peerTrafficConfiguration.encryption.enabled` back into state, or exposes
  `peer_traffic_configuration` as its own argument. Either one closes #114 and the
  post-deploy step and its guard cases can go. The same note sits in
  `infra/terraform/modules/compute/providers.tf`, beside the constraint a bump edits, and
  in that module's `variables.tf`, beside the variable that carries the setting.
- **The tradeoff and the cost.** Enabling it "may increase response latency and reduce
  maximum throughput in high-load scenarios". There is no separate charge.

[ca-p2p]: https://learn.microsoft.com/azure/container-apps/ingress-environment-configuration#peer-to-peer-encryption-in-the-azure-container-apps-environment

---

## Operating the appliance

Every operation is a workflow run from the **Actions → Run workflow** dialog, in band order.

### Client installation and remediation checklist

This is the reviewable client-install runbook. All `<...>` values below are **non-secret
placeholders**, not working defaults. Replace them using the client's approved configuration
process before running anything. Do not copy the development catalog or historical subscription
names as deployment inputs. No live acceptance, repository protection, secret rotation, or
container vulnerability result is established by this document.

**Identity and ownership.** The client owns the Azure subscription, tenant, Entra sign-in
application, DNS zone, GitHub appliance repository, state backend, runtime identities and secrets.
The image publisher can remain a different organization. Set `CORE_OWNER=<upstream-owner>`,
`CORE_REPO=<upstream-core-repository>`, `DOCKERHUB_NAMESPACE=<upstream-image-namespace>` and
`IMAGE_SIGNING_IDENTITY=https://github.com/<upstream-owner>/<upstream-core-repository>/.github/workflows/200-build-images.yml@refs/heads/main`.
Use the **actual producer**, not the client's repo name, for signature trust. `230` reads that
upstream owner's repository; `210` limits its variable-management App token to the client's
appliance repository. Never weaken signature/digest checks to accommodate an unsigned mirror:
a new producer or registry needs a separately reviewed signing/provenance contract.

**Administrator preparation (not performed by this repository change).**

1. Select the client's subscription, tenant, region and non-overlapping VNet/subnet CIDRs. Review
   both platform roots' CIDR defaults before planning. Confirm service/model quota, supported
   Foundry region, [supported GPT chat model and pinned version](#configuration),
   deployment SKU, data residency and recurring Firewall/Front Door/database costs.
   The deploy identity does not register providers. An authorized subscription administrator
   registers and waits for `Registered` for Microsoft.App, Microsoft.Network, Microsoft.Storage,
   Microsoft.KeyVault, Microsoft.DBforPostgreSQL, Microsoft.CognitiveServices,
   Microsoft.OperationalInsights, Microsoft.Insights, Microsoft.Cdn and Microsoft.ManagedIdentity.
   `100` checks registration read-only; `Registering` is not ready.
2. Create `dev`, `prod` and **`hub`** GitHub environments in the client's repository. Configure
   `hub` required reviewers, prevent self-review, restrict deployment branches to the client's
   protected default branch, and disable administrative bypass where supported. Verify the
   client's GitHub plan supports these protections; a YAML `environment:` alone does not create
   an approval rule. Protect workflow/Terraform changes with branch rules and human review.
   A very small team may run a **single-operator model** instead (#33, accepted by this
   repository's owner 2026-12-21): one required reviewer who may approve their own runs, i.e.
   prevent self-review off. That is an accepted risk, not independent review; record it as such
   and keep the `main`-only branch restriction. This repository's `hub` runs that model with
   administrator bypass disabled and a `main`-only deployment branch policy.
3. Configure distinct client deployment identities for dev and prod using OIDC only: issuer
   `https://token.actions.githubusercontent.com`, audience `api://AzureADTokenExchange`, subjects
   `repo:<client-owner>/<appliance-repository>:environment:dev` and
   `repo:<client-owner>/<appliance-repository>:environment:hub`. Do not trust arbitrary branches,
   pull requests, or the upstream publisher as client deployment subjects. Store the corresponding
   `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID` in each environment; production
   mutating jobs, including bootstrap, plan firewall windows, fast redeploy, drift and teardown,
   use `hub`. `prod` still owns Terraform-written runtime variables; copy approved initial
   configuration into `hub`, where production jobs resolve it. Do not rely on repository
   fallbacks containing dev identifiers.
4. Review the identities' exact permissions with the client. Steady-state deployment needs
   resource management only on its workload RG, narrowly scoped role-assignment management for
   declared runtime roles — the bootstrap assigns Role Based Access Control Administrator **with
   an ABAC condition** limiting it to the five roles Terraform can assign (Key Vault
   Secrets Officer and User, Storage Blob Data Contributor, Cognitive Services User, and AcrPull
   when `IMAGE_REGISTRY_SCOPE_ID` is set — see Image registry), for both
   the create and the delete action, so the identity cannot grant itself or anyone else Owner;
   re-running the bootstrap replaces an older unconditioned assignment, and
   `scripts/ci/test_least_privilege_rbac.py` fails the build if the condition and the Terraform
   drift apart — network-watcher operations as required by the platform root, backend
   blob data access/locking, and Key Vault data access for Terraform-managed secrets. Runtime
   managed identities are distinct from CI identities. The shared runtime identity (web and the
   re-encryption jobs) now receives Key Vault Secrets User only, not Secrets Officer; Terraform
   retains Secrets Officer on the deploy principal. Since #199 api runs as its own user-assigned
   identity (`<name_prefix>-id-api`), which holds Key Vault Secrets User only through one
   assignment per secret api references, never on the vault and never on the two cloud keyring
   secrets (see "BYO provider keyring"). Review/revoke any independently assigned runtime write grants during client
   rollout: removing a Terraform assignment is not evidence that all effective permissions are
   read-only. Backend creation and deletion, provider
   registration and soft-deleted AI purge need separate explicit grants at the appropriate scope.
   `330` now uses the selected environment identity throughout and fails if those rights are
   absent; it never falls back to a broader repo identity. Arrange approved temporary bootstrap/
   teardown rights or a separately reviewed operator procedure, then remove temporary grants.
   The legacy `Initialize-CnaGitHubSecrets.ps1` can create identities/roles and secrets, and a
   local break-glass admin only when `-ProvisionBreakGlassAdmin` is passed (#38: Entra-only by
   default); review it before any execution. It is not a read-only installer.
5. Install the client GitHub App only on necessary repositories, with upstream Contents read
   for manifest polling and client environment-variable write permissions for Terraform.
   Keep its private key in GitHub Secrets. Prefer separate installations with narrowly scoped
   repository access; generated tokens are job-local and revoked by the action. Supply a
   pull-only Docker Hub token with access to the producer's private images. Never grant the
   deployment path registry push rights.

**The assessment scanner identity (what the client grants the appliance to read).** The app's
"Add Cloud Connection" form needs its own read-only service principal, separate from every
deploy identity. `scripts/New-CnaAssessmentServicePrincipal.ps1` creates it, grants it **Reader
on the subscriptions you name**, and writes the import CSV the form expects. The scope is never
chosen for you:

- `-SubscriptionIds @("<sub-id-1>", "<sub-id-2>")` — the engagement's subscriptions. This is the
  normal path; run with no scope at all and the script refuses and names both arguments.
- `-AllSubscriptions` — every enabled subscription in the signed-in tenant, as a deliberate
  opt-in. The script prints the full list and asks before it assigns anything; add `-WhatIf` to
  see that list and grant nothing.
- `-SkipSecret` extends an existing scanner to more subscriptions without rotating its secret;
  `-DisplayName`, `-SecretYears` and `-CsvPath` are the remaining knobs. The client secret is
  printed once and saved nowhere by the script.

Review the subscription list with the client before running it: Reader is read-only, but a
subscription outside the engagement is still data the appliance can see.

**What Reader alone cannot assess: gateway BGP depth.** Azure's built-in Reader role is exactly
`*/read`, and the role-definition grammar treats `read` (GET) and `action` (POST) as distinct
verb classes, so `*/read` can never authorize an `.../action` operation. Three lookups the
assessment performs are `action` operations:

| Operation | What it provides |
|---|---|
| `Microsoft.Network/virtualNetworkGateways/getBgpPeerStatus/action` | Live BGP peer state for each neighbour of a VPN or ExpressRoute gateway: is the session up, for how long, and how many prefixes it has exchanged. |
| `Microsoft.Network/virtualNetworkGateways/getLearnedRoutes/action` | The prefixes the gateway has actually learned from its peers, with origin and AS path. |
| `Microsoft.Network/virtualNetworkGateways/getAdvertisedRoutes/action` | The prefixes the gateway is actually advertising to a given peer. |

With Reader alone these return `AuthorizationFailed`. The scan **degrades rather than failing** —
no error reaches the client — so the deliverable simply carries no BGP peer state and no learned
or advertised route tables, and nothing in it says why. Everything stored *on* the gateway
resource is a read and is unaffected: gateway inventory, SKU, type, active-active state,
connections, and the configured BGP settings (ASN, peering addresses, peer weight). What is
missing is the **running** state — configured intent is visible, realised routing is not.

`-IncludeGatewayBgpDepth` grants exactly those three operations and nothing else, through a
**custom** role definition (`"<DisplayName> Gateway BGP Depth"`) created on the named
subscriptions. It is off by default and the scanner's permissions are never widened for you; the
script prints the exact action list before it grants, and `-WhatIf` shows it and grants nothing.
Every built-in role that carries these three also carries write and delete on the gateway, which
is why a custom role is the least-privilege route and no built-in is offered here. Creating a
custom role needs `Microsoft.Authorization/roleDefinitions/write` — Owner or User Access
Administrator on the target subscription — so the operator running the script with this switch
needs more than Reader themselves, even though the scanner ends up with less.
`scripts/ci/test_least_privilege_rbac.py` fails the build if the action list grows beyond those
three or if a grant escapes the switch.

**Required configuration before `000` / `210`.** Set values separately for each target environment
(`dev` or production `hub`); the read-only `100` also needs its own repo-level preflight identity
and configuration. That identity should have only read permissions and an exact protected-branch
OIDC subject, not production deploy rights. `100` cannot inspect environment-scoped values;
`210` validates the actual selected environment before cloud login.

The current `100` also requires repository-scoped copies of `CNA_POSTGRES_ADMIN_PASSWORD`,
`CNA_ENTRA_CLIENT_SECRET`, `CNA_NEXTAUTH_SECRET` and `CNA_CREDENTIAL_ENCRYPTION_KEY`.
Repository scope makes these runtime secrets available to other workflows in this repository;
environment-only storage will not satisfy `100`. If that exposure is not acceptable, stop and
obtain an approved environment-scoped preflight design rather than copying production secrets.
No secret scope or protection is changed by this checklist.

The `230` updater's `detect` job also has no environment. Set `CORE_OWNER`, `CORE_REPO`,
`IMAGE_SIGNING_IDENTITY` and `DOCKERHUB_NAMESPACE` as repository variables, separately from
the target environment's deployment configuration. Scheduled/manual manifest polling needs
`GH_APP_ID` and `GH_APP_PRIVATE_KEY` at repository scope with read access to that upstream
repository. Dispatch skips polling but still needs those repository variables. On installer
reruns, a complete existing `GH_APP_ID` / `GH_APP_PRIVATE_KEY` pair is preserved unchanged so
the app's existing core-repository installation is not replaced; the installer does not read
secret values and cannot verify that installation or its permissions. If only one secret exists,
the installer stops before making changes; restore the matching credential before rerunning.
For a new installation, install the app on both the appliance and configured core repository
with only the permissions each needs.

| Input | Client value / provisioning rule |
|---|---|
| `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID` (Secrets) | Client-owned nonzero UUIDs, never the all-zero example |
| `CNA_AZURE_SUBSCRIPTION_ID_DEV`, `CNA_AZURE_SUBSCRIPTION_ID_PROD` (repository Variables) | Required. The dev and prod `AZURE_SUBSCRIPTION_ID` values, registered at repository scope so every job can compare them. They must differ: `scripts/ci/assert_distinct_azure_subscriptions.sh` (called by `validate_client_config.sh` in `000`, `210`, `220`, `320`, `330`, `350`, `360`) refuses to run until both are set, distinct, and the job's own subscription is the one registered for its environment. `100` also checks that both registrations are nonzero, distinct UUIDs. `Initialize-CnaGitHubSecrets.ps1` registers the selected subscription and writes its secret to `dev`, or to `prod` and `hub` for prod; it asks for the other registration if missing. **A dev-only client must still register the distinct subscription it intends for prod** — nothing runs until both exist. Set them as **repository** variables only, never per environment: an environment variable of the same name silently shadows the registry inside that environment's jobs, and the workflow token cannot read environment variables to detect it, so only the installer refuses one. **Upgrading an existing client: set both before merging or pulling this change**, or every workflow above fails at client-config validation |
| `AZURE_LOCATION`, `AZURE_REGION_SHORT` (Variables) | `<client-region>`, `<short-region-code>`; code is 2-8 lowercase letters/digits |
| `TFSTATE_RESOURCE_GROUP` (Variable) | `rg-cna-<dev-or-prod>-<short-region-code>-tfstate`; roots currently require the `cna` naming convention |
| `TFSTATE_STORAGE_ACCOUNT`, `TFSTATE_CONTAINER` (Variables) | `<globally-unique-client-state-account>`, `<client-state-container>`; no shared example account |
| `TFSTATE_USE_AZUREAD_AUTH` (optional Variable) | `true` or `false`; unset means `false` (Shared Key, unchanged). Any other value fails every state `terraform init`. Set `true` only by the cutover order in "Terraform state backend" below |
| `CNA_ENTRA_CLIENT_ID`, `CNA_NEXTAUTH_URL` (Variables) | Client sign-in app UUID and `https://<client-owned-hostname>`; no trailing slash/path |
| `CNA_AZURE_DNS_ZONE_ID` (Variable, optional) | Resource ID of the client's **public** Azure DNS zone holding the `CNA_NEXTAUTH_URL` host, in the deployment subscription and workload resource group (#156, the Azure form of AWS `CNA_ROUTE53_ZONE_ID`). When set, Terraform writes only Front Door's `_dnsauth` ownership TXT record so the managed certificate validates; the client keeps the traffic CNAME. Unset (default) leaves DNS untouched. An existing `_dnsauth` record set must be imported to `module.security.azurerm_dns_txt_record.frontdoor_validation[0]` first. Not for the default `*.azurefd.net` host or a customer PFX certificate |
| `CNA_POSTGRES_ADMIN_PASSWORD`, `CNA_ENTRA_CLIENT_SECRET`, `CNA_NEXTAUTH_SECRET`, `CNA_CREDENTIAL_ENCRYPTION_KEY` (Secrets) | Generate through the client's secret-management process, not in this file. `100`, `210` and Terraform refuse placeholders (`placeholder`, `changeme`, `change-me`, `replace-me`, `your-secret`, `todo`, …) and enforce printable ASCII with no spaces or line breaks — a value saved with a trailing newline is refused — plus: Postgres password 8-128 characters with 3 of upper/lower/digit/symbol (the Azure flexible-server rule); `CNA_NEXTAUTH_SECRET` at least 32 characters; encryption key standard Base64 of exactly 32 random bytes (`openssl rand -base64 32`). Never replace an existing key: re-save the same bytes, trimmed, or re-encrypt first (#140) |
| `CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` (optional Secret) | Unset outside a key rotation. During one: comma-separated, no spaces, each entry base64 of exactly 32 bytes, no duplicates, never the current key. Set only by the "Rotating the credential encryption key" runbook below |
| `CNA_BYO_KEY_ENCRYPTION_KEY` (Secret, `byo-api`) | Required in `byo-api`, unused in `saas`. The independent BYO provider keyring (Core #346, #188): standard Base64 of exactly 32 random bytes (`openssl rand -base64 32`), never equal to the cloud key or any of its previous keys. The bootstrap script generates it on `dev`, or on `hub` only for prod (every prod job runs under the `hub` gate; never put it on `prod`); never replace one in use outside the "BYO provider keyring" runbook below |
| `CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS` (optional Secret, `byo-api`) | Unset outside a BYO key rotation. Same format rules as `CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS`, never the current BYO key, and disjoint from the cloud keyring |
| `CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION` (optional environment Variable) | Unset until a rotation retires a key. Then the `CNA_CREDENTIAL_KEYRING_VERSION` of the clean dry run, set on that environment (`dev`, or `hub` for prod) by the runbook below. Not a secret |
| `GH_APP_ID`, `GH_APP_PRIVATE_KEY`, `DOCKERHUB_TOKEN` (Secrets) | Approved App and pull-only registry credentials; never dispatch inputs |
| `FOUNDRY_LOCATION` (Variable, `saas`) | Explicit client-approved region with quota; no inherited development-region default |
| `FOUNDRY_ACCOUNT_NAME`, `FOUNDRY_PROJECT_NAME` (Variables) | Empty derives names only for greenfield. **Upgrades must set the existing names**, including historical suffixes; a recorded SaaS deployment requires both before login, and cloud discovery refuses missing/mismatched existing account names before workload planning |
| `CNA_BYO_AI_PROVIDERS` (Variable, `byo-api`) | Explicit JSON array, e.g. `["openai"]` or `["anthropic","openai"]`, approved by client Security/data owner; no keys |
| `CNA_ENABLE_BYO_API` (Variable, `byo-api`) | R-021 deploy gate ([#32](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/32), [Core #179](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/issues/179)). Unset means `false`; `210` and Terraform refuse `byo-api` unless it is exactly `true`, and any other value fails. Set it only after the owner approves BYO for this appliance |
| `CNA_AI_ENGINE_DEFAULT` (Variable, `byo-api`) | One of the approved providers; invalid/missing choices fail rather than silently selecting a provider |
| `LOCAL_ADMIN_PASSWORD` (optional Secret) | Leave **unset** (#38: Entra-only administration). Only with client owner approval: a supported PBKDF2 hash (`pbkdf2$sha256$210000$...`), never plaintext. Removing it stops new seeding but does not revoke an existing DB-backed login; durable revocation is a Core change |

Empty values, `none`, placeholder markers, sample domains, invalid UUIDs and mismatched backend
names fail the client deployment guard. The guard checks shape/requiredness, not actual ownership,
credential validity or cryptographic randomness. Local checks use synthetic data.

**Install and deploy order.** After administrators provision approved configuration, run `000`
once for the selected environment with its explicit location, code, state RG, globally unique
state account and container. This creates/imports the workload RG and initializes the backend;
the environment identity cannot create a missing state container, so a state-backend owner must
provision it first if `000` reports the explicit `containers/write` permission error. Review its
effects before approval. Secure the state account as secret-bearing storage: restrict
blob readers/writers, enable the client's version/backup/recovery controls, keep dev/prod state
and access separate, and record a tested recovery process. Do not download state into tickets.
Run `100` and resolve failures, then `300` local/CI gates before release. Supply all three verified
digest-pinned image references and select `ai_mode` in `210`. Platform plans/applies first;
workload is re-planned after platform exists, then applied. The production approval precedes the
apply job's fresh plan: it is **not** approval of a previously exported immutable plan. The
destructive-plan guard still runs immediately before each apply. Use a protected operator session
for detailed plan review where required; the workflow summary publishes only action counts,
not resource values or binary plans.
Existing Foundry upgrades also discover the account's project collection and require the
configured project name and full resource identity to match. Missing/mismatched project
discovery fails before planning. The project resource has Terraform `prevent_destroy`;
renaming/replacement is not a routine release and requires a separately reviewed migration.
Both apply plan guards also protect the exact indexed and historical unindexed Foundry project
addresses, including removal from configuration when its lifecycle block no longer exists.
Unrelated `azapi_resource` flow-log deletion is not blocked by this project-specific guard.
This intentionally also blocks ordinary Terraform destruction of that project; `330` uses
its separately approved resource-group deletion path. Neither guard proves live API access.

For a client hostname, the workload wires that host into Front Door using a managed certificate.
The client DNS owner must validate the domain and point it to the resulting Front Door endpoint;
certificate/domain activation is a live prerequisite, not proven by a successful Terraform
validate. Register the exact `CNA_NEXTAUTH_URL/api/auth/callback/microsoft-entra-id` redirect with the
client Entra app. A real, previously provisioned `*.azurefd.net` origin can instead be supplied
without custom-domain creation. Do not use a fictitious hostname to get past the guard.

**Credentials, BYO and recovery.** Secrets flow from GitHub Secrets through `TF_VAR_*` environment
variables into Key Vault references; Terraform state and local plans contain plaintext values
despite `sensitive` display masking. Restrict state, logs and runner access. Never enable shell
tracing, upload state/plans, or paste outputs containing values. Workflows temporarily allow a
runner IP on Key Vault/storage and remove it afterward; audit cleanup on failures/cancellation.
New vaults receive the bootstrap runner rule so initial secret creation can succeed with
default-deny. The `CnaRunnerIp` resource tag journals the exact temporary IP before existing
rules are opened; bootstrap resources carry that journal from creation. Cleanup retries three
times, verifies removal and only then deletes the journal; failure is a failed job, not a
suppressed warning. Never edit/delete the journal while its rule remains.
Every deploy/drift window first reconciles journals left by an interrupted job, including
daily dev-drift definition under its environment controls and concurrency. A read-only
Actions API check on 2026-11-04 found `350` manually disabled; no reconciliation from that
schedule can be assumed. Prod drift remains manual; there is no scheduled prod reconciliation
or guaranteed expiry. Only the owner may approve re-enabling or running these cloud-writing jobs.
A hard runner termination cannot execute cleanup or guarantee a time-bounded expiry: the rule
can remain until the next successful approved reconciliation. Clients must alert on failed/
cancelled deploy/drift runs and nonempty `CnaRunnerIp` tags, approve/retry drift promptly, or
run `bash scripts/ci/runner_firewall_window.sh cleanup` from an authorized operator checkout
with the selected environment's `TFSTATE_RESOURCE_GROUP` and scoped Azure login.
The deployment/operator identity needs resource-tag read/write access on the workload vault
and storage account for journaling; missing access fails the workflow, never broadens IAM.
This explicit command removes only journaled IP rules, preserves unrelated rules and retains
the journal on failure. Pre-existing unjournaled rules need owner inventory/removal; the script
refuses to take ownership of an already-allowed current IP. Audit both firewalls before client
traffic. Actual Azure propagation, cancellation recovery and alerting remain **NOT VERIFIED**.
`320` portal publishing also requires the owning `dev`/`prod` environment, uses `hub` for
production and shares environment concurrency with deploy/drift. It journals/reconciles only
the requested storage account, which must already exist in that environment's workload RG;
it never silently opens an account elsewhere. The same cancellation, tag-permission,
alerting and live-recovery owner gates apply. Portal publishing does not prove its separate
container-image/authentication path is production-ready.
Use client-managed expiry/rotation windows and verify Key Vault reference refresh/revision rollout.
The runtime Key Vault resources currently ignore `value` and `expiration_date` changes after
creation: editing a GitHub Secret alone does **not** rotate that existing runtime secret.
The two credential-keyring secrets are the exception: Terraform manages their `value`, under
the guards described in "Rotating the credential encryption key" below, and every new version
of either (a key change, or an edit of the previous keys) is written with a fresh expiry.
Use an owner-approved Key Vault rotation/recovery procedure and synchronize the GitHub source;
verify the active versions before the migrator or web tier consumes a changed break-glass hash.
Database-password, Entra-secret and session-secret changes need coordinated application/identity
updates; session rotation logs users out. Encryption-key rotation is **not a normal redeploy**:
changing `CNA_CREDENTIAL_ENCRYPTION_KEY` alone makes stored cloud credentials and BYO keys
unreadable. Follow "Rotating the credential encryption key" below, which keeps the old key as a
decrypt-only key until re-encryption is proven complete. Preserve an authorized recoverable copy
of the old key and matching DB backup; rehearse the rotation with the client's Security owner.
R-006's historical plan artifacts require owner deletion and coordinated rotation even after this
change; no past exposure has been removed by editing YAML.

Use Entra-only appliance administration by default. Keep break-glass unset unless the client's Security owner approves its storage, access, recovery,
monitoring and use. Configuring a hash passes it to Terraform and the migrator; it does not resolve
the core's local-admin re-seeding/demotion policy. Removing a secret or rolling an image back is
not proof that an already-seeded account or session is revoked. Confirm revocation in the app
with the core owner before treating break-glass as disabled.

Use `saas` for new client deployments until Security and the Core owner approve the BYO key
lifecycle, save-time probe and runtime enforcement ([Core R-011](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/issues/179)).
`byo-api` also requires the R-021 flag `CNA_ENABLE_BYO_API=true`; without it `210` and
Terraform refuse the deploy and no provider egress rule is created. Drift plans (`350`/`360`)
take the flag from the recorded catalog mode instead.
In `byo-api`, only the explicitly selected providers' exact API FQDNs, plus
`learn.microsoft.com` for the Core's fixed, non-customer-data Microsoft Learn citation queries
(Core #305), are added to the platform
HTTPS egress rules. No wildcard or arbitrary hostname is accepted. API keys are entered only on
the app's AI Engine page by an authorized admin, never in Terraform, workflow inputs, repo
Variables, or this runbook. This selection configures Azure network rules only; it is not
proof that Python traffic traverses those rules. In BYO mode, both workload roots also inject
the same JSON `CNA_BYO_AI_PROVIDERS` list into web and API, in the order it was
configured (never sorted: the Core uses that order as its tie-break),
requiring `CNA_AI_ENGINE_DEFAULT` to be in that list. SaaS omits this runtime variable.
Both tiers also carry the same `CNA_AI_CONFIG_EPOCH` (Core #318), the id of
`terraform_data.ai_config_epoch`: it changes whenever the mode or the provider *set* changes
(a revert included), never on reordering or an image-only update, and a `210` rollback
replaces it. A new epoch invalidates the stored BYO data-egress acknowledgement.
An image built before Core PR #332 (`sha-d7f7688`) ignores the epoch, so in BYO mode `210`
and `220` refuse any api or web image whose tagged Core commit does not descend from it
(`scripts/ci/check_ai_epoch_floor.py`, #175), or from Core PR #357 (`sha-01f7e72`,
the independent BYO keyring, #188): the web-only `--check-keyrings` step cannot prove an api
selected independently of it; `220` reads `CNA_AI_MODE` from the live
Container Apps and fails closed when it cannot. `220` also refuses a live byo-api app that has
no `CNA_BYO_KEY_ENCRYPTION_KEY` secret reference (a pre-#188 deployment): it swaps only the
image, so the first move to the BYO keyring is always a `210`.
The coordinator reports that the Core allowlist reader now exists locally; it is not yet
published or verified in deployed images. Azure's local wiring is implemented, but application
enforcement in a client deployment remains **unverified**. The required contract is to reject
missing, invalid or empty BYO configuration before probing, decryption or inference and validate
each provider before use. **Cross-repository integration blocker:** require the Core commit,
passing contract tests and signed image/runtime evidence for that reader;
Azure wiring alone does not establish application enforcement. Client acceptance must separately prove the
network path and unapproved-provider denial. Do not claim end-to-end restriction before both
are verified. Coordinate key removal/active-engine selection with the core and review approved data classes,
residency, retention and provider terms. Proxy/MCP endpoints and changes to the platform base
allowlist need separate client review. In `saas`, this dedicated Azure rule adds neither public
BYO provider endpoint; that is not proof of application-level denial.

**Existing BYO upgrades:** Before deploying images with the fail-closed Core reader, set
`CNA_BYO_AI_PROVIDERS` to the client's approved nonempty JSON array in the selected deployment
environment (`hub` for production), and set `CNA_AI_ENGINE_DEFAULT` to an included provider.
Run `210` so platform network rules and both API/web revisions receive the matching policy;
`220` only changes images and cannot install this new configuration. A missing/invalid/empty
list intentionally blocks BYO in the new runtime; it must not fall back to keys already stored
in the database. Verify both revisions and Core's negative-provider tests before client traffic.
This upgrade does not change `ai_mode`, rotate keys or alter SaaS behavior.

**BYO data-egress re-acknowledgement (Core #305):** after the first `byo-api` deploy of an image
at or after `sha-8b990c2`, an admin must re-acknowledge data egress once on Admin → AI Engine;
earlier acknowledgements are invalid and BYO stays blocked until then. Changing
`CNA_BYO_AI_PROVIDERS`, leaving `byo-api`, or saving/clearing a key withdraws the acknowledgement
again (reverting the list does not restore it). `CNA_AI_MODE` and `CNA_BYO_AI_PROVIDERS` must be
identical on web and api — both come from one Terraform map, pinned by the workload roots'
`terraform test` — or each tier withdraws the other's acknowledgement.

**AWS assessment from this appliance (core #193).** Images from core #193 onward add a keyless
AWS discovery mode, but only for AWS-hosted appliances. This appliance runs with
`CNA_APPLIANCE_CLOUD=azure`, so AWS targets still use the stored access key (`ACCESS_KEY`
mode), and the core refuses keyless mode on the server side. No Terraform or workflow change
is needed. Those images do validate the role ARN and ExternalId more strictly, including on
existing `ACCESS_KEY` credentials. After the upgrade, if starting discovery returns HTTP 422,
re-save that credential in the app with a conforming role ARN and ExternalId. The Azure
service-principal secret this appliance uses to assess Azure tenants is unchanged. Moving it
to workload identity is a separate core follow-up.

**Publication gate.** Committing this repository is not a deployment. Merging does, however,
change the default-branch automation used by the active six-hourly `230` updater and the
daily `350` dev-drift definition (currently manually disabled per the read-only check above).
`230` can invoke a full dev release when the catalog is behind and
`AUTO_UPDATE_DEV` is not exactly `false`; drift, if approved/enabled, opens and reconciles
firewall windows even without Terraform apply. Before publishing, the owner must review those automatic effects,
required environment configuration, identities and approvals. `360` prod drift is manual.
No automation setting is changed or disabled by this checklist.

**Live acceptance and lifecycle (client-owned gates).** Before client traffic, record the exact
image digests, producer signatures/provenance and fresh core image-scan results with disposition
of remaining findings; test approved OIDC subject/branch refusal, `hub` approval and bypass
settings, login/role separation, break-glass policy, DB readiness, TLS/DNS, private endpoints,
managed-identity inference in `saas`, approved BYO provider success and unapproved-provider denial
in `byo-api`, firewall cleanup, encrypted credential handling, backup/restore and monitoring.
The offline verifier suite is not a live private-registry or runtime test.
Both supplied workload roots give the Container Apps environment an **Internal** virtual IP,
disable public network access on it and enable Front Door Private Link. Web ingress is
"external" only in the sense of the environment's own edge; on an Internal virtual IP that edge
is a private address inside the VNet. Keep those paired settings — see
[How the appliance is reached](#how-the-appliance-is-reached). Verify the direct
`*.azurecontainerapps.io` origin is unreachable from the public internet and Front Door remains
healthy before accepting the deployment. This is NOT VERIFIED by the local mock-provider tests.

Rollback uses verified previously signed digests through `210`, preserving the recorded AI mode;
check database migration/backward compatibility with the core first. Never flip `ai_mode` merely
to roll back an image. `220` is an approved emergency image-only change, still gated for production,
and must be reconciled with `210` afterward. `330` is destructive, not rollback: archive authorized
DB/state recovery material first, obtain the client's deletion approval and type `DESTROY`.
It waits for workload RG deletion before clearing state; locks or permissions must fail the run.
Preflight refuses a resource group that carries a management lock: `330` never removes locks, so an
authorized owner removes one deliberately before re-running. Soft-deleted AI accounts are
**retained and reported** by default and stay recoverable for their retention period. The run
summary the approver reads states that nothing is purged.

**Owner decision (2026-12-21, #37):** routine `dev` automation stays ungated; permanent purge
requires a separate review and exact inventory confirmation in both environments:

1. Run `330` with `purge_soft_deleted_ai_accounts=purge-preview`. It only lists the tombstones
   and uploads `ai-purge-inventory`. Review the artifact; it shows account names, locations,
   deletion dates, and hashes of the full account IDs. Do not purge accounts that still need recovery.
2. For a permanent purge, run `330` at the same revision and in the same environment with
   `purge_soft_deleted_ai_accounts=purge-only`, the completed `purge_preview_run_id`, and the
   exact `purge_inventory_sha256` from the preview summary. The artifact expires after one day.
   If the preview or live inventory differs, including a later deletion of the same account,
   make a fresh preview. Do not recover or re-delete accounts while a purge is running.

Both modes skip workload inventory and deletion, drift cleanup, state clearing and backend
deletion. Leave both deletion switches off even if `000` has recreated the group. Prod keeps
its `hub` gate. A redeploy that reuses the same names fails until the tombstones expire, are
purged, or are recovered. Prefer waiting or recovering with
`az cognitiveservices account recover` into a recreated group and import it into Terraform state
through an approved operator procedure.
Optional backend deletion destroys recovery access. Keep that option off unless the approved
full-reset plan includes backend deletion. Key Vault
purge protection/retention can reserve names after teardown; recover/import through an approved
operator process rather than purging, changing state, or broadening identities to bypass it.

### Terraform state backend

`000` checks **blob versioning** and blob and container soft-delete on the state account and
checks the state container through the control plane (no account key is read). If it is missing,
`000` attempts control-plane creation; the environment identity deliberately lacks
`containers/write`, so a denied create stops with instructions for a state-backend owner to
provision the container before rerunning. It then checks
that the identity it runs as already holds an **effective** state data role covering the container
(at container, account, resource group or subscription scope), matched by role-definition ID:
**CNA Terraform State Data Operator**, or the built-in Storage Blob Data Contributor, which it still
accepts with a warning so an existing environment keeps working. If one covers it, nothing changes;
only when none does is **CNA Terraform State Data Operator** (never the built-in role) assigned
**on the container** (`…/storageAccounts/<account>/blobServices/default/containers/<container>`),
and the run fails if that is not permitted. If both supported definitions exist and neither
covers the container, `000` asks the operator to rerun the installer instead of choosing one.
`000` runs under `environment:` (dev, or `hub` for
prod), so it signs in as that environment's `AZURE_CLIENT_ID`, which usually cannot assign roles.
`scripts/Initialize-CnaGitHubSecrets.ps1` grants the container-scoped data role to the environment
deploy identity (the repository-level CI identity keeps Storage Blob Data Contributor on the
container; it also holds subscription Contributor, so narrowing its data role alone would change
nothing).

**No steady-state purge rights (#41, #157).** Dev and prod normally share the state account, so
whatever one environment's deploy identity holds there, it holds over the other environment's state
too. The bootstrap gives that identity only explicit allow-list custom roles, never a wildcard:
each definition is scoped to the selected subscription. It reuses an unsuffixed legacy role name
only when that definition is assignable to exactly the selected subscription; otherwise it uses
the role name suffixed with that subscription's lowercase ID. Cleanup considers the unsuffixed
and selected-subscription names, but removes assignments only for this environment's principal
at the exact state-account or container scope.

| Scope | Role | Holds |
|---|---|---|
| State account, while Shared Key is enabled | **CNA Terraform State Operator** (or `CNA Terraform State Operator <lowercase-subscription-id>`) | account and blob-service read, `listKeys` (the backend's Shared Key mode), `storageAccounts/write` (the `000` Shared Key cutover) |
| State account, once `allowSharedKeyAccess` is `false` | **CNA Terraform State Operator (Entra ID)** (or the same name suffixed with the lowercase subscription ID) | read only: no `listKeys`, no account write, so Shared Key cannot be turned back on by it |
| State container | **CNA Terraform State Data Operator** (or the same name suffixed with the lowercase subscription ID) | container read; blob read, write and delete |

None holds a delete on the account or the container, `blobServices/write` (which could switch
versioning and soft-delete off before a delete), `managementPolicies/*` (a lifecycle rule that
deletes every version), `localUsers/*`, `regenerateKey`, or the data actions
`blobs/deleteBlobVersion/action` and `permanentDelete`. Blob delete is kept because `330` clears
state blobs and the Entra probe removes its probe blob; with versioning on, a deleted blob becomes
a previous version, and deleting a previous version needs `deleteBlobVersion`
([Microsoft Learn, blob versioning](https://learn.microsoft.com/azure/storage/blobs/versioning-overview),
checked 2026-12-22).

**What stays open until the cutover and step 5 (owner residual, #157).** While Shared Key is
enabled, Shared Key mode needs `listKeys`, and the account key is full data-plane access: Set Blob
Service Properties through the data plane can switch blob soft-delete off, after which the key can
delete the current blobs and every version
([Set Blob Service Properties](https://learn.microsoft.com/rest/api/storageservices/set-blob-service-properties),
checked 2026-12-22). Versioning and container soft-delete are control-plane settings the key cannot
change, but a key holder can still remove the state for good. The Shared Key role also keeps
`storageAccounts/write`, which can change the account's network rules or customer-managed-key
settings (locking state out or making it unreadable). So **no purge path is closed until Shared Key
is disabled (step 4) and the bootstrap has been re-run (step 5)**. After step 5 the environment
identities hold no `listKeys`, no account write and no version delete. A `000` run checks both the
unsuffixed and selected-subscription Shared Key role names; the cutover job repeats the check after
disabling Shared Key and warns if that role or Storage Account Contributor remains. A failed
role-definition lookup is reported as an incomplete check, not as proof that no grant remains.
Out of scope here: the repository-level CI identity (subscription Contributor, see
above) and any human or group holding Owner or Storage Blob Data Owner.

**Upgrading from #41.** An environment bootstrapped by #41 has a wildcard `CNA Terraform State
Operator` (`storageAccounts/*` minus two deletes). The bootstrap recognises that exact definition
and narrows it in place to the allow-list above (`az role definition update`), so its existing
assignments shrink with it. Any other difference is still refused.

Re-running the bootstrap reads `allowSharedKeyAccess` (and stops if it cannot), defines the roles,
or **refuses** an existing definition that differs from the source, assigns the two roles, and only
then removes the identity's earlier Storage Account Contributor (account), Storage Blob Data
Contributor (account and container), and legacy or alternate base/qualified state-role assignments
at the exact target scopes, listing again and failing if any is still there. A failed assignment
removes nothing. Delete-capable built-in roles that still
cover the container from a broader scope or through a group are reported as warnings for an
operator to remove; the bootstrap did not grant them and does not remove them. Re-run it for each
environment **after** the Shared Key cutover, so the Shared Key role is swapped for the read-only
one. Consequently `330` with `destroy_tfstate_backend: true` **fails at the delete** under the
steady-state identity. Deleting a backend is a deliberate operator action: grant that environment's
identity a role that permits `storageAccounts/delete` and `resourceGroups/delete` on the state
resource group for that run only, run `330`, then remove the grant. Never grant it permanently.
`TFSTATE_USE_AZUREAD_AUTH` may be set per environment (the dev environment, and `hub` for prod) or
at repository level; an environment value overrides the repository value for jobs that run under
that environment.

**Shared state account.** `Initialize-CnaGitHubSecrets.ps1` writes the `TFSTATE_*` variables to the
environment it installs (`dev`, or `prod` and `hub`), and keeps any existing repository copy as the
fallback for jobs without `environment:`. When that environment has no backend of its own and the
repository copy is not its derived default, the installer refuses until you choose:
`-ExistingTfstateBackend Adopt` keeps the existing backend (and the state already in it) — only
when its account is in the subscription being installed and its resource group matches the
`rg-cna-<environment>-<region>-tfstate` contract used by downstream workflows. The installer
checks the account location (so not with `-SkipAzureSetup`) and rejects unsupported custom groups
before provisioning; move the state to the derived group before the next `210` — while
`Separate` creates this environment's own, empty backend — migrate the state into it
(`terraform init -migrate-state`) after that run and before the next `210`, or that plan recreates
everything. Both checks run
before the installer creates the GitHub App or any Entra credential, so a refused run leaves
nothing behind. A pre-#29 shared backend in the dev subscription cannot be adopted by prod, which
now has its own subscription: use `Separate` and migrate.
Existing environment and repository backends must each specify all three values; partial
configurations are refused rather than filled from another scope or defaults. Production resolves
the `prod` and `hub` copies together and refuses conflicting locations before writing either scope.
Use the same `-BootstrapRegionShort` as the repository's `AZURE_REGION_SHORT`, if set. Jobs without
an environment still use that repository variable; the installer refuses a different code or a
conflicting override in the target environment before provisioning, even with `Separate`.
Before reuse, the installer verifies a configured backend's storage account and container in the
selected subscription and never suffixes an unverified account name. Unverifiable backend settings
are refused: if the backend was never created or was torn down (`330` with
`destroy_tfstate_backend`), dispatch `000` with those values or delete the `TFSTATE_*` variables
and re-run. `Separate` never replaces a backend an environment already has; to move one, delete
that environment's `TFSTATE_*` variables, re-run, and migrate the state before the next `210`. With `-SkipAzureSetup` nothing is checked in Azure: environment and repository
backends are kept as configured (and `000` later signs in to the target subscription), while
`Adopt` is refused. Install prod before
a dev Shared Key cutover; until prod has its own backend the peer proof refuses. With dev and prod in their required separate
subscriptions (#29) each normally has its own state account. An install made before that may still
resolve one repository-level account for both, with state under `dev.*` and `prod.*` keys, and
Shared Key is an **account-wide** setting: disabling it affects both. `000` therefore never disables it on the
strength of one environment's proof. A cutover run proves Entra ID access for its own environment
(job `bootstrap`), then runs job `prove_peer_environment` **under the other environment** (`hub`
for a dev run, `dev` for a prod run), so that environment's own `TFSTATE_*` variables, its
`TFSTATE_USE_AZUREAD_AUTH` and its OIDC identity are resolved exactly as its workflows resolve
them. If the peer environment keeps its state in a different account (or resolves none), it is
cleared without an Azure call. If it shares the account, it must resolve `TFSTATE_USE_AZUREAD_AUTH`
to `true` and its identity must pass the same Entra ID round trip on its container, or Shared Key
is left enabled. Before each Azure login, the peer proof (when it shares the account) and cutover
check their own environment's subscription secret against the distinct dev/prod subscription
registry. Before step 4, set the variable to `true` at repository level (or in **every**
environment that shares the account, `hub` included), and confirm every sharing environment's
identity holds the data role — `Initialize-CnaGitHubSecrets.ps1` grants only the environment named by
its `-Environment`, so step 0 is one run per environment. The grant check counts only direct (not
group-held) assignments of the two data roles above; a group-held or Storage Blob Data Owner grant
makes `000` try to assign CNA Terraform State Data Operator and stop safely.

**In-flight runs.** Every workflow serialises only on its own environment
(`azure-environment-<env>`), so a run in the other environment can already hold state initialised
with the account key. The change itself happens in job `cutover`, which first runs
`scripts/ci/tfstate_consumers_quiet.sh`: it lists the repository's queued, waiting, requested,
pending and in-progress runs and **refuses** (Shared Key unchanged) while any other run of a
state-consuming workflow (`000`, `210`, `230`, `330`, `350`, `360`) has not completed, or if the
run list cannot be read. It queries every active status in lifecycle order and does the whole sweep
twice, which narrows (but cannot close) the window in which a run changes status between API calls.
Runs queued behind the `000` run's own concurrency lock (a scheduled `350`, a `230`, a `210`
dispatched while `000` waits for approval) are counted too, because the API does not say which lock
a run waits on, so a busy period can make the cutover refuse more than once. Once they finish,
dispatch a new `000` run (or use **Re-run all jobs**). **Re-run failed jobs** is refused: it would
re-run only `cutover` with the earlier attempt's proofs, so `cutover` requires both proofs to come
from its own run attempt. It refuses rather than joining the other
environment's concurrency group because GitHub cancels an already-pending run in a group when
another queues, which would silently drop a waiting deploy. A run that starts after the check
resolves `TFSTATE_USE_AZUREAD_AUTH=true`, which was just proven for both environments, so it uses
Entra ID. Two windows remain that no workflow can close, and the operator must avoid them while a
cutover is running: an admin setting `TFSTATE_USE_AZUREAD_AUTH` back to `false` between the proof
and the change, and a run dispatched from an old ref whose workflow code predates Entra ID backend
support.

**Approvals.** The three jobs run under different environments, and each waits for that
environment's protection rules: a dev cutover runs under `dev`, then `hub` (the peer proof), then
`dev`; a prod cutover runs under `hub`, then `dev`, then `hub` again at the point of change. This
relies on the `hub` environment exists with required reviewers: GitHub creates a missing
environment on first reference, with no protection rules, so configure `hub` before a dev cutover.
Within one run the proofs are as old as the wait for the `cutover` approval; do not approve a
`cutover` that has waited long, dispatch a new run instead.

**Probe cleanup.** Each probe attempt writes its own `cna-entra-probe-*` blob and deletes it after
any failed step, including a failed or partial upload. A delete that fails is checked with
`az storage blob exists` and, unless the blob is confirmed absent, reported as a warning carrying
both az errors; every such blob is retried once before the probe exits, and any that may remain
fail the probe with an error naming them, even if a later attempt succeeded. An identity that
cannot clean up after itself has not proven the access the cutover relies on.

Moving `terraform init` off the account key and then disabling Shared Key goes in this order:

0. Re-run `scripts/Initialize-CnaGitHubSecrets.ps1` (or grant the role manually) so that every
   identity that runs `terraform init` against this state — the repository-level and each
   environment's `AZURE_CLIENT_ID`, including `hub` for prod — holds a state data role on the
   container (CNA Terraform State Data Operator for the environment identities). Without it, `000`
   stops at its grant step.
1. Run `000` for the environment (grant check, versioning and soft-delete check).
2. Confirm every identity that runs `terraform init` against this state holds a state data role
   covering the container.
3. Set `TFSTATE_USE_AZUREAD_AUTH=true` (repository level, or every environment sharing the
   account) and run a dev `210` or `350` **and** a prod `360` to prove Entra ID access for each
   identity.
4. Dispatch `000` again with `disable_shared_key: true`, when no other deploy, teardown or drift run is
   queued or running. Before creating anything it refuses unless `TFSTATE_USE_AZUREAD_AUTH` is
   `true`, the resolved resource group, `tfstate_storage_account` and `tfstate_container` equal the
   `TFSTATE_RESOURCE_GROUP`, `TFSTATE_STORAGE_ACCOUNT` and `TFSTATE_CONTAINER` variables, and the
   storage account already exists. It then initialises state with Entra ID, proves an Entra ID
   upload/download/delete round trip on the container and that the
   `<environment>.terraform.tfstate` blob is visible through Entra ID; proves the peer environment
   as above; refuses while another state-consuming run is in flight; and only then sets
   `allowSharedKeyAccess=false`, re-reads it and re-runs the round trip. Any failure before the
   change leaves Shared Key enabled; a failure after it names the rollback.

5. Re-run `scripts/Initialize-CnaGitHubSecrets.ps1` for **each** environment sharing the account.
   It now reads `allowSharedKeyAccess=false`, assigns the subscription-scoped Entra ID state role
   and removes the Shared Key state-role variant, so `listKeys` and account write leave the steady
   state.

Rollback: `az storage account update --name <account> --resource-group <rg> --allow-shared-key-access true`
(an operator action: after step 5 the deploy identities cannot do it), set
`TFSTATE_USE_AZUREAD_AUTH=false`, then re-run the bootstrap for each environment so the Shared Key
role (with `listKeys`) is assigned again before the next `terraform init`.

**Retention.** Terraform state can contain **plaintext secrets**. Versioning keeps every superseded
version of each state file **indefinitely**, including versions that hold pre-rotation secrets, and
every one of them stays readable by any identity holding blob read on the container. After this change,
`330`'s "Clear Terraform state blobs" removes only the current blob; its prior versions survive.
Each `000` Entra probe run also leaves non-current `cna-entra-probe-*` versions (random bytes, no
state). Blob **and** container soft-delete keep a deleted state blob or container recoverable for
at least `TFSTATE_SOFT_DELETE_RETENTION_DAYS` days (repository variable, default `30`, 1-365) (#35).
The bootstrap sets them (`-TfstateSoftDeleteRetentionDays`, default `30`) and only ever raises an
existing retention. `000` verifies them and writes nothing when they hold. If retention is below
the variable it tries to raise it, which the steady-state identities are not permitted to do (#157),
and fails naming the operator command. Shortening retention is an operator decision, never a side
effect of a workflow; check the `000` run summary for the retention it reads back.
Soft-deleted blobs hold the same plaintext secrets as live ones for that period. No lifecycle
management policy or version expiry is configured; a version cleanup remains an operator choice.

**Dev environment model (#35, owner decision 2026-12-21).** `dev` is **ephemeral**: it holds no
customer data, is rebuilt by `000` + `210`, and carries no `CanNotDelete` lock (a lock would make
`330` refuse it). Recovery for dev rests on the state backend's versioning and soft-delete above.
A client that needs a durable dev applies its own lock and sweep exclusion and removes the lock
deliberately before any teardown.

### First deploy of an environment

0. **Local preflight (optional, read-only)** — from a clone, with `gh` logged in:
   `bash scripts/ci/bootstrap_preflight.sh <owner>/<repo> <dev|prod> [--ai-mode saas|byo-api] [--client-id <deploy-app-uuid>]`
   (bash 4.4 or later).
   It lists configuration gaps before `000`, `100` and `210` — missing GitHub environments, `hub`
   without required reviewers, secret and variable **names** missing at repository or environment
   scope (it never reads a value), `AZURE_CLIENT_ID` not environment-scoped, and the AI variables
   `210` needs for `--ai-mode` (default `saas`: `FOUNDRY_LOCATION` and the model name/version
   for default Standard; `byo-api`: `CNA_BYO_AI_PROVIDERS`, `CNA_AI_ENGINE_DEFAULT`). If a SKU
   variable is present without model settings, the preflight cannot tell whether that SKU
   requires them. Existing SaaS catalog records, including legacy records with no `ai_mode`,
   also require `FOUNDRY_ACCOUNT_NAME` and `FOUNDRY_PROJECT_NAME`. The preflight exits `1`
   with all of them rather than stopping at the first. The required names are read from
   `100-validate-prereqs.yml`, not kept in a second list; a line there it cannot parse is reported
   as a gap rather than skipped. With `--client-id` and `az` logged in it
   also checks the OIDC federated credential for `repo:<owner>/<repo>:environment:<dev|hub>`,
   reporting "missing" and "access denied" as different gaps. Every `gh`/`az` call goes through
   an allow-list of exact read-only forms (`gh api` only as `api repos/<path> [--jq <expr>]`, and
   any `-f`, `-F`, `-X`, `--method`, `--input`, `--field` or `--raw-field` argument is refused);
   anything else is refused before it runs. It cannot see
   secret values, so the value rules below are still enforced by `100` and `210`.
1. **`000 · Bootstrap Backend`** — creates the Terraform state backend for the environment.
2. **`100 · Validate Prerequisites`** — read-only check that every secret, variable and identity
   the deploy needs is in place. Fix what it reports before going on.
3. **`210 · Deploy`** — `environment: dev` (or `prod`), `deploy_mode: release`, and **`ai_mode`**:
   - **`saas`** — Terraform provisions Azure OpenAI on the AI Foundry account and the app authenticates with its
     workload identity. Nothing to enter in the app.
   - **`byo-api`** — for locations where Azure OpenAI on the AI Foundry account is unavailable. **No cloud AI resources
     are provisioned.** After the deploy, an admin opens **AI Engine** in the app and pastes an
     Anthropic and/or OpenAI API key — these are the only secrets ever entered in the app UI; they
     are stored encrypted in the database. With one key that provider is used automatically; with
     both, a toggle on the same page chooses.

   The image inputs are **pinned references** of the form
   `docker.io/<namespace>/cna:<role>-sha-<7>@sha256:<digest>` — supply one per role (api, web,
   migrator). `230 · Image Update` fills them in automatically; to run `210` by hand, copy them
   from the core's `.deployment-catalog/latest-build.json` (`images.<role>` + `digests.<role>`) or
   from the `update-available` issue. Floating tags (`*-latest`, `:latest`), tag-only references,
   and empty values are refused. All `prod` deployment jobs run under `hub` and wait for its
   required reviewers.

   Before the plan, `210` verifies every image's cosign signature and SLSA provenance against
   `IMAGE_SIGNING_IDENTITY` (the core's `200-build-images` identity); `220` does the same for each
   image it rolls. An image the core did not build and sign is refused, whatever its tag says.

Flipping `ai_mode` on a live environment destroys or creates the cloud AI resources — record the
decision in a board issue first. `210` also refuses a switch from `byo-api` to `saas`
while the API still carries the previous-key secret, even if its latest template is detached.
This check reads committed workload state before applying platform changes, so a rejected
transition does not first remove the still-BYO API's provider egress. Finish approved
retirement and reset the detached rollout before switching. The proposed current key must
match the one recorded in workload state; do not combine this switch with a key change.
The saved workload plan is checked again before workload apply. Leaving `byo-api` also needs the
stored BYO credentials confirmed removed first; see [Leaving `byo-api`](#leaving-byo-api).

#### Leaving `byo-api`

A `byo-api` → `saas` release is itself a board issue and a human decision, and `210` refuses it
before the platform apply (#198, the owner decision on
[AWS #243](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/243)) whenever
the workload state's `ai_mode` output or the release catalog's `latest.json` says `byo-api` and
the run asks for `saas`, unless the variable `CNA_BYO_EXIT_CONFIRMED` is exactly `true`. In
`saas`, no job carries the database together with every keyring the Core #346 BYO cutover needs,
so stored BYO credentials must be removed on **Admin → AI Engine** while the environment is still
in `byo-api`. Empty or `false` refuses; any other value (`True`, `yes`, `1`) fails every `210` run.
`230` replays the recorded mode, so it never asks for the exit. When the run asks for `saas`, the
guard also reads the **live** web and api Container Apps (#201, mirroring
[AWS #245](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/245)): the
app template (`az containerapp show`) and every **active** revision (`az containerapp revision list
--all`), since a failed apply can leave the state and the catalog saying `saas` while BYO-capable
replicas still serve. Any of them with `CNA_AI_MODE=byo-api` counts as leaving `byo-api`, and the
refusal names the app or revision; inactive revisions are ignored. Apps that do not exist
(`ResourceNotFound` or `ResourceGroupNotFound`, a greenfield) pass, and any other `az` failure,
unparseable answer, app that one read finds and the other does not, or `CNA_AI_MODE` read from a
secret fails closed. An old `byo-api` revision that stays active after a confirmed exit
keeps refusing later `saas` releases until it is deactivated, which is why step 5 below checks for
a single active revision. The `apply` job runs the same check
again after its own approval, before the pre-apply database migration and the workload apply. To revoke a confirmation during
prod's approval wait, set the environment variable to `false` (`gh variable set
CNA_BYO_EXIT_CONFIRMED --env GH_ENV --body false`): deleting it would expose a repository-scoped
`true`, if one exists, and the recheck would still allow the exit. The recheck then stops the
workload apply only: the platform has already been applied with `saas` inputs, which removes the
BYO provider hosts from the platform's HTTPS egress rules, so the `byo-api` workload loses provider
access until you either finish the exit or rerun `210` in `byo-api` to restore the egress. To leave:

`GH_ENV` below is the GitHub environment `210`'s `apply_platform` job runs in: `dev` for a dev
release and **`hub`** for prod (never `prod`; a variable set on `prod` is invisible to the guard
and the exit stays refused).

1. **Show every provider.** Core's AI Engine page lists only the providers in
   `CNA_BYO_AI_PROVIDERS`, so a key saved for a provider since removed from it is hidden. If the
   allowlist ever named a provider it no longer names, put every such provider back in the
   `CNA_BYO_AI_PROVIDERS` variable of the `GH_ENV` GitHub environment (the one `210` reads) and
   run `210` in `byo-api` (same images) first. That run passes the BYO image floor only with api
   and web images built from Core PR #357 (`sha-01f7e72`) or later; an environment still on older
   images or not yet on the BYO keyring finishes the [BYO provider keyring](#byo-provider-keyring)
   cutover with compatible images before this step. Expected evidence: the page shows every
   provider the environment ever allowed.
2. **Freeze BYO credential saves.** Tell every admin of the environment that no BYO credential
   may be saved from step 3 until the `saas` release in step 5 has finished and the old web
   revisions are gone, including prod's wait for the `apply` approval. A key saved inside that
   window makes the confirmation stale and is stranded. Expected evidence: the freeze is recorded
   on the board issue for the exit.
3. While the environment is still in `byo-api`, an admin removes every stored BYO AI credential
   on **Admin → AI Engine** (or the owner records on the board issue that losing them is
   accepted). Expected evidence: the AI Engine page, with every provider shown, lists no BYO
   credential.
4. `gh variable set CNA_BYO_EXIT_CONFIRMED --env GH_ENV --body true`. Prefer the environment
   variable; a repository variable (`gh variable set CNA_BYO_EXIT_CONFIRMED --body true`) also
   satisfies the guard but confirms the exit for **every** environment. The switch also deletes
   the BYO keyring, so the #188 check refuses it until `CNA_BYO_KEYRING_SAAS_SWITCH_CONFIRMED`
   names the deployed web and api revisions that reference the BYO keys, plus `+jobs-drained`,
   on the same `GH_ENV` environment: confirm no re-encrypt job execution is running and set it
   as described under [BYO provider keyring](#byo-provider-keyring) residual risks.
5. Run `210` with `ai_mode: saas`. Expected evidence: the step *Refuse leaving byo-api before
   the BYO credentials are confirmed removed* logs `ai_mode changes byo-api -> saas`, and the run
   succeeds. A green `210` does not prove the old web replicas are gone, so before lifting the
   freeze check that the web Container App has a single active revision taking 100% of the
   traffic, and that it is the revision this `210` just created:
   `az containerapp revision list -g <rg> -n <web_app> --all --query "[].{name:name,active:properties.active,traffic:properties.trafficWeight,replicas:properties.replicas,state:properties.runningState}" -o table`.
   No older revision may still be active or hold replicas, including one still deprovisioning
   or stopping: `az containerapp replica list -g <rg> -n <web_app> --revision <old>` must return
   none for every older revision. `--all` matters: without it the list omits inactive
   revisions, including one still stopping with replicas. Deactivate or wait out any older revision. Then lift the
   freeze.
6. Delete the confirmation at the scope you set it, once the release has succeeded:
   `gh variable delete CNA_BYO_EXIT_CONFIRMED --env GH_ENV`, or for a repository variable
   `gh variable delete CNA_BYO_EXIT_CONFIRMED`. A leftover `true` makes every later `210` log a
   warning and would approve a later exit unasked. Also delete
   `CNA_BYO_KEYRING_SAAS_SWITCH_CONFIRMED` (`gh variable delete
   CNA_BYO_KEYRING_SAAS_SWITCH_CONFIRMED --env GH_ENV`). Expected evidence:
   `gh variable list --env GH_ENV` and `gh variable list` show neither.

**After `330-teardown`.** The release catalog keeps the last `byo-api` record, so rebuilding a
torn-down environment in `saas` is refused like any other exit, and steps 1–3 cannot run on an
environment that no longer exists. Missing workload state alone does not prove the credentials
are gone. Confirm that the environment's resource group, and with it the PostgreSQL server that
held the stored credentials, was deleted (`az group exists -n <rg>` prints `false`, and `330`'s
run succeeded), record that evidence on the board issue, then follow steps 4–6 (the keyring
confirmation in step 4 does not apply when nothing is deployed).

### Staying current

**`230 · Image Update`** runs when the core publishes images (`repository_dispatch`) and every six
hours as a safety net. It compares the core's build manifest with `.deployment-catalog/<env>/latest.json`:

- **dev** is redeployed automatically through `210` with the same `ai_mode` it already has
  (`AUTO_UPDATE_DEV` variable, default on).
- **prod** gets an issue labelled `update-available` with the exact image references and a link to
  the `210` dialog. A human runs it; the `hub` approval gate applies.

An environment that has never been deployed is never touched by `230`.

### Rotating the credential encryption key

`CREDENTIAL_ENCRYPTION_KEY` encrypts stored cloud credentials (and, in images before CORE #357,
BYO AI keys; since then those have their own keyring, see "BYO provider keyring" below).
Since CORE #165 the app also reads `CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS`: retired keys it
decrypts with but never encrypts with. Here both travel GitHub Secret → `TF_VAR_*` → Key Vault →
Container Apps secret, to web only. Before #188 api received them too in `byo-api`; since CORE
#346 api has no cloud-key fallback and carries neither variable, and since #199 no Container Apps
secret entry for either, in any mode, so the `+<API revision name>`
suffix below applies only while an API revision from before #188 is still deployed. The previous-keys Key Vault secret
exists only while `CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` is non-empty, so the app sees the
variable unset otherwise. Both apps reference the two keyring secrets by Key Vault **version**,
and one `210` workload apply updates web and api together, so they never run different keyrings
after an apply. Every other runtime secret keeps its versionless reference.

Every apply also refreshes two manual-trigger Container Apps jobs. They run the web image with the
web app's identity, environment and secrets, and have no schedule and no retries:

| Job | Runs |
|---|---|
| `<project>-<env>-<region>-reenc-dry` | `node credential-tools/scripts/reencrypt-credentials.mjs` (dry run; changes nothing) |
| `<project>-<env>-<region>-reenc-apply` | the same with `--apply` (rewrites stale ciphertext under the current key) |

For deployment prefixes longer than 20 characters, only the job names shorten:
Terraform uses the first 11 characters (trimming a trailing hyphen), a hyphen,
and the first eight hex characters of the prefix's SHA-256 before the `-reenc-*`
suffix. Use the actual job name shown in the Container Apps environment.

Start one with `az containerapp job start -n <job> -g rg-<project>-<env>-<region>`. Do not pass
`--image`, `--command`, `--args` or `--env-vars`: an override replaces the template and can drop the
keyring. Read the result with `az containerapp job execution list -n <job> -g <rg> -o table` and
the execution's logs in the environment's Log Analytics workspace (`ContainerAppConsoleLogs_CL`,
filtered on the execution name). The exit code and the reported `stale` and `failed` counts are
the evidence; a job that merely started proves nothing.

**Scope the keyring to one environment first.** The bootstrap script writes
`CNA_CREDENTIAL_ENCRYPTION_KEY` as a **repository** secret, and dev and prod both read repository
secrets. A key edit made there for a dev rehearsal is also the key prod's next `210` applies, and
unsetting a repository-level `CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` after dev's re-encryption
would drop the old key from prod before prod was re-encrypted. So, before step 1 and for each
environment you rotate, create both keyring secrets in that environment's GitHub environment,
where they override the repository secrets of the same name. `210`'s jobs (and `350`) run in
environment `dev` for dev; `210`'s jobs for prod (and `360`) run in environment **`hub`**, so prod's
copies go there. Write each value from a file or stdin, never as an argument:

```bash
gh secret set CNA_CREDENTIAL_ENCRYPTION_KEY --env dev < current-key.txt
gh secret set CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS --env dev < new-key.txt
# prod: the same commands with --env hub
```

Generate a key straight into a file (`openssl rand -base64 32 | tr -d '\n' > new-key.txt`), keep
the files only in the client's approved secret store, and delete the working copies afterwards.
The environment copy of `CNA_CREDENTIAL_ENCRYPTION_KEY` must equal the key that environment's vault
holds now; if it does not, `210` refuses the plan (below). Keep both secrets environment-scoped
after the rotation: deleting an environment copy falls back to the repository value, which may be
another environment's key. `100` checks only repository-level values and does not see these.

Before changing either keyring secret, deploy and verify pinned web and API images that include
CORE #165, and confirm that the web image contains the re-encryption script. Older images cannot
read the previous keys, even if the deployment accepts their digests.

Rotate in this order, with the owner's approval and every step recorded. Every key change is a
GitHub secret edit in that environment followed by `210`; there is no out-of-band step. Never write
a key into Key Vault yourself (`az keyvault secret set`), and never put a key in a command line, a
dispatch input or a ticket. Terraform owns both keyring secrets, so an out-of-band write would be
overwritten by the next apply, would carry no policy-compliant expiry, and is the one path where
nothing checks the vault's key against `CNA_CREDENTIAL_ENCRYPTION_KEY`. A wrong key written there
would pass the dry run (everything is consistently re-encrypted under it) and fail at the next
rotation.

1. **Add the new key as decrypt-only.** Set the environment's
   `CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` to the new key, leave `CNA_CREDENTIAL_ENCRYPTION_KEY`
   unchanged, clear any stale `CNA_CREDENTIAL_KEYRING_STAGE_CONFIRMED_VERSION`, and run `210`.
   Before promotion, verify all active web revisions (and api revisions in `byo-api` mode)
   carry the staged `CNA_CREDENTIAL_KEYRING_VERSION`. Deactivate older revisions, verify
   they no longer receive traffic, and let their replicas and in-flight work drain.
   Read the non-secret version from the active staged revisions, not the desired app template
   or the vault alone. Stop unless each app's latest revision is active and reports the staged
   version. Record `<CNA_CREDENTIAL_KEYRING_VERSION>+<web revision name>` in
   `CNA_CREDENTIAL_KEYRING_STAGE_CONFIRMED_VERSION` on the same GitHub environment
   (`dev`, or `hub` for prod); append `+<API revision name>` only while a `byo-api` API revision from before #188 is deployed. Never set it as a
   repository variable. Reattaching creates new revisions even when the vault versions do not
   change, so confirm the new revisions before promoting.
2. **Make it current.** Set the environment's `CNA_CREDENTIAL_ENCRYPTION_KEY` to the new key and
   its `CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` to the old key, and run `210`. Its single workload
   apply writes both as new Key Vault versions, each with the run's fresh 90-day expiry
   (Enforce-GR-KeyVault), and moves web and api together. An environment of any age can rotate:
   the expiry comes from the run, not from the version being replaced. Clear the staging
   confirmation after a successful promotion.
3. **Drain.** Confirm only the new revisions of web and api are active, and that no older replica,
   `220` swap or job execution started before step 2 is still running
   (`az containerapp job execution list`; stop any with `az containerapp job stop`). Let in-flight
   writes finish.
4. **Re-encrypt.** Start the dry-run job and read its counts, then the apply job. Only after a
   **later** dry run exits 0 with `stale=0` and `failed=0` may the old key be removed. Query the
   completed execution, not the job's current template, for the non-secret version:
   `az containerapp job execution show -n <dry-job> -g <rg> --job-execution-name <execution> --query "properties.template.containers[0].env[?name=='CNA_CREDENTIAL_KEYRING_VERSION'].value" -o tsv`.
   If the execution does not report a single version, stop; do not substitute the current job's version.
   Set it as that environment's confirmation variable,
   `gh variable set CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION --env dev --body <version>`
   (`--env hub` for prod).

   **Hold before final-key retirement.** Staged retirement is not approved. Leave the final
   previous key attached and do not set `CNA_CREDENTIAL_KEYRING_PREVIOUS_DETACHED`, set a drain
   confirmation, or clear the previous-key secret. The owner must approve the retirement
   procedure and a separate authorized dev rehearsal must verify it before any live retirement.
   Plan the decision and rehearsal ahead of step 2's 90-day expiry.

   For that review, the staged design keeps both Key Vault versions and the Container Apps
   secret configuration in place while deploying web, a pre-#188 BYO api, and both re-encryption job
   templates without the previous-key environment reference. This first deployment requires
   the re-encryption confirmation above. Before a separate deletion deployment, every old
   referencing revision must be deactivated and every referencing job execution drained.
   The environment's `CNA_CREDENTIAL_KEYRING_PREVIOUS_DRAINED_VERSION` must be
   `<CNA_CREDENTIAL_KEYRING_VERSION>+<CNA_CREDENTIAL_KEYRING_DETACHED_ROLLOUT_ID>`, using both
   non-secret values from the deployed detached dry-run job template. Reattaching the key
   invalidates that rollout's confirmation. Clear the drain confirmation before any reattach
   attempt; a new detach requires a new drain and confirmation.
   The deletion deployment would clear the previous-key secret but leave
   `CNA_CREDENTIAL_KEYRING_PREVIOUS_DETACHED` true and keep both confirmations. This retains
   the rollout ID and original vault versions while a retry finishes any interrupted cleanup,
   even if the vault secret is already gone. Only after the vault secret and every app/job
   secret reference are gone would a separate deployment clear the detach switch. Keep both
   confirmations until that reset succeeds, then clear them.
   Before any authorized clearing of an environment override, verify there is no repository-level
   `CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` to fall back to. If it exists, move its value into
   environment-scoped copies for every environment still relying on it before removing the
   repository secret.
   See [Azure's secret-deletion sequence](https://learn.microsoft.com/en-us/azure/container-apps/manage-secrets).
5. **Reverting.** Before reverting, withdraw every unexpired portal link issued before the switch
   (core review #306). If the old key may be compromised, never revert: finish re-encryption
   under the new key instead.
6. **After the switch,** republish client-portal publications through `320`. The app's
   "Portal live" label can lag until core #308 lands; do not read it as proof.
7. **Do not roll back** to an image digest older than CORE #165 while a rotation is in progress.
   Such an image ignores the previous keys and cannot read data under the other key.

Each key change is guarded, and a refused plan changes nothing. In Terraform:

- While previous keys are configured, the plan reads the vault's live current key and refuses
  to replace it unless the live key is one of the new previous keys. This catches a GitHub
  secret that is out of sync with the vault, and a rotation that forgot to retire the old key.
- It refuses a change of `CNA_CREDENTIAL_ENCRYPTION_KEY` alone, with no previous-keys change
  (Terraform records a SHA-256 fingerprint of the key, never the key, against the previous-keys
  list).
- The previous keys may never contain the current key, and after the apply the vault's current
  key must equal `CNA_CREDENTIAL_ENCRYPTION_KEY`.
- Every apply that writes a new version of either secret gives it the expiry `210` pins for the
  run: a key change (both secrets), and any edit of the previous keys (adding or dropping a
  retired key), even when the version being replaced has already expired. A secret whose value
  is unchanged keeps its expiry, so no metadata-only update is planned: the current key's comes
  from the vault's ARM metadata (never a value), and the previous keys' is the date Terraform
  recorded when it last wrote the list (replaced whenever the list's SHA-256 fingerprint
  changes). Terraform reads no clock.

In `210`, before every workload apply, `scripts/ci/refuse_credential_keyring_plan.py` reads the
saved plan, which holds the key the vault has now, and refuses:

- any plan that records a keyring secret without a readable value (fail closed rather than read
  as "no key");
- any change or removal of the vault's current key that does not keep the outgoing key in the
  previous-keys list the apply leaves. This covers what Terraform cannot see: the first `210`
  after this change on an existing environment (no fingerprint yet) with a secret out of sync
  with the vault, and one run that both empties the previous keys and changes the current key;
- any promotion unless the new key was staged in the previous-key list pinned by the deployed
  web (and any pre-#188 BYO api) templates, `CNA_CREDENTIAL_KEYRING_STAGE_CONFIRMED_VERSION` matches the prior
  vault versions and latest relevant app revision names, and the planned web and job
  templates retain the outgoing key as
  decrypt-only. The confirmation records the operator's active-revision check; Terraform's
  prior templates do not show which revisions are active or receiving traffic;
- any removal of a previous key (other than the one being promoted) or initial detachment of
  the list unless the environment's `CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION` equals the
  prior Key Vault versions. Detachment cannot change either secret. The check does not print the
  expected value; take it from the re-encrypt evidence.
- deletion of the final previous-key secret unless the current app and job templates were already
  deployed without the previous-key environment reference and the environment's
  `CNA_CREDENTIAL_KEYRING_PREVIOUS_DRAINED_VERSION` matches both the vault versions and the rollout
  ID in those templates. This confirmation is separate from re-encryption and records that older
  revisions were deactivated and job executions drained. The guard checks the confirmation, not
  live revision or execution status.

The plan checks compare sensitive values without printing them. A Terraform apply run outside `210`
does not run the plan check. If a key is ever overwritten anyway, Key Vault keeps the earlier
version: an administrator can read it and add it back through
`CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` and `210`.

Never start the apply job while another apply execution is running. Wait for the first to
finish, and read its result, before starting another.

The variable validation, the Key Vault guards, the plan check and the job wiring are tested
offline (`tests/credential_keyring.tftest.hcl` in each workload root,
`scripts/ci/test_refuse_credential_keyring_plan.py` and
`scripts/ci/test_credential_keyring_wiring.py`). These tests do not prove Key Vault version
refresh, revision rollout or the script's behaviour in a live environment. Final-key retirement
remains on hold pending the owner's decision and an authorized dev rehearsal.

### BYO provider keyring

Since CORE #346 (Core PR #357) the bring-your-own AI provider keys are sealed under their own
keyring, never the cloud credential key. In `byo-api` only (#188), `CNA_BYO_KEY_ENCRYPTION_KEY`
and the optional `CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS` travel GitHub Secret → `TF_VAR_*` → Key
Vault (`cna-byo-key-encryption-key`, `cna-byo-key-encryption-keys-previous`) → Container Apps
secret, to **both** web and api under the same names, referenced by Key Vault version, with
`CNA_BYO_KEYRING_VERSION` restarting both tiers together. api no longer receives the
`CREDENTIAL_ENCRYPTION_KEY` or `CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` environment variables, and
since #199 no Container Apps secret entry for the two cloud Key Vault secrets either, in any mode.
In `saas` the BYO ring does not exist (the workload `terraform test` proves it).

**api has its own identity (#199).** web and the re-encryption jobs share one user-assigned
identity with Key Vault Secrets User on the whole vault. api runs as a dedicated user-assigned
identity, `<name_prefix>-id-api`, created by `modules/runtime` (`api_identity.tf`). Its only Key
Vault grants are Key Vault Secrets User assignments scoped to single secrets, one for each Key
Vault secret api's Container App references (`local.api_kv_secret_names` in each workload root),
so it cannot read `cna-credential-encryption-key` or `cna-credential-encryption-keys-previous`:
the runtime module has no grant entry for them and refuses them as input. Its `AZURE_CLIENT_ID`
is that identity's client ID, and it also holds Storage Blob Data Contributor on the workload
storage account, Cognitive Services User on the Foundry account in `saas`, and AcrPull when
`IMAGE_REGISTRY_SCOPE_ID` is set: the same data roles the shared identity held for it. Its
system-assigned identity and that identity's grants are unchanged. The api identity outputs wait
for a 60-second RBAC propagation sleep, so the api revision that first uses the identity starts
after its grants exist. The condition the owner set for enabling `CNA_ENABLE_BYO_API` (#188) is
therefore met; enabling it is still the owner's decision.

**First rollout of #199: a maintenance window.** The apply that introduces the api identity
detaches the shared identity from the api Container App as a whole, while the old api revision is
still serving with the shared identity's `AZURE_CLIENT_ID`. Until the new revision is ready and
takes traffic, the old revision's managed-identity token requests (Foundry inference, blob
storage) can fail. Run that first `210` in an announced maintenance window, with no AI work
expected, and confirm the new api revision is healthy before closing it (runbook #171, section
J). The shared identity is deliberately not kept on the api during the swap, since that would undo
the isolation. Later deployments do not change the api's identity and need no window.

**First rollout of #199 with a vendor ACR but no `IMAGE_REGISTRY_SCOPE_ID`.** The api identity is
created by the same apply that switches the api to pull as it, so the owner cannot grant it
AcrPull beforehand. Use this order instead: (1) run `210` with `registry_fallback: dockerhub`, which
creates the api identity and pulls from Docker Hub; (2) grant the new `<name_prefix>-id-api`
AcrPull on the vendor registry; (3) wait for RBAC propagation (several minutes, and confirm with
`az role assignment list --assignee <api identity principalId> --all`); (4) run `210` again from
ACR. With `IMAGE_REGISTRY_SCOPE_ID` set, Terraform grants it in the same apply and no fallback is
needed.

An environment still running an api revision from before the #192 release, which referenced the
cloud keyring from environment variables, must deploy a release from before #199 first: dropping
the secrets in the same apply that drops their last reference breaks the old revision while it
drains, and the plan check refuses it. `CNA_API_CLOUD_KEYRING_SECRETS_RETIRED`, that runbook's
second step, no longer changes anything.

Owner decisions recorded for #188: `byo-api` stays opt-in behind `CNA_ENABLE_BYO_API`; the ring is
supplied as GitHub Secrets like the cloud keyring, never through a dispatch input; and the
migration, re-encryption and `--verify` steps below are owner runbook steps, not workflow steps;
`api_cloud_keyring_secrets_retired` (inert since #199) and `byo_keyring_previous_detached` default
to `false`.

**Where the BYO secrets live.** Only on the environment that consumes them: `dev`, or `hub` for
prod. Never at repository or organization scope: every `210` job runs under an environment, and a
secret missing from that environment silently falls back to a shared copy of the same name, which
no workflow token can tell apart. So `210`'s first job, `byo-keyring-scope`, runs **without** an
environment, where only the shared scopes are visible, and in `byo-api` refuses before anything is
planned if either BYO secret exists there (only its presence reaches the step).
`bootstrap_preflight.sh --ai-mode byo-api` reports the same gap, and
`Initialize-CnaGitHubSecrets.ps1` deletes a repository copy once both `dev` and `hub` hold their
own copy of that secret. Until then the repository copy may be the key in use: the script warns,
generates nothing, and leaves the split to you. Copy the repository value only into an environment
that ran `byo-api` with it (its database holds rows under that key); give the other environment a
freshly generated key of its own, so `dev` and `hub` never share one; then rerun the script.

**What `210` checks.** Terraform and `210`'s environment-scoped client-config check
(`validate_client_config.sh`; `100` has no environment and does not read the BYO keys) refuse a missing,
non-canonical or duplicated BYO key, a previous key equal to the current one, and any key shared
with the cloud keyring. Then `scripts/ci/byo_keyring_gates.py decide` reads the final workload
plan and decides whether the BYO keyring gates run (owner decision, mirroring AWS #231 / AWS #239):

- In `byo-api` they run on every release; a missing `CNA_BYO_KEY_ENCRYPTION_KEY` secret refuses
  the deploy.
- In `saas` they run only when the plan changes one of the four keyring Key Vault secrets. A saas
  environment holds no BYO ring, so a keyring change there without the
  `CNA_BYO_KEY_ENCRYPTION_KEY` environment secret skips the gates with a notice (residual; #198
  keeps stored BYO credentials out of `saas`, see [Leaving `byo-api`](#leaving-byo-api)).
- Whenever they run, the api and web images must be digest-pinned from the same Core build
  (`byo_keyring_gates.py same-build`, also run by the plan job's epoch-floor step), because the
  web image proves the keyrings on the api's behalf.

When they run, before the migration and the workload apply, `210` runs the release's own web image
as `node credential-tools/scripts/reencrypt-credentials.mjs --check-keyrings` with no network and
the four keyring values inherited from the step environment, never on a command line. After the
migration and still before the apply rolls web, it runs the same web image as a one-shot Container
Apps job with only the database URL and the BYO keyring (`reencrypt-credentials.mjs --byo`, read
only): every BYO row must open with the BYO keyring alone. On a greenfield or registry-switch
deploy (AZURE #134), where the migration runs after the apply, this readiness check runs after the
migration too, so on a registry switch web rolls before it (residual). Both checks fail closed: a
refusal, stale rows, or a web image older than CORE #357 that does not know the flag stops the
deploy; an old image is never skipped.

**Cutover of existing BYO data** (an environment that already stored BYO keys under the cloud
key). Do this once, with the owner's approval, before resuming service on the new images:

1. Take a protected recovery point of the database (an on-demand backup or a recorded
   point-in-time restore timestamp, noted on the board issue).
2. Drain readers and writers behind a maintenance barrier that `210` does not manage, and keep it
   in force until step 5 succeeds: block client traffic to web and api outside the Terraform
   resources (for example at the upstream DNS or edge that fronts them), and suspend any
   scheduler that starts BYO work. Deactivating or scaling down the existing revisions alone is
   not a drain: `210` reapplies both templates with 100% traffic on the latest revision and
   restarts both apps, so new BYO readers and writers would start before the migration.
3. Set the environment variable `CNA_BYO_CUTOVER_PENDING=true` (`dev`, or `hub` for prod) and
   deploy with `210`; its `--check-keyrings` step must pass. The BYO readiness check (`--byo`)
   would refuse rows still sealed under the cloud key, so for this deploy only it is skipped with
   a warning; nothing else is. The barrier stays up.
4. Run `reencrypt-credentials.mjs --migrate-byo` (dry run), then
   `reencrypt-credentials.mjs --migrate-byo --apply --quiesced`, exactly once, from a **trusted
   job**: a one-off manual Container Apps job in the environment's own Container Apps environment,
   created from the `<prefix>-reenc-apply` job's definition (same web image by digest, same
   identity, same Key Vault secret references, same network), changing only its arguments. It
   holds both rings. Never run it from a workstation or paste a key into its definition, and do
   not override `reenc-dry`/`reenc-apply` themselves (an override can drop the keyring).
5. Run `reencrypt-credentials.mjs --verify` the same way, in a second one-off job whose
   definition drops the `CREDENTIAL_ENCRYPTION_KEY` and `CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS`
   entries, so **only** the BYO ring is set. It must exit 0 before either tier resumes service;
   exit 1 means stale rows remain. Read the exit code with `az containerapp job execution list`
   and the logs as for the re-encryption jobs, record the execution name on the board issue, then
   delete both one-off jobs. A gated workflow step for this is a follow-up; it is not automated.
6. Unset `CNA_BYO_CUTOVER_PENDING`, so the next release runs the readiness check again, then lift
   the maintenance barrier and resume service. Never roll back images alone after the migration: an older image reads BYO
   keys with the cloud key and cannot open them. Recover from the recovery point instead.

**Rotating the BYO key** follows the cloud runbook's order:

1. Stage: add the new key as `CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS` and run `210`. Verify that
   every active web and api revision runs the new `CNA_BYO_KEYRING_VERSION` and older revisions
   are deactivated, then set the environment variable `CNA_BYO_KEYRING_STAGE_CONFIRMED_VERSION`
   to `<that version>+<latest web revision name>+<latest api revision name>` (`dev`, or `hub` for
   prod). The revision names make a confirmation stale after any later rollout, including a
   detach and reattach, which keeps the vault versions.
2. Promote: make the new key current (the old key moves to previous) and run `210`. The plan
   check refuses a BYO promotion whose incoming key was not staged, whose deployed web or api
   does not run the staged keyring with both BYO keys attached and pinned to those vault
   versions, whose planned web or api drops either BYO reference, whose planned retired list
   loses the outgoing key, or whose confirmation does not match.
3. Drain, run `reencrypt-credentials.mjs --byo`, then `--byo --apply`, then `--verify`, each from a
   trusted job as in the cutover.
4. Detach: set `CNA_BYO_KEYRING_PREVIOUS_DETACHED=true` and run `210`. This drops the
   `CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS` variable from web and api but keeps the secret, so old
   revisions can drain.
5. Delete: deactivate older web and api revisions and wait until no re-encrypt job execution is
   running, then set the environment variable `CNA_BYO_KEYRING_PREVIOUS_DRAINED_CONFIRMED` to
   `<latest web revision name>+<latest api revision name>+jobs-drained`, clear
   `CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS` and run `210`. Then unset
   `CNA_BYO_KEYRING_PREVIOUS_DETACHED`, `CNA_BYO_KEYRING_PREVIOUS_DRAINED_CONFIRMED` and
   `CNA_BYO_KEYRING_STAGE_CONFIRMED_VERSION`. The plan check refuses removing a secret that the
   deployed template still references, so skipping step 4 fails closed, and refuses deleting the
   retired BYO list without a drained confirmation naming the deployed revisions, so a stale one
   from an earlier rotation fails too.

The first `byo-api` deploy of an environment, and a return to `byo-api` after its BYO secrets
were removed, must leave `CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS` unset: the live-value check that
compares it with the vault needs the current BYO secret to exist already, and Terraform refuses
the run with this runbook's message otherwise. Set it again in the next run. When returning to
`byo-api`, reuse the key the BYO data was last encrypted with (or put it in
`CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS` in the next run): a create of the current BYO secret fails
if an active secret of that name exists, but a soft-deleted one is recovered and the new value
becomes its latest version. Write the secrets from files on that environment
(`gh secret set CNA_BYO_KEY_ENCRYPTION_KEY --env dev < byo-key.txt`; `--env hub` for prod), never as
arguments.

**Residual risks.**

- web and the re-encryption jobs still share one user-assigned identity holding Key Vault Secrets
  User on the whole vault. api no longer does (#199), but grants made outside Terraform are not
  covered: check the api identity with `az role assignment list --assignee <principalId> --all`.
- api still references, and so is granted, `nextauth-secret`, `entra-client-secret` and
  `local-admin-password`, which it may not use; dropping them is a follow-up.
- With `VENDOR_ACR_REPOSITORY` set and `IMAGE_REGISTRY_SCOPE_ID` unset, the owner must grant
  AcrPull to the api identity as well as the shared one, or api cannot pull. On the first #199
  rollout that grant can only follow a Docker Hub fallback release (see "First rollout of #199
  with a vendor ACR" above).
- The first #199 apply can fail api managed-identity token requests until the new api revision
  serves; run it in a maintenance window (see "First rollout of #199: a maintenance window").
- The BYO plan-check rules cover promotion staging and the env-before-secret order. They do not
  prove that `--byo --apply` and `--verify` ran before step 4; that is the owner's evidence.
- `220-fast-redeploy` bypasses the `--check-keyrings` step, like the rest of `210`'s gates.
- Switching `byo-api` → `saas` deletes the BYO Key Vault secrets and removes them from web and api
  in the same apply that changes their templates, so the deployed revisions lose them and BYO
  rows become unreadable. That switch is a human decision, and the plan check refuses it, both
  before the platform apply and on the workload plan, until the environment variable
  `CNA_BYO_KEYRING_SAAS_SWITCH_CONFIRMED` equals the `+`-joined latest revision names of the
  deployed web and api that reference the BYO keys (web first), followed by `+jobs-drained` when
  the re-encrypt jobs reference them too (they do whenever web does). Set it only after exporting
  or re-encrypting the BYO data, confirming no re-encrypt job execution is running, and accepting
  that those revisions fail, then unset it. A deployed web, api or job that holds a BYO secret
  with a missing or unknown `CNA_AI_MODE` is refused.
- The tests prove the wiring offline only; the `--check-keyrings` step, the cutover and the
  rotation have not run against a live environment.

### Everything else

- **Database migration:** on an environment that already exists, `210` runs the pinned
  migrator **before** `Terraform apply (workload)`, so the schema always leads the web and api
  images (AZURE #164); a failed migration stops the run before either app changes. Only a
  greenfield environment, which has no database until the apply, migrates after it. An image
  rollback does not undo schema changes. After the first release with Core's shared rate-limit
  migration, exercise one rate-limited action such as chat: a denial with
  `[rate-limit] store unavailable` in the web logs means the migration was not applied. The
  declared limits now hold once per appliance rather than per web replica, so they can be
  reached sooner under load-balanced traffic.
- **Release boundary for break-glass revocation (CORE #341, Core PR #356):** the migrator
  carries the reconciler that keeps a revoked local-admin login revoked, and it must not run
  while an older release can still act on the database. Directly before each copy of
  `Run database migrations`, `210` runs `scripts/ci/check_release_drained.sh` against the
  workload resource group and **fails closed** unless (a) no execution of any `job-migrate-*`
  job is in a state other than `Succeeded`, `Failed` or `Stopped` — checked first, as on the
  AWS appliance — and (b) every `*-ca-web` Container App is either fully drained (every
  revision inactive with zero traffic and zero replicas, the state a drain-first cutover leaves)
  or on a single completed revision (exactly one active revision, `Provisioned`), and every revision that is not running the live `cna-web` image is explicitly inactive with zero
  traffic and zero replicas (an active one could still be reached through a revision label),
  and no inactive revision has traffic or replicas. The live image is the single image of
  the revisions that carry traffic, or of the latest ready revision when none does; it is
  never read from the desired template, so after a failed rollout the gate never names the
  serving revision for deactivation, only the failed one. More than one serving image, or a
  traffic or replica count that is not reported, blocks. The gate runs before this run creates
  its own job, so a still-running execution from an earlier attempt of the same run blocks too.
  It polls every 15 s for up to `MIGRATION_DRAIN_TIMEOUT_SECONDS` (repository variable, whole
  seconds 0–1800, default 600) so a normal rollout or drain is waited for; a clean answer that
  arrives after that deadline does not count, not even the first one's (only a timeout of 0
  is a single probe that counts however slow, AWS #241). An extra active revision left `Failed` with no
  traffic and no replicas by a failed rollout is named as confirmed non-serving and safe to
  deactivate. On a timeout, settle the web app or stop the
  execution and run a fresh `210` — `220` cannot help, it runs neither the gate nor the
  migrator. Any `az` or JSON read failure stops the run with `::error::`
  and is never skipped. A resource group with no web app and no migrator job (greenfield)
  passes. **The gate does not drain the live web revision.** Because the migrator runs before
  the apply, on the first release that carries #356 the live revision is still a pre-#356 image
  while the reconciler runs, and it stays live if the apply then fails. Rolling out #356
  therefore needs a human-scheduled cutover that drains that revision first (AZURE #191).
  Core PR #356 is merged (`44003d0`), so the next publish or scheduled poll would let
  `230-image-update` start that rollout on dev by calling `210`. **Hold dev first: set the
  `AUTO_UPDATE_DEV` repository variable to `false`** before the next core publish, and restore
  its previous value only after the cutover and the release-boundary checks in AZURE #191 are
  complete. Staging and prod are not auto-deployed by `230`.
  **Once revocation is relied on, never roll back to a web/migrator pair older than the
  Core PR #356 merge**, by `210` rollback or a `220` web swap: an older migrator would re-seed the
  revoked login and an older web image would honour it. `220` accepts only web images at or
  below `e635c3f`, which are all pre-#356, so **no `220` web swap is safe** after that point.
  This is enforced: core `44003d0` is a schema floor in the byte-shared
  `scripts/ci/check_rollback_schema_floor.py` (copied from the AWS appliance, AWS #235), so
  `210` and `220` refuse any image built before it; use `210` for web images.
- **Rollback:** `210` with `deploy_mode: rollback`. With every `previous_*` reference empty,
  `scripts/ci/resolve_rollback_target.py` picks the newest approved, healthy, promotion-ready
  record in `.deployment-catalog/<env>/` older than the release that is running — the release
  deployed now is never a rollback target, or the rollback would change nothing — and the run
  fails if there is none. **It identifies the running release by the images `latest.json`
  carries, not by that file's own run id**: `210` copies its manifest to `latest.json` after a
  successful rollback too, so the pointer is often a `rollback` record whose run id is newer than
  every release in the catalog, and excluding by run id would then exclude nothing. If the
  pointer is absent, unreadable, not an object, carries no usable `workflow_run_id`, or names
  images no release record in the catalog carries, the running release cannot be identified and
  the run is **refused** rather than resolved: resolving anyway could pick the release you are
  rolling away from and the rollback would finish green having changed nothing. The refusal lists
  the newest candidate references with their commits, in the log and in the run summary, so
  re-running with one pasted is a copy and paste. Paste **both** pinned references from a
  `<run_id>.json` archive to target a specific release instead; the migrator then comes from the
  catalog record that deployed that api image (`workflow_call` callers may pass
  `previous_migrator_image`, and must then pass all three — passing it alone is refused, not
  silently displaced by the catalog's). One reference without the other is refused. The three
  references and their origin appear in the run summary in the policy-gates job, in time for the
  apply gate, naming the release that was excluded; on prod that job itself sits behind the `hub`
  reviewer, so it is the apply approval the summary informs.
  **An image below a schema floor is refused** (AZURE #127): a migration the
  database already has cannot be undone by older images (core `cf4d389` dropped
  `Account` columns, so any older image stops every sign-in; core `9aab3d5`, CORE #304 /
  core pull request #306, is the v2 credential-ciphertext reader, so any older image cannot
  decrypt a stored credential or BYO AI key written after #304, and the published `sha-cf4d389`
  release is no longer a rollback target; core `44003d0`, CORE #341 / core pull request #356,
  is the break-glass revocation reconciler with no schema migration, but an older web/migrator
  pair would re-seed or honour a revoked local-admin login, so `sha-9aab3d5` is no longer a
  rollback target either), so
  `scripts/ci/check_rollback_schema_floor.py` refuses any image — in `210` rollback **and** release
  mode, and in `220` — whose core commit does not descend from every recorded floor,
  including when GitHub cannot be asked. A pass also requires GitHub's merge base to be the full
  floor commit, not just an `ahead` or `identical` status. Choose a release built at or after the floor instead. Once
  the release the catalog would roll back to is itself below a floor, a rollback with no references
  is refused; name a post-floor release explicitly with `previous_api_image` and
  `previous_web_image`. With `REQUIRE_SIGNED_IMAGE_COMMIT` unset or `false`, the check trusts the
  commit the image *tag* names, which the signature does not cover, so a hand-spliced tag@digest
  can defeat it. With it `true` (see [Configuration](#configuration), #193), the floor compares the
  `commit=<40-hex>` the verified signature carries, and a tag that disagrees is refused.
- **Emergency image swap:** `220` — fast, but it bypasses Terraform, the catalog and the
  migrator; follow with a real `210` release. `220` is **api-only** (AZURE #194, AWS #240): its
  first step refuses a `web_image`. From the CORE #341 floor (`44003d0`), no web image both
  passes the floor and predates `e635c3f`, the last Core commit before the shared rate-limit
  migration (Core #339) that `scripts/ci/check_fast_web_redeploy.py` requires (AZURE #164).
  Replace web with a fresh `210`; on a live environment the web cutover is a human-scheduled
  step (AZURE #191), because `210` does not drain the serving web revision.
- **Drift:** `350` (dev, daily) and `360` (prod, manual) plan against the deployed images and
  `ai_mode` from the catalog and warn on differences. A check that *fails* — or finds that the
  environment no longer exists — opens (or updates) one issue assigned to the repository owner.
- **Teardown:** `330` — type `DESTROY`; optionally also destroy the state backend.
  It runs **no Terraform**: the preflight job lists every resource in the target
  resource group into the run summary and digests that list, then
  `az group delete` removes the group only if it still matches the digest the
  approver saw. A resource-group delete is above `prevent_destroy` and every
  other Terraform resource-level protection, so that inventory, not a plan, is
  what a reviewer reads. The job succeeds only when the group is observably
  gone, never on the deletion request merely being accepted.
- **Client portal:** `320` publishes an engagement's deliverables to Azure Blob Storage and reports
  the effective UTC expiry of its direct SAS link in the job summary. Its content comes only from
  an engagement bundle (AZURE #167, core #351): first run `310 · Build Engagement Bundle` from the
  default branch with the engagement ID, environment, pinned CLI image and the run ID and name of
  an artifact in this repository holding the `<engagement_id>/` tree. `310` refuses to run in a
  public repository, mounts that tree at `/app/engagements` (where the records' paths resolve)
  and runs `cna bundle
  create` with no network and no Azure login, uploads `engagement-bundle-<engagement_id>-<environment>`
  for seven days and attests it with `actions/attest-build-provenance`. Then dispatch `320` with
  that `310` run's ID as `bundle_run_id`. Before any Azure login `320` refuses anything but a
  successful `310` run on the default branch, verifies the attestation with `gh attestation verify
  --signer-workflow … --source-ref refs/heads/main --deny-self-hosted-runners`, verifies the CLI
  image signature and extracts the bundle with `cna bundle extract --expected-sha256` (no network);
  any refusal publishes nothing. The attestation proves what `310` packed and how, not where the
  source artifact's files were first produced. The CLI container receives the Azure identity only
  as a GitHub OIDC token (audience `api://AzureADTokenExchange`) minted after every other check,
  checked to name this repository's `dev`/`hub` environment, written 0400 to a per-run tmpfs and
  mounted read-only as `AZURE_FEDERATED_TOKEN_FILE` (AZURE #168); it is removed when the container
  exits and on every failure, and the host's Azure CLI cache is never mounted. Run `320` only from a private
  appliance repository. Download the bearer link from the run's `cna-portal-link-<attempt>` artifact
  within one day; the artifact is available to users with repository read access. Do not make the
  repository public while a link artifact exists. The URL is never included in the log or summary.
  Supply a signed, digest-pinned
  CLI image built with [Core's expiry and access-record support](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/pull/333);
  older images do not accept `--record-file`. Azure's seven-day delegation window includes the
  CLI's clock-skew allowance, and Azure can return an earlier key expiry, so the requested lifetime
  is an upper bound. The separate 30-day `/api/portal/<token>` link comes from the appliance UI.
- **Client-portal retention (DD-019, core #350):** the CLI writes a write-once
  `.cna-first-delivery.json` marker into the publish container after the first successful portal
  upload and never rewrites it; republishing does not restart the 90-day window. When `320` fails
  with **exit 3** ("Retention window closed or first-delivery backfill needed"), the window has
  closed or the marker is missing, malformed, names another engagement, is future-dated or could
  not be read. Do not retry and do not delete the marker. For an engagement delivered before this
  change, run `cna publish backfill-first-delivery --cloud azure --storage-account <account>
  --container <container> --evidence <RFC3339>` (a dry run) from the pinned CLI image, record the
  evidence and the decision on a board issue, then repeat it with `--apply --board-decision
  <issue>`; it never overwrites an existing marker. Retention cleanup keeps the marker and deletes
  nothing for an engagement without one. The publish identity's existing blob read and write on
  the container cover the marker; no new grant is needed.

---

## Configuration

Configuration comes from three places, in this order of authority:

1. **GitHub Secrets and Variables** — the source of truth. Cloud credentials use OIDC; there are
   no long-lived keys. Secrets are never `workflow_dispatch` inputs and never `-var` values.
2. **Azure Key Vault** — runtime secrets for a deployed environment (read directly with `az keyvault secret show` under your own identity).
3. **The app's AI Engine page** — only the bring-your-own AI API keys, only in `byo-api` mode.

| Kind | Name | Purpose |
|---|---|---|
| Secret | `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID` | OIDC identity for every workflow. `AZURE_SUBSCRIPTION_ID` is mandatory: every "Verify target subscription" step (`000`, `210`, `330`) refuses to continue when it is empty or `none`, or differs from the subscription the login reached |
| Variable | `CNA_AZURE_SUBSCRIPTION_ID_DEV`, `CNA_AZURE_SUBSCRIPTION_ID_PROD` | Required, repository scope: the two environments' subscription IDs. Every mutating workflow refuses dev and prod sharing a subscription, or a job whose `AZURE_SUBSCRIPTION_ID` is not the one registered for its environment ([#29](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/29)) |
| Secret | `FRONTDOOR_CERTIFICATE_PFX_PASSWORD` | Front Door certificate (`100` checks it, `210` verify uses it) |
| Secret | `GH_APP_ID`, `GH_APP_PRIVATE_KEY` | GitHub App used to read the core's build manifest (`230`) and to manage repository variables |
| Secret | `DOCKERHUB_TOKEN` | Pull access for the private `cna` images |
| Secret | `CNA_POSTGRES_ADMIN_PASSWORD`, `CNA_ENTRA_CLIENT_SECRET`, `CNA_NEXTAUTH_SECRET`, `CNA_CREDENTIAL_ENCRYPTION_KEY` | Runtime secrets Terraform writes to Azure Key Vault (`100` checks them; `100`, `210` and the workload Terraform variables refuse placeholders and enforce the length/shape rules in the checklist above) |
| Variable | `CORE_OWNER`, `CORE_REPO` | Actual upstream producer owner and core repository name; independent of the client appliance owner |
| Variable | `IMAGE_SIGNING_IDENTITY` | The core's signing identity, `https://github.com/<owner>/<core>/.github/workflows/200-build-images.yml@refs/heads/main` — `210` and `220` refuse any image whose signature and provenance do not verify against it (`100` checks it is set) |
| Variable | `REQUIRE_SIGNED_IMAGE_ROLE` | Optional, unset by default. `true` makes `210`, `220` and `320` also require the signed cosign annotation `role=<role>` the core adds since core #207, proving each image's role cryptographically rather than by its tag; any value other than `true`/`false` is refused. **Do not set it** until the oldest digest this environment can still roll back to carries the annotation — older digests then fail verification, rollback included ([#86](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/86)) |
| Variable | `REQUIRE_SIGNED_IMAGE_COMMIT` | Optional, unset by default. `true` makes `210` and `220` also require the signed cosign annotation `commit=<40-hex core sha>` the core adds since core #363, check that it starts with the tag's short sha, and make the schema floor check judge that signed commit instead of the tag; any value other than `true`/`false` is refused. **Do not set it** until the first core `200` publish after core #363 exists and the oldest digest this environment can still roll back to carries the annotation — older digests then fail verification, rollback included ([#193](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/193)) |
| Variable | `DOCKERHUB_NAMESPACE` | Docker Hub namespace of the `cna` images |
| Variable | `VENDOR_ACR_REPOSITORY` | Optional. The vendor Azure Container Registry repository the core mirrors every digest into (catalog v2 `registries.acr`, core #355, AZURE #134), `<name>.azurecr.io/<repository>` or, for a registry with a domain name label, `<name>-<hash>.azurecr.io/<repository>`. Set, `210` and `220` pull from it by digest and verify the copy there; unset, they keep pulling from Docker Hub. See [Image registry](#image-registry-catalog-v2) |
| Variable | `IMAGE_REGISTRY_FALLBACK` | Optional, standing. Only the literal `dockerhub` makes `210`, `220` and `320` use Docker Hub while `VENDOR_ACR_REPOSITORY` is set. Unset is off; any other value fails the run. Prefer the per-run `registry_fallback` input, which wins when it is `dockerhub` |
| Variable | `IMAGE_REGISTRY_SCOPE_ID` | Optional. Resource ID of the vendor ACR (`/subscriptions/<id>/resourceGroups/<rg>/providers/Microsoft.ContainerRegistry/registries/<name>`, or a narrower scope within it). Set, Terraform grants the workload's shared user-assigned identity and the api identity (#199) `AcrPull` there (`image_registry_scope_id`); unset, those grants are owner actions. See [Image registry](#image-registry-catalog-v2) |
| Variable | `VENDOR_ACR_DATA_ENDPOINTS` | Optional. Comma-separated dedicated data endpoints of the vendor ACR (`<name>.<region>.data.azurecr.io`, one per region or geo-replica). Only used while `VENDOR_ACR_REPOSITORY` is set: the platform's egress firewall then allows them next to the login server (`image_registry_data_endpoints`). Each must belong to that registry. See [Image registry](#image-registry-catalog-v2) |
| Variable | `CNA_PORTAL_LINK_TTL_HOURS` | Optional: maximum requested lifetime of `320`'s direct Blob SAS, whole hours 1–168, default 1. Invalid values stop the run before publishing. The job summary reports the effective expiry, which can be earlier. |
| Variable | `MIGRATION_DRAIN_TIMEOUT_SECONDS` | Optional; whole seconds 0–1800, default 600. How long `210`'s release-drain gate waits for older web revisions and migrator executions to settle before it refuses to run the migrator (CORE #341) |
| Variable | `AUTO_UPDATE_DEV` | `false` freezes dev; anything else lets `230` redeploy it |
| Variable | `TFSTATE_RESOURCE_GROUP`, `TFSTATE_STORAGE_ACCOUNT`, `TFSTATE_CONTAINER`, `AZURE_LOCATION`, `AZURE_REGION_SHORT` | Client state backend and region |
| Variable | `AZURE_TARGET_SUBSCRIPTION_NAME` | Optional name check, set by the installer per `dev` or `prod`/`hub`. The installer sets the repository fallback to `none`, disabling the name check in repository-only preflight and for environments without an override; subscription-ID checks still apply. |
| Variable | `TFSTATE_USE_AZUREAD_AUTH` | Optional: `true` makes every state `terraform init` authenticate with Entra ID (`use_azuread_auth`); unset/`false` keeps Shared Key. See "Terraform state backend" |
| Variable | `TFSTATE_SOFT_DELETE_RETENTION_DAYS` | Optional: blob and container soft-delete retention `000` sets on the state account, 1-365; unset means `30` |
| Variable | `CNA_ENTRA_CLIENT_ID`, `CNA_NEXTAUTH_URL`, `KEY_VAULT_NAME`, `APPLICATION_INSIGHTS_NAME`, `FRONTDOOR_CERTIFICATE_NAME`, `AZURE_SHARED_PRINCIPAL_OBJECT_ID` | Environment wiring (several are written back by Terraform). `ALZ_DIAGNOSTICS_MANAGE` is **advisory only**: it changes what 210's ALZ detection step reports and nothing else — Terraform's diagnostics are governed by `manage_diagnostic_settings`, which defaults false and is only turned on by exporting `TF_VAR_manage_diagnostic_settings=true` on a root's plan and apply steps. |
| Variable | `FOUNDRY_PROJECT_ENDPOINT`, `FOUNDRY_RECOMMENDATION_AGENT_NAME`, `CNA_AZURE_MCP_ENDPOINT`, `CNA_AWS_MCP_ENDPOINT`, `CNA_DRAWIO_MCP_URL` | Optional AI / MCP integrations. `FOUNDRY_RECOMMENDATION_AGENT_NAME` is the agent's **name** in the Microsoft Foundry portal, not an `asst_...` id: the core's `azure-ai-projects` 2.x client has no lookup that accepts an id ([#106](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/106), [core #228](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/issues/228)). The old `FOUNDRY_RECOMMENDATION_AGENT_ID` is still read when the new name is unset, so a deploy that has not been renamed yet still works — provided its value is already a name. |
| Variable | `CNA_AI_ENGINE_DEFAULT` | Tie-break engine when both BYO keys exist (`anthropic` \| `openai`); ignored in `saas` |
| Variable | `CNA_BYO_AI_PROVIDERS`, `FOUNDRY_LOCATION`, `FOUNDRY_ACCOUNT_NAME`, `FOUNDRY_PROJECT_NAME` | Approved public BYO providers or client Foundry region/names; see client checklist |
| Variable | `FOUNDRY_ALLOW_CROSS_REGION`, `FOUNDRY_CHAT_DEPLOYMENT_SKU`, `FOUNDRY_CHAT_MODEL_NAME`, `FOUNDRY_CHAT_MODEL_VERSION` | SaaS placement and model processing controls; see below |
| Variable | `AZURE_FIREWALL_SKU_TIER` | `Standard` for new environments by default; set `Premium` before planning an upgrade of an existing Premium firewall and policy |
| Variable | `CNA_ALARM_NOTIFICATION_EMAIL` | Optional: the address Azure Monitor alerts are sent to. Unset, the action group is still created and every alert still points at it — the alerts fire and are visible in Azure Monitor, nobody is emailed. Set, `210` and both drift workflows pass it as `-var="alarm_notification_email=..."` and Terraform adds it as an email receiver; unlike AWS SNS there is no confirmation step, so delivery starts at the first apply. Use a monitored role or distribution address, never an individual's: the value appears in CI logs and in the plan |
| Secret | `LOCAL_ADMIN_PASSWORD` | Leave unset (Entra-only, #38); optional owner-approved PBKDF2 break-glass hash only; see recovery limitations above |
| Secret | `CNA_BYO_KEY_ENCRYPTION_KEY`, `CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS` | `byo-api` only: the independent BYO provider keyring (current, optional previous) for web and api (Core #346, #188). See "BYO provider keyring" |
| Secret | `CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` | Optional: retired, decrypt-only credential keys (`CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS`, CORE #165) for web only (and api before #188, in `byo-api`). Unset means none. Used only during a key rotation; see "Rotating the credential encryption key" |
| Variable | `CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION` | Optional, environment-scoped: confirms an environment's re-encryption finished before `210` may detach or retire a previous key (#140). See "Rotating the credential encryption key" |
| Variable | `CNA_CREDENTIAL_KEYRING_STAGE_CONFIRMED_VERSION` | Optional, environment-scoped: confirms the staged `CNA_CREDENTIAL_KEYRING_VERSION` and latest web revision name, plus the latest API revision name while a pre-#188 `byo-api` API revision is deployed, after older revisions drain (#140) |
| Variable | `CNA_API_CLOUD_KEYRING_SECRETS_RETIRED` | Optional, environment-scoped. No effect since #199: api never carries a cloud keyring Container Apps secret entry. Kept so environments and the rollback workflows that pass it still plan (#188) |
| Variable | `CNA_BYO_KEYRING_STAGE_CONFIRMED_VERSION` | Optional, environment-scoped, `byo-api` only: confirms the staged `CNA_BYO_KEYRING_VERSION` and the latest web and api revision names before a BYO key promotion (#188). See "BYO provider keyring" |
| Variable | `CNA_BYO_KEYRING_SAAS_SWITCH_CONFIRMED` | Optional, environment-scoped: the latest web and api revision names that still reference the BYO keys, plus `+jobs-drained` when the re-encrypt jobs do, confirming a `byo-api` → `saas` switch (#188). See "BYO provider keyring" |
| Variable | `CNA_BYO_KEYRING_PREVIOUS_DRAINED_CONFIRMED` | Optional, environment-scoped, `byo-api` only: `<latest web revision>+<latest api revision>+jobs-drained`, confirming older revisions and re-encrypt job executions are drained before the retired BYO keys are deleted (#188) |
| Variable | `CNA_BYO_KEYRING_PREVIOUS_DETACHED` | Optional, environment-scoped, `byo-api` only: drops `CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS` from web and api while keeping the secret, before it is deleted (#188) |
| Variable | `CNA_CREDENTIAL_KEYRING_PREVIOUS_DETACHED` | Optional, environment-scoped: detaches consumers while retaining the final previous-key secret. Do not set while final-key retirement is on hold |
| Variable | `CNA_CREDENTIAL_KEYRING_PREVIOUS_DRAINED_VERSION` | Optional, environment-scoped: confirms drainage before final-key deletion as `<CNA_CREDENTIAL_KEYRING_VERSION>+<CNA_CREDENTIAL_KEYRING_DETACHED_ROLLOUT_ID>`. Do not set while final-key retirement is on hold |
| Variable | `CNA_BYO_EXIT_CONFIRMED` | Optional, normally unset (#198); set it on the `dev` environment for dev or `hub` for prod (not `prod`), since a repository variable confirms every environment. Only the literal `true` lets `210` change `ai_mode` from `byo-api` to `saas`, after an admin removed the stored BYO credentials on Admin → AI Engine while still in `byo-api`; empty or `false` refuses that exit, and any other value fails every `210` run. Delete it at the scope it was set after the exit. See [Leaving `byo-api`](#leaving-byo-api) |
| Secret | `PROJECT_BOARD_TOKEN` | Optional: token `380` adds issues and PRs to the shared project board with — the core's board issue CORE R-012 ([#162](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/issues/162)) decides which kind; until then `380` is inert |
| Variable | `PROJECT_BOARD_URL` | Optional: the shared GitHub Project, `https://github.com/users/<owner>/projects/<n>`; unset skips `380` entirely |
| Environments | `dev`, `prod`, `hub` | `hub` carries prod's required reviewers and OIDC subject |

**Foundry placement and processing.** Set `FOUNDRY_LOCATION` explicitly to `AZURE_LOCATION`
for SaaS. Set `FOUNDRY_ALLOW_CROSS_REGION=true` only after reviewing the client's residency
requirements and approving the different region. `FOUNDRY_CHAT_DEPLOYMENT_SKU` defaults to
`Standard`, which limits inference processing to the resource's Azure geography, not a single
region. Choose a supported GPT chat model and version explicitly for the region and SKU.
The local guards accept `gpt-6-sol` and `gpt-6.1-sol` pins, but do not check live availability.
Azure automatic version upgrades are disabled; the client owner must plan updates before
model retirement. `DataZoneStandard` allows
processing within a Microsoft-defined data zone; `GlobalStandard` allows processing wherever
Microsoft deploys the model. Choose either broader SKU only with the client's approval.
See Microsoft's [deployment types](https://learn.microsoft.com/en-us/azure/foundry/foundry-models/concepts/deployment-types)
and [model availability](https://learn.microsoft.com/en-us/azure/foundry/foundry-models/concepts/models-sold-directly-by-azure-region-availability).
Before upgrading, explicitly pin the approved region, SKU, model and version already in use.
Do not change the region or model SKU to get a plan through: either can require replacement.
The SaaS run summary reports the Terraform-managed placement, SKU, model and version, not the details of
any out-of-band deployment.

**Retired-model upgrade cutover.** Do not change a live `model` block and rely on ordinary `210`
release approval to replace it: AzureRM can force replacement of `azurerm_cognitive_deployment`,
and the deploy guard blocks that replacement for protected Foundry resources. Use a board issue and
a separate, human-reviewed migration with a maintenance window:
1. Confirm the replacement model/version and quota in the exact approved region and SKU; verify
   the deployment by name with a representative signed-image inference test.
2. Create or import the replacement deployment under the stable Terraform address only after the
   old deployment, account, project and runtime configuration have been backed up and a rollback
   deployment or prior model pin has been retained.
3. Switch the application's `AZURE_OPENAI_DEPLOYMENT` alias only after the replacement passes the
   health and inference checks, and leave the old deployment available until rollback is no longer
   needed.
4. Update the explicit Terraform model/version variables and run a normal `210` plan. The normal
   release may proceed only if the plan is in-place or otherwise contains no protected Foundry
   destruction/replacement; never disable or weaken the destructive-plan guard.
5. Re-run the signed-image inference test after cutover, update the catalog/run evidence, and retire
   the old deployment only after the retained rollback window closes.

**Edge and egress tiers.** Keep Front Door Premium: Standard lacks the Private Link
origin this appliance uses. Azure Firewall Standard supports the declared network and
FQDN application rules; Premium is available by explicit configuration when the client
needs it. A NAT Gateway is not a substitute for filtering. Terraform blocks firewall
policy replacement; use a separate, reviewed migration for a tier change on an existing
environment. Check the client's actual rates and expected usage before deployment.

The core's `.env.example` is the complete inventory of every runtime variable the images read.

### Image registry (catalog v2)

The core's build catalog v2 (core #355) keeps every v1 field and adds
`schema_version: 2`, `registries{}` (`dockerhub` always; `acr` once the vendor
mirror has copied a build) and `evidence{}`. A digest is the image's identity in
every registry, so the appliance keeps the canonical Docker Hub reference
(`docker.io/<ns>/cna:<role>-sha-<7>@sha256:<64>`) in its inputs, catalog and
Terraform, and pulls `<VENDOR_ACR_REPOSITORY>:<role>-sha-<7>@sha256:<64>` when the
variable is set (AZURE #134; the AWS sibling does the same with ECR, AWS #174).

- **Verification, per role, on the ACR copy** (`scripts/ci/image_registry.sh`; the same
  checks run on the Docker Hub image in Docker Hub mode):
  the manifest bytes ACR returns must hash to the pinned digest (compared, never
  assumed); every runnable platform in the image index must carry its own BuildKit SPDX SBOM,
  and the payload must decode to an SPDX document for each of them; and
  `verify_image_signature.sh` checks the signer, the SLSA provenance and — when
  `REQUIRE_SIGNED_IMAGE_ROLE` is `true` — the role annotation against the ACR
  reference itself, because the signatures are stored as registry-scoped OCI
  referrers. Any failure stops the run; nothing falls back to Docker Hub on its own.
  The runner signs in with `az acr login --expose-token`; the token reaches
  `docker login` on standard input only.
- **Pull identity.** With a repository set (`image_repository`), the Container
  Apps and the re-encryption jobs pull from the ACR login server as the
  workload's user-assigned identity (api as its own, #199) instead of with the Docker Hub token; the
  token stays a Container App secret only for the web tier's image-update check.
  The migration and connectivity-probe jobs `210` creates pull the same way.
- **Egress.** The Container Apps pull through the platform root's Azure
  Firewall, so `210` also passes the verified repository to the platform plan
  (`image_repository`), which adds the ACR login server to the baseline
  application rule, plus the dedicated data endpoints listed in
  `VENDOR_ACR_DATA_ENDPOINTS` (`image_registry_data_endpoints`, owner action 3).
  With the repository unset the rule is unchanged.
- **Migration on a registry switch.** On an existing environment `210` migrates
  before the workload apply (#164). In ACR mode it does that only when the live
  `cna-api` already pulls from the same repository. A release that moves the
  environment to ACR from Docker Hub or from another repository migrates after
  the workload apply instead, from the same verified ACR reference. Only a live
  image that was read and names another registry defers: if the read fails or
  is ambiguous (no `web_name` output, `az` fails, not exactly one `cna-api`
  image), the run stops rather than risk migrating after the new images. Before that
  apply the identity's `AcrPull` grant and its propagation wait may not exist
  yet, and the Docker Hub copy is not verified in ACR mode, so neither registry
  can be pulled safely before the apply. On that one release the web tier
  starts before the migration. When `IMAGE_REGISTRY_SCOPE_ID` is first set or
  changed, Terraform waits for RBAC propagation again
  (`time_sleep.wait_for_rbac_propagation` is replaced).
- **Rollback.** A release records the repository it deployed from
  (`image_repository` in its manifest). A rollback reads the record of the release
  it restores: a release from before AZURE #134 has none and is restored from
  Docker Hub, with the signatures it was released with (including ones without a
  role annotation, under `REQUIRE_SIGNED_IMAGE_ROLE` unset). `350`/`360` plan
  with the recorded repository.
- **`220`** swaps an image only within the registry the live Container App
  already pulls from; changing registries is a `210` release.
- **`320`** takes the CLI as the canonical pinned Docker Hub input and runs it from
  the same registry: in ACR mode a short Azure session (the deploy identity,
  owner action 2) exchanges the ACR token, the copy is verified like the role images
  and pulled, and the session and registry credential are ended before the bundle is
  extracted (AZURE #167); the publish logs in again afterwards.
- **Per-run fallback.** `210`, `220` and `320` take a `registry_fallback` input
  (`none` by default, `dockerhub`), shared with the AWS appliance: `dockerhub` uses
  Docker Hub for that run only. `none` defers to the standing
  `IMAGE_REGISTRY_FALLBACK` variable. Neither is ever automatic.
- **Docker Hub mode is checked the same way.** The digest Docker Hub serves is compared
  and the SPDX SBOM is required before the signature, for the role images and the CLI.
  Core has attached the SBOM since 3c4ad7c (2026-07-23), before every schema floor, so no
  rollback-reachable image lacks one. Unlike AWS (#174), Azure therefore requires the SBOM for
  catalog-v1 rollback targets too, rather than exempting them.

**Owner actions before setting `VENDOR_ACR_REPOSITORY`** (none of them is made
by this repository unless noted):

1. **`AcrPull` for each environment's workload user-assigned identity, and for
   its api identity (`<name_prefix>-id-api`, #199),** on the
   vendor registry (or the repository's scope). The registry is in the vendor's
   subscription, which this repository cannot reference, so either the owner
   grants it or `IMAGE_REGISTRY_SCOPE_ID` is set and Terraform creates the
   assignment. Terraform can only do that if the deploy identity holds a
   role-assignment right on that scope: the bootstrap's conditioned RBAC
   Administrator (AcrPull is in its allowed list) covers the workload resource
   group only, so a vendor registry needs the vendor to delegate the same right,
   ideally conditioned to AcrPull, or the apply fails with
   `AuthorizationFailed`. A registry in another Microsoft Entra tenant cannot be
   pulled by a managed identity at all; agree a same-tenant mirror with the
   vendor. The api identity does not exist before the first #199 apply; on an
   environment already pulling from ACR without `IMAGE_REGISTRY_SCOPE_ID`, follow
   "First rollout of #199 with a vendor ACR" (a Docker Hub fallback release,
   then the grant, then ACR again). A registry in ABAC repository-permissions mode does not honour
   AcrPull; it needs Container Registry Repository Reader instead, which this
   repository does not assign.
2. **`AcrPull` for the deploy identity** (`AZURE_CLIENT_ID`) on the same scope:
   `az acr login` exchanges its token, and verification reads the manifests and
   the referrers (signatures, provenance, SBOM) the copy carries.
3. **Egress to the registry data endpoints.** The firewall allows the login
   server. The layers come from the registry's data endpoints, which depend on
   the registry and its regions. Ask the vendor to enable dedicated data
   endpoints (Premium SKU) and set `VENDOR_ACR_DATA_ENDPOINTS` to a
   comma-separated list of `<name>.<region>.data.azurecr.io`, one for each
   region or geo-replica the pulls can be served from. Each must belong to the
   registry in `VENDOR_ACR_REPOSITORY`. Without dedicated data endpoints the
   layers come from a vendor-owned storage host that no narrow FQDN rule can
   name. This repository never opens `*.blob.core.windows.net`, so the pull
   fails closed at the layer download.
4. **Customer-managed key.** A vendor registry encrypted with a CMK needs nothing
   from the pulling identities, but the vendor must keep the key available: a
   revoked key makes every pull fail closed.

Until these are in place the ACR path fails closed at login or verification.
The live steps (grants, data endpoints, first ACR deploy and `320` run) are tracked
in the owner runbook, issue #171, section I.

---

## Repository conventions

- **Three documents, one wiki, one board.** `scripts/validate_documentation_model.py`
  enforces it in `300`. Long-form documentation lives in the core's Wiki; the backlog lives on the CNA Total Workboard.
- **Mirror the sibling.** Any change outside the cloud-specific table above is made in
  [`Work-Cloud_Network_AWS_Appliance`](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance) in the same change set.
  Never introduce AWS content here.
- **Numbered workflows in bands** (`000` bootstrap, `100` validation, `200` deploy/update, `300`
  validate and operations). Numbers are stable across the core and both appliances — never renumber.
- **`.deployment-catalog/` is written by workflows only** (`210` records releases, `230` reads
  them). Never hand-edit it.
- **Never hardcode a value at a call site.** Regions, endpoints and account identifiers are
  declared as Terraform variables and resolved at runtime; variables a human must supply take no
  default.
- **Every GitHub Action is pinned to a SHA digest.** `detect-secrets` fails `300` on any finding not
  in `.secrets.baseline`.

---

*Maintained by CBTS.*
