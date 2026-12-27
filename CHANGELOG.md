# Changelog

All notable changes to the Cloud Network Assessment Azure Appliance are documented in
this file. Application changes are recorded in the core repository's `CHANGELOG.md`; this file
covers deployment, operations and this repository itself.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added
- **Dedicated api identity with per-secret Key Vault grants** (#199; follows
  #188, #192 and CORE #346). `cna-api` now runs as its own user-assigned
  identity, `<name_prefix>-id-api`, created in `modules/runtime`
  (`api_identity.tf`). It holds Key Vault Secrets User only through one
  assignment per secret `cna-api` references (`local.api_kv_secret_names`),
  never on the vault and never on `cna-credential-encryption-key` or
  `cna-credential-encryption-keys-previous`, which the module refuses as input.
  It also gets the storage, Foundry (`saas`) and, with
  `IMAGE_REGISTRY_SCOPE_ID`, AcrPull roles the shared identity held for it, and
  its `AZURE_CLIENT_ID`, Key Vault references and registry pull switch to it.
  A 60-second `time_sleep` after the grants gates the api revision. `cna-web`
  and the re-encryption jobs keep the shared identity. `cna-api` now drops its
  cloud keyring Container Apps secret entries in every mode, which makes
  `CNA_API_CLOUD_KEYRING_SECRETS_RETIRED` inert. The first apply creates the
  identity and its role assignments and updates `cna-api` in place (a new
  revision); nothing is destroyed or replaced. An api revision from before
  #192 must deploy a release from before #199 first (README, "BYO provider
  keyring"). Tested offline by `tests/api_identity.tftest.hcl` and new
  `image_registry` runs in both workload roots, and by
  `scripts/ci/test_api_identity_wiring.py`; live RBAC propagation is not
  tested. `210`'s Foundry inference probe now runs as the api identity (new
  workload outputs `api_identity_id`/`api_identity_client_id`), so its verdict
  proves the grant the api actually uses. The propagation sleep is triggered by
  the identity's principal and every assignment ID, so a recreated grant waits
  again. The README and runbook #171 J require a maintenance window for the
  first rollout and give a Docker Hub fallback sequence for a vendor ACR
  without `IMAGE_REGISTRY_SCOPE_ID`.
- **The `210` BYO exit guard also reads the live Container Apps (#201,
  mirroring
  [AWS #245](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/245)).**
  The workload state and the release catalog are both written by an apply, so
  a failed apply could leave them saying `saas` while BYO-capable replicas
  still serve. When `ai_mode` is `saas`, both guard steps now read the web and
  api apps with `az containerapp show` and `az containerapp revision list
  --all` (names from the workload state's `resource_group_name`/`web_name`
  outputs, else the Key Vault step's RG derivation) and pass the answers to
  `refuse_byo_api_exit.py` through the new `--live-dir`/`--live-app`
  arguments. An app template or an **active** revision with
  `CNA_AI_MODE=byo-api` counts as leaving `byo-api` and is refused unless
  `CNA_BYO_EXIT_CONFIRMED` is `true`, naming the app or revision; inactive
  revisions are ignored. `ResourceNotFound`/`ResourceGroupNotFound` is a
  greenfield and passes only when both reads agree; any other `az` failure, a
  missing read, unparseable output, an app one read finds and the other does
  not, or a `CNA_AI_MODE` backed by a secret fails closed, and no environment value other than the mode is ever
  printed. `apply_platform` now installs the containerapp CLI extension (the
  `apply` job's step, shared by anchor) before the guard.
- **`210` refuses leaving `byo-api` until the BYO credentials are confirmed
  removed (#198, mirroring
  [AWS #243](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/243)
  / [AWS PR #244](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/pull/244)).**
  In `saas` no job carries the database together with every keyring the
  Core #346 BYO cutover needs, so stored BYO credentials must be removed on
  Admin → AI Engine while still in `byo-api`. The new
  `scripts/ci/refuse_byo_api_exit.py` runs in `apply_platform` immediately
  before the #181 keyring mode-transition check (so before the platform apply)
  and refuses a release whose requested `ai_mode` is `saas` while the workload
  state's `ai_mode` output or the release catalog's `latest.json` records
  `byo-api`, unless the new variable `CNA_BYO_EXIT_CONFIRMED` is exactly `true`
  (the owner decision, the same as on AWS #243: no maintenance task). Empty or
  `false` refuses with the recovery steps; any other value fails every run; an
  unused `true` logs a warning to delete it. A state with resources but no
  readable `ai_mode` (or a state without resources whose `ai_mode` output is
  unknown), a malformed catalog or an unknown mode fails closed. The
  `apply` job reruns the check after its approval and before the pre-apply
  database migration and the workload apply, so a
  confirmation revoked (set to `false`) during prod's approval wait still stops
  the release before it changes the schema or the workload; the platform is already applied with `saas` inputs by
  then, so BYO provider egress is gone until the exit finishes or `210` reruns
  in `byo-api`. `230` replays the recorded mode and is unchanged. Tests:
  `test_refuse_byo_api_exit.py` (run by `300`) and `ByoExitGuardWiringTests`.
  README: [Leaving `byo-api`](README.md#leaving-byo-api), whose step 5 also
  has the owner confirm, before lifting the BYO freeze, that the web
  Container App runs only the revision `210` just created and no older
  revision is still active or holds replicas, since a green `210` does not
  prove that (mirroring
  [AWS PR #246](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/pull/246)).
  The runbook also requires Core #357 images for the `byo-api` rerun, the
  #188 `CNA_BYO_KEYRING_SAAS_SWITCH_CONFIRMED` confirmation with the exit,
  and documents rebuilding in `saas` after a `330-teardown`.
- **Release drain gate before the migrator** (CORE #341, Core PR #356). `210`
  runs the new `scripts/ci/check_release_drained.sh` directly before both
  copies of `Run database migrations` (pre-apply and post-apply), mirroring the
  AWS appliance's migration drain gate (AWS #235). It checks migrators first
  and fails closed unless no `job-migrate-*` execution is still running, every
  `cna-web` app is fully drained (no active revision, no traffic or replicas)
  or on a single completed revision (one active revision, `Provisioned`), and every `cna-web` revision not running the serving image (read
  from the revisions that carry traffic, not from the desired template) is
  inactive with no traffic or replicas. It waits up to the
  `MIGRATION_DRAIN_TIMEOUT_SECONDS` repository variable (whole seconds 0–1800,
  default 600, polled every 15 s; an out-of-range or overflowing value fails;
  a clean answer that arrives after the deadline does not count, not even the
  first probe's, unless the timeout is 0 — as in AWS #241);
  every read failure, including an empty or multi-document `az` answer or an
  app or job without a name, stops the run. An extra active `Failed` revision
  with no traffic or replicas is named as safe to deactivate. It does not drain the
  live web revision, which before the apply is still the previous release, so
  the #356 rollout needs a human-scheduled cutover (AZURE #191); README asks
  for `AUTO_UPDATE_DEV=false` until then, because `230` would otherwise roll
  the merged #356 to dev. Offline cases: `scripts/ci/test_check_release_drained.sh`, run by
  `300-validate`; `scripts/ci/test_fast_web_redeploy.py` pins the gate's place.
  README → Everything else records the release boundary: once break-glass
  revocation is relied on, no `210` rollback and no `220` web swap (all `220`
  web images are pre-#356) to a web/migrator pair older than the #356 merge.
- **Third schema floor: core `44003d0`** (CORE #341, Core PR #356; mirror of
  AWS #235). The byte-shared `scripts/ci/check_rollback_schema_floor.py` and
  `scripts/ci/test_check_rollback_schema_floor.py` are copied from the AWS
  appliance and their digests updated in `scripts/ci/sibling_shared_files.py`,
  so `210` (release and rollback) and `220` refuse any image whose core commit
  does not contain `44003d0`: `sha-9aab3d5` is no longer a rollback target and
  `220` can no longer swap web. This enforces the release boundary above.

### Changed
- **Independent BYO provider keyring; api loses the cloud keyring** (#188,
  core #346 / core PR #357, AWS counterpart AWS #59). In `byo-api` only, the
  new optional GitHub Secrets `CNA_BYO_KEY_ENCRYPTION_KEY` and
  `CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS` travel `TF_VAR_*` → Key Vault
  (`cna-byo-key-encryption-key`, `cna-byo-key-encryption-keys-previous`) →
  Container Apps secret references to both web and api, versioned by
  `CNA_BYO_KEYRING_VERSION`; api no longer references
  `CREDENTIAL_ENCRYPTION_KEY` or `CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS`.
  Terraform and `validate_client_config.sh` refuse a missing,
  non-canonical, duplicated or cloud-shared BYO key, and `210` runs the
  release's web image as `reencrypt-credentials.mjs --check-keyrings`
  (no network, keys only in the environment) before the migration, failing
  closed. In byo-api mode `210` and `220` also refuse an api or web image
  older than Core PR #357 (`check_ai_epoch_floor.py`), and `220` refuses a
  live byo-api app without the BYO keyring reference. The bootstrap writes
  the BYO key to `dev` or `hub` only, never `prod`.
  Mirroring AWS #239 (owner decision on AWS #231), `byo_keyring_gates.py`
  runs the BYO gates in every AI mode: always in byo-api, and in saas only
  when the plan changes a keyring secret (skipping with a notice when saas
  holds no BYO ring, #198). When they run, api and web must be one
  digest-pinned Core build, and a `--byo` readiness job (DB plus BYO ring
  only) must pass after the migration and before the apply rolls web.
  Pre-#357 images fail these gates; they are never skipped.
  `refuse_credential_keyring_plan.py` treats api as a cloud-key reader
  only while a pre-#188 api template is deployed. `saas` plans are unchanged
  (workload `terraform test`). The bootstrap script generates the BYO key.
  The `--migrate-byo` cutover and `--verify` stay owner runbook steps
  (README, "BYO provider keyring"). Residual: web and api still share one
  identity with vault-wide Secrets User, so api's identity can still read the
  cloud secrets; `byo-api` stays disabled until api has its own identity.
  Review follow-ups: api's cloud Container Apps secret entries are retired in
  a later apply (`CNA_API_CLOUD_KEYRING_SECRETS_RETIRED`); the BYO previous
  key is detached before it is deleted (`CNA_BYO_KEYRING_PREVIOUS_DETACHED`);
  the plan check refuses a BYO promotion that was not staged and confirmed
  (`CNA_BYO_KEYRING_STAGE_CONFIRMED_VERSION`) and removing any keyring secret
  the deployed web or api template still references; the BYO live-value
  check is creation-aware; BYO validations apply only in `byo-api`; the
  bootstrap script and `bootstrap_preflight.sh` handle the BYO keys per
  environment. The `--verify` procedure is documented as a trusted one-off
  job (README). The BYO stage confirmation now also names the latest web and
  api revisions; a BYO promotion also needs both BYO keys attached and
  pinned on the deployed apps, kept attached in the plan, and the outgoing
  key kept retired; a `byo-api` → `saas` switch is refused until
  `CNA_BYO_KEYRING_SAAS_SWITCH_CONFIRMED` names the revisions that lose the
  BYO keys, before the platform apply as well. The plan check refuses
  unreadable deployed or planned secrets and templates on an app holding
  keyring secrets, and the cutover drain is a maintenance barrier outside
  the resources `210` manages. That rule now covers the two
  `credential_reencrypt` jobs, which carry web's BYO references. A new
  first `210` job, `byo-keyring-scope`, runs without an environment and
  refuses a `byo-api` run while a repository- or organization-scoped BYO
  secret exists (an environment without its own would fall back to it);
  `bootstrap_preflight.sh` reports it, and the bootstrap script deletes a
  repository copy once the target environment holds its own.
  Further review fixes: the bootstrap script deletes a repository BYO copy
  only when both `dev` and `hub` hold their own; deleting the retired BYO
  list needs `CNA_BYO_KEYRING_PREVIOUS_DRAINED_CONFIRMED` naming the deployed
  web and api revisions plus `jobs-drained`; the `byo-api` → `saas`
  confirmation also covers the re-encrypt jobs (`+jobs-drained`); and the
  plan check refuses a missing or unknown `CNA_AI_MODE` on a web, api or job
  holding keyring secrets instead of skipping it.
  `CNA_BYO_CUTOVER_PENDING=true` skips only the BYO readiness (`--byo`)
  check, with a warning, for the one cutover deploy over rows still under the
  cloud key; `--check-keyrings` stays mandatory. The bootstrap warning for a
  repository-scoped BYO key now says to copy it only into the environment that
  used it and give the other a fresh key.
- **SBOM per platform** (AWS #174 parity). `image_registry.sh verify` now requires an SPDX SBOM
  attestation, linked by `vnd.docker.reference.digest`, and a decoded SPDX document for every
  runnable platform in the index, not one anywhere in it. It differs from AWS on purpose: AWS
  exempts catalog-v1 rollback targets in Docker Hub mode, while Azure requires the SBOM for every
  image. Core has built with `--sbom true` since 3c4ad7c (2026-07-23), before every schema floor,
  so no image that passes the floor lacks one.
- **`220` is api-only** (#194, mirror of AWS #240, owner's decision: do not widen the
  emergency path). The first step refuses a `web_image` before any registry or Azure call:
  from the CORE #341 floor (`44003d0`) no web image passes both the floor and the
  pre-migration guard, so replace web with a fresh `210` (on a live environment, after the
  human-scheduled web cutover in #191; `210` does not drain the serving web revision).
- **The rollback schema floor runs after image verification and can read the
  signed build commit** (#193; Core saulpatino-cbts/Work-Cloud_Network_Core#361,
  mirror of AWS saulpatino-cbts/Work-Cloud_Network_AWS_Appliance#238). In `210`
  (`policy-gates`) the core-source guard, the core token, "Refuse an image below
  a schema floor" and the BYO epoch check now run after both verification steps
  (Docker Hub and ACR); in `220` (`refresh`) the floor check moved after "Verify
  the ACR copies and resolve the pull references". Both workflows pass the new
  owner variable `REQUIRE_SIGNED_IMAGE_COMMIT`, give every verification step
  `VERIFIED_COMMIT_FILE` and the floor step `SIGNED_COMMITS_FILE`
  (`$RUNNER_TEMP/verified-commits`), so with the variable `true` the floor
  judges the commit the signature covers (`commit=<40-hex>`, Core #363), not the
  tag. The shared-file half (`verify_image_signature.sh`,
  `check_rollback_schema_floor.py` and their tests) is copied byte for byte from
  AWS #242.
- **Registry catalog v2 follow-ups** (#134, mirror of AWS #174; closes #134).
  `320` now runs the CLI from the resolved registry: in ACR mode a short Azure
  session gets the ACR token, `image_registry.sh` verifies the copy (digest,
  SPDX SBOM, signature) and the CLI is pulled from ACR, and the session and
  registry credential end before the bundle is extracted (AZURE #167); it no
  longer requires `IMAGE_REGISTRY_FALLBACK=dockerhub`. `210`, `220` and `320`
  take a shared per-run `registry_fallback` input (`none` | `dockerhub`), which
  wins over the standing variable when it is `dockerhub` (both values are
  validated first, and a forced fallback no longer trips over a malformed
  `VENDOR_ACR_REPOSITORY`). Docker Hub mode now
  also compares the served digest and requires the SPDX SBOM before the
  signature check, and in both modes the SBOM payload itself is fetched and must
  decode to an SPDX document. `320` attempts every ACR cleanup and stops before
  extraction if any fails or an Azure session or registry credential survives. The prod workload root gains the dev root's
  `image_registry` tftest, and the dead workload `firewall_application_rule_fqdns`
  local and its helpers are removed (no plan change). Owner registry setup moved
  to runbook #171 section I.
- **Migration floor raised to the CORE #165 keyring reader (CORE #304, mirror of AWS
  PR #229).** `MIGRATION_FLOORS` in the byte-shared `scripts/ci/check_rollback_schema_floor.py`
  gains core `9aab3d5` (core pull request #306) after `cf4d389`. Core #304 makes the core write
  the v2 keyring credential ciphertext, which no earlier image can decrypt, so `210` (release and
  rollback) and `220` now refuse any image whose tagged core commit does not contain `9aab3d5`,
  including the published `sha-cf4d389` release. The shared file and its test are copied
  byte-for-byte from AWS PR #229, and their digests are updated in `sibling_shared_files.py`.
  `220` web swaps remain possible only for web images from `9aab3d5` to `e635c3f`.
- **BYO AI images must enforce the configuration epoch** (#175, mirror of AWS
  PR #210's `--ai-epoch`). In `byo-api` mode, `210` (before any plan) and `220`
  (when either live Container App reports `CNA_AI_MODE=byo-api`) refuse an api
  or web image whose tagged Core commit does not descend from Core PR #332
  (`d7f7688`), which binds the data-egress acknowledgement to
  `CNA_AI_CONFIG_EPOCH`. New Azure-local `scripts/ci/check_ai_epoch_floor.py`
  reuses the shared schema-floor history reader and fails closed; `220` also
  refuses when it cannot read exactly one valid `CNA_AI_MODE`. `saas` deploys
  are unchanged.
- **Digest-only registry catalog v2** (#134, core #355, mirror of AWS
  PR #227 / AWS #174, first part). With the new optional variable
  `VENDOR_ACR_REPOSITORY` set, `210` and `220` pull each role from the vendor
  Azure Container Registry by the same tag and digest, after
  `scripts/ci/image_registry.sh` compares the digest ACR returns with the pinned
  one, requires the BuildKit SPDX SBOM and runs `verify_image_signature.sh`
  (signer, provenance, role annotation) on the ACR reference, since signatures
  are registry-scoped referrers. Terraform (`image_repository`) then pulls the
  Container Apps and re-encryption jobs from the ACR login server as the
  workload's user-assigned identity instead of with the Docker Hub token, the
  migration and probe jobs do the same, and the platform's egress firewall
  allows the login server and the dedicated data endpoints listed in the new
  optional `VENDOR_ACR_DATA_ENDPOINTS` (`210` passes the verified repository to
  the platform plan too); `AcrPull` is granted by Terraform only when
  `IMAGE_REGISTRY_SCOPE_ID` (`image_registry_scope_id`) is set, otherwise it is
  an owner action, and a newly set scope waits for RBAC propagation again. A
  release that switches an existing environment to an ACR repository migrates
  after the workload apply rather than before it, because before the apply
  neither the identity's pull nor (in ACR mode) a verified Docker Hub copy
  exists; a failed or ambiguous read of the live image fails the run instead of
  deferring. A
  release records `image_repository`; a rollback restores from the registry its
  record names, so pre-#134 releases still come from Docker Hub; `350`/`360`
  pass it to the drift plans, platform and workload. Docker Hub stays the default and the only fallback
  is the explicit `IMAGE_REGISTRY_FALLBACK=dockerhub`, which `320` requires
  while it cannot pull from ACR. Owner actions are in README → Image registry
  (catalog v2). `230`, the `320` ACR path and its v2 catalog reading are
  follow-ups. Validated statically and by offline tests only; nothing was run
  against ACR.
- **`310` refuses a public repository and mounts the source where its records
  point** (#167 follow-up, mirror of AWS #226). A new first step,
  `Require a private repository`, stops the run unless
  `github.event.repository.private` is `true`, because the bundle is client
  deliverables in an Actions artifact. `cna bundle create` now sees the source
  at `/app/engagements` with `--data-dir /app/engagements`, instead of
  `/source`: the records name their files `engagements/<engagement_id>/...`
  relative to the CLI's `/app`, so the old mount left every recorded path
  unresolvable.
- **`230-image-update` reads registry catalog v2** (#134, core #355, mirror
  of AWS #228 / AWS #174). The compare step accepts the core's
  `latest-build.json` as v1 (no `schema_version`, read as before) or v2
  (`schema_version` the number 2), validated strictly against the core
  schema: exactly the nine top-level keys, exactly `cli`/`api`/`web`/`migrator`
  in `images{}` and `digests{}`, a 40-hex `commit`, a UTC `built_at`, a numeric
  `run_id`, the contract `evidence`, and `registries` holding only `dockerhub`
  (this namespace), `ecr` and `acr` in their contract forms. Any other
  `schema_version`, and a v1 body carrying `registries` or `evidence`, is
  refused. Both forms emit the same canonical
  `docker.io/<ns>/cna:<role>-sha-<7>@sha256:<64>` references; `210` maps them
  to the appliance's registry and re-verifies there. Outputs, `FORCE`,
  `ai_mode` pass-through, inputs and the three-reference behind comparison
  are unchanged. Byte-identical with the AWS appliance; its digest in
  `scripts/ci/sibling_shared_files.py` is now `ea8928fd…b557`.
- **The schema leads the web image** (#164, CORE #314, mirror of AWS #209).
  `210` now resolves the migrator and runs the migration before
  `Terraform apply (workload)` on an existing environment; a greenfield
  environment migrates once after the apply, from aliased copies of the same
  steps. `220` refuses a web image whose tagged Core commit is not `e635c3f`
  or an ancestor (`scripts/ci/check_fast_web_redeploy.py`, wired into
  `300-validate` with `test_fast_web_redeploy.py`).
- **`230` compares all three pinned references** (#164, byte mirror of AWS
  PR #215 / AWS #207). An environment is behind when the catalog's
  `api_image`, `web_image` or `migrator_image` differs from the manifest by
  tag or digest, not only when the API tag differs; a missing or undigested
  recorded ref counts as behind, and an open prod request for the same tag is
  rewritten when its refs change. `230-image-update.yml` is byte-identical to
  the AWS copy (SHA-256 `cb93cae7…1040`; `sibling_shared_files.py` updated),
  and the two AWS bash-run regressions are copied into
  `test_workflow_regressions.py`.
- **Optional Azure DNS validation for the Front Door managed certificate is
  wired end to end** (#156, PR B; mirror of AWS #184). A new optional
  `CNA_AZURE_DNS_ZONE_ID` Actions variable is checked by `100` and
  `validate_client_config.sh` (zone-ID shape, deployment subscription, a
  custom `CNA_NEXTAUTH_URL` host) and exported as `TF_VAR_azure_dns_zone_id`
  only when set, for `210`, `350` and `360`. Both workload roots pass the new
  `azure_dns_zone_id` variable (default null) to the security module from #163.
- **`byo-api` needs the R-021 flag `CNA_ENABLE_BYO_API=true`** (#32, core #179 / #305).
  `validate_client_config.sh` (210) and a new `enable_byo_api` variable in all four roots refuse
  `byo-api` without it, and provider egress is created only when it is on. Unset means `false`;
  any value other than `true`/`false` fails. Drift takes it from the recorded catalog mode.
  BYO egress now also allows `learn.microsoft.com` for the Core's Microsoft Learn citations.
  The workload `terraform test` pins identical `CNA_AI_MODE` / `CNA_BYO_AI_PROVIDERS` on web
  and api, and the README adds the one-time data-egress re-acknowledgement after upgrading to
  `sha-8b990c2` or later. No change for `saas`.
- **`320` hands the CLI container a confined OIDC token, not a session**
  (#168, AWS #225). After every other check the step mints a GitHub OIDC
  token for `api://AzureADTokenExchange` (request token on curl's stdin),
  refuses it unless it names this repository's `dev`/`hub` environment and the
  Actions issuer, writes it 0400 to a per-run tmpfs and mounts it read-only as
  `AZURE_FEDERATED_TOKEN_FILE` with `AZURE_CLIENT_ID`/`AZURE_TENANT_ID`, so the
  SDK uses WorkloadIdentityCredential. The file is deleted when the container
  exits and a trap unmounts the tmpfs on every exit; the host Azure CLI cache
  is never mounted.
- **`320` publishes only an attested engagement bundle** (#167, core #351,
  AWS #225). New `310 · Build Engagement Bundle` runs `cna bundle create`
  from the default branch with no network and no Azure login, uploads
  `engagement-bundle-<engagement_id>-<environment>` and attests it with
  `actions/attest-build-provenance`. `320` replaces the `engagement_artifact`
  input with a required `bundle_run_id`; before any Azure login it accepts only
  a successful `310` run on the default branch, verifies the attestation
  (`--signer-workflow`, `--source-ref refs/heads/main`,
  `--deny-self-hosted-runners`), verifies the CLI signature and extracts with
  `cna bundle extract --expected-sha256` (no network). The Azure login moved
  after those checks. Needs a CLI image built from core 1a8024f or later.
  Shared surface: the AWS sibling mirrors the workflow number, name and inputs.
- **`320` reports the core's retention refusal as one** (#166, core #350,
  AWS #225). A CLI exit 3 — the DD-019 90-day window from the write-once
  first-delivery marker has closed, or the marker is missing, malformed,
  foreign, future-dated or unreadable — now fails the step with exit 3 and
  "Retention window closed or first-delivery backfill needed" instead of the
  generic CLI failure; other CLI exit statuses pass through unchanged. The
  README gains the backfill steps. Needs a CLI image built from core d7d8b6e
  or later. No new Azure grant.
- **Web and api carry `CNA_AI_CONFIG_EPOCH`** (#160, CORE #318, mirror
  of AWS #210). Both workload roots mint `terraform_data.ai_config_epoch`
  from the AI mode and the sorted, de-duplicated provider set and add its id
  to `local.ai_mode_env_vars`, so both tiers get one value. A change of mode
  or providers, including A -> A+B -> A, issues a new epoch; reordering does
  not. `210` passes `-replace=terraform_data.ai_config_epoch` on a rollback
  in all three byte-identical workload plan steps.
- **A database outage no longer restarts the web tier** (#165, AWS #189, core #338).
  `/api/health` returns 503 while the database is unreachable, and a Container Apps
  HTTP probe passes only on 200–399, so the web app's HTTP liveness and startup
  probes failed on it. Both are now TCP checks on the web port; readiness keeps
  `/api/health`, so a replica leaves the load balancer during the outage and
  rejoins without a restart. A TCP probe cannot detect a hung event loop that
  still accepts connections; readiness still removes such a replica from traffic.
  `scripts/ci/test_container_apps_web_probes.py` pins the shape in `300-validate`.
  The next `210` run creates one new web revision.
- **The Terraform guard mutation probe no longer re-runs the PowerShell
  bootstrap tests.** Since #162 the probe ran `test_least_privilege_rbac.py`'s
  `pwsh`-driven classes (about 40 s) for every mutated case, twice, and
  `300-validate`'s Repository Guardrails job was cancelled at its
  15-minute limit on main and every pull request. The probe now sets
  `CNA_TERRAFORM_MUTATION_PROBE=1`, under which those classes skip; they
  still run in full in their own step, and every mutation is still caught.
- **Portal workflow 320 reports the effective Azure SAS expiry** (#148).
  `CNA_PORTAL_LINK_TTL_HOURS` accepts whole hours 1–168 and defaults to 1;
  an invalid value stops the workflow before Azure login or publication.
  The signed Core CLI's URL-free access record supplies the notice and job
  summary; the appliance UI's 30-day portal link is a separate flow.
  The bearer URL is masked, excluded from logs and the job summary, and
  delivered in a one-day artifact restricted to a private repository.
- **Existing configured backends are validated before reuse.** The installer
  now rejects incomplete repository or environment backend settings, confirms
  the selected subscription contains the configured storage account and
  container, and refuses to suffix or recreate an unverifiable backend (the
  error names the remedy: dispatch `000` with those values when the backend was
  never created or was torn down, or delete the variables and re-run).
  `Separate` never replaces a backend an environment already has. With
  `-SkipAzureSetup` nothing is checked in Azure and configured backends are
  kept; `Adopt` is refused there.
- **The destructive-plan guard validates Terraform plan shape and version.**
  Only format `1.2` with a `planned_values.root_module` object is accepted;
  unsupported or malformed documents fail closed.
- **Subscription ID comparisons accept GUID letter-case differences** in the
  target-subscription checks.
- **Subscription-name checks follow environment credentials.** The installer
  sets the selected environment's name and disables the ambiguous repository
  fallback; repository-only preflight still checks the subscription ID.
- **Installer custom roles are subscription-qualified.** New role definitions
  have distinct names per subscription; existing role assignments are retained.
- **`000` verifies subscription isolation in each cutover job.** The peer proof
  and cutover now validate their own environment's subscription secret against
  the distinct dev/prod registry before signing in; a non-sharing peer still
  clears without a login or peer subscription secret.
- **The approval-gate golden vectors are checked as a shared file
  ([#132](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/132),
  mirroring [AWS #203](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/pull/203)).**
  `scripts/ci/plan_fingerprint_vectors.json` is now the fourteenth entry in
  `sibling_shared_files.py`. Both appliances retain the same first twenty
  vectors and add cases that catch ignoring deposed-object ordering and
  checking only the first folded name for a sentinel collision. The vector
  tests compare digests without their presentation dashes. The fingerprint
  algorithm and workflow steps are unchanged.
- **The deploy identity can no longer delete the shared Terraform state
  account
  ([#41](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/41)).**
  `Initialize-CnaGitHubSecrets.ps1` granted each environment's deploy identity
  Storage Account Contributor on the state account, which includes deleting
  the account; dev and prod normally share that account. It now assigns the
  custom role `CNA Terraform State Operator` (the same actions minus account
  and container delete), removes the earlier built-in assignment and fails if
  it cannot confirm the removal, and refuses an existing custom role whose
  exclusions were dropped or whose actions were widened.
  `330 destroy_tfstate_backend` therefore needs a separate, per-run operator
  grant. Container deletion through Storage Blob Data Contributor and purge
  through Shared Key remain, tracked in
  [#157](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/157)
  (README "Terraform state
  backend"). Re-run the bootstrap per environment to apply it. Azure-only: no
  sibling mirror.
- **`330` keeps soft-deleted AI accounts recoverable unless a purge is chosen,
  and refuses locked resource groups
  ([#37](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/37)).**
  The purge backstop ran on every teardown, so a mistaken or premature
  teardown could not be recovered. A new `purge_soft_deleted_ai_accounts`
  dispatch input (default `false`) leaves routine teardown unchanged except for
  retaining and reporting deleted accounts. For permanent purge, run
  `purge-preview` first, review its inventory artifact, then run `purge-only`
  with the preview run ID and exact inventory digest. The digest binds account
  IDs and deletion dates; changed or unconfirmed inventories are refused.
  Neither purge mode deletes the workload group, drifted resources, or state.
  Routine `dev` automation remains ungated. Normal teardown preflight
  also fails, before the approval prompt, when the workload resource group
  carries a management lock; the workflow never removes locks. Azure-only: the AWS
  appliance has no soft-deleted AI accounts, so no sibling mirror is needed
  beyond the notification.
- **Owner decisions of 2026-12-21 recorded in source
  ([#33](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/33),
  [#35](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/35),
  [#38](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/38),
  [#40](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/40)).**
  `000` now enables blob and container soft-delete on the state account for
  `TFSTATE_SOFT_DELETE_RETENTION_DAYS` (default 30, 1-365) and fails on a
  read-back mismatch; `dev` is documented as ephemeral with no lock (#35).
  Existing backends receive it when `000` is re-run.
  `Initialize-CnaGitHubSecrets.ps1` no longer seeds a break-glass local admin
  unless `-ProvisionBreakGlassAdmin` is passed (Entra-only by default, #38).
  `220` ends every run that is not cancelled, including a failed one, with a
  warning and a summary section naming the
  dispatcher as owner of the follow-up `210` release (#40). The README records
  the accepted single-operator `hub` model (#33). Azure-only wording and
  defaults; the AWS appliance tracks parity in AWS #177.

### Added
- **The rollback schema-floor guard is now a shared-file manifest row
  (AZURE #127 / AWS #168 follow-up).** `check_rollback_schema_floor.py` and
  its test joined `SHARED_WITH_SIBLING` once AWS #193 (`fdaf52f`) and AZURE
  #151 (`3797127`) had both merged with the same bytes, so the manifest now
  names thirteen files instead of eleven. The count is updated in the four
  places `test_sibling_shared_files.py` checks, and the same edit lands in
  both appliances: `sibling_shared_files.py --sibling` reports 13 of 13
  matching in each direction once both merge.
- **The schema-floor check now proves containment, in the AWS sibling's bytes
  ([#127](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/127)
  follow-up, from
  [AWS #168](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/168) /
  AWS PRs #187 and #193).** `check_rollback_schema_floor.py` used to accept GitHub's
  `ahead` or `identical` comparison status on its own. It now also requires the
  response's `merge_base_commit.sha` to equal the full floor commit, which is
  what "contains the floor" means. A truncated or broken HTTP response
  (`HTTPException`, `IncompleteRead`) and a comparison status that is not a
  string are now refused as cannot-verify instead of escaping as errors (AWS #193).
  - The script and its test are now byte-identical to AWS `main` at `fdaf52f`
    (sha256 `f01966fc…` and `d0d8bff3…`). The rows in `sibling_shared_files.py`
    are added only once both appliances have merged.
  - The script takes bare image references and reads each image's role from its
    tag. `210` and `220` now pass references instead of `role reference` pairs,
    and `RollbackSchemaFloorWiringTests` refuses a leading role word.
  - AWS #187's other hardening, running the check in both `210` modes, was
    already in place here: neither the token step nor the check step has an
    `if:`.
- **Credential encryption key rotation
  ([#140](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/140),
  CORE #165, mirror
  [AWS #181](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/181)).**
  New optional GitHub secret `CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` (retired,
  decrypt-only keys) flows through `TF_VAR_credential_encryption_keys_previous`
  in `210`, `350` and `360` into a Key Vault secret. That secret exists only when
  the list is non-empty. It is mapped as `CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` to
  web always and to api in `byo-api`, the same containers that get
  `CREDENTIAL_ENCRYPTION_KEY`. Both keyring secrets are now referenced by Key
  Vault version, with a `CNA_CREDENTIAL_KEYRING_VERSION` env var, so one apply
  moves web and api to a new keyring together. The first deploy restarts both
  apps once for that change.
  - The workload variable, `validate_client_config.sh` and a runtime-module
    precondition reject malformed, duplicate or current-key entries.
  - Terraform now manages the value and expiry of both keyring Key Vault secrets
    (no `ignore_changes`), so key changes go only through the GitHub secrets and
    `210`. Plan-time guards refuse to overwrite a live key that is not retired
    and a change of the current key alone. A postcondition proves the vault's
    current key equals `CNA_CREDENTIAL_ENCRYPTION_KEY`. The api app in `saas` no
    longer gets the previous-keys Container App secret.
  - Every new version of either secret carries the run's pinned
    `secret_expiration_date`: a key change (both secrets) and any edit of the
    previous keys alone (adding or dropping a retired key). Otherwise the
    current key keeps its live expiry, read from the vault's ARM metadata
    (`azapi_resource_list`, no values; a key that exists without an expiry is
    not treated as absent), and the previous keys keep the date Terraform
    recorded when it last wrote them (`terraform_data`, replaced on each change
    of the list's fingerprint). So environments of any age can rotate and no
    metadata-only update is planned. The earlier
    7-day expiry precondition and its `plantimestamp()` are gone; Terraform
    reads no clock.
  - New `scripts/ci/refuse_credential_keyring_plan.py` runs in `210` after each
    workload destructive-plan refusal (**workflow change; AWS #181 to mirror**).
    It refuses a plan that replaces the vault's current key without keeping it
    as a retired key, which covers the first deploy on an existing environment
    and emptying the previous keys while changing the current key. It also
    refuses to retire a previous key unless the environment variable
    `CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION` equals the keyring
    version being replaced; Key Vault versions are per vault, so one
    environment's confirmation cannot retire another's key. A plan that records
    a keyring secret without a readable value is refused (fail closed). Tested by
    `scripts/ci/test_refuse_credential_keyring_plan.py`, wired into `300`.
  - The runbook requires both keyring secrets to be environment-scoped (`dev`;
    `hub` for prod) during a rotation, because repository secrets are shared by
    dev and prod.
  - New manual-trigger Container Apps jobs `<prefix>-reenc-dry` and
    `<prefix>-reenc-apply` run the web image's
    `credential-tools/scripts/reencrypt-credentials.mjs` with the web app's
    environment and secrets.
  - README adds the rotation runbook.
  - Covered by `tests/credential_keyring.tftest.hcl` in both workload roots,
    now run by `300`'s `terraform test`, and by
    `scripts/ci/test_credential_keyring_wiring.py`.
- **Upgrade note for keyless AWS discovery
  ([#146](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/146),
  from [CORE #193](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/issues/193);
  AWS sibling [AWS #182](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/182)).**
  The core's keyless AWS discovery mode applies only to AWS-hosted appliances. On this
  appliance, AWS targets still use the stored access key, and nothing here changes. README's
  client checklist now says what the stricter role ARN and ExternalId check means for existing
  `ACCESS_KEY` credentials: re-save any credential that makes discovery return 422.
  Documentation only.
- **Runtime-secret value rules and a read-only bootstrap preflight
  ([#147](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/147),
  mirror of
  [AWS PR #183](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/pull/183)).**
  `scripts/ci/runtime_secret_rules.sh` holds one set of rules for
  `CNA_POSTGRES_ADMIN_PASSWORD`, `CNA_NEXTAUTH_SECRET` and
  `CNA_CREDENTIAL_ENCRYPTION_KEY`, used by `100`'s `check_secret` and by
  `validate_client_config.sh` (so `210`): AWS's placeholder list (`placeholder`,
  `change-me`/`change_me`, `replace-me`/`replace_me`, exact `your-secret`, plus
  `changeme`, `none`, `null`, `todo`) is refused, all three must be printable
  ASCII with no spaces or line breaks (so the byte count bash takes and the
  character count Terraform takes agree, guarded by
  `test_runtime_secret_parity.py` in `300`), the Postgres password must be
  8-128 characters with 3 of 4 character classes (Azure PostgreSQL flexible
  server's own rule, stricter than AWS's 8-character minimum), the Auth.js
  secret at least 32 characters, and the key standard Base64 of exactly 32
  bytes. `100` now also refuses a placeholder in an *optional* secret. The
  dev and prod workload roots carry the same rules as `validation` blocks, so
  `350`/`360` and any local plan refuse them too. No error echoes a value.
  `scripts/ci/bootstrap_preflight.sh` lists every gap `000`/`100`/`210` would
  hit (environments, `hub` reviewers, secret and variable names per scope,
  environment-scoped `AZURE_CLIENT_ID`, the AI variables for `--ai-mode`
  (`FOUNDRY_LOCATION` for `saas`, the default; the existing Foundry names when
  the catalog records `saas`), and with `--client-id` the OIDC
  federated credential, telling "missing" from "access denied") and exits 1
  with all of them; its required names are parsed from `100` (a line it
  cannot parse is itself reported as a gap), every `gh`/`az` call passes a
  read-only allow-list that also refuses `gh` write flags (`-f`, `-F`, `-X`,
  `--method`, `--input`, `--field`, `--raw-field`), and it needs bash 4.4 or
  later. `test_bootstrap_preflight.sh`
  exercises it offline with mocked `gh`/`az` in `300`. `210` itself is not
  changed for OIDC: `azure/login` already fails closed, and without a token
  no step can ask Entra whether the federated credential exists, so the
  missing/denied distinction lives in the preflight. Which runtime secrets
  are generated in Terraform rather than supplied (the first item of AWS #183)
  remains an owner decision on
  [#33](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/33) /
  [#40](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/40);
  this change does not alter which secrets are required. **Existing
  environments whose secrets break the new rules will fail `100`/`210`; fix
  each secret differently.** `CNA_CREDENTIAL_ENCRYPTION_KEY` must never be
  replaced with a new key: that makes every stored credential unreadable. A
  non-conforming key is re-saved with the *same* bytes, normalised (a key
  stored with base64's trailing newline, which used to be accepted and now is
  not, is re-saved with the newline trimmed); a genuinely new key needs the
  re-encrypt procedure of
  [#140](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/140)
  first. `CNA_NEXTAUTH_SECRET` may be rotated, but doing so signs every user
  out. `CNA_POSTGRES_ADMIN_PASSWORD` may be rotated, but the new password must
  also be applied to the flexible server itself.
- **AWS parity audit, four fixes
  ([#29](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/29),
  from [AWS #52](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/52)).**
  (1) `CNA_BYO_AI_PROVIDERS` is passed in the configured order instead of
  `sort()`ed: the core reads the order as the tie-break, and AWS preserves it;
  `byo_ai_providers` is now a `list(string)` validated as distinct in both
  workload roots. (2) New `scripts/ci/assert_distinct_azure_subscriptions.sh`,
  called by `validate_client_config.sh`, refuses a run unless the new
  repository variables `CNA_AZURE_SUBSCRIPTION_ID_DEV` and
  `CNA_AZURE_SUBSCRIPTION_ID_PROD` are set, differ, and the target matches its
  environment's entry (AWS R-016). `Initialize-CnaGitHubSecrets.ps1` now
  writes the target environment's entry (default: the subscription it just
  used), asks for the other when missing, and refuses an environment-scoped
  copy of either. **Rollout: before merging or upgrading, set both repository
  variables** (never per environment); every mutating and drift workflow fails
  closed until then. A dev-only client must still register the distinct
  subscription it intends for prod.
  (3) Every "Verify target subscription" step (`000`, `210`, `330`) now fails
  when `AZURE_SUBSCRIPTION_ID` is empty or `none` instead of skipping the check.
  (4) `refuse_destructive_plan.py` refuses an input that is not a plan document
  (`{}`, `[]`, `null`, or the state `terraform show -json` prints without the
  plan file) instead of passing it unexamined; its docstring records why the
  AWS teardown-path protection has no counterpart here.
  (5) The installer writes `TFSTATE_RESOURCE_GROUP`, `TFSTATE_STORAGE_ACCOUNT`
  and `TFSTATE_CONTAINER` to the environment it installs (`dev`, or `prod` and
  `hub`); every job that reads them runs under one of those. An existing
  repository copy is kept, never overwritten. It is adopted for an environment
  without values of its own only when it names that environment's own derived
  resource group. **Upgrade impact:** any other repository backend (the shared
  account a pre-#29 dev-then-prod install used, with prod's state under
  `prod.*` keys, or a custom resource group) makes the installer refuse until
  the operator passes `-ExistingTfstateBackend Adopt` (keep using it; allowed
  only when the account is in the subscription being installed, which is
  checked, so prod in its own subscription cannot adopt a dev-subscription
  backend) or `Separate` (create this environment's own
  backend, which starts empty — migrate into it with
  `terraform init -migrate-state` after that run, or the next `210` plan recreates the
  estate). Silently falling back to the defaults would have done exactly that.
  Both checks run before the GitHub App, Entra secret or any role assignment
  is created, so a refused run leaves no orphaned credentials, and an adopted
  account keeps its exact name rather than being renamed as "taken".
  Install prod before running a dev Shared Key cutover: until prod has its own
  backend, `hub` resolves dev's repository copy, the peer proof treats it as
  sharing the account, and the guard refuses (fail closed, nothing changed).
  The `GitHub environment listing` parser also re-wraps a single page, which
  Windows PowerShell 5.1 unrolled and then failed on at startup.
- **No public draw.io egress, kept that way
  ([#116](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/116),
  core #183 / core PR #252, mirror
  [AWS #154](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/154)).**
  The core now ships the diagram editor as a static bundle inside the web image,
  served at `/drawio`, so the appliance never needs `*.diagrams.net`. Checked:
  no egress rule, firewall allowlist or README prerequisite in this repository
  ever named it, so there is nothing to remove, and no README statement says
  diagram content goes to a third-party editor. A `no_public_drawio_egress` run
  in both platform roots' `client_egress.tftest.hcl` (run by `300`'s
  `terraform test`) now fails if any firewall application or network rule
  names `diagrams.net`, `draw.io` or `jgraph`, or allows a bare or
  top-level-domain wildcard (`*`, `*.net`), at the widest egress the root can
  produce. The web image grows by about 45 MiB uncompressed (18.6 MiB
  compressed) from the first build carrying core #183; nothing here sizes for
  the image (`210` only inspects manifests, and Container Apps pulls the image
  itself), so the only effect is a slightly longer pull on `210` and `220`.
  `CNA_DRAWIO_MCP_URL` is a separate, free-text setting (the setup script
  points it at the appliance's own `/api/drawio-mcp`) and is not covered here.
- **Dev's Foundry account name is back to `cna-dev-eus2-aif` in code
  ([#28](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/28),
  AZURE T-106).** Both workload roots derive the account name as
  `<prefix>-aif` (dev: `cna-dev-eus2-aif`), and `azure_openai_endpoint` follows
  it. No `FOUNDRY_ACCOUNT_NAME` is set at repository, `dev` or `hub` level, so
  nothing selects `-aif2`. The last `-aif2` references are gone:
  - two Terraform comments, in `environments/dev/workload/main.tf` and
    `modules/ai/main.tf`;
  - the CI fixtures `test_runner_firewall_window.sh` and
    `test_validate_client_config.sh`, which modelled dev's account as
    `cna-dev-eus2-aif2` and now model `cna-dev-eus2-aif`.

  The mismatch case in the first fixture now uses a name that is not an `-aif`
  variant. The `gpt-chat-latest` deployment stays declared in Terraform: it is
  how the model survives a teardown, not a workaround.

  `test_workload_root_parity.py` checks two things. Both roots must keep the
  `-aif` default. No `.tf` file, and no script or workflow under `scripts/` or
  `.github/`, may carry an `-aif<digit>` name.

  One step is left, and it is live. Purge the soft-deleted `cna-dev-eus2-aif`
  account, or let its retention lapse, before the next dev `210`. That run then
  creates the account under its own name. Steps are on #28.
- **The 30-day delivery portal link is guarded at the edge
  ([#125](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/125),
  core #260 / core PR #263).** The core now serves the portal link as
  `/api/portal/<token>` on the web tier, redirecting to a 300-second SAS with
  `Cache-Control: private, no-store`; no Terraform change was needed, because
  the only Front Door route already matches `/*` and declares no `cache` block.
  `scripts/ci/test_frontdoor_portal_route_no_cache.py` (wired into `300`) now
  keeps it that way: every route must match exactly `["/*"]`, no route may
  declare a `cache` block (static or `dynamic`), every caching override must
  say `cache_behavior = "Disabled"` and override no origin group, no rule may
  rewrite or redirect the URL, and no response header action may rewrite
  `Cache-Control` or `Referrer-Policy`; a value it cannot read as a literal is
  a finding. Offline only; the first deploy carrying the core change
  must still exercise the link end to end (#125). The token in the URL path
  reaches Front Door access logs; the redaction / retention / acceptance
  decision is recorded on #125 for a human.
- **An image below a schema floor is refused
  ([#127](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/127),
  from [CORE #166](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/issues/166);
  AWS mirror [AWS #168](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/168)).**
  Core PR #258 (`cf4d389`) added migration
  `20261213000017_audit_event_and_drop_oauth_tokens`, which drops three
  `Account` columns. Every image built before it selects those columns on
  sign-in, so deploying one (by rollback or otherwise) leaves existing sessions
  working and stops every new sign-in, and the migration cannot be undone.
  Nothing in the deploy path knew: the catalog, the tag and the signature are
  all valid for an old image. New `scripts/ci/check_rollback_schema_floor.py`
  holds a table of schema floors (core commit, migration, consequence) and asks
  the core's compare API whether the commit each image's tag names descends
  from every floor; `behind` or `diverged` is refused, and so is any outcome it
  cannot read (missing token, HTTP or network error, unknown short sha,
  unparseable reference); rate limiting (429, or 403 with
  `x-ratelimit-remaining: 0` or `retry-after`) is retried, then refused — fail
  closed, no override flag. `210` runs it in the `policy-gates` job in every
  deploy mode — release, catalog-resolved rollback and explicit `previous_*`
  rollback alike — on the settled references, before the plan; `220` runs it
  for every image it is handed, before `az containerapp update`. Both first
  run `validate_core_source.sh` and mint a core-scoped `contents: read` App
  token, as `230` does, so both jobs join the list
  `test_every_workflow_that_trusts_the_core_variables_runs_the_guard` pins.
  `test_check_rollback_schema_floor.py` (gated in `300-validate`) covers the
  script offline, and `RollbackSchemaFloorWiringTests` pins the wiring. Once
  the catalog's previous release is below a floor, a no-argument rollback is
  refused and the operator names a post-floor release explicitly. Residual
  risk: the check trusts the commit named by the image tag, which the
  signature does not cover, so a hand-spliced tag@digest could pass it;
  binding the commit to the signature is a follow-up. The script is
  cloud-neutral and meant to be copied byte-identically to the AWS appliance
  (AWS #168); it is **not** yet a `sibling_shared_files.py` row, because that
  manifest records a file only once both copies exist and agree, so the shared
  count stays eleven.
- **Opt-in signed image role (`REQUIRE_SIGNED_IMAGE_ROLE`)
  ([#86](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/86),
  core #207, mirror [AWS #125](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/125)).**
  The core signs every digest with `cosign sign -a role=<role>` since core PR #222
  (merged 2026-12-12). With the new repository variable set to `true`,
  `scripts/ci/verify_image_signature.sh` adds `-a role=<role>` to `cosign verify`
  (never to `verify-attestation`: `cosign attest` cannot carry it), so the role is
  proven by the signed payload instead of only by the tag; the tag check stays
  unconditional. A failure now says either "no signature from the expected
  identity" or "signed, but not as role `<role>`" instead of blaming both
  timestamp policies. Unset or `false` leaves the cosign invocation exactly as
  before (only the final error line on a failure is new, and it names no cause
  it has not shown); any other value is refused. The variable is read at
  workflow level, so it is one switch for the whole repository, dev and prod
  alike. `210`, `220` and `320` read it from the
  variable at workflow level, and `test_workflow_regressions.py` asserts that and
  that every cosign pin is at least v3.0.3. **Do not set it** until the oldest
  rollback-reachable digest carries the annotation. `verify_image_signature.sh`
  and `test_verify_image_signature.sh` are byte-identical shared files: their
  `sibling_shared_files.py` digests move here and the AWS appliance must take the
  same bytes and rows.
- **The approval-gate fingerprint is pinned by golden vectors
  ([#132](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/132),
  mirroring [AWS #171](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/171)).**
  `scripts/ci/plan_fingerprint.py` duplicates an algorithm the AWS appliance
  also carries, and the two files cannot be whole-file identical, so
  `sibling_shared_files.py` could not hold them. `PlanFingerprintVectorTests`
  in `test_workflow_regressions.py` now runs twenty synthetic, cloud-neutral
  plans from `scripts/ci/plan_fingerprint_vectors.json` and requires the
  recorded digest (or the `SentinelCollision` refusal) for each. Both
  appliances' copies, at Azure `3441e7e` and AWS `56a4f8f`, produced every
  recorded value. A second test applies fourteen source mutations to a copy of
  the script and fails unless the corpus notices each one. Offline only: it
  proves this copy still computes the agreed values, not that the AWS copy
  does. That needs the identical vector file and test there; until then the
  file is not a `sibling_shared_files.py` row and the shared count stays
  eleven. No behaviour change.
- **The files shared byte-identically with the AWS appliance are named, and
  guarded
  ([#124](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/124),
  mirroring [AWS #159](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/159)
  and [AWS PR #163](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/pull/163)).**
  Eleven files here are copies, not originals: the same bytes at the same path
  in the sibling appliance. Exactly one of them said so anywhere
  (`scripts/ci/resolve_rollback_target.py`, in a closing docstring line), and
  the guard this repository already had for it
  (`test_workflow_regressions.py::test_the_shared_resolver_still_carries_its_byte_identity_marker`,
  AZURE #96) proves the *sentence* survives, never that the *bytes* still
  match. The other ten had no statement and no guard at all — which is what
  the previous entry's closing line records as unenforced.

  `scripts/ci/sibling_shared_files.py` now records all eleven paths with the
  SHA-256 each must hash to (CRLF normalised to LF, so a Windows clone
  computes the committed value) and the evidence that each is shared. The
  digests are written in groups of four, which carry no meaning: an unbroken
  64-character hex string is a `HexHighEntropyString` finding for the gating
  detect-secrets job, and the alternatives were a `.secrets.baseline` row or a
  wider `exclude:` in the hook. Neither is right for this — the baseline holds
  hand-audited false positives and is worth less for every row that is not
  one, the exclude list is the scanner's path scope, and the digest of a file
  anyone can read is not a secret. Grouping loses no bits and keeps the value
  readable. `scripts/ci/test_sibling_shared_files.py` gates it in
  `300-validate`, and refuses four things besides a changed digest: a manifest
  whose row count no longer matches the number stated in `CLAUDE.md`, in the
  manifest's docstring and in the `300-validate` step comment — without that,
  deleting one four-line row removed a file from coverage for good with every
  check green — a marker-carrying file dropped from the manifest, an empty
  manifest, and a marker search that read fewer files than it should have.

  **What this catches:** an edit to a shared file by someone who did not know
  it was shared. That build now goes red here, offline, with a message naming
  the sibling repository. **What it cannot catch, and is not reported as
  catching:** divergence itself. Nothing running inside this repository can
  see the AWS appliance's bytes, so an editor who changes a shared file *and*
  updates the digest, but opens no sibling pull request, still diverges and
  this guard still passes. What the manifest buys there is reviewability:
  divergence now requires an explicit one-line diff carrying the new digest,
  the identical line must appear in the sibling's copy of the same file, and
  comparing two pull requests becomes comparing two hex strings instead of two
  files.

  **The remaining gap stays open, by the owner's decision.** Closing it needs
  something that reads the sibling. A scheduled workflow that fetches the
  sibling's blob is the shape of the core's `370-registry-cleanup`: thirteen
  runs, zero successes, seven reporting green while skipped, noticed by
  nobody — a scheduled check with no working notification path is worse than
  no check, because it reads as coverage. A gating cross-repository read in
  `300-validate` is the only thing that would make parity provable in CI, at
  the price of making every pull request here depend on a token's scope over a
  second repository and on that repository being reachable. That trade was put
  to the owner as
  [AWS #164](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/164)
  and closed: no scheduled and no gating cross-repository check.

  So the real comparison is one offline command for whoever holds both
  checkouts, which `CLAUDE.md` already describes as the normal way this
  repository is worked: `python3 scripts/ci/sibling_shared_files.py --sibling
  ../Work-Cloud_Network_AWS_Appliance`. It reads the sibling's `origin/main`
  rather than its working tree (`--sibling-ref` overrides) and prints which
  revision each side came from: parity is a property of the two `main`
  branches, and a dirty or mid-rebase clone otherwise gives false reds — or,
  in the direction that matters, an unpushed local revert there gives a false
  green. It fails closed. A missing sibling path, a directory that is not a
  git repository, a missing file there, a revision that does not resolve or a
  partial comparison is a non-zero exit. So is a sibling that is **this**
  repository, or any tree that carries no remote naming the AWS appliance:
  before that refusal existed in the sibling, `--sibling .` printed "11 shared
  files match the sibling checkout byte for byte" and exited 0, both sides
  being one side. And `--write` is mutually exclusive with `--sibling`,
  because it returned 0 before any check ran.

  Two things this copy does that the AWS one does not, both to be mirrored
  back. `test_sibling_shared_files.py` gains a case for the
  not-a-git-repository branch of `identify_sibling()`: the AWS copy's comment
  claims `scripts/ci` covers it, but `git -C scripts/ci remote -v` resolves
  upward and succeeds, so that branch was reached by nothing and the refusal
  was untested. And the new guard is listed in `REQUIRED_GUARDS` in
  `scripts/ci/test_guard_wiring_contract.py`, this repository's own wiring
  gate, so deleting the guard file *and* its `300-validate` step together is a
  red build rather than a silent loss of coverage.

  `scripts/ci/test_workflow_regressions.py` gains `370-registry-cleanup` to
  `EXTERNAL_WORKFLOW_SLUGS`, as the sibling's copy did for the same reason: the
  new module and its guard cite the core's cleanup workflow as the cautionary
  precedent for not adding a scheduled cross-repository check, and this
  repository's dangling-workflow-reference guard correctly flagged three
  mentions of a workflow that has no file here. The slug is allowed, not the
  bare number `370`, so a real dangling `370-something` reference stays
  detectable.

  The eleven-file membership was re-derived here rather than taken from the
  sibling: every tracked blob in this repository's `origin/main` (`a8e62fb`)
  was compared with the AWS appliance's (`ac216ea`), which found exactly
  fourteen identical files — the eleven rows plus `LICENSE` and the two
  `.gitkeep` markers, which are deliberately excluded because divergence in
  them is harmless. Every recorded digest was then confirmed equal on both
  sides with `--sibling`.

  No core ↔ appliance contract item changed. This is shared surface; the AWS
  appliance holds the other half.

### Fixed
- **The shared rollback resolver's docstring described a two-reference
  condition that has been a three-reference condition since
  [#96](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/96)
  ([#120](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/120),
  paired with [AWS #160](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/160)).**
  `scripts/ci/resolve_rollback_target.py` said it runs "only when BOTH
  previous_api_image and previous_web_image were left empty", and `210`'s
  precedence comment repeated it. `previous_migrator_image` joined that
  condition when the rollback was made fail-closed, so a `workflow_call`
  passing the migrator alone is refused rather than silently displaced —
  which was the point of that change. Nothing behaved wrongly; the prose
  understated the condition it described, which is how the next reader forms
  a wrong model of when the resolver runs.

  The resolver is kept **byte-identical** with the AWS appliance, so
  correcting it moves the shared hash and the two repositories had to change
  together: `920871d3…` → `b4fac321…` (the fail-closed fix) → **`d42dd9a0…`**
  (this change), verified equal in both checkouts after the edit. `210`'s
  comment is not shared; each appliance cites its own issue number. Nothing
  enforces that byte identity, which is
  [AWS #159](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/159).

### Security

- **Terraform state backend: container-scoped data access, versioning, and a
  fail-closed Shared Key cutover.** Cloud-specific (state backend and OIDC
  identity, per `CLAUDE.md`): no sibling mirror and no shared-surface change.
  - Every state `terraform init` (`000`, the four in `210`, two each in `350`
    and `360`) now reads the optional `TFSTATE_USE_AZUREAD_AUTH` variable
    (repository- or environment-level; an environment value overrides)
    through `scripts/ci/tfstate_backend_auth.sh`: `true` adds
    `use_azuread_auth=true` (Entra ID on the blob data plane, no `listKeys`);
    unset or `false` is the previous Shared Key behaviour, unchanged; any other
    value fails the step.
  - `000` enables blob versioning on the state account and creates the
    container with `az storage container-rm` (the `az storage account keys
    list` / `AZURE_STORAGE_KEY` path is gone). It skips the Storage Blob Data
    Contributor grant when an effective one already covers the container (at
    container, account, resource group or subscription scope, logged), and
    otherwise creates one on the **container**, failing with instructions if
    the environment identity it runs as may not assign roles.
    `scripts/Initialize-CnaGitHubSecrets.ps1` grants the role on the container
    to the CI identity and the environment deploy identity; it no longer passes
    `--account-key`. Existing account-scope grants and Storage Account
    Contributor are left in place. Before relying on this, re-run that script
    (or grant the role manually) for every identity that runs `terraform init`.
  - New `000` input `disable_shared_key` (default `false`). Before creating
    anything it refuses unless `TFSTATE_USE_AZUREAD_AUTH=true`, the dispatch
    targets exactly the `TFSTATE_RESOURCE_GROUP` / `TFSTATE_STORAGE_ACCOUNT` /
    `TFSTATE_CONTAINER` variables, and the state account already exists. It
    then initialises state with Entra ID, proves an Entra ID blob round trip
    (`scripts/ci/tfstate_entra_probe.sh`) and that the platform state blob is
    visible through Entra ID, and only then disables Shared Key, re-reads
    `allowSharedKeyAccess` and re-runs the probe. A failed proof leaves Shared
    Key enabled.
  - Retention: Terraform state can contain plaintext secrets. Versioning keeps
    every superseded version indefinitely — including pre-rotation secrets —
    readable by any identity holding Storage Blob Data Contributor, including
    the retained account-scope grants. `330`'s "Clear Terraform state blobs"
    now removes only the current blob; prior versions survive. Each probe run
    leaves non-current `cna-entra-probe-*` versions. This workflow configures
    no lifecycle management policy, version expiry or soft-delete; choosing
    version expiry, soft-delete or version cleanup is a pending operator
    decision, and no automatic cleanup is added. Not run against Azure: no
    cloud call was made to verify any of this.

- **Shared Key cutover no longer races the other environment, and the Entra
  probe cleans up after itself.** Cloud-specific (state backend and OIDC
  identity, per `CLAUDE.md`): `000` and the two `tfstate_*` scripts are not
  sibling-shared files, so no sibling mirror and no shared-surface change.
  - Shared Key is account-wide, but dev and prod normally share the state
    account while every workflow serialises only on its own environment. A
    dev cutover could therefore disable Shared Key under a prod run, or for a
    prod identity never proven on Entra ID. `000` is now three jobs:
    `bootstrap` (unchanged proof for this environment), then
    `prove_peer_environment`, which runs under the **other** environment
    (`hub` for dev, `dev` for prod) so it resolves that environment's own
    `TFSTATE_*` variables, `TFSTATE_USE_AZUREAD_AUTH` and OIDC identity, and
    either clears it (different or no state account) or requires `entra-id`
    and a passing probe on its container; then `cutover`, which refuses while
    any other run of a state-consuming workflow is queued, waiting or running
    (new `scripts/ci/tfstate_consumers_quiet.sh`, `actions: read`, fails
    closed on an unreadable run list) and only then disables Shared Key and
    verifies. It refuses rather than joining the other environment's
    concurrency group, which would cancel an already-pending run there.
    `cutover` also refuses proofs from an earlier run attempt, so
    "Re-run failed jobs" cannot act on a stale peer proof. The in-flight
    check sweeps every active status twice in lifecycle order.
    Remaining windows (an admin flipping `TFSTATE_USE_AZUREAD_AUTH` back
    mid-cutover, a run from an old ref, a status change between API calls)
    and the `hub` protection precondition are documented in the README.
  - `scripts/ci/tfstate_entra_probe.sh`: each attempt uses its own blob; any
    failed step, including a failed or partial upload, deletes that attempt's
    blob; a failed delete is checked with `az storage blob exists` and, unless
    the blob is confirmed absent, surfaced as a warning carrying both az
    errors; remaining blobs are retried once and, if they may remain, fail
    the probe with an error naming them, even after a later successful
    attempt.
  - Tests in `scripts/ci/test_workflow_regressions.py` (already a step of
    `300-validate`): the peer and cutover job structure, the consumer list
    derived from the workflow tree, stub-`gh` refusal behaviour, and stub-`az`
    partial-upload, persistent and transient cleanup-failure cases. Not run
    against Azure or GitHub's runs API.

- **The production approval is now bound to the plan that is applied
  ([#126](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/126),
  mirroring [AWS #68](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/68)).**
  A GitHub environment gate runs before a job *starts*. The single `apply` job
  therefore collected its `hub` approval and only then re-planned the platform,
  applied it, planned the workload and applied that too. The only plan a
  reviewer had seen was the speculative one from the `plan` job — which is
  `continue-on-error: true` and fails outright on a greenfield subscription, so
  for the workload the approver could see *nothing at all* and still approve its
  apply. Nothing tied the approval to what `terraform apply -auto-approve
  tfplan` applied on the far side of the gate.

  The apply is now two jobs on the same protected environment.
  `apply_platform` applies the platform, produces the **final** post-platform
  workload plan, and publishes a SHA-256 fingerprint of it
  (`scripts/ci/plan_fingerprint.py`) as a job output, alongside the workload
  state's lineage and serial and a value-free table of planned addresses and
  actions in the job summary. `apply` is a second `hub` job, so it waits for
  its own approval — given with that table in front of the reviewer — then
  re-plans the workload with a byte-identical step and refuses, before the
  destructive-data guard and before any apply, to proceed unless its own plan
  fingerprints to the published value and the state has not moved.
  Environment-gated jobs in `210` went from four to five: one extra prod
  approval per deploy.

  The plan file itself still never leaves the runner. A workload plan holds
  every `TF_VAR_*` secret in plaintext (DEVOPS-002 is why the `plan` job stopped
  uploading one), so the binding is a one-way digest: the hashed material
  includes the planned values and the plan's variables, which makes a
  value-only change fail the gate, while the published material is addresses
  and actions only.

  **Two Azure-only adaptations**, because the sibling's version could not be
  copied as it stands. First, `secret_expiration_date` was `date -u -d "+90
  days"` read inside the plan body: two jobs minutes apart would put different
  values in the two plans and the gate could never pass, so the publishing job
  pins it once and hands it to the applying job as an output — no weakening,
  the two plans genuinely agree. Second, `deploy_runner_ip` and `github_token`
  *cannot* agree: the two jobs run on different runners, and the runner IP is
  not merely a variable but the `CnaRunnerIp` tag of the Key Vault and the
  storage account, the durable journal
  `scripts/ci/runner_firewall_window.sh` reconciles abandoned firewall leases
  from. Hashing either would fail every production deploy, so
  `PLAN_NEUTRALISED_VARIABLES` folds both out of the digest and the published
  summary names them, because a reviewer is entitled to know which inputs the
  binding does not cover. `apply_platform`'s GitHub App token is narrowed to
  `permission-environments: read`, since that job plans the workload and never
  applies it.

  What this does **not** protect against, stated plainly: the platform apply,
  which must happen before a workload plan can exist and is still covered only
  by its own job's approval; anything reached through `deploy_runner_ip` or
  `github_token`, which are excluded from the digest; drift inside a resource
  that plans as `no-op` both times (deliberately excluded, or unrelated drift
  would break every release); anything applied outside `210`, by
  `220-fast-redeploy`, by hand, or by another identity; the database migration,
  revision-restart, Front Door private-link approval and evidence steps after
  the workload apply, which are in no plan; a reviewer who approves without
  reading; and a change to `210-deploy.yml` itself on the branch being run,
  which only branch protection governs. The `hub` environment allows admin
  bypass (`can_admins_bypass: true`) and does not prevent self-review
  (`prevent_self_review: false`), so one person can still open, approve and
  deploy — the binding proves *which plan* was approved, never *by whom*.

  Guarded by `ApprovedPlanBindingStructureTests`,
  `ApprovedPlanBindingBehaviourTests`, `ApprovedSecretExpiryBehaviourTests` and
  `PlanFingerprintTests` in `scripts/ci/test_workflow_regressions.py`: the
  structural guards fail if the two jobs are collapsed, if the check is
  removed, if the applying job stops depending on the publishing one, if the
  two workload plan steps drift apart, if they fold out different variables, or
  if a clock returns to the plan body; the behavioural guards run the step's
  real shell and prove it exits non-zero on a changed plan, a value-only
  change, an empty approved fingerprint, a drifted fold-out list, a moved
  state and a failed `terraform show`. Validated statically and by guard tests
  only — no environment was deployed and nothing was applied.
- **Observed peer-to-peer encryption on the deployed environment, because Terraform cannot
  (AZURE [#114](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/114),
  follow-up to [#46](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/46)).**
  `mutual_tls_enabled = true` writes two ARM properties — `peerAuthentication.mtls.enabled`
  and `peerTrafficConfiguration.encryption.enabled` — but azurerm v4.81.0's Read function
  reads only the first back into state. Turn peer-to-peer encryption off out of band and
  `terraform plan` reports no drift while the static guard stays green: the one control the
  appliance relies on for confidentiality on the cna-web -> cna-api hop is the one control
  Terraform cannot see change.
  - `210-deploy.yml` now reads
    `properties.peerTrafficConfiguration.encryption.enabled` off the deployed environment
    after apply, reusing the resource group and environment id already exported for the
    Front Door approval rather than reconstructing names. Reading it needs no permission the
    deploy identity does not already hold (`Container Apps ManagedEnvironments Contributor`
    on the workload resource group; the job already calls `az containerapp env list` and
    `az containerapp show` there).
  - Like the AI Foundry path check in the same job it **never fails the apply — the evidence
    is the verdict.** `scripts/ci/record_peer_encryption_evidence.py` writes the result into
    the deployment manifest's `validation_checks`, and the verify job's evaluator already
    refuses to call a release healthy while any check is neither `passed` nor
    `not_applicable`. Failing the apply would abort a deploy after Terraform has written,
    over a condition the apply cannot fix.
  - **It does not fail open.** Three verdicts, not two: `passed`, `failed` (read it, it was
    off) and `unreadable` — the az call failed, returned nothing, or returned something
    unexpected, which is what an Azure CLI whose API version does not surface
    `peerTrafficConfiguration` produces. `unreadable` is not a pass, it is reported with its
    own message, and the evaluator refuses it. A check that reports success when it read
    nothing is the shape of the deleted `gitleaks` job.
  - `scripts/ci/test_container_apps_peer_encryption.py` gains the post-deploy half: the step
    exists, carries the query, runs the recorder, sits between the manifest writer and the
    upload, is not disabled by `continue-on-error`, an `if:` or a swallowed exit status, and
    the evaluator still refuses a non-passed check. `VerdictTests` pins the three-way
    verdict directly. No existing case was removed.
  - Recorded in `README.md` that this property is write-only from Terraform's perspective —
    **a clean `terraform plan` does not prove the hop is encrypted** — along with two facts
    #114 asked to carry across: encryption is not authorization (the runtime "doesn't
    support authorization for access control between applications", so `CNA_API_TOKEN`
    remains the only thing authorizing the call), and `mutual_tls_enabled` carries a "public
    preview" label in the provider schema while Microsoft's documentation page carries no
    preview banner, which is unresolved. `infra/terraform/modules/compute/providers.tf`
    carries the note an azurerm bump will meet: if a later provider reads the property back
    or exposes `peer_traffic_configuration`, this workaround can be removed.
  - **Not verified live.** No Azure session was available; the new check has never been run
    against a deployed environment.

- **Encrypted the cna-web -> cna-api hop inside the Container Apps environment
  (AZURE ARCH-03, [#46](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/46)).**
  The finding left one question open: what actually travels on that wire. Microsoft's current
  documentation answers it, and the answer was the bad one — "[b]y default, peer-to-peer
  encryption is disabled" and "traffic between container apps in the same environment uses
  HTTP". The hop was plaintext on the environment's subnet, and `CNA_API_TOKEN` rode it as a
  bearer token on every request. Checked 2026-12-12:
  [peer-to-peer encryption](https://learn.microsoft.com/azure/container-apps/ingress-environment-configuration#peer-to-peer-encryption-in-the-azure-container-apps-environment),
  [inter-application traffic](https://learn.microsoft.com/azure/spring-apps/migration/migrate-to-azure-container-apps-custom-domain#inter-application-traffic),
  [communicate between container apps](https://learn.microsoft.com/azure/container-apps/connect-apps).
  - `azurerm_container_app_environment` now sets `mutual_tls_enabled`, fed by the new
    `container_apps_peer_to_peer_encryption_enabled` variable — defaulted `true` in the compute
    module and stated `true` in both workload roots, the same belt-and-braces shape the
    private-origin pair uses. In azurerm 4.81.0 that one argument sets both ARM properties the
    feature uses, `peerAuthentication.mtls.enabled` and
    `peerTrafficConfiguration.encryption.enabled`; the provider exposes no separate
    `peer_traffic_configuration`.
  - **`CNA_API_INTERNAL_URL` deliberately stays `http://<app-name>`**, now with a comment
    saying why. The owner asked for HTTPS; the documentation says the scheme is not the
    control. A call by *app name* is "sent directly to app B and [is] TLS encrypted" once the
    environment setting is on, while a call to an app's *FQDN* is routed through the edge
    ingress proxy, which terminates TLS — so `https://` alone would leave the proxy-to-app leg
    plaintext and merely move the exposure. Microsoft additionally warns that internal HTTPS
    makes certificate verification the caller's problem, "because the domain name might not
    match the certificate's Common Name (CN) or Subject Alternative Name (SAN)"; nothing here
    does that verification and nothing here can test it without a deploy.
  - New guard `scripts/ci/test_container_apps_peer_encryption.py`, wired into `300-validate`
    and named in `REQUIRED_GUARDS`. It reads the two facts together, because they are one
    fact: the setting must be on for every `azurerm_container_app_environment` in the tree
    (discovered, not listed), in every workload root and in the module default, and a
    plaintext `CNA_API_INTERNAL_URL` declared where no such setting governs it is a finding.
    Proven by four in-place probes, each reverted: deleting the resource argument, flipping a
    root to `false`, flipping the module default to `false`, and dropping a probe `.tf`
    carrying a plaintext URL into an ungoverned module — each reddened the named assertion,
    and the restored tree is green. Five of its twelve cases are synthetic-input detection
    tests, so the detection stays proven whatever the tree later says.
  - **Not verified:** no plan, no apply, no Azure call. That the setting is declared is static
    evidence; that the wire is encrypted has not been observed against a deployed environment.
    Peer-to-peer encryption also gives authentication, not authorization — Microsoft states the
    runtime "doesn't support authorization for access control between applications", so
    `CNA_API_TOKEN` remains what authorizes the call. The documented cost is performance, not
    money: it "may increase response latency and reduce maximum throughput in high-load
    scenarios". One discrepancy left open: the azurerm provider documentation still labels
    `mutual_tls_enabled` "public preview", while the Azure Container Apps page carries no
    preview banner.
- **Closed three classes of Terraform mutation every path-anchored guard was blind to
  ([#105](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/105),
  mirroring
  [AWS #140](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/140) /
  [AWS PR #144](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/pull/144)).**
  Measured by sandbox mutation probe, not by reading: copy the tree, apply one mutation, run
  every guard, record the exit codes. The before state of the nine Terraform guards in
  `scripts/ci/`, each mutation `terraform fmt -check` clean and loaded by Terraform exactly as
  written:
  - **`override.tf` / `*_override.tf` / `*.tf.json`** — caught by exactly one guard of nine
    (`test_container_apps_private_origin.py`, hardened for
    [#83](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/83)),
    and by nothing else. An override MERGES over the block it names, so a guard that reads
    `modules/security/main.tf` cannot see one beside it by construction.
  - **`count = 0` / `for_each = {}`** — four of five probes walked past every guard. The one
    that was caught (the Front Door security policy) was caught only because the private-origin
    guard names that resource specifically. The dangerous direction is a guard asserting "this
    protective resource IS declared" being satisfied by a declaration that instantiates nothing.
  - **`/* */` block comments** — no hole found here. The private-origin guard's stripper was
    already quote-, comment- and heredoc-aware (#83), and both the multi-line and the
    single-line probes were caught.

  The fix is one reader and one fail-closed refusal rather than nine patched guards:
  - `scripts/ci/tf_source.py`, the single reader. One-pass character classification, so quote,
    heredoc and block-comment awareness are decided together — `patterns_to_match = ["/*"]`
    stays code and `# the /auth/* path` stays a comment, the two cases that broke an earlier
    single-regex stripper in opposite directions. It normalises CRLF and lone CR on every read:
    this repository has no `.gitattributes`, its files are mixed in git, and a guard with
    hardcoded endings is green on Windows and red on `ubuntu-latest`.
  - `scripts/ci/test_terraform_source_integrity.py`, repo-wide and fail-closed: no override or
    `.tf.json` file anywhere, no block declared with `count = 0` / `for_each = {}`, and a
    meta-check that any `scripts/ci/test_*.py` finding Terraform files with a glob of its own
    instead of through the shared reader fails the build.
  - `scripts/ci/test_terraform_guard_mutations.py`, the probe itself, now a gate. Each of its
    thirteen cases requires the set of guards that go red to **equal** the set it names, each
    through its own named assertion; an unmutated copy must stay green and a tree with the
    Terraform source removed must redden every Terraform guard. Every case runs under LF and
    under CRLF.
  - `scripts/ci/test_tf_source.py`, 21 cases for the reader itself.
  - Three duplicate copies of `code_mask` and one of `code_lines`/`strip_block_comments` were
    deleted in favour of the shared reader, and every `*.tf` glob moved onto
    `tf_source.terraform_files()`. No assertion was changed: the whole removed-line set is
    readers, globs and `read_text` calls.
  - **Not converted:** `strip_comments` in `test_no_secrets_on_command_lines.py` (shell `run:`
    bodies) and `powershell_code_lines` in `test_least_privilege_rbac.py` (`.ps1` files). `//`
    and `/*` are not comments in either language, and `#` follows different rules; teaching
    them HCL would introduce a bug rather than remove one. They stay where they are, documented
    as shell-only and PowerShell-only.
  - `300-validate.yml` gains a step per new guard, and the guardrails job timeout goes 5 → 15
    minutes: the probe builds a sandbox per case and runs every guard against it twice, which
    is around two minutes locally and left no margin at 5.

  Scope: this is a source-tree result and says nothing about deployed state; nothing here runs
  `terraform plan`. Nothing in the core ↔ appliance contract is touched, so the core needs no
  notification; the AWS appliance already carries the equivalent change.
- **Confirmed the Front Door origin is unbypassable, and hardened the guard that keeps it
  that way ([#83](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/83),
  the Azure half of
  [AWS #82](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/82) /
  [AWS PR #124](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/pull/124)).**
  The AWS appliance closed its equivalent exposure with a generated secret origin header and a
  fixed ALB `403`. Azure does not need one: both workload roots give the Container Apps
  environment an **Internal** virtual IP with public network access `Disabled`
  (`infra/terraform/environments/{dev,prod}/workload/main.tf` lines 86–87), which Microsoft
  documents as a property of the resource rather than a flippable setting, and Front Door
  reaches the web app over Private Link. No origin-verify header was introduced, so the core's
  logging allow-list
  ([#91](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/91)) is
  not engaged by this change.
  The control was already guarded. The guard could be walked around — an independent review
  confirmed **24 escapes by execution**, every one of which left
  `test_container_apps_private_origin.py` exiting 0. All are now failures, and all are
  mutation cases:
  1. **HCL parsing.** The readers are now quote- and comment-aware: `/* */` is stripped
     (a commented-out copy of a required line used to satisfy a "text is present"
     assertion), and `resource` / `variable` / `module` anchors tolerate leading whitespace.
     Quote awareness is load-bearing — `patterns_to_match = ["/*"]` and a prose comment
     mentioning `/auth/*` both contain a block-comment opener.
  2. **Discovery.** A workload root is now any `.tf` under `environments/` declaring
     `module "compute"`, so `workload.tf` and `environments/prod/eu/workload/` are covered;
     the previous `environments/*/workload/main.tf` glob saw neither. Resource declarations
     are discovered tree-wide.
  3. **Files Terraform reads and a `*.tf` glob does not.** `override.tf`, `*_override.tf`
     and `.tf.json` are refused outright under `infra/terraform/`.
  4. **Module indirection.** Each root's `compute` and `security` `source` must resolve to
     the module directories the guard parses; pointing at a copy no longer blinds it.
  5. **Expressions and meta-arguments.** The `private_link` gate is pinned to exactly
     `? [1] : []` (inverted branches read as gated and are not); the WAF `mode` must be
     exactly `var.frontdoor_waf_mode`; `enabled = false` is refused; and `count` / `for_each`
     on any guarded resource is refused, because creating nothing leaves every pinned line
     intact.
  6. **WAF coverage.** Every `azurerm_cdn_frontdoor_endpoint` in the tree must appear in the
     security policy's association — a second endpoint routed to the same origin group used
     to serve the app with no WAF while every assertion about "the" endpoint stayed true.
  7. **Out-of-band re-opening is now default-deny.** No workflow, shell, PowerShell, Python
     helper or composite action may re-enable public ingress. Scoping to the literal
     `az containerapp` was evadable by `$AZ containerapp`, a flag held in a shell variable,
     or `az rest`, so any `--public-network-access Enabled` is a finding unless the command
     is `az keyvault` — the deploy runner's deliberate, time-boxed firewall lease.
     `--flag=value`, backslash continuations and YAML folded scalars are read as one command.
  8. **The guard is mutation-tested.**
     `scripts/ci/test_container_apps_private_origin_mutations.py` injects **44** mutations
     into a copy of the tree — including the four classes that defeated the first AWS guard
     and all 24 escapes above — and requires each to fail *through the assertion that claims
     to catch it*. Two cases must still pass: an untouched tree, and the Key Vault firewall
     lease. Removing any single defence makes exactly its own cases report "walked straight
     past the guard", which is how the harness itself was checked for vacuity.
     Wired into `300-validate` as its own step; `300-validate` is a shared-numbered
     workflow, so the sibling's step list has moved.

  **Not verified:** no Azure subscription is wired up, so nothing here was planned or applied
  and no request was ever refused by a live Front Door, WAF or Container Apps environment.
  This is a static read of the Terraform plus offline guards, not live proof.

### Notified
- **[AWS #161](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/161) is the notification
  that this divergence existed, and [#121](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/121) closes it.**
  AWS #161 told the sibling that this repository ignored three rules it does
  not, and asked nothing of it. Nothing in the AWS appliance changes: its
  `ruff.toml` already had the wider set, and the two files' `select`/`ignore`
  now match. AWS #161 can be closed once this lands; its two open questions —
  whether deliberate re-exports of the same shape exist there, and whether
  anything should compare the two `ruff.toml` files
  ([AWS #159](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/159)) — are not answered here and stay with that repository.
- **[AWS #150](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/150)
  is the sibling half of [#111](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/111)
  and landed first** (AWS appliance
  [#155](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/pull/155)). This
  change mirrors it: `.gitattributes` and the `300-validate` `ruff` job are the
  AWS text with the issue reference changed, and `ruff.toml` differs only where
  this tree measured differently — the ignored `F401`/`F541`/`W605`, and the
  renormalisation footprint (18 blobs here, one there). No new notification is
  owed to AWS for the mirror itself. The narrower ruff gate is a divergence the
  sibling has not been told about: **still to do**, an issue in the AWS
  appliance naming the three ignored rules, so it can decide whether it wants
  the same follow-up.
  The core is not affected — it has a `pyproject.toml` and `300-test-codebase`
  already gates `ruff check .` and `ruff format --check .`.
- **Sibling and core notification for [#109](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/109).** The AWS appliance carries the
  identical `for root in dev/platform dev/workload prod/platform prod/workload` loop in its own
  `300-validate.yml` and the identical `scripts/ci/tf_source.py`, so the defect and the fix are
  byte-shareable. Issues opened in both; nothing compares the three repositories, so the mirror
  is a human job. [#106](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/106) needed no new notification: the core raised it and
  [AWS #145](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/145) already tracks the sibling half.

### Fixed
- **The two appliances enforced different Python rule sets
  ([#121](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/121), follow-up to
  [#111](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/111)).** `ruff.toml` here ignored
  `F401`, `F541` and `W605` on top of `E501`; the AWS sibling ignores only
  `E501`. #111 named the seven findings in six files rather than fixing them,
  because #111 was a tooling change and these are edits to guard source. They
  are fixed now and the three `ignore` entries are gone, so `select` and
  `ignore` are byte-identical in both repositories.

  **The five `F401` unused imports are load-bearing and were not deleted.**
  `scripts/ci/test_terraform_source_integrity.py`'s
  `test_the_shared_reader_is_what_every_terraform_guard_imports` treats
  importing *through* `test_container_apps_private_origin` as using the one
  shared reader, and the guards name the reader's whole surface so that a
  rename in `scripts/ci/tf_source.py` fails loudly at import instead of
  silently narrowing a guard. Neither fact is visible to ruff. Each of the
  five now carries a `# noqa: F401` that says which it is, at the import:
  `test_container_apps_private_origin.py` (`read`),
  `test_least_privilege_rbac.py` (`read`), `test_prereq_role_checks.py`
  (`ROOT`) and `test_workload_root_parity.py` (`module_body`, `read`). Five
  annotated imports is not the sprayed `# noqa` `ruff.toml` warns against: the
  rule is armed repo-wide and each exemption states its reason.

  **`F541`** — `test_frontdoor_viewer_header_strip.py:677` lost the `f` prefix
  on `f"# read 2026-12-12\n"`, which had no placeholder. The second fragment on
  that line keeps its prefix; the assertion is untouched.

  **`W605`** — `test_workflow_regressions.py`'s `terraform_calls_of_step`
  docstring discusses `\S+` and `\r` in prose, so the docstring is now raw.
  That is the latent bug the rule exists for: unraw, the `\r` in it was a real
  carriage return in a docstring explaining why carriage returns matter.

  No assertion was weakened, no test removed and nothing reformatted; the
  change is comments, two prefixes and five directives. Every
  `scripts/ci/test_*.py` guard was run on `main` and again on this branch, with
  identical results (22 pass; the three `test_*.sh` guards exit 1 locally
  before and after because this machine has no `jq`).
- **`pre-commit run --all-files` rewrote 120+ untouched files, so nobody ran
  it ([#111](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/111)).**
  Two independent causes, both measured here before anything was changed
  rather than inherited from the AWS sibling's answer.

  **No ruff configuration existed anywhere** — no `pyproject.toml`, no
  `ruff.toml`, no `.ruff.toml` — so the `ruff` and `ruff-format` hooks ran on
  ruff's built-in defaults, which nothing here had agreed to, and
  `300-validate` ran no ruff at all (`grep -c ruff
  .github/workflows/300-validate.yml` → 0). A hook that gates nothing and
  rewrites the tree is the worst of both.

  **`core.autocrlf` decided the working tree, because there was no
  `.gitattributes`.** Measured with `git cat-file blob` rather than `git show
  :path`, which applies the smudge filter and cannot answer the question: of
  131 tracked blobs, 111 were pure LF, 16 pure CRLF and 2 (`.gitignore`,
  `infra/terraform/modules/security/outputs.tf`) genuinely mixed. On a Windows
  clone `core.autocrlf=true` (from Git for Windows' system config) then
  smudged every text file to CRLF on checkout, and `mixed-line-ending` rewrote
  130 of them back to LF on every run and failed the commit — while `git
  status` stayed clean, because the clean filter put the LF back before git
  compared anything. The tree you saw and the tree git saw disagreed. The
  recorded answer to that was `git commit --no-verify`.

  Fixed as three things, not one. `.gitattributes` pins every checkout to
  `* text=auto eol=lf`, so the hooks have nothing to convert and a Windows
  checkout and `ubuntu-latest` hold the same bytes; the 18 blobs that were not
  already pure LF are renormalised in the same commit by `git add
  --renormalize .` and are the only content this changes — `.gitignore` and 17
  Terraform files under `infra/terraform/modules/`. `ruff.toml` states the
  settings (`line-length = 100` to match the core, `target-version = "py314"`
  for the interpreter `300-validate` installs, `select = ["E", "W", "F"]`).
  `300-validate` gains a gating `ruff` job, which runs `pre-commit run ruff
  --all-files` rather than its own `pip install ruff==…` so that the hook's
  `rev:` stays the single pin and the two cannot report different results.

  **This repository's ruff gate is narrower than the AWS sibling's, and says
  so.** `E`/`W`/`F` with only `E501` ignored is green there and is not green
  here: ruff v0.15.10, the pinned hook version, reports seven findings in six
  files — four `F401` unused imports in guards that deliberately re-export the
  shared Terraform reader, one `F541`, one `W605`. Fixing them is a code
  change to guards, not a tooling change, so the three rules are ignored in
  `ruff.toml` with every finding's file and line named, rather than silenced
  with `# noqa`. Deleting those three entries is a follow-up.

  **`ruff-format` was removed rather than configured.** No configuration makes
  a formatter a no-op on code that was never formatted: measured here, `ruff
  format` rewrites 29 of the 30 Python files at ruff's default width and
  29/26/26/28/29 at line lengths 88, 100, 120, 160 and 200, because the
  differences are structural — it joins hand-wrapped comprehensions and splits
  long calls — not a width setting. The choice was to reformat 26+ files
  inside a tooling change, or to stop running a formatter this repository
  never adopted. The hook set no longer claims the tree is formatted. Adopting
  formatting later is `ruff format .` plus a `300-validate` step, and
  `line-length` is already the value it would use.

  Verified by running it: `pre-commit run --all-files` on a fresh
  `git clone --no-hardlinks` of the branch rewrites nothing and leaves
  `git status --porcelain` empty. `gitleaks` is the one hook that still fails,
  identically on `main`: its binary is blocked by this machine's Application
  Control policy (`WinError 4551`), which is a local condition and not a
  finding. The four `.gitattributes`-is-absent comments in `scripts/ci/` were
  corrected; **no guard assertion changed**, and the line-ending normalisation
  in `tf_source.py` and the CRLF mutation suites stay exactly as they were —
  `.gitattributes` governs a checkout, not the text a guard is handed.
- **`300-validate` enumerated its Terraform roots while the #97 guard discovered them, so the
  next root would have been locked and never validated
  ([#109](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/109)).**
  The workflow carried `for root in dev/platform dev/workload prod/platform prod/workload`;
  `TerraformToolchainPinTests` discovered roots from the tree instead — a directory under
  `infra/terraform/` holding Terraform source that no other directory names as a local module
  `source`. Two authoritative lists of the same thing, with nothing reconciling them. A new
  `environments/<env>/<stack>` would have been **required** to carry a tracked
  `.terraform.lock.hcl` (the guard discovers it) and **never** `fmt`-checked, `validate`d or
  tested (the loop had not heard of it): the weaker treatment, applied silently, with the build
  green. No current defect — the four roots that exist were all covered — which is why this is
  recorded as the removal of a second source of truth rather than as an outage.
  It is the shape [#97](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/97) was about, and the shape `COSIGN_VERSION` demonstrated
  when one of its eight pins sat a release behind inside a job's `env:` while every guard passed.
  - Discovery now lives once, in `scripts/ci/tf_source.py` — beside the file discovery, comment
    classifier and line-ending normalisation issue [#105](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/105) consolidated there —
    as `terraform_source_directories()`, `local_module_directories()` and `terraform_roots()`.
    `.tf.json` counts: Terraform loads it exactly like `.tf` and it matches no `*.tf` glob.
  - `scripts/ci/terraform_roots.py` is how a shell reaches that one rule. It prints each root as
    a repository-relative posix path, and `--with-tests` narrows the list to the roots carrying a
    `*.tftest.hcl` suite. It exits 1 with nothing on stdout when discovery finds no root, because
    a caller looping over an empty list would validate nothing and report success.
  - `300-validate`'s validate step and its `terraform test` step both loop over that output. The
    test step had hardcoded two paths for the same reason the validate step had hardcoded four,
    and would have skipped a new root's tests just as quietly. The `fmt` step needs no list — it
    is `-recursive` over the whole tree — and a new assertion holds it that way.
  - `TerraformToolchainPinTests` no longer carries its own copy of the discovery or of
    `strip_hcl_comments`; both now come from `tf_source`. No assertion was weakened: the local
    stripper it replaces was strictly worse, treating an apostrophe in a comment (`# don't`) as
    the start of a string and swallowing what followed.
  - The new assertions **measure** coverage rather than reading intent out of the YAML. They
    execute each step's own shell body against a `terraform` that records its arguments instead
    of running, and require the set of `-chdir=` directories the step actually reaches to EQUAL
    the discovered set. A second hardcoded list that happened to agree today would satisfy a
    textual check; it does not satisfy this one, and a separate assertion refuses a root path
    written in the workflow at all.
  - Six cases added to `test_terraform_toolchain_pin_mutations.py`, which runs every case twice
    over a staged sandbox. `NEW_ROOT_IS_LOCKED_BUT_NEVER_VALIDATED` reproduces the defect end to
    end — a complete new root with its lock file, plus the pre-#109 workflow — and the guard goes
    red through `test_300_validate_reaches_every_discovered_root`.
    `A_NEW_ROOT_NEEDS_NO_EDIT_TO_300` is the same tree with the workflow left alone and must stay
    green: that pair is the acceptance criterion of #109, measured rather than asserted.
- **`FOUNDRY_RECOMMENDATION_AGENT_ID` stopped being an id
  ([#106](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/106),
  [core #228](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/issues/228),
  sibling [AWS #145](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/145)).**
  Core PR [#243](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/pull/243) migrated `cna/ai_engine/foundry_agent_client.py` to the
  `azure-ai-projects` 2.x Responses surface. **2.x addresses a Foundry agent by name; there is no
  lookup that accepts an `asst_...` id.** This is a change to runtime-contract item 4 — a variable
  the images read and this appliance's Terraform injects — so the whole chain is renamed to
  `FOUNDRY_RECOMMENDATION_AGENT_NAME`: the repository variable, the `VAR_*` plumbing in `210`
  (both jobs), `350` and `360`, the Terraform variable
  `foundry_recommendation_agent_name` in both workload roots, and the container env key in both
  `locals.tf`.
  - **The value is now an agent *name*, not an id.** A value that is still an `asst_...` id is
    rejected by the 2.x client, and recommendation enrichment degrades to MCP and then the
    offline library — silently, by design. Change the repository variable's value before the
    images carrying core #228 are deployed; renaming the variable can follow.
  - The deprecated `FOUNDRY_RECOMMENDATION_AGENT_ID` repository variable is still read, only when
    the new name is unset, so an appliance that has not been renamed yet still deploys and its
    drift plan still matches what `210` applied. `210` emits a `::warning::` when it falls back.
    Core keeps accepting the old env key as an alias, so only the new key is injected.
  - Not renamed: `architecture-blueprint/`. It is a point-in-time snapshot (a generator, its
    `.drawio` output and its data files), no CI gate reads it, and regenerating a diagram is a
    separate, change-controlled operation. Its `FOUNDRY_RECOMMENDATION_AGENT_ID` mentions are
    therefore stale until it is next regenerated.
  - **Not verified:** neither repository has a live Microsoft Foundry project, so nothing here
    proves a 2.x call succeeds. What is proven is that the appliance injects the current key and
    that the old repository variable still reaches Terraform.

- **The assessment scanner was granted Reader only, so three gateway BGP lookups could never
  succeed, with no way to opt in and nothing saying what the client lost
  ([#103](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/103),
  the follow-up [#102](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/102)
  asked for).**
  Ground truth first: the assessment service principal is **not** created by Terraform. Nothing
  under `infra/terraform/` grants it anything — every `azurerm_role_assignment` there is for a
  deploy or runtime identity inside the appliance's own resource group. The scanner is created
  by `scripts/New-CnaAssessmentServicePrincipal.ps1`, which assigned the built-in **Reader**
  role on the named subscriptions and nothing else.
  Reader is exactly `"actions": ["*/read"]` with no `NotActions`
  ([Azure built-in roles, General](https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/general),
  checked 2026-12-12), and the role-definition grammar treats `read` (GET) and `action` (POST)
  as distinct verb substrings
  ([Understand Azure role definitions, "Actions format"](https://learn.microsoft.com/azure/role-based-access-control/role-definitions#actions-format),
  checked 2026-12-12), so `*/read` can never authorize an `.../action` operation. Three lookups
  the assessment performs are `action` operations
  ([Azure permissions for Networking](https://learn.microsoft.com/azure/role-based-access-control/permissions/networking),
  checked 2026-12-12): `getBgpPeerStatus`, `getLearnedRoutes` and `getAdvertisedRoutes` on
  `Microsoft.Network/virtualNetworkGateways`. Under the role the appliance actually assigned
  they returned `AuthorizationFailed` every time. The core degrades rather than failing, so the
  deliverable simply carried no BGP peer state and no route tables, and said nothing about why.
  1. **`-IncludeGatewayBgpDepth`, off by default.** A new switch grants exactly those three
     operations through a **custom** role definition, `"<DisplayName> Gateway BGP Depth"`,
     assignable on the named subscriptions only. A custom role rather than a built-in because
     every built-in that carries these three also carries write and delete on the gateway.
     The switch follows the same discipline `-AllSubscriptions` already applies: the exact
     action list is printed before anything is granted, the grant goes through `ShouldProcess`,
     and `-WhatIf` shows it and grants nothing. The scanner's permissions are never widened by
     doing nothing. Creating a custom role needs
     `Microsoft.Authorization/roleDefinitions/write` (Owner or User Access Administrator) on
     the target subscription — the operator needs more than Reader to run the switch, even
     though the scanner ends up with less than any built-in alternative.
  2. **The default path now says what it costs.** Without the switch the script prints the
     three operation names, states that they return `AuthorizationFailed`, and names what is
     absent from the assessment (running BGP peer state, learned routes, advertised routes)
     and what is not (gateway inventory, SKU, type, connections, and the BGP settings stored
     on the gateway resource — all reads). `README.md` carries the same, as a table, in the
     client-facing paragraph next to the Reader grant: configured intent is visible, realised
     routing is not.
  3. **Guarded in both directions.** `scripts/ci/test_least_privilege_rbac.py` gains five
     assertions (its existing home for Azure ARCH-09/ARCH-10, already a required step in
     `300-validate`): the switch exists and is never defaulted on; the action table holds
     exactly those three; no `.../action` literal appears anywhere else in the script, so the
     table is a real chokepoint; every grant sits in the THEN branch of a plain
     `if ($IncludeGatewayBgpDepth)`, which an `else` arm or a negated test fails; and the
     README still names each operation. The branch test is brace-exact rather than
     "the nearest `if` mentions the switch", because a negated gate with the grant in the
     `else` arm passes the weaker form. Checked against eight injected mutations — a fourth
     action, a swapped action, an action literal at a call site, a negated gate, the
     assignment moved to the `else` arm, the switch defaulted on, the switch deleted, and the
     README going quiet — each of which fails the guard, with an untouched tree passing.

  **Not verified:** static only. No Azure tenant exists for this appliance, no service
  principal was created, no role was defined or assigned, and no `AuthorizationFailed` was
  observed. The conclusion follows from Azure's documented role grammar and this repository's
  grant, not from a live call. The `az role definition create` / `update` and
  `az role assignment create` paths added here have not been executed anywhere.

  **No core change is needed.** The core already treats gateway BGP depth as an optional
  capability and degrades; its documentation of the gap is why this was findable. AWS is
  unaffected — this is Azure RBAC grammar, and the AWS appliance grants no Azure role.
- **One Terraform-toolchain defence shipped without a mutation case
  ([#97](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/97)
  follow-up to [#107](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/pull/107)).**
  `TerraformToolchainPinTests.test_claude_md_names_the_single_source_of_truth` was the one
  assertion in that class with nothing proving it refuses anything, because the case was
  written after #107 was merged. `CLAUDE_MD_STOPS_NAMING_THE_SOURCE_OF_TRUTH` rewrites the
  convention out of `CLAUDE.md` while every mechanism stays intact, which is precisely the
  shape the cosign pin took: the sentence described two places while eight files carried the
  literal. The harness now holds **33** cases, and removing any one of the class's **14**
  assertions moves exactly its own cases and no others — checked by deleting each in turn.

- **The Terraform toolchain was unpinned: `setup-terraform` installed `latest`, and no
  root carried a provider lock file
  ([#97](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/97),
  the Azure half of
  [AWS #138](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/138)).**
  `hashicorp/setup-terraform` installs `latest` when `terraform_version` is omitted, and it
  was omitted at all seven uses (`000`, `210` ×3, `300`, `350`, `360`). The action's SHA pin,
  which this repository does carry, pins the *installer* and not what it installs. With no
  `.terraform.lock.hcl` at any root, `terraform init` also re-resolved providers against the
  registry on every run. Two runs of the same commit could therefore use a different Terraform
  minor and a different provider build, so a plan reviewed on Monday was not evidence about an
  apply on Friday. (Not the classic break: `210` carries no saved plan between its plan and
  apply jobs — it re-plans after approval — and the repository has no workflow artifacts at all.)
  - The CLI version is now declared **once**, in the new composite action
    `.github/actions/setup-terraform/action.yml` (Terraform **1.17.3**, matching the toolchain
    this programme's work is done on). All seven call sites became
    `uses: ./.github/actions/setup-terraform` and pass no `with:`, so there is one literal to
    bump rather than seven to keep equal — the failure mode `COSIGN_VERSION` demonstrated when
    a pin hid in a job's `env:` and drifted a release behind while every guard stayed green.
  - `.terraform.lock.hcl` is now tracked at each of the four roots
    (`environments/{dev,prod}/{platform,workload}`), generated with
    `terraform providers lock -platform=linux_amd64 -platform=windows_amd64` so both the
    GitHub-hosted runner and the development machine can verify every package.
  - **Removed `infra/terraform/modules/ai/.terraform.lock.hcl`**, the repository's only tracked
    lock file before this change. Terraform honours a lock file only at the ROOT it runs in, so
    that file pinned nothing while reading like protection — worse than having none. The
    providers it named (`azapi`, `azurerm`, `time`) are now locked where Terraform will actually
    read them, in the two workload roots that call the module.
  - `required_version` is left at `>= 1.9.0, < 2.0.0`. An exact CI pin beside a permissive
    range is deliberate: the range is a floor for anyone running Terraform locally or from
    another appliance checkout, while the composite action decides what CI runs. Narrowing it
    to one patch would break every local run on a different 1.x for no gain CI does not already
    have, and the guard asserts the CI pin satisfies every declared range.
  - Guarded by `TerraformToolchainPinTests` in `scripts/ci/test_workflow_regressions.py` and the
    new `scripts/ci/test_terraform_toolchain_pin_mutations.py` (32 mutation cases, 3 of which
    require the guard to stay quiet). The guard **discovers** roots from the tree — a directory
    with Terraform files that nothing calls as a local module — rather than listing paths, so a
    new `environments/<env>/<stack>` or a `.tf.json` root is covered the day it lands.

- **`320-publish-portal`'s environment choice had no default and described a
  routing it does not perform
  ([#98](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/98),
  the Azure half of
  [AWS #89](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/89)
  / [AWS PR #139](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/pull/139)).**
  1. **`default: dev` added**, matching `000`, `210`, `220` and the AWS
     sibling's `320`. A `workflow_dispatch` choice input with no default has no
     documented fallback to its first option on a REST dispatch that omits it,
     and an empty `inputs.environment` makes the job's
     `${{ inputs.environment == 'prod' && 'hub' || inputs.environment }}`
     resolve to the empty string, which fails the run at job start. Fail-closed
     by construction; no incident is being reported.
  2. **The description now says what the input selects.** It said "Client
     environment owning the portal storage account". It does not own it: the
     portal storage target is the `azure_storage_account` and `azure_container`
     inputs of the same dispatch form, and nothing derives either from the
     environment. What it does select is the GitHub environment the job runs
     under (`prod` → `hub`, the hook a reviewer gate attaches to), `ENVIRONMENT`
     — which `validate_client_config.sh` uses to assert that
     `vars.TFSTATE_RESOURCE_GROUP` is this environment's and that a `prod` run
     is on the default branch — and the shared `azure-environment-<env>` lock.
     The job name now shows the environment alongside the engagement.
  3. **The concurrency key is unchanged, and the AWS change is deliberately
     not mirrored.** AWS removed `inputs.environment` from its key because that
     group is private to its `320` and one repository-level bucket serves both
     selections, so splitting it destroyed the one-writer-per-prefix exclusion.
     Here the group is the estate lock, shared verbatim with `000`, `210`,
     `220`, `330`, `350` and `360`: the environment is what gives it any
     exclusion at all, and a publish opens a storage firewall window that a
     concurrent deploy, teardown or drift run in the same environment would
     move under. The comment above it claimed "one publish per engagement" and
     "a newer dispatch supersedes an in-flight one" — neither was true of the
     key it sat on — and now states the estate lock, the firewall-window reason
     for `cancel-in-progress: false`, and the residual that two dispatches
     naming one storage account under different environments can still race.
  4. **Nine guards added** to `scripts/ci/test_workflow_regressions.py`
     (`PublishEnvironmentIsChosenNotPinnedTests`), the sibling's section
     adapted to this appliance's facts and inverted where they differ: the
     estate lock must **keep** the environment here. The workflow sets are
     discovered from the tree rather than listed, so a sixth workflow growing
     an `environment` choice or the shared lock is guarded the moment it is
     written. Twelve mutations were run against the section and all twelve
     were caught.

- **`330-teardown` deleted whole resource groups unreviewed, under a job named
  for a tool it never ran
  ([#94](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/94),
  the Azure half of
  [AWS #134](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/134)
  / [AWS PR #137](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/pull/137)).**
  The teardown job was called `terraform destroy (<env>)` and ran
  `az group delete --name "$RG" --yes --no-wait`. No Terraform, therefore no
  plan, therefore nothing for a reviewer to read before an entire resource
  group went; and the name itself told two readers — one of them the author of
  #94 — that a plan had gated it.
  1. **The job is now `az group delete — workload resource group (<env>)`**
     (id `delete-resource-group`), with the reason written beside it: a
     resource-group delete sits above `prevent_destroy` and a `removed` block's
     `lifecycle { destroy = false }`, so Terraform's resource-level protections
     are bypassed on this path, not honoured.
  2. **The deletion is enumerated before it is approved.** The preflight job,
     which finishes *before* the deletion job's environment gate opens, lists
     every resource in the group into the run summary, names the data-bearing
     ones separately, and publishes a SHA-256 digest of the list. An approver
     now reads the resources, not a group name. The deleting step re-lists the
     group and refuses on any difference from the reviewed digest — in the
     same step as the delete, so there is no window between the check and the
     deletion. This is the Azure analogue of the sibling's "apply the saved
     plan, never a fresh destroy"; an inventory was chosen over converting the
     path to a real `terraform destroy` because the teardown must also work
     when the state is partial or gone (it clears the state blobs itself) and
     must take resources Terraform never managed, which the drift-cleanup job
     in this same workflow exists to prove.
  3. **A deletion that did not happen now fails.** `--no-wait` returns when the
     *request* is accepted. The step still starts the delete asynchronously,
     but polls `az group wait --deleted` and then reads the group back: the job
     succeeds only when the group is observably gone, and `az group wait`'s own
     exit status is not the success criterion. The same read-back was added to
     the optional state-backend deletion, which also got an inventory.
  4. **The resource-group name is derived once**, in preflight, and consumed
     downstream — the sibling's teardown kept a second hand-written copy of a
     fact its module already declared and it drifted silently (AWS #134).
  5. **A guard with negative tests.** `scripts/ci/test_workflow_regressions.py`
     gains 19 tests: no job may be named for a tool it does not run; every
     `az group delete` in the repository must be enumerated into the run
     summary beforehand and must read the group back afterwards and fail if it
     survives; `--no-wait` must be polled to a terminal state; the reviewed
     digest must be checked in the deleting step itself. Six of them execute
     the real shell bodies against a mock `az`. Twelve mutations were applied
     to a throwaway clone and all twelve were caught.
  Also corrected: `scripts/ci/test_refuse_destructive_plan.py` stated in three
  places that `330-teardown` runs `terraform destroy` or `terraform plan
  -destroy`. It never has in this repository. The conclusion it draws — that a
  `removed` block does not protect anything on the teardown path — holds for a
  stronger reason, now written down.
  **Not verified:** no teardown has been dispatched or simulated against Azure;
  there is no subscription wired to this checkout. Everything above is static
  reading plus shell executed against a mock CLI.
- **A rollback could target the release it was launched to get away from: a
  corrupt `latest.json` made the resolver fail open, and a pointer left by an
  earlier rollback made its exclusion a no-op
  ([#96](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/96),
  mirror of
  [AWS #136](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/136)).**
  `scripts/ci/resolve_rollback_target.py` excludes the currently deployed
  release by reading `.deployment-catalog/<env>/latest.json`. Two ways that
  failed, both ending in the same place — the rollback redeploys the release
  the operator is escaping from, finishes green having changed nothing, during
  the incident it was called for, on prod after a human has spent a `hub`
  approval, with the run summary reporting a clean catalog resolution.
  - **Fail open on a corrupt pointer (the reported defect).** `load()` returns
    `None` both for "the file is absent" and for "the file is present but
    unreadable", and the warning was guarded by `current is not None`, so it
    fired for exactly one of the ways the pointer can fail. A truncated, empty,
    half-written or syntactically broken pointer — and one that parses to `{}`,
    to `null`, or to something that is not an object — left **every** record
    eligible and printed nothing. The newest qualifying record then won, which
    after a successful `210` is normally the release already running.
  - **An exclusion that excluded nothing.** `210`'s "Persist release catalog
    entry" step has no `deploy_mode` condition and the manifest carries
    `deploy_mode: $DEPLOY_MODE`, so a successful **rollback** also overwrites
    `latest.json` — with a record whose run id is newer than every release in
    the catalog. Excluding "at or above the pointer's run id" then excluded
    nothing at all, and the second rollback of an incident resolved the
    release the first one escaped from while reporting that it had excluded
    the deployment running now. The running release is now identified by the
    **images** the pointer carries: a `release` pointer is its own answer, and
    anything else is matched to the release record carrying the same api and
    web references (the newest, when a release was deployed twice). A record
    that deploys those same images is never eligible either, whatever its run
    id.
  - **Every unknown state now refuses instead of guessing.** Absent,
    unreadable, not an object, no usable `workflow_run_id`, or images no
    release record carries: the resolver exits 1, names which state it hit,
    and says why resolving anyway would be worse than stopping.
  - **The refusal keeps rollback available, and cheap.** The resolver only runs
    when the `previous_*` references were left empty; naming
    `previous_api_image` and `previous_web_image` explicitly never selects a
    target from `latest.json` and never reaches the script, so that route is
    open at every moment. The refusal prints the newest promotion-ready
    candidates with their commits and three pinned references, in the step log
    and in the run summary, and says plainly that the release running now could
    not be identified and may be among them. A mistyped reference is refused
    loudly by `validate_image_ref`; a wrongly inferred one is not refused at
    all.
  - **No override flag and no dev/prod split**, deliberately. An exception is
    how a control comes back off by accident, and a control that behaves one
    way in dev is one the operator first meets in prod.
  - **The exclusion is now visible where the decision is taken.** The resolver
    writes `EFFECTIVE_ROLLBACK_EXCLUDED_RUN_ID` beside the three references,
    and `210`'s rollback summary — written in `policy-gates`, in time for the
    apply gate — says "excluding the release deployed now (run N)". If that id
    is missing while the references came from the catalog, `210` refuses: a
    catalog resolution whose exclusion cannot be shown is the state the defect
    produced.
  - **A `workflow_call` rollback passing only `previous_migrator_image` is now
    refused, not silently displaced** (finding 2 of the same issue). The
    resolver's `if:` in both `policy-gates` and `plan` tested api and web only,
    so that call ran the resolver and `MIGRATOR_IMAGE` took the catalog's
    migrator over the caller's, while the summary said no references were
    supplied. All three `previous_*` references must now be empty before the
    catalog chooses, and the half-filled call hits the existing hard error.
    `previous_migrator_image` is declared on `workflow_call` only and is falsy
    on `workflow_dispatch`, so the dialog's own rollback is unaffected. The
    documentation-only mitigation added in
    [#95](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/pull/95)
    is replaced by the behaviour it described.
  - Robustness, each with its own guard: a catalog record that parses to
    something other than an object, or whose `validation_checks` is not an
    object, is skipped rather than taking the whole resolution down; a record
    with no api or web reference is not a target rather than a `KeyError` at
    the write; a reference carrying a line break is refused rather than
    written to `$GITHUB_ENV`, where it would define variables for every later
    step of a job holding the deployment session; a reference that is not a
    string is coerced and refused downstream by name rather than raising; the
    catalog glob is sorted, so two records sharing a run id resolve the same
    way every time.
  - Guards: `scripts/ci/test_resolve_rollback_target.py` 20 → 49 tests,
    `RollbackDecisionPathTests` + 3. The two tests that pinned the fail-open
    (`test_an_unreadable_latest_pointer_leaves_every_record_eligible` and
    `test_a_latest_pointer_with_an_unreadable_run_id_excludes_nothing`) were
    **inverted, not deleted**: the scenarios they describe are still reachable
    and still need a guard, only the right answer changed.
  - `resolve_rollback_target.py` is shared with the AWS appliance and stays
    byte-identical; `210-deploy.yml`'s resolver condition is shared too. This
    change lands in both appliances in one change set.
- **The dispatch dialog's rollback could not reach the rollback-target resolver
  ([#31](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/31),
  mirror of
  [AWS #53](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/53)
  fixed in
  [AWS PR #135](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/pull/135)).**
  `scripts/ci/resolve_rollback_target.py` picks the newest approved, healthy,
  promotion-ready release out of `.deployment-catalog/<env>/`, and
  `scripts/ci/test_resolve_rollback_target.py` tested it — but the script only
  ran in the `plan` job, and the `policy-gates` job, which runs first, rejected
  a rollback whose `previous_api_image` / `previous_web_image` inputs were
  empty. The resolver was therefore unreachable from the dispatch dialog:
  well-tested dead code. Nothing was testing *reachability*, which is why the
  defect survived a tested script.
  1. **The resolver now runs in `policy-gates` too**, before the gate that used
     to reject the run, under a condition identical to the `plan` job's. The
     gate reads `${EFFECTIVE_*_IMAGE:-$PREVIOUS_*_IMAGE}` rather than the
     inputs alone, so a catalog-resolved target satisfies it.
  2. **A half-filled dialog is refused, not half-resolved.** The pre-existing
     condition fired when *either* reference was empty, so pasting one and
     leaving the other blank would have let the resolver overwrite the pasted
     one. Both jobs now resolve only when **both** are empty; one without the
     other is a hard error naming the valid forms.
  3. **The release that is currently deployed is no longer a rollback target.**
     The resolver reads `latest.json` and keeps only records older than the
     running `workflow_run_id`; "roll back" to the thing already running is a
     no-op dressed as a recovery.
  4. **The chosen target is printed before the apply gate**, as a run-summary
     table naming each pinned digest reference and whether it came from the
     catalog or from the inputs. On `prod` the `policy-gates` job itself runs
     under the `hub` environment, so its reviewer approves before that summary
     exists; the table is read by the *apply* reviewer.
  5. **An Azure-only second cause, found while porting.** The `plan` job set
     `CATALOG_DIR: $GITHUB_WORKSPACE/.deployment-catalog/<env>`. A workflow
     `env:` value is expanded by the expression evaluator, never by a shell, so
     the resolver received those literal characters, globbed a directory that
     does not exist and exited 1 on every record. It is
     `${{ github.workspace }}` now — matching the AWS copy — and a new guard
     asserts it in both jobs. The defect was unobservable before this change,
     because `policy-gates` rejected the run before `plan` ever started.
  6. `scripts/ci/resolve_rollback_target.py` is byte-identical with the AWS
     appliance's copy again, as its docstring requires. Both copies hashed
     `51bb045c4482c7292fdecbbc4cf14304ff8e0241408cee6d1ed2daa15cf34607` before
     AWS PR #135 and
     `920871d3e007b94b0f38b4bd2982b1a288e842c12578a2f252967685037f0a29` after
     this change. Nothing in CI compares the two repositories; it is a human
     step at merge time.
- **The 210 rollback decision path was not exercised at all
  ([#63](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/63),
  AZURE ARCH-20, from CORE T-716; mirror of
  [AWS #102](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/102)).**
  A real rollback cannot be driven against Azure from CI and must not be, so
  what is covered is the *decision*: which references a rollback resolves,
  which it refuses, and whether the guards can be reached.
  `scripts/ci/test_resolve_rollback_target.py` goes from 4 cases to 20, and a
  new `RollbackDecisionPathTests` in
  `scripts/ci/test_workflow_regressions.py` (28 cases) executes 210's two
  image-resolution steps **as written**, under `bash`, with `jq` stubbed on
  `PATH` — not by grepping them. Twelve mutations were applied one at a time
  and each makes the named tests fail; three of them were found only because an
  independent review noticed the first nine all drove the `plan` job's copy of
  `validate_image_ref` and left the `policy-gates` copy unguarded.
  **This proves the resolver and the guards behave; it does not prove a
  rollback succeeds against Azure.** The execution half of `210` — Terraform,
  the Container Apps update and the post-deploy probes — stays unexercised and
  needs a deployed environment plus its own authorization.

### Security
- **The secrets-on-a-command-line guard's safe-value exemption read the whole command, not
  the flag's value** (issue
  [#90](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/90),
  found by an independent review while the AWS appliance ported this guard,
  [AWS #127](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/127)).
  `scripts/ci/test_no_secrets_on_command_lines.py` tested its reference exemption with
  `_flag_value(code, match.end())`, and `_flag_value` returned the rest of the command,
  following line continuations to its end; `SAFE_VALUE_PREFIX` was unanchored besides. One
  `keyvaultref:` / `secretref:` / `identityref:` anywhere later on a command therefore
  excused **every** plaintext credential flag before it, so

      az containerapp update --secrets "db-url=$DB_URL" --registry-password "$T" \
        --secrets "other=keyvaultref:https://v.vault.azure.net/secrets/x"

  was clean under the guard while leaking a database URL and a publish-capable Docker Hub
  token into argv. Five such shapes were confirmed clean against the pre-fix code and are
  now fixtures. The fix:
  - `_flag_values` returns only the flag's **own** value(s) — the `=value` form, or the
    following tokens up to the next flag, an unquoted shell operator, or the end of the
    command — with line continuations stepped over. **Both spellings go through the same
    loop:** an interim draft gave the `=` form a one-token shortcut, which reopened the same
    bypass on that path — a reference in the `=` form followed by a second, plaintext pair
    as a separate word went clean — and an independent review caught it before merge.
  - Quoting is resolved by a character scanner, not by deleting every quote character. The
    naive unquote collapsed `"a=secretref:b"$DB_PASSWORD` — one argv element whose tail is a
    password — into a string that satisfied the anchored prefix. A token that concatenates a
    quoted and an unquoted run is now reported as unreadable, and unreadable is not exempt.
    A flag whose value cannot be read at all is likewise reported rather than excused.
  - The exemption is scoped to `SAFE_VALUE_FLAGS` (`--secrets`), the flag for which Azure
    documents a reference form, in the same spirit as `--value` being scoped by
    `VALUE_FLAG_COMMANDS`. A `keyvaultref:`-shaped value on `--account-key`, where Azure
    reads the whole string as the key, no longer buys an exemption.
  - `SAFE_VALUE_PREFIX` is anchored, and a separate assertion pins the `^` on the pattern
    itself: `_is_safe_reference` uses `re.match`, which anchors regardless, so without that
    assertion the anchor rested on one method name and a later edit back to `re.search`
    would have silently reopened the bypass.
  - `_is_safe_reference` judges **every** comma-separated part of a value after its
    `name=`, because a Key Vault entry is
    `<SECRET_NAME>=keyvaultref:<URI>,identityref:<IDENTITY_ID>` and `--secrets` takes a
    space-delimited set of such pairs
    ([Manage secrets in Azure Container Apps](https://learn.microsoft.com/en-us/azure/container-apps/manage-secrets),
    read 2026-12-12). One plaintext part makes the whole value a finding. This is a
    deliberate, documented divergence from the AWS port, which judges a single token: the
    multi-pair grammar is the Azure CLI's, and the rule here is strictly stricter, never
    looser.
  Re-running the guard over `.github/workflows/` produced **no new finding** — the only
  credential-flag occurrence in the tree is `pipx environment --value PIPX_BIN_DIR`, which
  `VALUE_FLAG_COMMANDS` already scopes out — so the over-broad exemption was not hiding a
  real leak. Also corrected: the `CREDENTIAL_NAME` comment claimed whole-word matching the
  pattern has never done.

- **`removed { lifecycle { destroy = false } }` protects the deploy path only, and the
  comment that said otherwise is corrected and now guarded** (issue
  [#87](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/87),
  sibling of [AWS #118](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/118)).
  `scripts/ci/test_refuse_destructive_plan.py`'s `test_protected_type_forget_allowed`
  carried a comment reading "the object leaves state and survives", which reads as a
  promise the block does not make. HashiCorp documents `destroy = false` as removing the
  resource "from state without destroying the actual resource"
  ([removed block reference](https://developer.hashicorp.com/terraform/language/block/removed),
  read 2026-12-12) and says **nothing** about `terraform plan -destroy`. Reproduced here on
  **Terraform v1.17.2** against a hand-written state in a throwaway directory: the same
  address plans as `["forget"]` under `terraform plan` and `["delete"]` under
  `terraform plan -destroy`. `refuse_destructive_plan.py` runs only on `210-deploy`'s two
  saved plans; `330-teardown` runs the destroy and the guard never sees it. The comment now
  states the asymmetry with the reproduction behind it, a
  `test_a_delete_on_the_same_protected_type_is_still_refused` case pins the other half, and
  a new `removed_block_findings` check fails the build on any `removed` block in
  `infra/terraform/` whose adjacent comment does not state the teardown caveat. This
  repository currently has **no** `removed` block (58 `.tf` files), so the check is
  preventive — it exists so the first one anyone adds cannot inherit unearned trust.

### Added
- **`scripts/ci/test_guard_wiring_contract.py` — every guard stays wired and able to fail**
  (issue [#87](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/87)
  question 1, the cloud-agnostic half of AWS's `test_origin_protection_contract.py`). Every
  `scripts/ci/test_*` file, Python and shell, must have its own real invocation in
  `300-validate.yml` in a step that can still fail the build. Findings: `continue-on-error`
  (any truthy value, including an `${{ }}` expression) or an `if:` condition **on the step
  or on the job that holds it**; a swallowed exit status on the invoking line (`|| true`,
  `|| :`, `|| exit 0`, `; true`, with or without a trailing comment); and `bash -n` in place
  of `bash` for a shell guard. The job level is the one that matters most and the one an
  interim draft missed — a single `continue-on-error: true` under `repository-guardrails`
  disables every guard at once while each `run:` stays intact — so the workflow is parsed
  with PyYAML rather than sliced as text, and the step runs after the PyYAML install.
  `REQUIRED_GUARDS` additionally names the guard files that close a named finding, because
  the inventory is otherwise read from the directory it polices and a file deleted together
  with its step would leave no trace. All 18 existing guards were already wired; the
  exposure closed is that any of them could have been switched off with no Terraform edit
  and a green build. It also pins the `README.md` phrases carrying the private-origin design
  and its limits. **Not proven by it:** anything live, what any other guard asserts, whether
  the job is reachable from the workflow's triggers, or whether `300-validate` is a required
  check on the branch — branch protection lives outside the tree. It also does not protect
  its own step: delete that and nothing checks wiring. "Cannot be switched off in the usual
  ways" is the honest claim, and it is what the README now says.
- **README:** the private-origin section now states that its guard, and every other guard in
  `scripts/ci/`, is a required, non-neutralizable step of `300-validate`
  (issue [#87](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/87)
  question 3).

### Notified
- The #90 / #87 work above edits `300-validate.yml`, changes two `scripts/ci/` guards and
  adds a third, which `CLAUDE.md` makes shared surface. Sibling notifications are open and
  on the CNA Total Workboard:
  [AWS appliance #133](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/133)
  and [core #227](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/issues/227).
  Nothing in this change touches contract items 1–5.
  - **For AWS, #90 needs no change** — the AWS copy was already correct; it is where the
    Azure defect was found. The AWS issue says so explicitly rather than filing busywork,
    and asks only whether any AWS CLI credential flag takes more than one value (if none
    does, the single-token form there is right and nothing should be ported).
  - **For AWS, the `removed`-block caveat probably does need action**: AWS carries two real
    `removed` blocks over `aws_cloudwatch_log_group` (AWS #118) and this appliance carries
    none.
  - Also reported to AWS: the **job-level** `continue-on-error` / `if:` gap, which the AWS
    original `test_origin_protection_contract.py` still has. It was found by the review of
    this change and is fixed here; fixing it only here would have been silent drift.
  - Open and **not** turned into an issue by this change set: `refuse_destructive_plan.py`
    runs only on `210-deploy`'s two saved plans, so `330-teardown`'s `terraform destroy` is
    unguarded. That is a real gap in both appliances and wants its own board item.

### Notified (earlier change set)
- The preflight and CI-guard work below edits `100-validate-prereqs.yml` and
  `300-validate.yml` and adds two `scripts/ci/` guards, which `CLAUDE.md` makes
  shared surface. Sibling notifications are open and on the CNA Total Workboard:
  [AWS appliance #130](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/130)
  — which carries a **confirmed** matching defect, an `::error::` on the AWS deploy-write
  policy check with no `exit 1`, so that workflow passes while reporting that
  `terraform apply` will be denied — and
  [core #224](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/issues/224),
  notification only. Nothing in this change touches contract items 1–5.

### Fixed
- **Workflow `100` warned forever about a role the bootstrap grants to nobody** (issue
  [#47](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/47),
  AZURE ARCH-04). The Azure access check looked for **User Access Administrator** at
  subscription scope and warned when it was absent.
  `scripts/Initialize-CnaGitHubSecrets.ps1` grants that role to no identity — it says so in
  a comment, and it actively removes any left over from an older run — so every correctly
  bootstrapped client saw a permanent false warning, which trains an operator to ignore the
  preflight. The check is gone. In its place, `100` now states the identity model it is
  testing and tests both halves of it:
  - The **shared** identity. `100` carries no `environment:` key, so GitHub resolves the
    repository-level `AZURE_CLIENT_ID` secret, which the bootstrap sets to the
    "CNA Assessment Tool - Main" service principal and grants exactly one subscription-scope
    role, `Contributor`. A missing `Contributor` is now **fatal**: it previously printed an
    `::error::` annotation and fell through with no `exit 1`, so the step reported a failure
    and passed. Workflow `000` creates the Terraform state resource group, storage account
    and container as this identity and cannot do any of it without that role.
  - The **deploy** identity, which nothing checked before and which is the one that actually
    runs Terraform. `210`'s plan and apply carry an `environment:` key and so resolve the
    environment-scoped `AZURE_CLIENT_ID` (the Dev or Prod service principal), whose roles
    the bootstrap grants at the workload resource group, with
    `Role Based Access Control Administrator` in place of User Access Administrator. `100`
    cannot read an environment-scoped secret, so it cannot name that principal; it checks
    the scope instead — that the role exists on `rg-cna-<env>-<region_short>` at all. A
    resource group that does not exist is an environment nobody has bootstrapped yet, and
    is reported as a warning, since the bootstrap handles one environment per run.
  Both failures and the provider check now share one `exit` at the end of the step, so an
  operator sees every problem in a single run. Role semantics were read off the Microsoft
  built-in roles reference on 2026-12-12 rather than recalled: `Contributor` excludes
  `Microsoft.Authorization/*/Write` and `/Delete` but not the reads, so it can run
  `az role assignment list`; `Role Based Access Control Administrator` carries
  `roleAssignments/write` and `/delete` and nothing else of `Microsoft.Authorization/*`,
  which is why the bootstrap prefers it.
- **The preflight's role lookups no longer depend on Microsoft Graph, which they have no
  permission for.** An independent review of the fix above caught the defect it would
  otherwise have introduced: the existing lookup used `az role assignment list --assignee
  <app id>`, which resolves the assignee through Microsoft Graph, and
  `Initialize-CnaGitHubSecrets.ps1` states that the deploy pipeline "has no Graph
  app-management rights" and grants it no Graph permission at all. That lookup therefore
  returns nothing whether or not the role is assigned — harmless while it only printed a
  warning, and a hard false failure the moment it became fatal. Microsoft documents the
  remedy: `--assignee-object-id` "to bypass Microsoft Graph query in case the logged-in
  account has no permission", with `--fill-principal-name false` for the form that "does
  not query Microsoft Graph"
  (<https://learn.microsoft.com/cli/azure/role/assignment>, checked 2026-12-12). So the
  bootstrap now publishes each deploy principal's **object id** —
  `AZURE_SHARED_PRINCIPAL_OBJECT_ID`, and `AZURE_DEV_PRINCIPAL_OBJECT_ID` /
  `AZURE_PROD_PRINCIPAL_OBJECT_ID` for whichever environment the run targets — as GitHub
  *variables* (an object id is a directory identifier, not a credential), and `100` reads
  them. Every lookup is by object id and identity-scoped, which also means the deploy
  identity's resource-group check now tests the principal rather than merely the scope.
  A variable still at `"none"` means the client has not re-run the bootstrap since this
  existed: that is reported as **unverified**, never as a failure, because the install may
  be perfect. `scripts/ci/test_prereq_role_checks.py` fails the build on a bare
  `--assignee`, on a missing `--fill-principal-name false`, on a variable `100` reads that
  the bootstrap never writes, and on an unpublished object id being treated as a failure.

  > **Before your first deploy after this change:** re-run
  > `scripts/Initialize-CnaGitHubSecrets.ps1` once per environment. Until you do, workflow
  > `100` reports the role checks as unverified rather than green. A client bootstrapped
  > before the least-privilege refactor — subscription Contributor on the environment
  > identity, no `Role Based Access Control Administrator` on the workload resource group —
  > will see that check fail once the object ids are published, which is correct: that
  > client cannot run `210` apply until the bootstrap is re-run.
- **`manage_diagnostic_settings` was advertised as a switch that nothing turned** (issue
  [#85](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/85)).
  Read against the tree, the Terraform half of the report does not hold and the workflow
  half does. `modules/observability` is the only module that declares the variable and it
  does act on it: `local.managed_diagnostic_targets` gates
  `azurerm_monitor_diagnostic_setting.target` — the repository's only one — and
  `time_sleep.diagnostic_settle`, and all four roots declare the variable and pass it. That
  chain has worked since the bootstrap commit, so the variable is kept, not removed. What
  was genuinely inert sat one layer up: `210-deploy`'s `policy-gates` job exported the ALZ
  detection decision as a job output that **no job read**, `210` never exports
  `TF_VAR_manage_diagnostic_settings`, and so `ALZ_DIAGNOSTICS_MANAGE` — which every
  variable description named as the way to turn diagnostics on — reached nothing. The
  non-wiring is deliberate: the detection runs as the deploy identity, which cannot read a
  management-group-scoped ALZ policy assignment and therefore false-negatives, which would
  re-enable Terraform-managed diagnostics exactly where they must stand down. So the dead
  job output is removed, the detection step is labelled advisory-only in `210` and in
  `scripts/ci/detect_alz_diagnostic_policies.sh`, and the five variable descriptions now
  say the truth: the only way to turn diagnostics on is to export
  `TF_VAR_manage_diagnostic_settings=true` on that root's plan and apply steps. The
  platform roots' reasoning for the `false` default — a governed ALZ `setByPolicy-*`
  DeployIfNotExists assignment owns diagnostics, and managing our own races its
  remediation — is unchanged and carried into the new wording. The independent review
  found that the first pass had corrected only the text an agent reads: the detection
  script's two `::warning::` annotations and its step-summary "Override" row, and
  `README.md`'s variable table, all still told the operator that
  `ALZ_DIAGNOSTICS_MANAGE=true` makes Terraform manage diagnostics. Those four are
  corrected too, and the guard that missed them was rewritten (below).

### Added
- **`scripts/ci/test_prereq_role_checks.py`**, wired into `300-validate`, compares the two
  files that issue #47 shows were never compared. It parses every
  `az role assignment list` in `100-validate-prereqs.yml` (joining backslash continuations
  and expanding plain shell assignments, so a scope built from `WORKLOAD_SCOPE="..."` is
  read rather than silently dropped) and every `New-DeployServicePrincipal` grant in the
  bootstrap, then asserts: every role checked at subscription scope is one the bootstrap
  grants the shared identity there; every role checked at a workload resource-group scope
  is one it grants the deploy identity there; `100` checks at least one role in each scope;
  User Access Administrator is checked nowhere; every `::error::` about a role assignment
  sets `ACCESS_FAILED=1` on the next line, per annotation rather than once per file; every
  scope is classifiable offline; and every role display name is spelled as Azure spells it,
  since `az role assignment list --role` matches the display name and a misspelling returns
  nothing and reads as "not assigned"; no lookup uses a Graph-dependent bare `--assignee`;
  every lookup passes `--fill-principal-name false`; an unpublished object id is reported
  as unverified rather than failed; the bootstrap writes every object-id variable the
  workflow reads; and the workflow's `rg-<name>-` derivation still matches the bootstrap's.
  Mutation-proved against **twelve** injected regressions, each caught, each followed by a
  clean re-run: re-adding the UAA check, reverting to `--assignee`, dropping
  `--fill-principal-name false`, failing instead of reporting unverified, downgrading the
  fatal branch to a warning, dropping `ACCESS_FAILED` from the exit condition, deleting the
  resource-group check, checking `Owner` there instead, misspelling a role name, making a
  scope unreadable offline, drifting the resource-group prefix from the bootstrap's, and
  stopping the bootstrap publishing an object id the workflow reads.
- **`scripts/ci/test_diagnostic_settings_wiring.py`**, wired into `300-validate`, is the
  guard issue #85 asked for and the one that would have caught what was actually broken. It
  asserts that every module declaring `manage_diagnostic_settings` both reads it and
  declares an `azurerm_monitor_diagnostic_setting` for it to gate; that
  `local.managed_diagnostic_targets` stays conditional on the flag and that the resource
  iterates the gated map rather than `var.diagnostic_targets`; that every root declaring the
  variable passes it on; that no workflow exposes a `manage_diagnostic_settings` job output
  nothing reads; and that no file presents `ALZ_DIAGNOSTICS_MANAGE` as a way to set the
  Terraform input while no workflow exports `TF_VAR_manage_diagnostic_settings`. Each
  assertion is preceded by a discovery check, because all of them pass on an empty file set.

  The last of those assertions was rewritten after the independent review broke it in one
  attempt. Its first version matched two literal strings — the pre-fix wording of the five
  variable descriptions — so the same falsehood in new words passed, and three such claims
  were live in the change set at the time. It now works per **sentence** (these
  descriptions are single very long lines, so a disclaimer at one end was excusing a false
  claim at the other), searches `README.md` and `CLAUDE.md` as well as the Terraform,
  workflows and the detection script, and **fails** rather than `skipTest`s when a workflow
  starts exporting `TF_VAR_manage_diagnostic_settings` — a skip still exits 0, which would
  have let the misleading wording return under a green `300-validate`. The job-output scan
  now resolves `needs.<job>` per workflow file rather than across all of them.
  Mutation-proved against **nine** injected regressions, each caught, each followed by a
  clean re-run: an ungated target map, a root that stops passing the flag, the dead job
  output restored, the old wording restored, the variable renamed out of the only module
  that declares it, a reworded false claim in a variable description, the same in the
  detection script's operator warning, the same in `README.md`, and the
  `TF_VAR_manage_diagnostic_settings` export that used to silence the whole assertion.
- **`scripts/ci/test_frontdoor_viewer_header_strip.py`** (33 tests), wired into
  `300-validate` as its own step. It asserts that some `azurerm_cdn_frontdoor_rule`
  deletes both `X-Azure-SocketIP` and `X-Azure-ClientIP` from inbound requests, that
  nothing Appends or Overwrites either header, that no rule at or before the strip's
  `order` stops evaluation, that **every** `azurerm_cdn_frontdoor_route` binds the rule
  set carrying the strip, and that the two Microsoft Learn pages the Delete decision
  rests on are still cited next to the code with the date they were read. It is
  whitespace- and layout-insensitive (a brace-matching lexer that ignores comments,
  strings and heredocs), and it fails rather than passing vacuously on a tree with no
  route. Twenty-six negative self-tests prove each assertion fires, including the
  Overwrite-with-`{socket_ip}` near-miss, a commented-out Delete, and a second rule set
  whose name merely *prefixes* the real one's; the remaining seven are acceptance cases
  over the tree as it stands.
- **`scripts/ci/test_no_secrets_on_command_lines.py`** (44 tests: 34 negative, 10
  acceptance), wired into
  `300-validate` as its own step. Over every `run:` body in `.github/workflows` it
  rejects a credential-shaped `${{ secrets.* }}` interpolation (`AZURE_SUBSCRIPTION_ID`
  and `AZURE_CLIENT_ID` are identifiers, not credentials, and are not matched) and any
  of the `az` flags that carry a credential — `--registry-password`, `--password`,
  `--secrets`, `--client-secret`, `--account-key`, `--sas-token`, `--admin-password`,
  `--certificate-password`, `--connection-string`, and `--value` on
  `az keyvault secret set` — while accepting the safe `--password-stdin` and the
  indirection forms `keyvaultref:`, `secretref:` and `identityref:`, which name a secret
  rather than carry one. It also asserts the migration job is created from a quoted
  `--yaml` `mktemp` manifest with both a trap and an explicit removal. Beyond the static
  checks it **executes** the real manifest-building shell sliced out of `210-deploy`
  with a password containing a single quote, a double quote, a backslash, a space, a
  `#` and a `:`, parses the YAML back, and asserts every secret round-trips byte for
  byte and that no value is written as a plain `env` entry. Scope is stated in the
  docstring: `scripts/Initialize-CnaGitHubSecrets.ps1` still passes `--account-key`, and
  is recorded there as out of scope rather than silently excused, because it runs on the
  operator's own machine.
- **`scripts/ci/test_least_privilege_rbac.py`**, wired into `300-validate`, fails CI on the two
  shapes fixed below. It rejects any `azurerm_role_assignment` granting a role that can itself
  create role assignments (Owner, User Access Administrator, Role Based Access Control
  Administrator) without a `condition`; it asserts that the bootstrap sends a condition, a
  `--condition-version "2.0"`, and clauses for **both** the create and the delete action; it
  compares the role definition IDs in that condition against the roles the Terraform in this
  repository actually assigns, in both directions, so adding a fifth `azurerm_role_assignment`
  fails the build here instead of failing an apply with `AuthorizationFailed`; and it asserts
  that the discovery script's tenant-wide enumeration sits behind an explicit switch. A role
  named by an expression rather than a literal cannot be judged offline, so it is reported
  rather than passed, and a deliberate case is stated with a
  `# rbac-condition-exception(<resource name>): <reason>` comment. Every assertion was proved
  non-vacuous against the pre-fix tree: four failures for the unconditioned bootstrap, three
  for the tenant-wide discovery script, and one each for an injected unconditioned `Owner`
  assignment, an expression-named role, and an allow-list that drops a role Terraform assigns.
- **Azure Monitor alerting, which this appliance had none of** (issue
  [#80](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/80),
  mirroring the sibling's AWS ARCH-08 /
  [AWS #119](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/pull/119)).
  The audit the issue asked for found none of the three AWS defect shapes here, for one
  reason: the observability module declared no alert, no action group and no dashboard at
  all. It shipped diagnostic settings and virtual-network flow logs, which record, and
  nothing that tells a person. `modules/observability/alerts.tf` now declares an
  `azurerm_monitor_action_group` and seven `azurerm_monitor_metric_alert` rules —
  PostgreSQL CPU, storage and availability, Front Door 5XX rate and origin health, and a
  restart-count alert for each container app — and both workload roots pass the four
  target ids and the recipient. Each metric's namespace, name, aggregation and operator
  was read off the Microsoft metric reference on 2026-12-12 rather than assumed, because
  `terraform validate` cannot check a metric name: the two restart alerts aggregate
  `RestartCount` with `Maximum`, not `Total`, since Microsoft documents it as the
  cumulative count since a replica was created and summing a cumulative counter over the
  window would leave the alert permanently firing after one old restart. This is declared
  configuration: nothing has been applied, so no alert has fired and no delivery has been
  observed.
- **`CNA_ALARM_NOTIFICATION_EMAIL`**, the deploy-time repository variable carrying the
  recipient, named identically to the sibling appliance's so the two are configured the
  same way. It is wired on *every* workload plan path — both in `210-deploy` and in
  `350-drift-dev` and `360-drift-prod` — because wiring deploy alone would make every
  drift run report the address as a change. The default is empty on purpose: the action
  group is created and every alert points at it either way, so an appliance a customer
  deploys without an address still applies and still raises alerts, it just delivers none.
  It must be a role or distribution address; an individual's would be personal data in the
  CI log and in the plan.
- **`scripts/ci/test_alarm_delivery.py`** (42 tests), wired into `300-validate`. Ported
  from the sibling's guard of the same name: the lexer, the `local` / ternary resolution
  and the reachability evaluator are reused, the resource types, the metric table and the
  pinned module arguments are Azure's. It fails the build if any alert has no action or an
  action that can resolve to null or an empty collection, if any alert or the action group
  is unreachable under a workload root's own defaults, if a root stops passing one of the
  pinned arguments or passes a literal where a module output belongs, if the receiver
  becomes a literal address, if an alert's metric namespace, name, aggregation or operator
  drifts from the table read off the Microsoft metric references on 2026-12-12, or if any
  of the four workload plan paths stops passing the address. That last check is anchored
  to the step rather than counted over the file: a workload plan step is one that runs
  `terraform plan` with a working directory ending in `/workload`, its own or its job's
  default, and all three lines must be inside that step — counting them file-wide passed
  when they all sat in the platform step, and passed on a commented-out line. An
  expression outside its grammar is reported as `CANNOT RESOLVE OFFLINE` and fails; it
  never passes quietly.
- **`scripts/ci/test_database_tier_network.py`** (40 tests), wired into `300-validate`
  (issue [#78](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/78),
  mirroring
  [AWS #115](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/pull/115)).
  It keeps the two techniques of the AWS guard — resolve a value arriving through a
  variable to that variable's declared default, and report what cannot be resolved offline
  instead of passing it — and pins Azure's shapes: the database NSG is attached to the
  database subnet, no Allow rule on it reaches `Internet`, `*`, `0.0.0.0/0`, `::/0`,
  `AzureCloud` or a regional form of it, or the `0.0.0.0/1` + `128.0.0.0/1` split, the deny
  exists below Azure's own 65001 default, the two allows Microsoft documents exist at
  priorities that beat the deny, the inbound 5432 return path exists above the inbound deny
  (checked separately, because the egress checks filter to the Outbound direction before
  their first assertion and so cannot see it), the delegated subnet declares
  `Microsoft.Storage` in `service_endpoints`, no route table is associated with the
  database subnet, no rule admits the database tier to the private-endpoint subnet, and the
  private endpoint set matches a table that records the consumer of each.
- **`scripts/ci/test_workload_root_parity.py`**, wired into `300-validate`, fails CI on the
  two shapes fixed below: a workload root that passes `diagnostic_targets` to the
  `observability` module without `manage_diagnostic_settings` (always wrong — the targets
  cannot take effect), and a divergence between the workload roots on a flag that decides
  whether a resource is created at all. The second check is narrow on purpose: it compares
  only the flags named in the script's `PARITY_FLAGS` (today `chat_deployment_enabled`),
  because the roots differ by design on size, retention and naming, and a general "dev must
  equal prod" rule would be false. A deliberate divergence is still allowed when a
  `# parity-exception(<flag>): <reason>` comment states why. Both checks were proved
  non-vacuous against the pre-fix tree, where they report all three defects (each root's
  missing flag, and the chat deployment).

### Fixed
- **A viewer could supply the header the core's break-glass rate limiter trusts**
  (AZURE ARCH-17, issue
  [#60](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/60);
  the Azure half of the class the AWS sibling closed as ARCH-27 by pinning
  `xff_header_processing_mode = "append"` on its ALB). The core keys its local-admin
  rate-limit bucket on `X-Azure-SocketIP` when `CNA_APPLIANCE_CLOUD` is `azure` — the
  only header it reads for a client address on this cloud
  (`apps/cna-web/lib/trusted-client-ip.ts`, `TRUSTED_EDGE_BY_CLOUD.azure`). Front Door
  strips only `X-FD-*` from a viewer request
  ([protocol support for HTTP headers](https://learn.microsoft.com/azure/frontdoor/front-door-http-headers-protocol),
  read 2026-12-12), so a viewer could contribute to that header and manufacture a fresh
  bucket per request. `modules/security` now declares an
  `azurerm_cdn_frontdoor_rule_set` with one rule that **deletes** `X-Azure-SocketIP` and
  `X-Azure-ClientIP` from every inbound request, and the route binds it. Delete, not
  Overwrite with `{socket_ip}`: Microsoft does not document whether a rule set runs
  before or after Front Door appends its own value, and Delete is the only action that
  cannot leave a viewer-influenced value either way — the reasoning for both orderings is
  written out above the resource.
  **Read this before the first deploy.** Delete is safe but not free. If Front Door's
  rule sets run *after* it sets `X-Azure-SocketIP`, the header reaches the origin absent,
  the core falls into its `edge-absent` bucket, and every break-glass attempt from
  everyone shares one 3-per-hour key — a control that is hard to use and trivial for an
  outsider to exhaust. If they run *before*, Front Door re-adds the header and the
  trusted 5-per-15-minutes-per-address path works as intended. Which of the two happens
  is an observation nobody has made yet, so the first deployment of this change must
  check an origin request for the header and, if it is missing, move to an Overwrite rule
  (`{socket_ip}`) placed after whatever sets it. Issue
  [#88](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/88)
  carries that step, with the exact observation to make and both outcomes written out.
  **Not verified:** no request has been made through a real Front Door; this appliance has
  never been deployed.
  **Issue #60 is only partly answered by this change.** Its action 1 (strip the
  viewer-suppliable client-IP headers) is done. Action 2 — validating `X-Azure-FDID` at
  the origin so a request that bypasses this Front Door profile is refused — is not, and
  belongs with ARCH-11 / issue
  [#54](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/54).
  Action 3 — treating `CNA_APPLIANCE_CLOUD` as security-relevant input now that it selects
  which header is trusted — is not addressed here either; it is a core concern
  (`apps/cna-web/lib/trusted-client-ip.ts`) rather than an appliance one, and is filed as
  core issue
  [Core #223](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/issues/223).
  Do not read this issue's closure as covering either.
- **`210-deploy` passed the Docker Hub token and the database URL on the `az` command
  line** (AZURE ARCH-19, issue
  [#62](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/62)).
  The migration job was created with `--secrets db-url=$DB_URL` (unquoted, so a password
  containing a space or a glob character silently split) and
  `--registry-password "${{ secrets.DOCKERHUB_TOKEN }}"`, which GitHub substitutes
  textually before the shell runs: both values ended up in `az`'s argv. What that costs,
  stated precisely: `/proc/<pid>/cmdline` is world-readable, so the values were visible
  to any uid on the host for the life of the process, and they are what a `ps` snapshot,
  a process-auditing agent or a diagnostic collector captures. A manifest does not stop a
  process running as the *same* uid — that one can read the environment and a 0600 file
  too — so this closes the cross-uid and snapshot exposure, not a hostile step in the
  same job. Managed identity was checked and
  does not apply — `--registry-identity` authenticates to an **Azure Container Registry**
  with `acrpull`
  ([az containerapp job registry](https://learn.microsoft.com/cli/azure/containerapp/job/registry),
  read 2026-12-12) and Docker Hub is not one. The job is now created from a `--yaml`
  manifest built by the step, the pattern the connectivity probe above it already used:
  the credentials travel in `configuration.secrets` and reach the container through
  `secretRef`, the file comes from `mktemp` and is removed by an EXIT trap as well as
  explicitly. The same change fixes a third defect found on the way —
  `--registry-username "$DOCKERHUB_NAMESPACE"` read a variable the step never defines
  (its `env:` binds `DOCKERHUB_USERNAME`), so the registry username was always empty.
- **`000-bootstrap-backend` passed the storage account key on the `az` command line.**
  Same class, found by the new guard. `az storage container show`/`create` document
  `AZURE_STORAGE_KEY` as the environment form of `--account-key`
  ([az storage container](https://learn.microsoft.com/cli/azure/storage/container), read
  2026-12-12), so the key is exported for those two calls instead. Same authentication,
  no argv exposure. `scripts/Initialize-CnaGitHubSecrets.ps1` still passes
  `--account-key` and is deliberately out of scope — it runs on the operator's own
  machine, not a shared runner — which the guard's docstring records rather than
  silently excusing.
  The guard itself is mirrored to the sibling as
  [AWS #127](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/127),
  on the CNA Total Workboard. That repository has no instance of the defect today —
  every `${{ secrets.* }}` there is an `env:` binding, checked while preparing this
  change — so the mirror is preventive, and the issue says so to stop a future reader
  inferring a fixed defect.
- **The Front Door WAF ran a Default Rule Set that could no longer create the policy**
  (board issue #75; the Azure half of the class the AWS sibling calls ARCH-26/ARCH-27).
  `modules/security` carried `type = "DefaultRuleSet"` with `version = "1.0"`. Microsoft's
  [managed ruleset support policy](https://learn.microsoft.com/en-us/azure/web-application-firewall/ruleset-support-policy),
  Front Door pivot, read 2026-12-12, gives DRS 1.2, 1.1 and 1.0 a **New policy creation end
  date of June 1, 2026**. That date had passed, no environment of this appliance has ever been
  deployed, and nothing in the repository could see it: the azurerm provider validates
  `managed_rule.type` and `managed_rule.version` with `StringIsNotEmpty` and nothing more
  (provider source, `internal/services/cdn/resources/cdn_frontdoor_firewall_policy/r_schema.go`,
  read 2026-12-12), so `terraform validate` and `terraform plan` both accept any two strings
  and the service rejects a wrong pair only at `CreateOrUpdate`. The first `terraform apply` of
  the Front Door stack would have been rejected.

  The pair is now `Microsoft_DefaultRuleSet` / `2.2`, each half quoted verbatim from the page
  named directly above it in the new `modules/security/locals.tf`, with the date it was read.
  The type string is not independent of the version: per the
  [DRS upgrade page](https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/upgrade-ruleset-version),
  "the current ruleset type is `DefaultRuleSet` (DRS 1.0) or `Microsoft_DefaultRuleSet`
  (DRS 1.1 and later)", so moving the version without the type would have produced a second,
  equally unpublished pair. DRS 2.2 is the latest version (N), released February 2026,
  Supported with no end date; DRS 2.x requires `Premium_AzureFrontDoor`, which this policy
  already is. **Behaviour change to expect on first deploy:** 2.x scores anomalies instead of
  acting per rule, so `action = "Block"` now applies when the score reaches 5 rather than on
  each match, and 2.x parses JSON, XML and `multipart/form-data` bodies that 1.0 did not. The
  seven field-specific `/auth/*` exclusions signed off in issue #111 are unchanged and remain
  valid in 2.x. Nothing was deployed and no plan was run: this is a static fix to a value the
  service has never seen.

### Added
- **`scripts/ci/test_frontdoor_managed_rule_sets.py`** — the guard that was missing, in the
  shape AWS #112/#117 landed: **deny by value**, not allow by attribute. Every rule-set type
  token anywhere under `infra/terraform` *and* in `.github/workflows` (where `210-deploy`'s
  many `-var=` arguments could carry one) must be a value cited to a named Microsoft Learn
  page, whether or not it is assigned to anything the guard recognises; a near-miss sweep
  catches the mangled spellings a shape-anchored rule is blind to, such as
  `Microsoft_DefaultRuleset`; the `type`/`version` **pair** must be one Microsoft publishes;
  and the pair must still be creatable **today**, which is the half that catches the defect
  above and will catch the next ruleset retirement on the day it lands rather than at apply.
  The citation is required per attribute, so a second rule set cannot ride on a URL already
  in the file. Twenty negative self-tests, each a defect the guard must catch. Wired into
  `300-validate`. No plan-time lookup replaces it, because none exists: azurerm has no data
  source listing managed rule set definitions, and its one Front Door firewall data source
  reads an existing policy and exposes no rule sets — checked, not assumed, and the guard
  demands the data source the moment one appears in the tree.
- **`scripts/ci/validate_core_source.sh`** — the one guard on `CORE_OWNER` / `CORE_REPO` /
  `IMAGE_SIGNING_IDENTITY`, copied **byte for byte** from the AWS appliance (board issue #77,
  AWS ARCH-17, AWS PR #116) and called by `100-validate-prereqs` and `230-image-update`.
  `100` gains the `actions/checkout` it now needs. This appliance never carried AWS's defect —
  both of its copies already rejected a `CORE_REPO` of `.` and `..` — so nothing here was
  broken; what it carried was **four** hand-written copies of the same rule (100, 230, and two
  in `validate_client_config.sh`), which is how the sibling's drifted. The rule is no longer
  written out anywhere else. `validate_client_config.sh` now delegates: when `210`/`220`/`350`/
  `360` call it without the coordinates it recovers them from the supplied identity and hands
  them to the guard, which re-renders the identity and compares — the same property its inline
  version had, decided in one place. Behaviour is otherwise unchanged except for the documented
  100-character bound GitHub publishes, which is strictly stricter.

### Changed
- **`scripts/ci/test_workflow_regressions.py`** gains the five guard tests from the AWS
  sibling, with the consumer list set to this repository's two jobs: the behavioural table over
  the real script, a sweep that fails on any line in any workflow or `scripts/**/*.sh` that
  compares, matches, `case`s, `grep`s or rebuilds one of the three values outside the guard,
  two tests pinning that sweep from both sides, and one requiring every consuming job to run
  the guard after its checkout and before its App token with all three variables bound.
  `320-publish-portal` is deliberately absent from that list: unlike the sibling's, it reads
  none of the three and verifies no signature before running the CLI image. That is the
  separate ARCH-11 gap, and when it is closed it must call this script rather than grow a third
  inline copy. Verified by three mutations, each caught.
- **`scripts/ci/test_signing_identity_preflight.py`** reads the expected-identity template out
  of the shared guard instead of out of `230`'s inline block, runs the guard directly, and
  asserts that `230` still calls it — without that assertion the file would compare `100`
  against a script `230` no longer runs.
- **The shell-executing tests now resolve a bash that actually starts a process.** They asked
  PATH for `bash`, which on a Windows checkout is the WSL launcher: it answers every call with
  `execvpe(/bin/bash) failed` and exit 1. Eight tests failed for that reason and nine skipped,
  and worse, any test asserting a **non-zero** exit would have passed with the script never
  running. The probe now demands a specific exit code back, which a stub cannot produce, and
  keeps looking; when nothing is found the test skips with that reason, and under `CI` it
  fails instead of skipping. The same treatment is given to the one test that needs `jq`. CI
  was never affected. Locally this takes `test_workflow_regressions.py` from 8 failures and 9
  skips to 0 failures and 2 skips, and `test_signing_identity_preflight.py` from 4 failures
  to none.

### Fixed
- **The deploy identity's Role Based Access Control Administrator grant had no condition**
  (board AZURE ARCH-10). `Initialize-CnaGitHubSecrets.ps1` assigned that role to each
  environment's deploy service principal on the appliance resource group with nothing
  constraining it. The role carries `Microsoft.Authorization/roleAssignments/write` and
  `/delete`, so unconditioned it could grant any role — Owner included — to any principal in
  that resource group: a path from deploy rights to ownership of the RG. The assignment now
  carries Microsoft's "constrain roles" ABAC condition, condition version 2.0, built by a new
  `Get-ConstrainedRoleAssignmentCondition` from a declared table
  (`$script:CnaTerraformAssignableRoles`) holding exactly the four roles this repository's
  Terraform assigns: Key Vault Secrets Officer (`b86a8fe4-…cd7`), Key Vault Secrets User
  (`4633458b-…e6`), Storage Blob Data Contributor (`ba92f5b4-…fe`) and Cognitive Services User
  (`a97b65f3-…08`). Both actions are constrained — the create clause reads the role id from
  `@Request`, the delete clause from `@Resource` — because a write-only condition would still
  let the identity delete any role assignment in scope. `New-DeployServicePrincipal` now takes
  a `-RoleConditions` map and treats a live assignment as current only when it carries the
  expected condition, so re-running the bootstrap replaces an older unconditioned assignment
  rather than skipping it. This is declared configuration only: nothing was executed, no
  identity was created or changed, and no condition was applied to a live tenant. On an
  existing environment the replacement briefly deletes and re-creates the assignment, and Azure
  RBAC propagation means a deploy started in that window can fail and need a re-run.
- **The discovery setup script defaulted to Reader on every subscription in the tenant** (board
  AZURE ARCH-09). Run with no arguments, `New-CnaAssessmentServicePrincipal.ps1` enumerated
  every enabled subscription in the signed-in tenant and granted the scanner Reader on each, so
  an operator who supplied nothing gave the appliance read access to far more than the
  engagement may cover. The subscription scope is now always stated: `-SubscriptionIds` names
  the engagement's subscriptions, and the new `-AllSubscriptions` switch is the explicit opt-in
  for the tenant-wide case, which prints the full list and passes the whole grant through one
  `ShouldProcess` gate (so `-WhatIf` shows the list and grants nothing, `-Confirm` prompts).
  Supplying neither is an error that names both options, rather than a silently narrowed or
  widened scope, and the two are mutually exclusive. `README.md` now documents the script, its
  arguments and what the client is being asked to grant, which it did not before. Nothing was
  run against a live tenant.
- **The database tier had an open path to the internet** (issue
  [#78](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/78),
  mirroring
  [AWS #115](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/pull/115)).
  The `-nsg-db` network security group carried inbound rules only. An Azure NSG ships with
  `AllowInternetOutBound` at priority 65001, so a subnet with no outbound rule of its own has
  an open path — the opposite of an AWS security group, where deleting the egress rule
  closes the tier. Both platform roots now declare three outbound rules on that NSG,
  byte-identically: Allow Tcp/5432 within the database subnet, Allow Tcp/443 to the `Storage`
  service tag, and Deny to `Internet` at priority 400.

  Closing the egress exposed a defect already in the tree on the other side. An NSG filters
  each direction separately and Microsoft's wording is "send **and receive**"; the database
  NSG denied `VirtualNetwork` inbound at priority 400 with no 5432 allow above it, so a
  zone-redundant server's standby could not receive replication from its primary. `prod`
  sets `high_availability_enabled = true`, so this was live on the tier that has the
  standby. Both roots now also declare `allow-db-to-db-5432-inbound` at priority 110, and
  the delegated subnet declares `service_endpoints = ["Microsoft.Storage"]` — the
  PostgreSQL service configures that endpoint on its delegated subnet itself, so leaving it
  out of the configuration makes every plan want to remove it, and Microsoft warns that
  removing it "may disrupt connectivity"
  ([virtual-network-service-endpoints-overview](https://learn.microsoft.com/azure/virtual-network/virtual-network-service-endpoints-overview),
  read 2026-12-12).

  The sibling's conclusion did not transfer and was not assumed to. AWS removed the database
  egress rule entirely, on the ground that a managed instance is not a client of anything.
  Microsoft states the opposite for Azure Database for PostgreSQL flexible server with
  virtual network integration: "High availability and other features [...] require the
  ability to send and receive traffic to destination port 5432 within the [...] subnet where
  [it] is deployed and to Azure Storage for log archival. If you create NSGs to deny traffic
  flow to or from your [server] within the subnet where it's deployed, make sure to allow
  traffic to destination port 5432 within the subnet, and also to Storage, by using the
  service tag Storage as a destination. [...] The required destination TCP port for Storage
  is 443."
  ([concepts-networking-private](https://learn.microsoft.com/azure/postgresql/flexible-server/concepts-networking-private);
  the 65001 default is in
  [network-security-groups-overview](https://learn.microsoft.com/azure/virtual-network/network-security-groups-overview).
  Both read 2026-12-12.) The two allows are therefore load-bearing, and the guard pins them
  as firmly as it pins the deny.

  The capability list the issue asked for was worked before anything was closed. Microsoft
  Entra authentication is not enabled (`modules/database` declares an administrator login and
  password and no Entra administrator); there is no customer-managed key; log export is
  service-side rather than a client of this subnet; and the server's `azure.extensions`
  allowlist is `uuid-ossp,pgcrypto`, so neither `azure_storage` nor `pg_azure_storage` is in
  use. Each is recorded as a deliberate exception rather than opened speculatively —
  enabling Entra authentication later needs an outbound allow to the `AzureActiveDirectory`
  service tag, per the same page. The database subnet keeps no route table, because Microsoft
  documents a catch-all route to a network virtual appliance on it as unsupported and able to
  break high availability.

  The private endpoint set was audited for consumers in the same pass (the ARCH-09 half of
  the issue). All three have one, so none was removed and a `terraform apply` of this change
  destroys no endpoint: `-pep-blob` serves both container apps' blob access, `-pep-kv` serves
  every Key Vault secret reference the container apps environment resolves, and `-pep-aif`
  serves the Foundry calls in `saas` mode and is already gated on `foundry_account_id`, so it
  is not created in `byo-api` where it would have no consumer. The three AI private DNS zones
  (`cognitiveservices`, `openai`, `services.ai`) stay unconditional in `byo-api` even though
  nothing resolves them there; that was a recorded decision before this change and is left
  alone, noted here rather than silently altered.

  Declared configuration only: nothing has been applied, so none of this describes an
  observed change in traffic.
- **Workload diagnostic settings were declared and never created** (board AZURE ARCH-02).
  Both workload roots passed eight diagnostic targets — Front Door, the Container Apps
  environment, the web and api apps, Key Vault, the storage account, PostgreSQL and, when
  present, Foundry — to the `observability` module and never passed
  `manage_diagnostic_settings`. The module drops every target when that flag is false and
  false is its default, so the targets were dead code in both environments and no deploy
  input could switch them on. Both roots now declare the variable with the platform roots'
  name, type, description and default, verbatim, and pass it to the module the way the
  platform roots do. **The default stays `false`**, as on the platform side, because on a
  governed Azure Landing Zone a `setByPolicy-*` DeployIfNotExists assignment owns diagnostics
  and managing our own races its remediation; what changes is that
  `TF_VAR_manage_diagnostic_settings=true` now reaches the workload roots at all, where
  before it was silently ignored. Nothing here was planned or applied against an Azure
  account, and whether the target tenants carry that policy is still unknown.
- **prod declared no chat model deployment** (board AZURE ARCH-01). The dev workload root set
  `chat_deployment_enabled = true`; the prod root never set it and the module default is
  false, so in `saas` mode the prod Foundry account would come up with zero model deployments
  and every AI call would fail — the failure dev already hit when a name bump orphaned its
  portal-created deployment. The prod root now declares the deployment exactly as dev does:
  the flag, and `chat_deployment_name = var.azure_openai_deployment`. The model, version, SKU
  and capacity are deliberately not restated at the call site; both environments take them
  from `modules/ai/variables.tf`, so no new model id or capacity number was invented here. A
  deployment already created in the portal under this name must be imported before a prod
  apply, model quota in the prod region was not checked, and no plan was run.
- **Four holes in the workflow-number reference guard**, found by an adversarial review of the
  port of this guard into the AWS sibling and each proved by mutation. The same defects were
  here, because the sibling's copy came from this one.
  1. **A bare number excused a named workflow.** `200` was in the allow-list — this appliance
     tells operators to "Run workflow 200, then workflow 210" — and the allowance applied to
     every shape, so `200-build-everything.yml`, a workflow in no repository of the platform,
     passed in silence. The code's own comment and the original CHANGELOG entry both said this
     must never happen. Matches are now split: a reference that **names** a workflow (filename
     or slug) is excused only by an exactly-matched slug, while a reference to a **bare** number
     may also be excused by number. "Run workflow 200" stays clean; the named form is a finding.
  2. **The slug allowance was a prefix test**, so `390-scan-images-v2.yml` inherited the
     excuse — the exact shape a rename takes. It is anchored at both ends now.
  3. **A file that failed to decode was skipped without a word.** A tracked UTF-16 file (and
     PowerShell 5.1 writes those with `>`; this repository tracks `.ps1` files) took itself out
     of coverage silently, and the non-vacuity test could not see it because it counted the
     `git ls-files` listing rather than what was read. Undecodable files are a failure now, and
     non-vacuity additionally requires the scan to have found real references.
  4. **The backticked-bare-number shape read ports, statuses, file modes and exit codes as
     workflows** — `` `443` ``, `` `404` ``, `` `503` ``, `` `600` ``, `` `127` `` all matched.
     That is a false CI failure whose natural fix is to widen the allow-list, i.e. to punch more
     holes of the first kind. A census over every tracked file here and in the sibling found the
     shape contributing no real detection in either: its one unique match was the README band
     label (`` `200` `` deploy/update), itself a false positive. The shape is removed.

  `999` also leaves the bare-number list. The negative fixtures in
  `scripts/ci/test_validate_client_config.sh` and `scripts/ci/test_signing_identity_preflight.py`
  need `999-build-images`, so the **slug** is allowed instead and the hole is exactly the size of
  the fixture. `.terraform.lock.hcl` is excluded by name rather than every `.hcl`, which would
  have silently dropped a future `.tflint.hcl` or policy file.

  The scratch-tree test now also covers an undecodable file and the named-`200` case end to end.
  Verified by re-running every exploit: the two planted references and the UTF-16 file are each
  reported, and a planted `` `443` `` correctly is not.

### Security
- **Three workflow credential and input-handling defects, fixed the way the AWS sibling already
  fixed them** (board issues AZURE ARCH-13, ARCH-14, ARCH-15), each with a guard in
  `scripts/ci/test_workflow_regressions.py` that fails against the pre-fix file.
  1. **`230-image-update` validated the core's manifest one line at a time.**
     `printf '%s' "$V" | grep -Eq '^...$'` matches a *line*, so a manifest value whose first
     line was well formed passed the check and carried its remaining lines into
     `$GITHUB_OUTPUT` as extra `KEY=VALUE` pairs. Every value is now matched whole with bash's
     `[[ =~ ]]` against a pattern declared once as an `RE_*` variable, and every write goes
     through an `emit` helper that refuses a line break outright and writes a heredoc with a
     random delimiter, so a value can neither forge a second key nor close its own block.
     Reproduced end to end before and after: a `digests.api` value ending `\nINJECTED=yes`
     previously exited 0 and wrote an `INJECTED` key into `$GITHUB_OUTPUT`; it now exits 1 and
     writes nothing.
  2. **Every `actions/create-github-app-token` step minted a full-permission installation
     token.** All five call sites now declare the least they need: `permission-contents: read`
     in `230` (it reads one file from the core), and `permission-metadata: read` plus
     `permission-environments` — `read` in `210`'s plan job and in `350`/`360` drift, `write`
     only in `210`'s apply job — for the `github` Terraform provider, which exists here solely
     to manage the workload's two `github_actions_environment_variable` resources. Unlike the
     AWS sibling, this appliance genuinely needs one write; it is the only one, and the guard
     holds it in an explicit allow-list.
  3. **The App token travelled on `curl`'s command line**, where `argv` is readable through
     `/proc` by every process in the job, against this repository's stated rule. Both `230`
     call sites and `100-validate-prereqs` now pass the credential through `curl --config` on a
     file `mktemp` creates mode 600 and a `trap` removes. `100`'s Docker Hub `-u` credential
     moved the same way.

- **`320-publish-portal` no longer runs the CLI image by the floating `latest` tag** (board
  AZURE ARCH-08). The workflow took an `image_tag` input that defaulted to `latest`, pulled by
  that tag, and ran `cna publish` in the resulting container with the workflow's Azure login
  handed in — and for `prod` it does that under the `hub` environment. There was no digest and
  no `cosign` anywhere in the file, so a privileged run executed whatever the tag happened to
  point at, against the platform rule that floating tags are never deployed.
  The input is now **`cli_image`**, required, with no default: the combined form
  `docker.io/<ns>/cna:sha-<7>@sha256:<64>`, taken from the core's
  `.deployment-catalog/latest-build.json` (`images.cli` + `digests.cli`), exactly as `210` and
  `220` take theirs. A floating tag, a tag-only reference or a malformed one is refused before
  anything is pulled, and the image is then verified with the same
  `scripts/ci/verify_image_signature.sh` the deploy workflows use — signature, SLSA provenance
  and builder, against the `IMAGE_SIGNING_IDENTITY` variable — after `docker login`, because the
  Docker Hub repository is private. The tag in the combined reference is not decoration: the
  core pushes all four roles to one repository, so the digest alone does not say which image
  this is, and the verifier binds the `cli` role to the `sha-<7>` tag shape.
  **This moves the cosign pin inventory from six files to eight** (contract item 5): `320`
  joins `210` and `220` here, and the sibling appliance must do the same. `CLAUDE.md` is
  updated and `scripts/ci/test_workflow_regressions.py` asserts the new count.
  Two guards were added and both were mutation-tested. `PortalPublishImagePinningTests` holds
  the gate's shape — no `image_tag` input, no `latest` default anywhere, `cli_image` required
  with no default, the signature check ordered *before* `docker run`, no reference built from
  repository-plus-tag, and a validator pattern that demands the digest and the CLI tag shape;
  all five fail against the pre-fix workflow. `CosignPinInventoryTests` now reads pins at job
  and step level as well as workflow level: the 320 pin was first written in the job's `env`,
  where the old inventory could not see it, so an undeclared pin could have been added without
  the guard noticing. A planted job-level pin in `330-teardown` is now caught.
- **cosign `v3.1.3` → `v3.1.6` in `210-deploy` and `220-fast-redeploy`.** These two workflows
  verify every image signature and SLSA provenance before a deploy, so they run the cosign
  release named in the core's contract item 5 — one of six pins that move together, and this
  appliance holds two of them. cosign v3.1.6 fixes four advisories, and
  [GHSA-m887-h3mp-ww97](https://github.com/sigstore/cosign/security/advisories/GHSA-m887-h3mp-ww97)
  is about the gate these workflows *are*: for an attestation in the legacy
  `sha256-<digest>.att` format, which is what the core's `cosign attest` writes, cosign read the
  DSSE envelope with two different JSON decoders, one of them case-insensitive. An envelope
  carrying both `"payload"` and `"Payload"` is signature-checked on one reading and
  type-checked and policy-checked on the other. Anyone able to write to the Docker Hub
  repository could therefore have made `cosign verify-attestation --type slsaprovenance02`
  succeed over a predicate the core never signed — and the reporter's proof of concept defeats
  a policy that pins `predicate.builder.id`, which is precisely the check
  `scripts/ci/verify_image_signature.sh` performs. It needs no key: one genuine DSSE envelope
  on the image is enough, and a plain `cosign sign` by the core leaves one.
  [GHSA-vv3j-mww7-7h5p](https://github.com/sigstore/cosign/security/advisories/GHSA-vv3j-mww7-7h5p)
  is the same shape for RFC3161 timestamps on attestations.
  Bumped with the core (https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/pull/208) and the sibling appliance in the same change set. Whether a
  signature made by v3.1.3 still verifies under v3.1.6 was tested rather than assumed; the core
  pull request records the test and its limits.

### Fixed
- **`verify_image_signature.sh` now binds the role to the reference** (`AZURE ARCH-16`). The script
  took a role as its first argument and used it only in log and error strings. Nothing compared
  it with the image being verified, so a `web` digest handed in under role `cli` passed every
  check: the signature, the attestation and the builder were all genuine, for a different image
  than the caller believed.

  The role cannot be proven cryptographically from this side. The core pushes every image by
  digest into one repository (`push-by-digest=true`, no `tags:` in `200-build-images`), so the
  provenance subject is the same `docker.io/<ns>/cna` plus a digest for all four roles and the
  role is in no signed field. What the appliance can check is the tag, which the core applies
  after the push and which `210` and `220` already require: `cna:{api,web,migrator}-sha-<7>`,
  and `cna:sha-<7>` for the CLI, which carries no role prefix. The script now refuses a
  reference whose tag does not match the role it was given, refuses a role that is not one of
  the four, and refuses a reference with no tag at all -- before calling cosign, so a mismatch
  costs nothing. A registry port (`host:5000/ns/cna`) is not mistaken for a tag.

  Seven cases added to `scripts/ci/test_verify_image_signature.sh`, including the defect itself
  (a fully valid `web` reference under role `cli`) and the real CLI shape, which a naive
  `<role>-sha-` rule would have rejected. Shared surface: identical in the AWS appliance.

  **Not covered:** this is a consistency check on the reference, not proof. A tag is registry
  metadata, not something the core signed. Making the role verifiable needs the core to name it
  in the material it signs; that is filed against the core.

### Fixed
- **The workflow-number guard reads a core-owned workflow named in full as the core's**
  (follow-up to `AZURE ARCH-05` and `AZURE ARCH-18`). The two landed in the same merge window:
  one added a guard that every workflow number a tracked file names must resolve to a file in
  `.github/workflows`, the other added `390-scan-images.yml` to `CLAUDE.md` because the cosign
  pin inventory has to name the core's scan workflow. Each was green on its own branch and the
  pair was red on `main` -- the guard reported the core's workflow as a dangling reference.

  The cause was that the escape hatch was a bare *number*: excusing `200` excuses every `200` on
  every line, and adding `390` to that list would have excused every `390` too. The guard now
  skips on the full slug instead (`EXTERNAL_WORKFLOW_SLUGS`), so `390-scan-images.yml` is
  recognised as the core's while a bare `` `390` `` in this repository is still a finding.
  Three tests hold the line: the real `CLAUDE.md` sentence is accepted, a bare core number and a
  near-miss slug are both still findings, and no entry may name a number that a workflow here
  already uses -- that last one would be a silent hole rather than a visible one.

  **Not covered:** nothing checks that the slugs listed are the ones the core actually has.
  No repository can read another's tree in CI.

### Added
- **A guard over this appliance's `COSIGN_VERSION` pins, and the real count in `CLAUDE.md`**
  (board AZURE ARCH-18). `CLAUDE.md` said the cosign release is "pinned identically here and in the
  core", which reads as two places. It is in **six** workflow files: `210-deploy.yml` and
  `220-fast-redeploy.yml` here, the same two in the AWS appliance (https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/100), and the core's
  `200-build-images.yml` (signs) and `390-scan-images.yml` (re-verifies). Bumping only what that
  sentence described would have left workflows verifying with a different cosign release than the
  one that signed the image. All six currently read `v3.1.3`, so no deploy was at risk — the
  instruction was wrong, and it is the only thing a person bumping the pin reads. `CLAUDE.md` and
  the `210`/`220` comments now name all six. `CosignPinInventoryTests` in
  `scripts/ci/test_workflow_regressions.py` fails if a workflow here gains or loses a pin, if `210`
  and `220` disagree, or if `CLAUDE.md` stops naming the count and the files. **Not covered:**
  nothing compares the three repositories — no repository can read another's tree in CI — so
  keeping the six equal is still a human job.

- **Container Apps private-origin guard** (`AZURE ARCH-11`, issue #54).
  `scripts/ci/test_container_apps_private_origin.py` fails the build when a workload root stops
  passing `container_apps_internal_only = true` or
  `container_apps_public_network_access = "Disabled"`, when the roots disagree on either, when
  the compute module's defaults for them stop being the safe values, when the module drops the
  validations that refuse the pairs Azure rejects, when
  `azurerm_container_app_environment` stops consuming the two variables, when a root drops
  `frontdoor_private_link_enabled = true` (an internal environment with no Private Link origin is
  unreachable, not secure) or `frontdoor_waf_mode = "Prevention"` (in `Detection` the WAF
  observes without blocking, leaving the sole route to the origin unenforced), when the web
  Container App drops `external_enabled = true` (the Private Link origin answers 404 without it),
  or when any workflow curls a host derived from the container app's own `ingress.fqdn`, which an
  Internal virtual IP makes unreachable from a hosted runner.

  Workload roots are **discovered** (`environments/*/workload/main.tf`), not listed, so a third
  environment cannot be added fully exposed without the guard seeing it; and every assertion is
  anchored to its enclosing HCL block with heredoc bodies discarded first, so neither moving a
  literal into `locals` nor leaving a reassuring literal inside a `description` heredoc satisfies
  the guard. Standard library only. Run by `300-validate`'s repository-guardrails job beside its
  siblings.
- **Workflow regression tests for duplicate keys and unscoped GitHub App tokens** (mirror of AWS
  `TODO.md` → T-116). `scripts/ci/test_workflow_regressions.py` now fails when any workflow file repeats
  a mapping key (GitHub rejects the whole file; this invalidated the AWS `100-validate-prereqs`
  workflow on 2026-11-04) and when a `create-github-app-token` step has no `repositories:`. Both pass
  on the current workflows. `300-validate` installs `pyyaml==6.0.3` for the suite.

### Fixed
- **Stale references to workflows `211` and `340`, neither of which exists** (Azure ARCH-05, issue
  #48). `100-validate-prereqs` closed its step summary by telling the operator to run "workflow `211
  · Deploy Azure Platform (Split)`" next — there has been no 211 since the import from the core, and
  the deploy workflow is `210`, which the very next line of the same summary already named. The same
  number appeared in the `local_admin_password` output description of both workload roots, in ten
  comments and two runtime messages in `scripts/Initialize-CnaGitHubSecrets.ps1`, and in the prod
  workload's environment-variable comment; `340` (the removed key-sync workflow) appeared in that
  same comment, in the Key Vault Checkov skip justification and firewall comment in
  `modules/identity`, and in the README workflow list. All now name the workflows that exist.
  Two of them were rewritten rather than renumbered, because the facts behind them had changed:
  the prod workload comment claimed 210's plan/verify jobs and 340/360 read the *prod* copy of
  `CNA_NEXTAUTH_URL`/`KEY_VAULT_NAME`, when every prod-targeting job in 210, 220, 320, 330 and 360
  now resolves `hub`; and the bootstrap's AZURE_CLIENT_ID comment listed "211 policy-gates, 000,
  100, 320" as the jobs with no `environment:` key, when 210's policy-gates job, 000 and 320 all
  carry one and 100 is the only job left without. The Checkov skip `CKV_AZURE_189` is kept — the
  temporary runner-IP window it justifies is still opened by `210`, `350` and `360` — with 340
  dropped from its justification. The historical mentions of 211/212/340 in older CHANGELOG
  sections are correct as history and are untouched.
  `scripts/ci/test_workflow_regressions.py` gains `WorkflowNumberReferenceTests`, which fails when
  any tracked file names a three-digit workflow number with no matching file in `.github/workflows`.
  It reads tracked files only, skips `CHANGELOG.md` (a history must keep naming retired workflows)
  and its own source (it has to spell out bad numbers to test itself), allows `200` (the core's
  build workflow) and `999` (reserved for negative fixtures, and asserted never to become real), and
  matches six deliberate shapes — `NNN-name.yml`, a bare `NNN-slug`, `NNN` after the word "workflow",
  the `NNN ·` display form, a backticked `` `NNN` ``, and the possessive `NNN's` — rather than every
  bare three digits, so ports, HTTP statuses, byte counts, years and backlog ids like `R-006` do not
  trip it. A seventh shape for slash-joined runs (`350/360`) was tried and dropped: it matched the
  HTTP status list `200/302/307` in `210-deploy`, so only the first member of such a run is checked.
- **The database reachability probe in `210-deploy` now runs** (Azure ARCH-06, issue #49). The probe
  called `python3` inside the migrator image, under a comment claiming that image "runs Alembic". It
  does not: the migrator is the core's `apps/cna-web/Dockerfile` stage `migrator`, built `FROM
  node:<version>-alpine` with `libc6-compat` as its only added package, and it runs `prisma migrate
  deploy` (`prisma/migrate.sh`). `node:*-alpine` ships no Python interpreter, so the probe could never
  execute: `python3 … && echo DB_REACHABLE || echo DB_UNREACHABLE` always took the `||` branch and
  printed `DB_UNREACHABLE` regardless of real connectivity — a confident wrong signal emitted exactly
  when someone is debugging a failed migration. The probe is kept rather than dropped (it is the only
  in-VNet reachability check that runs *before* the 300s migration job) and rewritten in the one
  interpreter the image has: new `scripts/ci/probe_db_reachable.js` uses Node's own `node:net`, is
  base64-piped into `node` on stdin exactly as `probe_foundry_path.py` is piped into the api image's
  `python3`, and adds nothing to the image — which is built in the core repository and is not this
  repository's to change. It now fails honestly, printing one of `DB_REACHABLE`,
  `DB_UNREACHABLE <code>` (only for socket codes that are evidence of unreachability) or
  `DB_PROBE_INDETERMINATE <reason>`, and the step classifies the log the same way: no verdict line
  read back is reported as indeterminate, never as unreachable. The probe stays non-blocking — the
  migration job itself is the gate — and it can no longer block the deploy either: a missing probe
  script or a missing Terraform output now skips the probe with a notice instead of aborting the
  step under `bash -e` before the migration job is created, and a rejected probe manifest is
  reported rather than swallowed by `|| true`.
  - **The port literal is gone, not duplicated.** `modules/database` declares `local.server_port`
    once; the connection string interpolates it, a new non-sensitive `server_port` output exposes it,
    and both workload roots re-export it as `database_server_port`. The step reads
    `terraform output -raw database_server_fqdn` and `… database_server_port` instead of parsing the
    secret-bearing connection string, which also removes the `*.*` host guard that disabled the probe
    for IPv6 literals, single-label names and `localhost`. Only `CNA_DB_PROBE_TIMEOUT_MS` is still
    declared in the step; it is a probe-local knob with no other home.
  - **The job's own execution status is the primary signal.** The step used to `sleep 40` and read
    one Log Analytics query, so a cold image pull or ordinary ingestion lag made "indeterminate" the
    usual answer and an honestly broken probe indistinguishable from a slow one. It now polls
    `az containerapp job execution list --query "[-1].properties.status"` for up to 240s, the same
    way the Foundry path probe in this workflow does. Because the script always exits 0, `Succeeded`
    means the probe ran and printed a verdict and `Failed`/`Stopped` means it did not — the latter is
    reported as a defect in the probe, needing no Log Analytics at all. Log Analytics is read only to
    pick which verdict was printed, with retries, and the query is pinned to this run's job name
    (`== '$PROBE_JOB'`, not `startswith 'job-probe'`, which could read a cancelled or retried run's
    verdict back as this one's).
  - **CI now checks and executes the script.** `probe_db_reachable.js` is the only JavaScript in the
    repository and nothing in CI loaded it, so a later syntax error or renamed variable would have
    shipped silently and shown up only as "indeterminate". `300-validate`'s Repository Guardrails job
    runs `node --check` on it, and `DatabaseProbeExecutionTests` in
    `scripts/ci/test_workflow_regressions.py` runs the script the way the generated manifest does
    (`base64 -d | node`) against a local listener, a closed port and unusable inputs, asserting each
    verdict and exit 0.
  - **Regression coverage.** `ContainerProbeInterpreterTests` reconstructs and parses every Container
    Apps job manifest the workflow writes line-by-line, resolves the programs each container invokes
    at a command position, and fails when one is an interpreter the referenced image does not
    provide. A probe job on an image variable the table does not describe now fails the suite instead
    of being skipped. Self-tests prove both: the detector flags `python3` on the migrator image, and
    an unknown `${SOME_IMAGE}` fails rather than passing unnoticed. The resolver's documented limits
    are an interpreter nested one `sh -c` deeper and one reached through `env`.

  Azure-only so far: the AWS appliance's `210-deploy.yml` has no equivalent probe, so there is
  nothing to mirror there.

### Changed
- **The Container Apps environment now uses an Internal virtual IP** (`AZURE ARCH-11`, issue #54).
  Both workload roots set `container_apps_internal_only = true`, and the compute module's
  `container_apps_internal_only` default moves from `false` to `true` so the safe value is the
  default rather than the override; its `container_apps_public_network_access` default moves from
  `"Enabled"` to `"Disabled"` to match, because `"Disabled"` is the only value Azure supports
  alongside an Internal virtual IP. Both variable descriptions are rewritten — the old
  `internal_only` text read as though `false` were normal. Why: with an **External** virtual IP the
  environment *has* an internet-facing endpoint, and only the mutable
  `container_apps_public_network_access` property keeps traffic off it. Flipping that one value to
  `"Enabled"` — in Terraform, in the portal, or by a policy remediation — would publish the web
  Container App with **no WAF in front of it**, because the Front Door WAF policy is attached to the
  Front Door profile, not to the Container App, and `web_ingress_ip_security_restrictions` defaults
  to `[]`. With an **Internal** virtual IP that transition is not available at all: Microsoft
  documents that an Internal virtual IP supports only public network access `Disabled` and that
  "You can't change the setting for public network access to accept traffic from the internet"
  ([Container Apps networking](https://learn.microsoft.com/azure/container-apps/networking#public-network-access)),
  so the control stops being a setting and becomes a property of the resource. The appliance was not
  exposed before this change — Front Door already reached the origin over Private Link and both
  roots already set public network access to `Disabled`; this removes the single mutable property
  that stood between the configuration and an unprotected origin. The Front Door Private Link origin
  and the web Container App's environment-edge ingress are unchanged and remain supported under an
  Internal virtual IP; Microsoft's Front Door Premium + custom VNet + Private Link walkthrough
  specifies **Virtual IP: Internal**. The comment on the web app's `external_enabled = true` is
  corrected: it means environment-edge, not internet-facing. `README.md` gains a
  "How the appliance is reached" section recording that a direct request to the
  `*.azurecontainerapps.io` FQDN is expected to fail and is the intended behaviour, not a fault.

  The compute module also gains two validations, so the invalid combinations are refused at plan
  time rather than by the Azure API during apply: `container_apps_public_network_access` may not
  be `"Enabled"` while `container_apps_internal_only` is true, and `container_apps_internal_only`
  may not be true without an `infrastructure_subnet_id` (azurerm documents
  `internal_load_balancer_enabled` as settable to true only when `infrastructure_subnet_id` is
  specified, and that variable defaults to `null`). Both workload roots already state both values
  and supply the subnet, so neither validation changes the deployed configuration. Variable
  validations are evaluated at plan time, not by `terraform validate`, so `300-validate` is
  unaffected; what changes is that a caller who asks for one of the two combinations Azure
  refuses is now stopped by the plan instead of by the Azure API part-way through an apply.
- **`220-fast-redeploy` verifies a release through Front Door, not the container app FQDN.**
  Its post-update health check resolved the web app's `properties.configuration.ingress.fqdn` and
  curled `https://<fqdn>/api/health` from a GitHub-hosted public runner, failing the run on
  anything but `200` — *after* both images had already been updated. With public network access
  `Disabled` that probe could not succeed even before this change, so this is a pre-existing
  break rather than a regression; but leaving it would have put a workflow that fails a
  deployment when the FQDN is unreachable next to a README that documents the FQDN being
  unreachable as correct. The step now resolves the Front Door endpoint
  (`az afd endpoint show`) and polls `https://<afd-host>/` with the same accept-set and retry
  budget `210-deploy` already uses after an apply. The guard above keeps any workflow from
  going back to the container app FQDN. Not verified against Azure: no workflow run and no
  deployed environment.

  **DESTRUCTIVE — this recreates the Container Apps environment.** The provider documents
  `internal_load_balancer_enabled` with "Changing this forces a new resource to be created", so this
  is **not** an in-place update: `azurerm_container_app_environment` is destroyed and rebuilt, and
  every Container App inside it goes with it. No Azure environment has been deployed from this
  repository yet, so today this costs nothing. Once an environment exists, applying this change is
  an **outage that requires a maintenance window** — review the plan's replace and destroy lines
  before approving it. Not verified by a plan: no `terraform plan` was run and no Azure resource
  exists.
- **Backlog items follow the core's W12 workflow.** `CLAUDE.md` names the loop every change goes through (spec → specialist implementation → independent adversarial verification → the checks listed there → docs → draft PR, humans merge) and this repository's definition of done; the workflow itself lives in the core's `.claude/orchestration/workflows.md`.
- **Images are deployed by digest** (core `TODO.md` → T-701; v1.0 review findings RELEASE-001 / IMG-012). `230-image-update` now requires the core manifest's `digests{}` and composes the pinned reference `docker.io/<ns>/cna:<role>-sha-<7>@sha256:<digest>` for the api, worker, web and migrator images — the tag stays for people and for the web tier's image-update check, the digest is what the platform pulls — and passes all four to `210` (new `migrator_image` input). A manifest without `digests{}` fails the update with a message to rebuild the core first. `210-deploy` refuses empty, floating (`*-latest`), and tag-only references, drops the `migrator-latest` default and the never-working "resolve from the appliance's own build manifest" step, validates every image input with one shared `validate_image_ref` function, and records the pinned references in the release catalog. Rollback takes `previous_migrator_image` through `workflow_call`; a dispatch rollback resolves the migrator from the catalog record that matches `previous_api_image` (GitHub caps `workflow_dispatch` at ten inputs). `220-fast-redeploy` applies the same validation; `350`/`360` no longer fall back to floating tags when the catalog has no image (they fail instead); `100-validate-prereqs` checks Docker Hub pull access with an authenticated tags listing rather than by pulling `*-latest`. Terraform image variables lose their `example-namespace/*-latest` module defaults and document the pinned form. Shared change — `230`, `resolve_rollback_target.py`, `validate_image_ref` and the `update-available` issue template are byte-identical in the sibling appliance.

### Removed
- **`TODO.md` and `REVIEW.md`.** The backlog and human decisions moved to the [CNA Total Workboard](https://github.com/users/saulpatino-cbts/projects/1). Existing `T-###` / `R-###` ids stay valid as the prefix of the matching issue title (`AZURE T-###` / `AZURE R-###`). `scripts/validate_documentation_model.py` now fails on a tracked `TODO.md` or `REVIEW.md` (regression tests in `scripts/ci/test_validate_documentation_model.py`, run by `300-validate`).
- **The `cna-worker` Container App and every worker input** (core `REVIEW.md` → R-016, core
  `TODO.md` → T-725; this repository `TODO.md` → T-109). The core retired the worker image on
  2026-11-12: `latest-build.json` no longer carries `images.worker` / `digests.worker`, and `230`
  failed every run at its manifest guard until this change. Terraform: `azurerm_container_app.worker`
  (`<prefix>-ca-worker`) and the compute module's `worker_image`, `worker_env_vars` and
  `worker_secret_env_vars` variables, its `worker_app_name` / `worker_plain_env_vars` /
  `worker_secret_env_vars` locals and its `worker_id`, `worker_name` and `worker_principal_id`
  outputs; the security module's unused `worker_container_app_id` variable; in both workload roots
  the `worker_image` variable, the `worker_env_vars` map, the worker role assignments
  `worker_storage_blob_data_contributor` (Storage Blob Data Contributor) and `worker_foundry_user`
  (Cognitive Services User, `saas` only) with its `moved` block, the `container_app_worker`
  diagnostic target, the worker image's host in the firewall FQDN list (all images share
  `docker.io`, so the list is unchanged) and the `worker_name` output. No protected type
  (`azurerm_log_analytics_workspace`, `azurerm_postgresql_flexible_server`,
  `azurerm_storage_account`, `azurerm_cognitive_account`, `azurerm_cognitive_deployment`) or
  protected Foundry project address is touched, so the next `210` plan destroys the worker
  Container App and its two role assignments (one in `byo-api`) without tripping
  `refuse_destructive_plan.py`; no `removed` block is needed here. Workflows: the `worker_image`
  and `previous_worker_image` inputs of `210-deploy` (dispatch and `workflow_call`) and their
  validation, pull check, signature verification, `-var` and release-catalog field; the
  `worker_image` input, validation, signature check, `worker_app` output, "Update cna-worker
  image" step and summary row of `220-fast-redeploy`; the worker drift pair and `-var` of
  `350`/`360`. Shared with the AWS appliance (byte-identical): `230-image-update` (manifest guard,
  role loop and regex, issue row), the `update-available` issue template and
  `resolve_rollback_target.py`, which still reads release records written before this change
  (they carry `worker_image`; it is ignored). Removing the inputs is the coordinated contract
  change R-016 approved, made identically in both appliances. New regression tests:
  `scripts/ci/test_workflow_regressions.py` → `RetiredWorkerTests` (230's guard, compare step,
  detect outputs and `update-dev` inputs carry no worker; the compare step accepts a manifest with
  and without `worker` and refuses one without `web`; no workflow, issue template or
  `scripts/ci/*.sh` mentions the worker; no non-comment Terraform line does);
  `scripts/ci/test_resolve_rollback_target.py` (shared with the AWS appliance, new `300-validate`
  step) for records with and without `worker_image`; and `test_refuse_destructive_plan.py` cases
  showing a `forget` of a protected type and the worker's own destroys both pass the guard.

### Fixed
- **`380 · Project Board` no longer fails an issue or a pull request** (board issue #162).
  The board is user-owned, and a GitHub App installation token cannot write a user-owned
  Projects v2 board: `gh project item-add` exits non-zero with `unknown owner type`. The add
  step let that exit propagate, so every newly opened issue and pull request got a red
  `380 · Project Board` run that said nothing about the item. Every run that reached the add has failed: 26 of 26 here, the other 51 skipped for an unset board variable. 380 is bookkeeping and
  gates nothing, so a board that will not accept the item is now a `::warning::` carrying
  `gh`'s own message, and the run succeeds. The entitlement gap is unchanged and board issue
  #162 stays open; this stops it reporting as a build failure, and it does not file the items.
  A failure that is *not* that gap says so instead of citing #162, a malformed
  `PROJECT_BOARD_URL` still fails the run, and a credential pasted into that variable is
  redacted before it reaches the log (a repository variable is never masked the way a secret
  is). The success line also reported nothing useful: it read `.content.url`, which belongs to
  `item-list`'s shape, while `item-add` exports `{id, title, body, type, url}` — so jq returned
  null and the item URL was silently dropped. Eight cases in `scripts/ci/test_workflow_regressions.py` (`ProjectBoardShellTests`) run the step's own shell
  body against a mocked `gh`; reverting the step fails two of them, and the field set is pinned
  separately. Mirrored byte-identical in the AWS appliance and the core, which gains its own copy of 380.
### Security
- **`230-image-update.yml` is byte-identical in both appliances** (AWS `TODO.md` → T-117). The two
  copies had drifted by about 40 lines while enforcing the same policy. The upstream-source check is now
  its own first step, `Validate upstream source independently of client repository`, and runs **before**
  any GitHub App token is requested (AWS previously requested the token from unvalidated variables).
  It requires `CORE_OWNER` to be a valid GitHub login, `CORE_REPO` to be a valid repository name, and
  `IMAGE_SIGNING_IDENTITY` to be exactly
  `https://github.com/<CORE_OWNER>/<CORE_REPO>/.github/workflows/200-build-images.yml@refs/heads/main`.
  `scripts/ci/test_workflow_regressions.py` runs that step against good and bad values.
  **Azure behaviour change:** the identity previously accepted any `@refs/heads/*` ref and the owner check
  did not enforce GitHub's 39-character login limit; both now match AWS. `scripts/ci/verify_image_signature.sh`
  verifies images against whatever `IMAGE_SIGNING_IDENTITY` is configured, so a deployment that named another
  branch passed `210`/`220` before and now stops at `230`. The Azure `100` preflight and
  `validate_client_config.sh` have since been brought to the same rule — see the next entry.
- **The `100` preflight enforces the signing identity `230` actually requires** (AWS `TODO.md` → T-117,
  issue #26). `100-validate-prereqs` only checked that `IMAGE_SIGNING_IDENTITY` was set, so a client
  configuration naming another branch, another workflow file or another repository passed the preflight
  and then failed at `230 · Image Update` — a preflight that passes where the real gate fails moves the
  failure later and tells the operator the configuration is good. `100` now also reads `CORE_OWNER` and
  `CORE_REPO`, validates both, and requires `IMAGE_SIGNING_IDENTITY` to equal
  `https://github.com/<CORE_OWNER>/<CORE_REPO>/.github/workflows/200-build-images.yml@refs/heads/main`
  exactly — the same three assertions, in the same order, as `230` and as the AWS sibling's `100`.
  `scripts/ci/validate_client_config.sh` no longer accepts an arbitrary `@refs/heads/<branch>`: it
  recovers the owner and repository from the supplied identity, re-renders the identity from them and
  rejects anything that does not round-trip, and when `CORE_OWNER` / `CORE_REPO` are supplied it refuses
  an identity that disagrees with them. Only the workflow file and the branch are fixed by the core ↔
  appliance contract; the owner and repository stay configuration, resolved at runtime. New
  `scripts/ci/test_signing_identity_preflight.py` (run by `300-validate`) pins the agreement itself
  rather than restating the rule: it reads the expected-identity template out of `230`, feeds one case
  table to `230`'s guard, `100`'s variable check and `validate_client_config.sh`, and asserts that a
  configuration `100` accepts can never fail `230`. `230` is unchanged.
- **Project guard narrowed after re-review.** Both apply guards protect exact indexed/historical Foundry project addresses through optional `PROTECTED_RESOURCE_ADDRESSES`, retaining existing type guards and project `prevent_destroy` without blocking unrelated AzAPI flow-log deletion. Synthetic regression tests run in `300`.
- **Re-review project/portal guards (local).** Existing Foundry projects must match discovered name and resource identity; project lifecycle and both apply plan guards refuse destruction/replacement (including removal from configuration). `320` now selects a protected client environment, serializes with deploy/drift and uses scoped journaled storage cleanup without suppressed errors. Live API/propagation/cancellation behavior and the separate portal image/authentication path remain unverified.
- **Independent-review corrections (local).** Existing Foundry deployments require explicit names before planning rather than silently deriving a replacement; greenfield derivation remains. Runner firewall windows use durable IP tags, verified/retried cleanup with visible failure, and reconciliation on subsequent deploy/drift runs; hard-stop expiry/alerting still requires client acceptance. The coordinator reports Core's reader now exists locally; publication and signed-image/runtime enforcement remain unverified.
- **BYO runtime policy wiring.** Both workload roots pass the same validated JSON `CNA_BYO_AI_PROVIDERS` to web/API via their shared BYO environment map (also worker), requiring the default engine in the nonempty allowlist. SaaS omits the setting. Existing BYO environments must configure the list and run `210` before adopting the fail-closed Core runtime. Core reader verification and actual Python network traversal remain cross-repository/live blockers; network rules alone are not end-to-end provider enforcement.
- **Runtime Key Vault access is read-only.** The app's user-assigned identity keeps Secrets User; Secrets Officer is retained only for Terraform's deploy principal. Applying this change removes the Terraform-managed runtime Officer assignment; effective client RBAC and direct-origin/Private Link enforcement still require live acceptance.
- **Client deployment hardening (prepared locally; owner acceptance still required).** Production bootstrap, policy/plan/apply/verify, fast redeploy, drift and every teardown job use `hub`; deploy/redeploy/drift/teardown share per-environment serialization. Client target validation refuses missing/placeholder identities, secrets, domains and cross-environment backend names before deployment login. Deploy token permissions are reduced and variable-management App tokens are restricted to the client repository. `CORE_OWNER` separates upstream producer ownership from the client repo. Plans publish action counts only. Teardown waits for workload deletion before clearing state and propagates deletion failures. Historical artifact removal/secret rotation remains R-006.
- **BYO egress is an explicit client selection.** `CNA_BYO_AI_PROVIDERS` selects exact Anthropic/OpenAI HTTPS endpoints; `byo-api` without an approved nonempty selection fails. Client tenant/domain/Foundry configuration no longer inherits the development tenant, endpoint, account names or region; upgrades must explicitly preserve existing Foundry names. Optional break-glass hashes are passed consistently into deploy/drift plans without resolving the core's account-revocation policy. README contains the client installation, identity, secret recovery, acceptance, rollback and cleanup checklist.
- **Every image is verified against the core's signature and provenance before it is deployed** (core `TODO.md` → T-703; v1.0 review findings RELEASE-003 / IMG-012). The core's `200-build-images` now signs each published digest with cosign (keyless, under its own GitHub Actions OIDC identity) and attaches BuildKit's SLSA v0.2 provenance as a cosign attestation. New shared `scripts/ci/verify_image_signature.sh` runs in `210` on all four images right after the pull-access check, before any plan, and in `220` on every image named: `cosign verify` with the exact certificate identity and issuer, `cosign verify-attestation --type slsaprovenance02`, the attestation subject equal to the digest being deployed, and `predicate.builder.id` under the core repository's `actions/runs/`. The trusted identity is the new repository variable `IMAGE_SIGNING_IDENTITY` (`100` checks it is set) — never the manifest, the dispatch payload or an input — so a tag re-pointed on Docker Hub or an image pushed with the registry credential from anywhere else cannot be rolled out. cosign `v3.1.3` via `sigstore/cosign-installer` (SHA-pinned), the same release the core signs with; the verifier accepts either proof of signing time cosign 3 supports (a Sigstore TSA signed timestamp or Rekor's integrated timestamp), so verification keeps working when Sigstore's signing config moves to Rekor v2. `REVIEW.md` → R-012 records the roll-out order: images built before the core change (including every rollback target recorded so far) do not verify.
- **The web tier authenticates to cna-api with a Terraform-generated token** (v1.0 review findings SEC-001 / ARCH-002). Each workload root generates `CNA_API_TOKEN` (`random_password`, 48 characters), the runtime module stores it as the Key Vault secret `cna-api-token`, and both the api and the web Container Apps receive it as a secret reference — the core's API rejects every request without `Authorization: Bearer <token>` (except `/health` and `/ready`) and refuses to start in appliance mode without it. The api ingress was already internal-only on Azure; the token closes the network-trust assumption itself. **Upgrade order:** apply this release with `210` before letting `230` roll the core images that carry the token check.
- **The api readiness and startup probes use `/ready`** (PY-001 / IMG-011), which runs `SELECT 1` against the database; `/health` stays the liveness probe. A revision with a broken database reference no longer receives traffic.
- **Workflow inputs no longer reach the shell unquoted** (DEVOPS-001, DEVOPS-009). Every `${{ inputs.* }}`, `${{ github.event.* }}`, `${{ steps.*.outputs.* }}`, `${{ vars.* }}` and `${{ env.* }}` that was interpolated into a `run:` block in `000`, `100`, `210`, `220`, `230` and `330` is bound through `env:` and referenced as a quoted variable. `230-image-update` validates the dispatch payload before it can start `210`: the namespace shape, `sha_tag`, and every `images.*` against `^docker\.io/<DOCKERHUB_NAMESPACE>/cna:(api|web|worker|migrator)-sha-[0-9a-f]{7}$` with the tag equal to `<role>-<sha_tag>`; its job permissions are the minimum each job needs. Shared workflow — byte-identical in the AWS sibling.
- **Terraform plan files are no longer uploaded as artifacts** (DEVOPS-002). A saved plan stores variable values in plaintext, so the `tfplan-*` artifacts carried the database admin password, the Entra client secret, the NextAuth secret and the credential-encryption key for anyone with read access. Only action counts now go to the step summary; the apply job re-plans and still runs the destructive-plan guard before applying. Past artifacts need deleting and the secrets rotating — `REVIEW.md` → R-006.
- **`340-sync-keys` is removed** (DEVOPS-003). It exported every runtime secret into a downloadable `.env` artifact. Key Vault is the read path.
- **Prod-destroying jobs run under the `hub` environment** (DEVOPS-005). Every `330` production job, including purge and backend deletion, now uses the protected environment identity; client administrators must explicitly grant approved teardown rights without a repo-level fallback — `REVIEW.md` → R-011.

### Fixed
- **PR review failure paths and client setup.** Purge now fails if deleted-account enumeration fails, firewall regression negatives actually stop on forbidden calls, and client-validation tests ignore inherited release catalogs. Secret punctuation is accepted without weakening placeholder checks, UUIDs require the documented group structure, and unsupported quoted plan-guard addresses fail closed. Offline workflow/mutation tests and mock invalid-UUID tests cover these paths. README aligns the signing branch, Entra callback and repository/environment configuration scopes with the implemented workflows; sibling handovers remain tracked in T-108.
- **Image signature verification requires an exact digest and supports cosign's direct and DSSE output forms** (AWS T-114 / core T-723 follow-up). `210` and `220` reject tag-only image references; the verifier normalizes validated in-toto SLSA statements or DSSE envelopes before enforcing the same subject-digest and core-builder checks. Malformed signatures, envelopes, payloads, and unsupported shapes fail closed. `300` runs regression tests for both formats.
- `100-validate-prereqs` no longer checks the AWS-named secrets `CNA_AWS_ROLE_ARN` and `CNA_PUBLISH_BUCKET` (nothing here uses them; `CLAUDE.md` forbids AWS content), and stale "workflow 211 / 220" wording in `100`, `220`, `330` and `scripts/Initialize-CnaGitHubSecrets.ps1` names the current workflows.

### Changed
- `README.md`: `340` removed from the layout, scope and configuration tables.
- `REVIEW.md` gains R-006 – R-011 (the review's human decisions for this appliance).
- The core's build manifest carries `digests{}` (`docker.io/<ns>/cna@sha256:…`) next to `images{}`; `210` requires combined digest-pinned references. The earlier tag-only transition is superseded.

### Added
- **The destroy guard also protects the Foundry account, its model deployment and the storage account** (`TODO.md` → T-101). `210`'s apply job now refuses a platform or workload plan that would delete or replace `azurerm_cognitive_account`, `azurerm_cognitive_deployment` or `azurerm_storage_account`, on top of the T-103 log-store and database guard — the failure mode T-101 asks a human to read for (a `moved` block missing on the count-gated AI module shows up as a destroy of `module.ai`) can no longer reach `apply`. T-101's static half is done and recorded: against the core commit dev was last applied from, every count-gated resource has its `moved` block and the resource inventory is otherwise identical, so the expected first plan (six `moved` annotations plus in-place Container App env updates, no create/destroy) is written out in `TODO.md` for the person who runs it. AWS mirror: the guard there also covers `aws_s3_bucket`.
- **`380 · Project Board`** (`TODO.md` → T-102). Adds every newly opened or reopened issue and pull request — `230`'s `update-available` issues especially — to the one GitHub Project shared with the core and the sibling appliance, with `gh project item-add` (no third-party action to pin). Inert by design until the core's `REVIEW.md` R-012 chooses the token: the job is skipped while the `PROJECT_BOARD_URL` variable is unset and exits with a notice while the `PROJECT_BOARD_TOKEN` secret is unset, never failing an issue or PR over a missing board. Shared workflow — identical in the sibling appliance in the same change set.
- **`210` refuses a plan that would destroy the log store or the database** (`TODO.md` → T-103). Right before each `terraform apply`, the apply job runs `terraform show -json tfplan` through the new shared `scripts/ci/refuse_destructive_plan.py`, which fails the run if any `azurerm_log_analytics_workspace` or `azurerm_postgresql_flexible_server` would be deleted or replaced — the exact damage a stale state layout would have done to the workspace, and history no re-apply brings back. The protected types are the step's `PROTECTED_RESOURCE_TYPES`; a human fixes state or knowingly lifts the guard for one run. T-103 itself is closed as verified not applicable: the workspace moved to the platform root on 2026-06-28 and dev was rebuilt from nothing on 2026-08-28 with that layout, so no environment has the old state. Shared script and step mirrored in the AWS appliance in the same change set.
- **`210` verifies the AI Foundry path from inside the environment** (`TODO.md` → T-104). The manifest's `foundry_private_dns_validation` and `foundry_managed_identity_inference` were hardcoded `required` and nothing ever flipped them, so a green run reported `healthy` on a path nobody had exercised. In `saas` mode the apply job now runs a one-off Container Apps Job — same environment, same user-assigned identity, same api image as `cna-api` — executing `scripts/ci/probe_foundry_path.py`: the Foundry host must resolve, from inside the VNet, to an address in the private-endpoint subnet, and one managed-identity chat completion against the deployment the api is configured with must succeed. The verdicts enter the manifest through `update_apply_evidence.py` (new optional `AI_PATH_CHECKS` input), and `evaluate_deployment_evidence.py` now refuses `healthy` — and the catalog entry — while any validation check is not `passed` / `not_applicable`, recording the outstanding checks instead. Shared scripts mirrored in the AWS appliance in the same change set, together with the AWS twin (a Fargate probe for the `bedrock_*` markers).
- **A failing drift check now reaches a person** (`TODO.md` → T-105). `350 · Drift Detection · dev` and `360 · Drift Detection · prod` gain a `report-failure` job that runs when the drift job fails and opens a GitHub issue assigned to the repository owner, deduplicated by exact title so a month of daily failures is one issue that gets staler and louder — each further failure adds a comment — instead of the workflow-author e-mail that a bot-authored schedule sends to nobody. The platform `terraform init` step now classifies the failure: a missing state backend or an empty state is "the dev/prod environment does not exist" (a deleted or never-deployed environment — the five-week silence behind T-105), everything else "the drift check failed"; the two get different issue titles and messages. Drift itself is still a run warning, never an issue. Shared workflow change — mirrored in the AWS appliance in the same change set.
- **`scripts/ci/update_apply_evidence.py` records a cloud-neutral `edge_host_name`** (the Front Door endpoint host here, the CloudFront domain on AWS) beside the existing Front Door keys, plus a handful of AWS keys (`cloudfront_distribution_id`, `ecs_cluster_name`, `alb_dns_name`, `db_address`, `artifacts_bucket`) that are written only when their variables are set — so this appliance's manifests are unchanged apart from the one added key, and `210` here is untouched. Mirror of the AWS appliance's change (its `TODO.md` → T-101, the real AWS `210-deploy`); the script is shared and must stay identical in both repositories.
- **Image-update check contract for the web tier** (core `CHANGELOG.md` → Unreleased, Admin → Updates). Both workload roots inject `CNA_WEB_IMAGE` (the deployed web image reference), `CNA_IMAGE_REGISTRY_USERNAME`, `CNA_APPLIANCE_REPO` (`github_owner/github_repository`) and, as a secret-backed variable, `CNA_IMAGE_REGISTRY_TOKEN` from the Container App secret `container-registry-password` — the same pull-only credential, no new GitHub secret or variable. The web tier uses them to compare its running build with the newest published build in the registry and to link to this repository's `230-image-update` and `210-deploy`. Mirrored in the sibling appliance.
- **Deployment-side backlog transferred from the core** (core `TODO.md` T-507, 2026-09-15). The core removed its copy of the deployment layer (core T-504) and handed over every item that describes this repository's Terraform and workflows: `TODO.md` T-103 (the Log Analytics workspace state-migration runbook), T-104 (Foundry-path validation markers in the deploy manifest), T-105 (drift-check failure visibility) and `REVIEW.md` R-003 (live Azure acceptance sign-off) and R-004 (dev-environment deletion protection). T-106 carries the five Terraform findings the core's production-readiness review engine had recorded for the Azure modules, with paths rebased to `infra/terraform/modules/`. `scripts/validate_documentation_model.py` picks up the core's `.kiro/` exclusion so the two copies stay identical.
- **Initial import from the core repository** (`saulpatino-cbts/Work-Cloud_Network_Assessment` at `1951830`). The Azure Terraform (`infra/terraform/providers/azure/*` → `infra/terraform/modules/*`, `infra/terraform/environments/azure/{dev,prod}` → `infra/terraform/environments/{dev,prod}`), the deploy and operations workflows (`000`, `100`, `211`/`212` → `210-deploy`, `220`, `320`, `330`, `340`, `350`, `360`), the CI evidence scripts and the release catalog were cut from the core so that customers see one cloud per repository. Module sources were rewritten to the new layout; nothing else in the Terraform changed. `320-publish-portal` lost its `cloud` input — this appliance publishes to Azure Blob Storage only.
- **`230 · Image Update`.** Listens for the core's `cna-image-published` dispatch and polls the core's build manifest every six hours; auto-deploys `dev` through `210` with the recorded `ai_mode`, and opens an `update-available` issue for `prod`. Never touches an environment that has not been deployed once.
- **`300 · Validate`.** This repository's CI: `detect-secrets` (gating), the documentation-model guard, and `terraform fmt` / `terraform validate` on all four roots.
- `README.md` (the intro page), `CLAUDE.md` (agent rules: app code lives in the core; every structural change is mirrored to the sibling appliance), `REVIEW.md`, `TODO.md`, and the `update-available` issue template.
- The dev release catalog (`.deployment-catalog/dev/`) carries over from the core so `230-image-update` and rollback resolution see the environment's real history.

### Fixed
- **`210`'s two `actions/create-github-app-token` steps are SHA-pinned** (`bcd2ba49…` — v3.2.0, the digest `230` and the AWS appliance already use); they were the only actions in the repository still pinned to a tag, against the `CLAUDE.md` rule.
- **The migration connectivity probe never ran.** Its job manifest pulled the migrator image with `DOCKERHUB_USERNAME` / `DOCKERHUB_PASSWORD`, which no step defined, so the (best-effort) probe job failed to create every time and the step fell through silently. The step now defines both from the same variable and secret the migration job itself uses.
- **`350`/`360` fail when the drift plan itself fails.** Both drift workflows ran `terraform plan -detailed-exitcode ... || EXIT=$?` and then tested only for exit 2, so a plan that *errored* (exit 1 — a missing backend, an expired credential, a provider fault) was read as "no drift" and the job went green. That is the failure mode `TODO.md` → T-105 describes from the other side: the check must be loud before its delivery can be. Exit 0 is still clean and exit 2 still a drift warning; any other exit now fails the job with the plan's own exit code, for both the platform and the workload plan. Mirrors the AWS appliance, whose `350`/`360` were written this way (its `CHANGELOG.md` recorded the sibling gap). Shared workflow change — no other repository is affected; the core owns no drift workflow.
- **The workload storage account's firewall window.** The application storage account has been deny-by-default since `TODO.md` T-106, and `azurerm_storage_account_static_website` is provisioned and refreshed over the data plane, but no workflow allow-listed the runner's IP the way the Key Vault steps do — from any runner not already in `ip_rules`, the workload plan/apply and the portal publish fail with `403` (`AuthorizationFailure`). `210-deploy` (plan and apply), `350`/`360-drift` and `320-publish-portal` now add the runner's public IP before touching the account and remove it in an `always()` step, resolving the account from Terraform state (`storage_account_name` output) rather than restating the naming rule. The first apply of an environment has no account to open, so `210` passes the IP as `TF_VAR_deploy_runner_ip` → workload variable `deploy_runner_ip` → storage module `bootstrap_ip_rules`, which the account is created with; the existing `ignore_changes` on `ip_rules` makes that a creation-time value only. Azure-only wiring (Secrets Manager and S3 have no equivalent), so nothing changes in the sibling.

### Changed
- **`TODO.md` → T-106 closed for everything engineering can do** (the Terraform findings imported from the core's review). The MEDIUM storage-account network-rules finding is confirmed applied; the two INFORMATIONAL sweeps re-run clean (`fmt`, `init -backend=false`, `validate` on all four roots) and are enforced by `300` on every push; the HIGH is the product owner's live acceptance (`REVIEW.md` R-003) and the LOW is dev's live `-aif2` state, which `350` now surfaces. Documentation only.
- **The core is now `Work-Cloud_Network_Core`** (core `TODO.md` T-509, 2026-09-18). The application code and the image builds moved from the project's original repository, `Work-Cloud_Network_Assessment`, into a dedicated internal core repository; the original is being deleted (core `REVIEW.md` → R-014). `CLAUDE.md` and `README.md` point at the new repository and its Wiki, and the `CORE_REPO` variable — the only place `230-image-update` learns where the build manifest lives — must be set to the new name by the repository admin (`REVIEW.md` R-005). Nothing else changes: the image tag scheme, the manifest schema, the `cna-image-published` dispatch and the runtime environment contract are the same, so a deployed environment is unaffected. Mirrored in the sibling appliance in the same change set.
- **Every workflow runs on GitHub-hosted runners (`ubuntu-latest`).** `300 · Validate` moved first (its jobs need no cloud credentials, and a new repository had no runner registered, which left the first pull request's checks queued indefinitely); the deploy and operations workflows — `000`, `100`, `210`, `220`, `230`, `320`, `330`, `340`, `350`, `360` — follow now that the self-hosted runner the original repository used is retired. Nothing in them needs a private network: cloud access is OIDC, the migrator runs as a Container App job inside Azure, and every job that reads Key Vault over the data plane already opens a per-run firewall window for the runner's own public IP (`340 · Sync Local Keys` gains the same window — it read the deny-by-default vault without one). `scripts/bootstrap-runner.sh` (the VPS runner provisioner) and its `.secrets.baseline` entry are removed. Mirrored in the sibling appliance.
