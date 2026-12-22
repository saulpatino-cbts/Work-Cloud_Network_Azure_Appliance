# CLAUDE.md — Cloud Network Assessment Azure Appliance

Instructions for AI coding agents working in this repository. `README.md` is the
human intro page; this file states the rules an agent must not infer wrongly.

## What this repository is — and is not

This is the **Azure appliance** for the Cloud Network Assessment (CNA)
platform: Azure Terraform plus the workflows that deploy, update,
watch and tear down an environment. It runs container images built by the
**core** repository, <https://github.com/saulpatino-cbts/Work-Cloud_Network_Core>.

- **Application code never lives here.** No `apps/`, no `cna/`, no Dockerfiles.
  A feature is implemented once in the core; both appliances receive it through
  the images (`docker.io/<namespace>/cna:{api,web,migrator}-sha-<7>`).
- **Nothing for AWS lives here.** The sibling appliance is
  <https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance>. Do not add AWS
  Terraform, actions, secrets, regions or wording to this repository.

## Cross-repo change notification (mandatory)

The CNA platform is three repositories under `saulpatino-cbts`: the **core**,
the **AWS appliance**, and this **Azure appliance**. A shared-surface change
here (a workflow edit, a shared script, a catalog-schema change, a convention,
a doc-structure change, a finding fix) **MUST notify the AWS appliance AND the
core** — the AWS engineer must learn of it, and the core owns the contract.
Notification is not optional and not implied:

1. Open (or update) a GitHub issue in the AWS appliance repository (and in the
   core, if the change affects the contract) describing the change, why it
   matters there, and the exact action needed (numbered steps). Whoever works
   the AWS appliance does the same back toward this repo and the core.
2. Put every such issue on the shared board, **CNA Total Workboard**
   (`https://github.com/users/saulpatino-cbts/projects/1`), and link the sibling
   issues to each other.
3. Then do the mirror itself (link the sibling PR) or leave the linked issue
   open, naming the sibling and the exact change.

Cloud-specific edits (Terraform module bodies, OIDC login, state backend, Key
Vault, fast-redeploy command, Azure OpenAI wiring, blob publish) stay inside
this repo and need no sibling mirror — but if an edit touches anything else, it
is shared-surface and the notification above is required.

> Board write note: the board is owned by the `saulpatino-cbts` *user* account.
> The `cna-workboard-bot` GitHub App can create issues but **cannot** write a
> user-owned Projects v2 board; board writes use the owner's own token.
> The backlog lives on this board; `TODO.md` and `REVIEW.md` no longer exist.

## The two appliances are identical — mirror every change

This repository and the sibling are the same repository except for the
cloud-specific list in `README.md` → "Identical to the sibling, except". That
means:

1. **Any structural change is made in both repositories in the same change
   set**: a workflow edit, a new input, a script, a catalog-schema change, a
   document, a convention. Open the sibling pull request alongside this one and
   link them, or — if you genuinely cannot — leave a linked board issue here that
   names the sibling and the exact change. Never leave the mirror implied.
2. **Workflow numbers, names and inputs are shared** with the core and the
   sibling. Never renumber, rename or change an input's contract unilaterally.
3. **Cloud-specific edits stay inside the cloud-specific files** (the Terraform
   module bodies, the OIDC login step, the state backend, the vault, the fast
   redeploy command, the SaaS engine wiring, the publish storage). If an edit
   touches anything else, it is a shared change — see rule 1.

## The core ↔ appliance contract (read-only from here)

These are defined by the core and consumed here. Changing them starts in the
core and is mirrored into both appliances by the core's own `CLAUDE.md` rule:

- Image tag scheme on Docker Hub (immutable `*-sha-<7>`, floating `*-latest`).
- `.deployment-catalog/latest-build.json` in the core (fields `sha_tag`,
  `commit`, `built_at`, `run_id`, `images{}`) — what `230-image-update` reads.
- `repository_dispatch` event `cna-image-published` with that manifest as the
  payload — what `230-image-update` listens for.
- The runtime environment contract Terraform injects into the images:
  `CNA_AI_MODE` (`saas` | `byo-api`), `CNA_APPLIANCE_CLOUD` (`azure`),
  `CNA_AI_ENGINE_DEFAULT`, the SaaS engine variables (`AZURE_OPENAI_ENDPOINT`, `AZURE_OPENAI_DEPLOYMENT`, `AZURE_OPENAI_API_VERSION`, `FOUNDRY_*`), and
  `CREDENTIAL_ENCRYPTION_KEY`.
- Image signatures and provenance: the core's `200-build-images` signs every
  published digest with cosign, keyless, under its workflow identity
  (`https://github.com/<owner>/<core>/.github/workflows/200-build-images.yml@refs/heads/main`,
  issuer `https://token.actions.githubusercontent.com`) and attaches BuildKit's
  SLSA v0.2 provenance (`slsaprovenance02`, `builder.id` = the run URL). `210`,
  `220` and `320` verify all of it with `scripts/ci/verify_image_signature.sh`
  against the `IMAGE_SIGNING_IDENTITY` variable — the only place the trusted
  identity lives — before any deploy; an unsigned or foreign image never
  reaches a plan. `320-publish-portal` is in that list because it is a
  privileged run too: it hands the CLI container the workflow's Azure login and,
  for prod, runs under the `hub` environment, so it takes the same pinned
  `docker.io/<ns>/cna:sha-<7>@sha256:<64>` reference and refuses a floating tag.
  `COSIGN_VERSION` is pinned in **eight** workflow files that must
  be bumped together: `210-deploy.yml`, `220-fast-redeploy.yml` and
  `320-publish-portal.yml` here, the same three in the sibling appliance, and the
  core's `200-build-images.yml` (signs) and
  `390-scan-images.yml` (re-verifies). `scripts/ci/test_workflow_regressions.py`
  asserts the three pins here agree with each other and that this file still names
  the right number; nothing compares the three repositories, so a bump is a human
  job in all three.

## Deployment rules

- **`ai_mode` is chosen in the Run-workflow dialog** and recorded in the release
  catalog. `230-image-update` passes the recorded mode through unchanged — an
  image update must never flip it. Flipping a live environment between `saas`
  and `byo-api` destroys or creates the cloud AI resources: it needs a
  board issue and a human decision first.
- **The BYO AI API keys are entered only on the app's AI Engine page.** Never
  accept an AI key (or any secret) through a `workflow_dispatch` input, a
  Terraform variable value, a repository variable, or a file in this repository.
- **`.deployment-catalog/` is owned by workflows.** `210-deploy` writes it,
  `230-image-update` and `350`/`360` read it. Never hand-edit it; never delete
  archives.
- **`220-fast-redeploy` bypasses Terraform and the catalog.** It is for
  emergencies; it must be followed by a real `210` release.
- **Prod is human-gated, and the gate is bound to the plan it approved.** A
  GitHub environment gate runs before a job *starts*, so a single `apply` job
  collects its approval and only then plans — which is how a reviewer came to
  approve an action count from the speculative `plan` job (itself
  `continue-on-error: true`, and on a greenfield subscription producing no
  workload plan at all) while `terraform apply -auto-approve tfplan` later
  applied whatever the post-platform plan produced (AZURE #126 / AWS #68). The
  apply is therefore **two** `hub` jobs, and `210` now has five
  environment-gated jobs rather than four. `apply_platform` applies the
  platform, produces the **final** workload plan, and publishes
  `scripts/ci/plan_fingerprint.py`'s SHA-256 digest of it as a job output
  together with the workload state's lineage and serial and a value-free table
  of addresses and actions. `apply` waits for its own approval, re-plans the
  workload with a byte-identical step, and refuses to apply anything whose
  fingerprint, lineage or serial differs from what was published. The plan file
  still never leaves the runner: it holds every `TF_VAR_*` secret in plaintext
  (DEVOPS-002), which is why the binding is a digest and not an artifact.

  Two inputs are deliberately **outside** the digest, named by
  `PLAN_NEUTRALISED_VARIABLES` identically in both steps: `deploy_runner_ip`
  (the runner's public IP, which also lands in the `CnaRunnerIp` tag that
  `scripts/ci/runner_firewall_window.sh` reconciles leases from) and
  `github_token` (a per-job App installation token). They differ between the
  two runners by design; hashing them would fail every production deploy. A
  third, `secret_expiration_date`, is **not** excluded — the publishing job
  pins it and the applying job adopts it, so the two plans genuinely agree.
  Never add a clock reading or another runner-dependent value to the workload
  plan body. Splitting the two jobs, dropping the check, letting the two
  workload plan steps or their fold-out lists drift apart, or putting a clock
  back in the plan body each fail `ApprovedPlanBindingStructureTests` in
  `scripts/ci/test_workflow_regressions.py`. `230` only opens an issue for
  prod; it never deploys it.
- **Secrets travel as GitHub secrets → OIDC / Azure Key Vault → `TF_VAR_*` env or
  container secrets.** Never as `-var` on a command line, never in a dispatch
  input, never committed.

## Repository conventions

- **Documents:** `README.md`, `CHANGELOG.md` and this `CLAUDE.md` are the only
  markdown files (plus `.github/ISSUE_TEMPLATE/`).
  `scripts/validate_documentation_model.py` enforces this in `300-validate`.
  Long-form documentation goes to the core's Wiki. The backlog and every human
  decision live on the CNA Total Workboard, not in files; a bare `T-###` /
  `R-###` in a code comment or the CHANGELOG is an id from this repository's
  retired `TODO.md` / `REVIEW.md`, and the matching board issue title starts
  with `AZURE T-###` / `AZURE R-###`.
- **Never hardcode a value at a call site.** Declare it as a Terraform variable
  and resolve at runtime. Variables a human must supply take no default.
- **Every GitHub Action is pinned to a SHA digest.** `detect-secrets` fails the
  build on any finding not in `.secrets.baseline`; the baseline holds only
  hand-audited false positives (this repository does not enable the inline
  pragma filter — a pragma comment does nothing).
- **`pre-commit run --all-files` must rewrite nothing, and it is runnable.**
  It was not, until AZURE #111: with no ruff configuration the `ruff` and
  `ruff-format` hooks ran on ruff's defaults and reformatted 29 of the 30
  Python files, and with no `.gitattributes` a Windows checkout was CRLF, so
  `mixed-line-ending` rewrote 130 more. `--no-verify` was the workaround and
  it is not one: **never commit with `--no-verify`**. If a hook rewrites a
  file you did not touch, that is a defect in the hook set, to be fixed here
  rather than skipped. Three things hold the line. `.gitattributes` pins every
  checkout to `* text=auto eol=lf`, so Windows and `ubuntu-latest` hold the
  same bytes — do not override it per clone with `core.autocrlf`. `ruff.toml`
  at the root holds the ruff settings (it is not a `pyproject.toml`: nothing
  here is a Python distribution); widening `select` there is a code change,
  not a tooling change, because the tree must pass what it selects and a
  sprayed `# noqa` is worse than an unselected rule. `F401`, `F541` and `W605`
  were ignored there between AZURE #111 and AZURE #121, a narrowing the AWS
  sibling did not need; their seven findings in six files are fixed, so
  `select = ["E", "W", "F"]` and `ignore = ["E501"]` are now byte-identical to
  the sibling's. **Keep them identical.** A finding only this tree produces is
  fixed here, not ignored here — ignoring it makes the two appliances enforce
  different Python standards, which is the divergence the mirror exists to
  prevent. `300-validate`'s `ruff` job runs
  `pre-commit run ruff --all-files`, not its own `pip install ruff==…`, so the
  hook's `rev:` stays the one pin. There is deliberately **no formatter**: no
  configuration makes `ruff format` a no-op on code that was never formatted,
  so it was removed from the hooks rather than being allowed to rewrite the
  tree. Adopting it is a decision, one command (`ruff format .`) and a new
  gate — not something to add back quietly.
- **The Terraform CLI version is pinned once**, in
  `.github/actions/setup-terraform/action.yml`. Every job that runs Terraform
  reaches it through that composite action: no workflow may call
  `hashicorp/setup-terraform` directly, and no call site may pass `with:` at
  all. Pinning the action's SHA pins the *installer*, not what it installs —
  omitting `terraform_version` installs whatever `latest` is on the day the job
  runs, which it did at all seven call sites until issue #97. Bump the version
  in that one file, keep it inside the `required_version` range the roots
  declare (`>= 1.9.0, < 2.0.0`), and tell the sibling appliance.
- **Every Terraform root carries a tracked `.terraform.lock.hcl`**, generated
  with `terraform providers lock -platform=linux_amd64 -platform=windows_amd64`
  — the runner's platform and the development machine's. A lock file missing
  CI's platform does not warn; `terraform init` fails the run. Terraform
  honours a lock file only at the ROOT it runs in, so one must never appear in
  a module directory: it would pin nothing while looking as though it did,
  which is what `infra/terraform/modules/ai/.terraform.lock.hcl` quietly did
  until #97 deleted it. `scripts/ci/test_workflow_regressions.py`
  (`TerraformToolchainPinTests`) and
  `scripts/ci/test_terraform_toolchain_pin_mutations.py` enforce both of these
  bullets, and discover the roots from the tree rather than listing them.
- Start with the CNA Total Workboard when picking up work; an item whose
  **Waiting on** is `Human decision` needs a human before work starts.
- **Working a backlog item** (a board issue, or the appliance half of a core
  issue), from a session holding both appliance checkouts: spec → a specialist
  implements → a *different* agent verifies → findings folded → checks → docs →
  draft PR;
  humans merge. Shared files are edited once and copied byte-identically; the
  delivery step diffs the sibling's hunks.
  `scripts/ci/sibling_shared_files.py` names the fourteen such files and the
  digest each must hash to, and `300-validate` gates it (AZURE #124) — so
  editing one without knowing it was shared is a red check rather than
  nothing. That guard is offline and proves only that **this** copy is
  unchanged; the parity check is
  `python3 scripts/ci/sibling_shared_files.py --sibling <aws checkout>`,
  run from a session holding both, and it is still a human step. It reads the
  sibling's `origin/main`, not its working tree, and refuses a tree that is
  this repository or that carries no remote naming the AWS appliance.
  Definition of done here, on the
  final tree — the gates `300-validate` runs: `pre-commit run detect-secrets
  --all-files` (the hook rewrites line numbers in `.secrets.baseline` — stage
  it and re-run); `pre-commit run ruff --all-files`;
  `scripts/validate_documentation_model.py`;
  `terraform fmt -check -recursive infra/terraform/` and `terraform validate`
  on all four roots. Local only (not a CI gate): `actionlint` on every changed
  workflow. The sibling PR is opened and linked, with the merge order when it
  matters. Never merge, never `terraform apply`, never deploy — `210` under
  `hub` is the human gate.
