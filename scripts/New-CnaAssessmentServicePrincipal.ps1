<#
.SYNOPSIS
Creates the read-only Azure service principal the CNA app's "Add Cloud
Connection" form asks for, and emits everything the form needs.

.DESCRIPTION
The deploy identities from Initialize-CnaGitHubSecrets.ps1 are deliberately
unusable here: the Main/Dev/Prod SPs are GitHub-OIDC-only (they hold no
client secret at all) and carry deploy-level rights, and the "CNA Assessment
Tool" app registration is the NextAuth sign-in identity. The assessment
connection instead needs its own least-privilege SP: Reader on each target
subscription, authenticating with a client secret the app stores encrypted
at rest.

Idempotent by display name: re-running reuses the existing app/SP and role
assignments and mints a fresh client secret (shown once — Azure never
returns it again). Also writes the subscription CSV in the exact format the
form's "Import CSV" expects (subscription_name,subscription_id,tenant_id).

.PARAMETER DisplayName
Entra display name for the assessment app registration.

.PARAMETER SubscriptionIds
Subscription IDs the assessment SP should be able to read. Required unless
-AllSubscriptions is given: the scanner reads only the subscriptions the
engagement actually covers, and the script never picks that scope for you
(Azure ARCH-09).

.PARAMETER AllSubscriptions
Opt in, explicitly, to EVERY enabled subscription in the tenant you are
logged into. The full list is printed, and the whole grant goes through one
ShouldProcess gate before any assignment: -WhatIf shows the list and grants
nothing, -Confirm prompts. Cannot be combined with -SubscriptionIds.

.PARAMETER IncludeGatewayBgpDepth
Opt in, explicitly, to the three virtual network gateway BGP operations that
Reader cannot authorize. Azure's Reader role is exactly `*/read`
(learn.microsoft.com/azure/role-based-access-control/built-in-roles/general,
checked 2026-12-12), and `read` (GET) and `action` (POST) are distinct verb
classes in the role-definition grammar
(learn.microsoft.com/azure/role-based-access-control/role-definitions#actions-format),
so `*/read` can never match an `.../action` operation. Without this switch the
scanner's gateway BGP peer status, learned routes and advertised routes always
return AuthorizationFailed; the assessment degrades rather than failing, and
reports no BGP route data.

This switch creates a CUSTOM role definition holding exactly those three
actions and nothing else — not the built-in role that carries them, which also
carries write and delete on the gateway — and assigns it on the same
subscriptions as Reader. Off by default: the scanner's permissions are never
widened for you. Creating a custom role needs
`Microsoft.Authorization/roleDefinitions/write` at the subscription (Owner or
User Access Administrator); Reader alone is not enough to run this switch.

.PARAMETER SecretYears
Client secret lifetime in years.

.PARAMETER SkipSecret
Skip minting a new client secret. Use on re-runs that only extend role
assignments to more subscriptions — the secret already saved in the app's
connection keeps working (credential resets here always --append).

.PARAMETER CsvPath
Where to write the subscription import CSV. Defaults to
scripts/.reports/assessment/<timestamp>-subscriptions.csv.

.EXAMPLE
# The normal case — the subscriptions this engagement covers:
./scripts/New-CnaAssessmentServicePrincipal.ps1 -SubscriptionIds @("<sub-id-1>", "<sub-id-2>")

.EXAMPLE
# Tenant-wide scanner, chosen deliberately. Preview the list first:
./scripts/New-CnaAssessmentServicePrincipal.ps1 -AllSubscriptions -WhatIf
./scripts/New-CnaAssessmentServicePrincipal.ps1 -AllSubscriptions

.EXAMPLE
# Extend an existing scanner to newly added subscriptions without rotating its secret:
./scripts/New-CnaAssessmentServicePrincipal.ps1 -SubscriptionIds @("<new-sub-id>") -SkipSecret

.EXAMPLE
# Add gateway BGP depth, chosen deliberately. Preview the exact actions first:
./scripts/New-CnaAssessmentServicePrincipal.ps1 -SubscriptionIds @("<sub-id-1>") -IncludeGatewayBgpDepth -WhatIf
./scripts/New-CnaAssessmentServicePrincipal.ps1 -SubscriptionIds @("<sub-id-1>") -IncludeGatewayBgpDepth
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$DisplayName = "CNA Assessment Scanner",

    [string[]]$SubscriptionIds = @(),

    [switch]$AllSubscriptions,

    [switch]$IncludeGatewayBgpDepth,

    [ValidateRange(1, 2)]
    [int]$SecretYears = 1,

    [switch]$SkipSecret,

    [string]$CsvPath = ""
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Write-Step { param([string]$Message) Write-Host ""; Write-Host "==> $Message" -ForegroundColor Cyan }
function Write-Ok { param([string]$Message) Write-Host "    [OK] $Message" -ForegroundColor Green }
function Write-Warn { param([string]$Message) Write-Host "    [WARN] $Message" -ForegroundColor Yellow }

# The ONLY operations Azure discovery performs that Reader cannot authorize.
# Reader is exactly `*/read`, and the role-definition grammar makes `read`
# (GET) and `action` (POST) distinct verb classes, so `*/read` never matches
# an `.../action` operation. Declared here, resolved at the call site, so the
# opt-in grant and the guard that checks it read one list.
# Operation names: learn.microsoft.com/azure/role-based-access-control/permissions/networking
# (checked 2026-12-12).
$script:CnaGatewayBgpDepthActions = @(
    "Microsoft.Network/virtualNetworkGateways/getBgpPeerStatus/action",
    "Microsoft.Network/virtualNetworkGateways/getLearnedRoutes/action",
    "Microsoft.Network/virtualNetworkGateways/getAdvertisedRoutes/action"
)
$script:CnaGatewayBgpDepthRoleSuffix = "Gateway BGP Depth"
$script:CnaGatewayBgpDepthRoleDescription = "CNA assessment scanner: the three Microsoft.Network/virtualNetworkGateways BGP depth operations, which are POST actions and so cannot be authorized by Reader's */read. Grants nothing else."

function Confirm-CnaGatewayBgpDepthRole {
    # Idempotently creates (or widens the assignable scopes of) the custom role
    # definition holding exactly $script:CnaGatewayBgpDepthActions. A custom
    # role is the least-privilege route: every built-in role that carries these
    # three actions also carries write and delete on the gateway.
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$Name,
        [string[]]$Scopes
    )

    $existing = az role definition list --name $Name --custom-role-only true -o json 2>$null | ConvertFrom-Json
    if ($LASTEXITCODE -eq 0 -and $existing -and @($existing).Count -gt 0) {
        $current = @($existing)[0]
        $currentScopes = @($current.assignableScopes)
        $missingScopes = @($Scopes | Where-Object { $currentScopes -notcontains $_ })
        if ($missingScopes.Count -eq 0) {
            Write-Ok "Custom role exists with the needed scopes: $Name"
            return
        }
        $payload = [ordered]@{
            name             = [string]$current.name
            roleName         = [string]$current.roleName
            description      = $script:CnaGatewayBgpDepthRoleDescription
            assignableScopes = @($currentScopes + $missingScopes)
            permissions      = @(
                [ordered]@{
                    actions        = @($script:CnaGatewayBgpDepthActions)
                    notActions     = @()
                    dataActions    = @()
                    notDataActions = @()
                }
            )
        } | ConvertTo-Json -Depth 6
        $updateFile = [System.IO.Path]::GetTempFileName()
        try {
            Set-Content -Path $updateFile -Value $payload -Encoding UTF8
            if ($PSCmdlet.ShouldProcess($Name, "widen custom role to $($missingScopes.Count) more subscription scope(s)")) {
                az role definition update --role-definition $updateFile --output none
                if ($LASTEXITCODE -ne 0) { throw "Failed to widen custom role '$Name' to $($missingScopes -join ', ')." }
            }
            Write-Ok "Widened custom role: $Name"
        }
        finally {
            Remove-Item -Path $updateFile -Force -ErrorAction SilentlyContinue
        }
        return
    }

    $definition = [ordered]@{
        Name             = $Name
        IsCustom         = $true
        Description      = $script:CnaGatewayBgpDepthRoleDescription
        Actions          = @($script:CnaGatewayBgpDepthActions)
        NotActions       = @()
        DataActions      = @()
        NotDataActions   = @()
        AssignableScopes = @($Scopes)
    } | ConvertTo-Json -Depth 6

    $definitionFile = [System.IO.Path]::GetTempFileName()
    try {
        Set-Content -Path $definitionFile -Value $definition -Encoding UTF8
        if ($PSCmdlet.ShouldProcess($Name, "create custom role definition")) {
            az role definition create --role-definition $definitionFile --output none
            if ($LASTEXITCODE -ne 0) { throw "Failed to create custom role '$Name'. Creating a custom role needs Microsoft.Authorization/roleDefinitions/write (Owner or User Access Administrator) on the target subscription." }
            Start-Sleep -Seconds 10
        }
        Write-Ok "Created custom role: $Name"
    }
    finally {
        Remove-Item -Path $definitionFile -Force -ErrorAction SilentlyContinue
    }
}

Write-Step "Checking Azure CLI login"
$account = az account show -o json 2>$null | ConvertFrom-Json
if (-not $account) {
    throw "Not logged in. Run 'az login' first."
}
$tenantId = [string]$account.tenantId
Write-Ok "Logged in as $($account.user.name) (tenant $tenantId)"

Write-Step "Resolving target subscriptions"
$subscriptions = @()
if ($AllSubscriptions -and $SubscriptionIds.Count -gt 0) {
    throw "-AllSubscriptions and -SubscriptionIds are mutually exclusive. Pass -SubscriptionIds with the engagement's subscriptions, or -AllSubscriptions on its own for the whole tenant."
}
if ($SubscriptionIds.Count -eq 0 -and -not $AllSubscriptions) {
    # Azure ARCH-09: the scope is never chosen for the operator. Reader on
    # every subscription in the tenant is a real grant, so it is an explicit
    # opt-in, not what pressing Enter does.
    throw @"
No subscription scope given. The assessment scanner is granted Reader on whatever you name here, so this script will not choose that scope for you.

  Pass the engagement's subscriptions:
    -SubscriptionIds @("<sub-id-1>", "<sub-id-2>")

  Or opt in to EVERY enabled subscription in tenant $tenantId, deliberately:
    -AllSubscriptions          (add -WhatIf first to see the list without granting)
"@
}
if ($AllSubscriptions) {
    $tenantSubs = az account list --query "[?tenantId=='$tenantId' && state=='Enabled'].{id:id, name:name, tenantId:tenantId}" -o json | ConvertFrom-Json
    if (-not $tenantSubs -or @($tenantSubs).Count -eq 0) {
        throw "No enabled subscriptions visible in tenant $tenantId. Run 'az login' with an account that can see the target subscriptions."
    }
    foreach ($sub in @($tenantSubs)) {
        $subscriptions += [pscustomobject]@{ Id = [string]$sub.id; Name = [string]$sub.name; TenantId = [string]$sub.tenantId }
        Write-Ok "$($sub.name) ($($sub.id))"
    }
    Write-Warn "Tenant-wide (-AllSubscriptions): $(@($subscriptions).Count) enabled subscription(s) in $tenantId will each receive Reader."
    if (-not $PSCmdlet.ShouldProcess(
            "$(@($subscriptions).Count) enabled subscription(s) in tenant $tenantId",
            "assign Reader tenant-wide to $DisplayName")) {
        Write-Warn "Tenant-wide Reader grant not confirmed; nothing was created or assigned. Re-run with -SubscriptionIds to narrow the scope."
        return
    }
} else {
    foreach ($subId in $SubscriptionIds) {
        $sub = az account show --subscription $subId -o json 2>$null | ConvertFrom-Json
        if (-not $sub) {
            throw "Subscription '$subId' is not visible to this login. Check the ID and your access."
        }
        if ([string]$sub.tenantId -ne $tenantId) {
            Write-Warn "Subscription $($sub.name) lives in tenant $($sub.tenantId), not $tenantId. The app connects with ONE tenant per connection — add it as a separate connection."
        }
        $subscriptions += [pscustomobject]@{ Id = [string]$sub.id; Name = [string]$sub.name; TenantId = [string]$sub.tenantId }
        Write-Ok "$($sub.name) ($($sub.id))"
    }
}

Write-Step "Ensuring app registration + service principal: $DisplayName"
$appId = (az ad app list --display-name $DisplayName --query "[0].appId" -o tsv 2>$null)
if (-not [string]::IsNullOrWhiteSpace($appId)) {
    $appId = $appId.Trim()
    Write-Ok "Using existing app registration ($appId)"
} else {
    if ($PSCmdlet.ShouldProcess($DisplayName, "create app registration")) {
        $appId = (az ad app create --display-name $DisplayName --query appId -o tsv).Trim()
        if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($appId)) { throw "Failed to create app registration." }
    }
    Write-Ok "Created app registration ($appId)"
}

$spId = (az ad sp list --filter "appId eq '$appId'" --query "[0].id" -o tsv 2>$null)
if ([string]::IsNullOrWhiteSpace($spId)) {
    if ($PSCmdlet.ShouldProcess($appId, "create service principal")) {
        az ad sp create --id $appId --output none
        if ($LASTEXITCODE -ne 0) { throw "Failed to create service principal." }
        Start-Sleep -Seconds 10
    }
    Write-Ok "Created service principal"
} else {
    Write-Ok "Service principal exists"
}

Write-Step "Assigning Reader on target subscriptions"
foreach ($sub in $subscriptions) {
    $scope = "/subscriptions/$($sub.Id)"
    $existing = az role assignment list --assignee $appId --role Reader --scope $scope --query "[0].id" -o tsv 2>$null
    if (-not [string]::IsNullOrWhiteSpace($existing)) {
        Write-Ok "Reader already assigned on $($sub.Name)"
        continue
    }
    if ($PSCmdlet.ShouldProcess($scope, "assign Reader to $DisplayName")) {
        az role assignment create --role Reader --assignee $appId --scope $scope --output none
        if ($LASTEXITCODE -ne 0) { throw "Failed to assign Reader on $($sub.Name)." }
    }
    Write-Ok "Assigned Reader on $($sub.Name)"
}

Write-Step "Gateway BGP depth (the three operations Reader cannot authorize)"
$bgpRoleName = "$DisplayName $script:CnaGatewayBgpDepthRoleSuffix"
if ($IncludeGatewayBgpDepth) {
    Write-Warn "Opted in (-IncludeGatewayBgpDepth): custom role '$bgpRoleName' grants exactly these $(@($script:CnaGatewayBgpDepthActions).Count) actions on $(@($subscriptions).Count) subscription(s):"
    foreach ($action in $script:CnaGatewayBgpDepthActions) {
        Write-Host "      $action" -ForegroundColor White
    }
    $bgpScopes = @($subscriptions | ForEach-Object { "/subscriptions/$($_.Id)" })
    Confirm-CnaGatewayBgpDepthRole -Name $bgpRoleName -Scopes $bgpScopes
    foreach ($sub in $subscriptions) {
        $scope = "/subscriptions/$($sub.Id)"
        $existing = az role assignment list --assignee $appId --role $bgpRoleName --scope $scope --query "[0].id" -o tsv 2>$null
        if (-not [string]::IsNullOrWhiteSpace($existing)) {
            Write-Ok "$bgpRoleName already assigned on $($sub.Name)"
            continue
        }
        if ($PSCmdlet.ShouldProcess($scope, "assign $bgpRoleName to $DisplayName")) {
            az role assignment create --role $bgpRoleName --assignee $appId --scope $scope --output none
            if ($LASTEXITCODE -ne 0) { throw "Failed to assign $bgpRoleName on $($sub.Name)." }
        }
        Write-Ok "Assigned $bgpRoleName on $($sub.Name)"
    }
} else {
    # Azure #103: not granting is the default, but the operator is told what
    # that costs rather than discovering it in an empty section of a report.
    Write-Warn "NOT granted. Reader is exactly '*/read', and these three are POST actions, so they will return AuthorizationFailed:"
    foreach ($action in $script:CnaGatewayBgpDepthActions) {
        Write-Host "      $action" -ForegroundColor White
    }
    Write-Host "    What is lost: gateway BGP peer state, learned routes and advertised routes are absent from the" -ForegroundColor White
    Write-Host "    assessment. The scan degrades rather than failing. Gateway inventory, SKU, configuration, connections" -ForegroundColor White
    Write-Host "    and the BGP settings stored on the gateway resource are reads, and are unaffected." -ForegroundColor White
    Write-Host "    To grant exactly those three through a custom role (needs Owner or User Access Administrator):" -ForegroundColor White
    Write-Host "      -IncludeGatewayBgpDepth   (add -WhatIf first to see it without granting)" -ForegroundColor White
}

$secret = $null
if ($SkipSecret) {
    Write-Step "Skipping client secret creation (-SkipSecret)"
    Write-Ok "The secret already saved in the app's cloud connection keeps working."
} else {
    Write-Step "Creating client secret ($SecretYears year(s))"
    if ($PSCmdlet.ShouldProcess($appId, "reset client credential")) {
        $secret = (az ad app credential reset --id $appId --append --display-name "cna-assessment-$(Get-Date -Format yyyyMMddHHmmss)" --years $SecretYears --query password -o tsv 2>$null)
        if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($secret)) { throw "Failed to create client secret." }
        $secret = $secret.Trim()
    }
}

if ([string]::IsNullOrWhiteSpace($CsvPath)) {
    $CsvPath = Join-Path "scripts/.reports/assessment" "$((Get-Date).ToString('yyyyMMdd-HHmmss'))-subscriptions.csv"
}
$csvDir = Split-Path -Parent $CsvPath
if (-not [string]::IsNullOrWhiteSpace($csvDir)) {
    New-Item -ItemType Directory -Path $csvDir -Force | Out-Null
}
# Header must match the app's credential-form parser exactly:
# subscription_name,subscription_id,tenant_id (tenant auto-fills the form).
$lines = @("subscription_name,subscription_id,tenant_id")
foreach ($sub in $subscriptions) {
    $lines += "$($sub.Name),$($sub.Id),$($sub.TenantId)"
}
Set-Content -Path $CsvPath -Value ($lines -join "`n") -Encoding UTF8
Write-Ok "Wrote subscription import CSV: $CsvPath"

Write-Step "Values for the Add Cloud Connection form"
Write-Host ""
Write-Host "  Tenant ID        : $tenantId" -ForegroundColor White
Write-Host "  SP Client ID     : $appId" -ForegroundColor White
if ($null -ne $secret) {
    Write-Host "  SP Client Secret : $secret" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  The secret is shown ONCE and is not saved anywhere by this script." -ForegroundColor Yellow
    Write-Host "  Newly minted secrets can take a minute to propagate in Entra before 'Test connection' passes."
} else {
    Write-Host "  SP Client Secret : (unchanged — -SkipSecret)" -ForegroundColor White
}
Write-Host "  Subscriptions: use 'Import CSV' with the file above, or add rows manually."
