[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$Repo,

    [string]$Branch = "main",

    [ValidateSet("dev", "prod")]
    [string]$Environment = "dev",

    [string]$SubscriptionId,

    [string]$AppDisplayName,

    [switch]$SkipAzureSetup,

    # Your Azure region. No default on purpose, so no region is ever assumed for
    # you. Pass -BootstrapLocation, or leave it blank and the script will ask.
    # Azure regions: https://learn.microsoft.com/azure/reliability/regions-list
    [string]$BootstrapLocation = "",

    # Short lowercase code for your region (e.g. eus for eastus), used in resource
    # names. No default on purpose. Pass -BootstrapRegionShort, or leave it blank
    # and the script will ask.
    [string]$BootstrapRegionShort = "",

    [string]$ReportDirectory = ".reports/bootstrap",

    [switch]$SkipBootstrapDispatch,

    [switch]$ForceInteractive,

    # Break-glass local admin is opt-in (#38): appliance administration is
    # Entra-only unless the client owner approves an emergency local login.
    [switch]$ProvisionBreakGlassAdmin,

    # Blob and container soft-delete retention, in days, that this script sets
    # on the Terraform state account (#35, #157). It only ever raises an
    # existing retention: shortening it is a deliberate operator action, never
    # a side effect of re-running bootstrap. Workflow 000 then only verifies
    # that retention is at least TFSTATE_SOFT_DELETE_RETENTION_DAYS.
    [ValidateRange(1, 365)]
    [int]$TfstateSoftDeleteRetentionDays = 30,
    # Only needed when this environment has no TFSTATE_* values of its own and
    # the repository backend is not its derived default (ambiguous). "Adopt"
    # keeps that repository backend if it is in the subscription being
    # installed. "Separate" creates this environment's default backend, which
    # starts EMPTY: migrate the state into it (terraform init -migrate-state)
    # after this run and before the next 210. An environment's own backend is
    # always verified and kept; Separate refuses to replace it.
    [ValidateSet("Adopt", "Separate")]
    [string]$ExistingTfstateBackend = "",

    [System.Security.SecureString]$DockerHubToken
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Write-Step {
    param([string]$Message)
    Write-Host ""
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Write-Ok {
    param([string]$Message)
    Write-Host "    [OK] $Message" -ForegroundColor Green
}

function Write-Warn {
    param([string]$Message)
    Write-Host "    [!] $Message" -ForegroundColor Yellow
}

function Write-Info {
    param([string]$Message)
    Write-Host "    [INFO] $Message" -ForegroundColor DarkCyan
}

function Assert-Command {
    param([string]$Name)
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "$Name CLI not found. Install it and rerun this script."
    }
}

function ConvertFrom-SecureStringToPlainText {
    param([System.Security.SecureString]$Value)
    if (-not $Value -or $Value.Length -eq 0) { return "" }
    $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
    try {
        return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
    }
}

function Read-MaskedSecretValue {
    param(
        [string]$Prompt,
        [switch]$Required
    )

    while ($true) {
        if ((Get-Command Read-Host).Parameters.ContainsKey("MaskInput")) {
            $plain = Read-Host $Prompt -MaskInput
            if (-not [string]::IsNullOrWhiteSpace($plain)) {
                return ConvertTo-SecureString -String $plain -AsPlainText -Force
            }
        } else {
            $secure = Read-Host $Prompt -AsSecureString
            if ($secure -and $secure.Length -gt 0) {
                return $secure
            }
        }

        if (-not $Required) {
            return $null
        }
        Write-Warn "$Prompt is required."
    }
}

function Initialize-AzLogin {
    [CmdletBinding()]
    param()

    Write-Step "Checking Azure CLI session"
    $account = Invoke-AzJson -Arguments @("account", "show")
    if ($account) {
        Write-Ok "Azure CLI is already signed in as $($account.name) ($($account.id))"
        return $account
    }

    Write-Warn "Azure CLI is not currently signed in. Starting interactive login..."
    & az login --use-device-code
    if ($LASTEXITCODE -ne 0) {
        throw "Azure CLI login failed. Re-run the script after signing in."
    }

    $account = Invoke-AzJson -Arguments @("account", "show")
    if (-not $account) {
        throw "Azure CLI login completed but no account context is available yet."
    }

    return $account
}

function Select-AzSubscription {
    [CmdletBinding()]
    param([object]$CurrentAccount)

    $accounts = Invoke-AzJson -Arguments @("account", "list")
    if (-not $accounts -or $accounts.Count -eq 0) {
        throw "No Azure subscriptions are available. Sign in with az login first."
    }

    if ($SubscriptionId) {
        $selected = $accounts | Where-Object { $_.id -eq $SubscriptionId -or $_.name -eq $SubscriptionId } | Select-Object -First 1
        if ($selected) {
            Write-Ok "Using requested subscription: $($selected.name) ($($selected.id))"
            return $selected
        }
        throw "Requested subscription '$SubscriptionId' was not found in the current Azure account context."
    }

    if ($accounts.Count -eq 1) {
        $selected = $accounts[0]
        Write-Ok "Using the only available subscription: $($selected.name) ($($selected.id))"
        return $selected
    }

    $selected = $null
    if ($CurrentAccount -and $CurrentAccount.id) {
        $selected = $accounts | Where-Object { $_.id -eq $CurrentAccount.id } | Select-Object -First 1
    }
    if (-not $selected) {
        $selected = $accounts | Where-Object { $_.isDefault -eq $true } | Select-Object -First 1
    }
    if (-not $selected) {
        $selected = $accounts[0]
    }

    Write-Host "Available Azure subscriptions:" -ForegroundColor Cyan
    for ($i = 0; $i -lt $accounts.Count; $i++) {
        $a = $accounts[$i]
        $marker = if ($selected -and $a.id -eq $selected.id) { " [default]" } else { "" }
        Write-Host "  [$i] $($a.name) ($($a.id))  tenant=$($a.tenantId)$marker"
    }

    while ($true) {
        $defaultLabel = if ($selected) { "$($selected.name) / $($selected.id)" } else { "none" }
        $choice = Read-Host "Select a subscription by number, or type the subscription ID/name (default: $defaultLabel)"
        if ([string]::IsNullOrWhiteSpace($choice) -and $selected) {
            return $selected
        }

        $selected = $accounts | Where-Object { $_.id -eq $choice -or $_.name -eq $choice }
        if ($selected) {
            return $selected[0]
        }

        if ($choice -match '^\d+$' -and [int]$choice -ge 0 -and [int]$choice -lt $accounts.Count) {
            return $accounts[[int]$choice]
        }

        Write-Warn "That selection was not found. Enter a number or the exact subscription ID/name."
    }
}

function New-RandomBase64 {
    param([int]$Bytes = 32)
    $buffer = New-Object byte[] $Bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($buffer)
        return [Convert]::ToBase64String($buffer)
    } finally {
        $rng.Dispose()
    }
}

# Break-glass local admin password hashing. PBKDF2-HMAC-SHA256 via .NET's
# built-in Rfc2898DeriveBytes — no external module needed, and the exact same
# algorithm/params are reproduced in apps/cna-web/lib/local-admin.ts (Node's
# crypto.pbkdf2Sync) so the two sides agree on the stored hash format without
# sharing code. Format: "pbkdf2$sha256$210000$<saltBase64>$<hashBase64>".
function ConvertTo-Pbkdf2Hash {
    param([Parameter(Mandatory = $true)][string]$PlainText)

    $iterations = 210000
    $saltBytes = New-Object byte[] 16
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($saltBytes)
    } finally {
        $rng.Dispose()
    }

    $deriveBytes = [System.Security.Cryptography.Rfc2898DeriveBytes]::new(
        $PlainText,
        $saltBytes,
        $iterations,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256
    )
    try {
        $hashBytes = $deriveBytes.GetBytes(32)
    } finally {
        $deriveBytes.Dispose()
    }

    $saltB64 = [Convert]::ToBase64String($saltBytes)
    $hashB64 = [Convert]::ToBase64String($hashBytes)
    return "pbkdf2`$sha256`$$iterations`$$saltB64`$$hashB64"
}

function Format-ValuePreview {
    param(
        [string]$Value,
        [int]$KeepTail = 5
    )

    if ([string]::IsNullOrWhiteSpace($Value)) {
        return "(empty)"
    }

    if ($Value.Length -le 10) {
        return $Value
    }

    $tail = [Math]::Min($KeepTail, $Value.Length)
    return ("*" * ($Value.Length - $tail)) + $Value.Substring($Value.Length - $tail)
}

function Read-TextValue {
    param(
        [string]$Name,
        [string]$Prompt,
        [string]$Default = "",
        [switch]$Required
    )

    $preview = if ($Default -ne "") { " [current: $(Format-ValuePreview -Value $Default)]" } else { "" }
    $label = "$Prompt$preview"
    while ($true) {
        $value = Read-Host $label
        if ([string]::IsNullOrWhiteSpace($value)) {
            if (-not [string]::IsNullOrWhiteSpace($Default)) {
                return $Default.Trim()
            }
            $value = $Default
        }
        if (-not $Required -or -not [string]::IsNullOrWhiteSpace($value)) {
            return $value.Trim()
        }
        Write-Warn "$Name is required."
    }
}

function Test-NonzeroUuid {
    param([string]$Value)
    return (
        $Value -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' -and
        $Value -ine "00000000-0000-0000-0000-000000000000"
    )
}

function Resolve-SubscriptionRegistry {
    param(
        [string]$EnvironmentName,
        [string]$CurrentSubscriptionId,
        [hashtable]$ExistingVariables
    )

    if (-not (Test-NonzeroUuid -Value $CurrentSubscriptionId)) {
        throw "The selected Azure subscription ID must be a nonzero UUID."
    }

    $currentName = "CNA_AZURE_SUBSCRIPTION_ID_$($EnvironmentName.ToUpperInvariant())"
    $otherEnvironment = if ($EnvironmentName -eq "prod") { "dev" } else { "prod" }
    $otherName = "CNA_AZURE_SUBSCRIPTION_ID_$($otherEnvironment.ToUpperInvariant())"
    $registry = [ordered]@{}

    while ($true) {
        $candidate = Read-TextValue -Name $currentName `
            -Prompt "Azure subscription ID registered for $EnvironmentName (must match the selected Azure subscription)" `
            -Default $CurrentSubscriptionId -Required
        if (-not (Test-NonzeroUuid -Value $candidate)) {
            Write-Warn "$currentName must be a nonzero subscription ID (UUID)."
        } elseif ($candidate -ine $CurrentSubscriptionId) {
            Write-Warn "$currentName must match the selected Azure subscription."
        } else {
            $registry[$currentName] = $CurrentSubscriptionId
            break
        }
    }

    $existingPeer = if ($ExistingVariables.ContainsKey($otherName)) {
        [string]$ExistingVariables[$otherName]
    } else {
        ""
    }
    if (Test-NonzeroUuid -Value $existingPeer) {
        if ($existingPeer -ieq $CurrentSubscriptionId) {
            throw "$otherName is already registered to the selected $EnvironmentName subscription; refusing to provision or change the peer registration."
        }
        Write-Info "Keeping existing $otherName = $existingPeer"
        $registry[$otherName] = $existingPeer
        return $registry
    }

    $peerPrompt = "Azure subscription ID you will use for $otherEnvironment (must be a different subscription from $EnvironmentName)"
    while ($true) {
        $candidate = Read-TextValue -Name $otherName -Prompt $peerPrompt -Required
        if (-not (Test-NonzeroUuid -Value $candidate)) {
            Write-Warn "$otherName must be a nonzero subscription ID (UUID)."
        } elseif ($candidate -ieq $CurrentSubscriptionId) {
            Write-Warn "dev and prod must use different Azure subscriptions."
        } else {
            $registry[$otherName] = $candidate
            break
        }
    }

    return $registry
}

function Get-SubscriptionSecretEnvironments {
    param(
        [ValidateSet("dev", "prod")]
        [string]$EnvironmentName,
        [string]$SubscriptionId
    )

    $environmentNames = if ($EnvironmentName -eq "prod") { @("prod", "hub") } else { @("dev") }
    foreach ($name in $environmentNames) {
        [pscustomobject]@{
            EnvironmentName = $name
            SubscriptionId  = $SubscriptionId
        }
    }
}

function Read-YesNo {
    param(
        [string]$Prompt,
        [bool]$DefaultYes = $false
    )

    $suffix = if ($DefaultYes) { " [Y/n]" } else { " [y/N]" }
    while ($true) {
        $answer = Read-Host "$Prompt$suffix"
        if ([string]::IsNullOrWhiteSpace($answer)) {
            return $DefaultYes
        }

        switch -Regex ($answer.Trim()) {
            '^(y|yes)$' { return $true }
            '^(n|no)$' { return $false }
            default { Write-Warn "Enter yes or no." }
        }
    }
}

function Read-SecretValue {
    [CmdletBinding()]
    param(
        [string]$Name,
        [string]$Description,
        [bool]$Exists,
        [int]$GenerateBytes = 0,
        [switch]$Required
    )

    if ($Exists) {
        return $null
    }

    if ($GenerateBytes -gt 0) {
        return New-RandomBase64 -Bytes $GenerateBytes
    }

    if (-not $Required) {
        return $null
    }

    while ($true) {
        $secure = Read-Host "Paste value for $Name" -AsSecureString
        $plain = ConvertFrom-SecureStringToPlainText -Value $secure
        if (-not [string]::IsNullOrWhiteSpace($plain) -or -not $Required) {
            return $plain
        }
        Write-Warn "$Name is required."
    }
}

function Invoke-Gh {
    param([string[]]$Arguments)
    & gh @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "gh $($Arguments -join ' ') failed."
    }
}

function Start-GitHubWorkflow {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$RepoName,
        [string]$Workflow,
        [string]$Ref = "main",
        [hashtable]$Inputs = @{}
    )

    $workflowArgs = @("workflow", "run", $Workflow, "--repo", $RepoName, "--ref", $Ref)
    foreach ($entry in $Inputs.GetEnumerator()) {
        $workflowArgs += @("-f", "$($entry.Key)=$($entry.Value)")
    }

    if ($PSCmdlet.ShouldProcess($RepoName, "dispatch workflow $Workflow")) {
        Invoke-Gh -Arguments $workflowArgs
    }
}

function Get-GitHubWorkflowState {
    param(
        [string]$RepoName,
        [string]$Workflow
    )

    $workflowId = & gh api "repos/$RepoName/actions/workflows/$Workflow" --jq .id 2>$null
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($workflowId)) {
        return ""
    }

    $listOutput = & gh workflow list --repo $RepoName --all 2>$null
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($listOutput)) {
        return ""
    }

    foreach ($line in @($listOutput -split "`r?`n")) {
        $columns = @($line -split "`t")
        if ($columns.Count -ge 3 -and $columns[2] -eq [string]$workflowId) {
            return [string]$columns[1]
        }
    }

    return ""
}

function Enable-GitHubWorkflowIfDisabled {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$RepoName,
        [string]$Workflow
    )

    $state = Get-GitHubWorkflowState -RepoName $RepoName -Workflow $Workflow
    if ($state -eq "active") {
        Write-Ok "Workflow is active: $Workflow"
        return $true
    }

    if ($state -ne "disabled_manually") {
        Write-Warn "Workflow $Workflow state is '$state'; attempting enable before dispatch."
    } else {
        Write-Warn "Workflow $Workflow is disabled; enabling it so bootstrap can be dispatched."
    }

    if ($PSCmdlet.ShouldProcess($RepoName, "enable workflow $Workflow")) {
        & gh workflow enable $Workflow --repo $RepoName
        if ($LASTEXITCODE -ne 0) {
            Write-Warn "Failed to enable workflow $Workflow."
            return $false
        }
    }

    $state = Get-GitHubWorkflowState -RepoName $RepoName -Workflow $Workflow
    if ($state -eq "active") {
        Write-Ok "Enabled workflow: $Workflow"
        return $true
    }

    Write-Warn "Workflow $Workflow is still not active; current state: '$state'."
    return $false
}

function Test-DockerHubCredential {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Namespace,

        [Parameter(Mandatory = $true)]
        [string]$Token
    )

    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        Write-Warn "Docker CLI not found; skipping local Docker Hub login validation. Workflow 100 will validate DOCKERHUB_NAMESPACE and DOCKERHUB_TOKEN."
        return
    }

    $Token | docker login docker.io --username $Namespace --password-stdin 1>$null
    if ($LASTEXITCODE -ne 0) {
        throw "Docker Hub credential validation failed for namespace '$Namespace'. Provide an organization access token with repository read/write access."
    }

    docker logout docker.io 1>$null 2>$null
    Write-Ok "Docker Hub credentials validated for namespace $Namespace"
}

function Read-DockerHubSecretValues {
    [CmdletBinding()]
    param(
        [string]$Namespace,
        [bool]$TokenExists
    )

    if ($TokenExists -and -not $ForceInteractive) {
        Write-Info "Keeping existing DOCKERHUB_TOKEN secret"
        return @{
            Token = $null
        }
    }

    if ([string]::IsNullOrWhiteSpace($Namespace)) {
        throw "DOCKERHUB_NAMESPACE is required before Docker Hub token setup."
    }

    Write-Info "DOCKERHUB_NAMESPACE is used for Docker Hub authentication and image paths."
    Write-Info "Only DOCKERHUB_TOKEN is saved to GitHub Secrets; DOCKERHUB_NAMESPACE is saved as a GitHub Variable."
    Write-Info "Provide an organization access token with read/write access using -DockerHubToken or paste it when prompted."

    $tokenValue = ConvertFrom-SecureStringToPlainText -Value $DockerHubToken
    if ([string]::IsNullOrWhiteSpace($tokenValue)) {
        $secureToken = Read-MaskedSecretValue -Prompt "Paste Docker Hub organization access token for DOCKERHUB_TOKEN" -Required

        if ($null -eq $secureToken) {
            throw "Docker Hub organization access token is required."
        }

        $tokenValue = ConvertFrom-SecureStringToPlainText -Value $secureToken
    } else {
        Write-Info "Using supplied Docker Hub token for DOCKERHUB_TOKEN"
    }

    if ([string]::IsNullOrWhiteSpace($tokenValue)) {
        throw "DOCKERHUB_TOKEN is required."
    }

    Test-DockerHubCredential -Namespace $Namespace -Token $tokenValue

    return @{
        Token = $tokenValue
    }
}

function Read-DockerHubNamespace {
    [CmdletBinding()]
    param(
        [string]$ExistingValue
    )

    return Get-DesiredTextValue `
        -Name "DOCKERHUB_NAMESPACE" `
        -ExistingValue $ExistingValue `
        -DefaultValue "" `
        -PromptIfMissing
}

function Get-DesiredTextValue {
    [CmdletBinding()]
    param(
        [string]$Name,
        [string]$ExistingValue,
        [string]$DefaultValue = "",
        [switch]$PromptIfMissing
    )

    if (-not [string]::IsNullOrWhiteSpace($ExistingValue)) {
        Write-Info "Keeping existing $Name = $ExistingValue"
        return $ExistingValue.Trim()
    }

    if (-not [string]::IsNullOrWhiteSpace($DefaultValue)) {
        Write-Info "Using derived $Name = $DefaultValue"
        return $DefaultValue.Trim()
    }

    if ($PromptIfMissing) {
        return Read-TextValue -Name $Name -Prompt $Name -Required
    }

    return ""
}

function Invoke-AzJson {
    param([string[]]$Arguments)
    $json = & az @Arguments -o json 2>$null
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($json)) {
        return $null
    }
    return $json | ConvertFrom-Json
}

function Set-GitHubSecret {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$Name,
        [string]$Value,
        [string]$RepoName,
        # When set, writes an environment-scoped secret (gh secret set --env <name>)
        # instead of a repository-level secret. Used so per-environment deploy SPs
        # supply a different AZURE_CLIENT_ID in the dev/prod/hub GitHub environments.
        [string]$EnvironmentName = ""
    )
    if ($null -eq $Value) { return $false }
    $scopeLabel = if ([string]::IsNullOrWhiteSpace($EnvironmentName)) { "repo" } else { "env:$EnvironmentName" }
    if ($PSCmdlet.ShouldProcess("$RepoName ($scopeLabel)", "set GitHub secret $Name")) {
        if ([string]::IsNullOrWhiteSpace($EnvironmentName)) {
            $Value | gh secret set $Name --repo $RepoName | Out-Null
        } else {
            $Value | gh secret set $Name --repo $RepoName --env $EnvironmentName | Out-Null
        }
        if ($LASTEXITCODE -ne 0) { throw "Failed to set GitHub secret $Name ($scopeLabel)." }
    }
    return $true
}

function Remove-GitHubSecretIfExists {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$Name,
        [string]$RepoName,
        [hashtable]$ExistingSecrets
    )

    if (-not $ExistingSecrets.ContainsKey($Name)) {
        return $false
    }

    if ($PSCmdlet.ShouldProcess($RepoName, "delete legacy GitHub secret $Name")) {
        & gh secret delete $Name --repo $RepoName
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to delete legacy GitHub secret $Name."
        }
    }

    Write-Ok "Deleted legacy GitHub secret: $Name"
    return $true
}

function Set-GitHubVariable {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$Name,
        [string]$Value,
        [string]$RepoName,
        [string]$EnvironmentName = ""
    )
    if ($null -eq $Value) { return $false }
    $target = if ([string]::IsNullOrWhiteSpace($EnvironmentName)) { $RepoName } else { "$RepoName environment $EnvironmentName" }
    if ($PSCmdlet.ShouldProcess($target, "set GitHub variable $Name")) {
        $arguments = @("variable", "set", $Name, "--repo", $RepoName, "--body", $Value)
        if (-not [string]::IsNullOrWhiteSpace($EnvironmentName)) {
            $arguments += @("--env", $EnvironmentName)
        }
        Invoke-Gh -Arguments $arguments
    }
    return $true
}

function Remove-GitHubVariable {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$Name,
        [string]$RepoName,
        [string]$EnvironmentName = ""
    )

    $target = if ([string]::IsNullOrWhiteSpace($EnvironmentName)) { $RepoName } else { "$RepoName environment $EnvironmentName" }
    if ($PSCmdlet.ShouldProcess($target, "delete GitHub variable $Name")) {
        $arguments = @("variable", "delete", $Name, "--repo", $RepoName)
        if (-not [string]::IsNullOrWhiteSpace($EnvironmentName)) {
            $arguments += @("--env", $EnvironmentName)
        }
        Invoke-Gh -Arguments $arguments
    }
    return $true
}

function Set-SynchronizedTfstateEnvironmentVariables {
    param(
        [string[]]$EnvironmentNames,
        [System.Collections.IDictionary]$Values,
        [System.Collections.IDictionary]$ExistingVariableSets,
        [System.Collections.IDictionary]$ExistingRepositoryValues = @{},
        [string]$RepoName
    )

    $applied = [System.Collections.Generic.List[object]]::new()
    try {
        foreach ($environmentName in $EnvironmentNames) {
            foreach ($name in (Get-TfstateVariableNames)) {
                Set-GitHubVariable `
                    -Name $name `
                    -Value ([string]$Values[$name]) `
                    -RepoName $RepoName `
                    -EnvironmentName $environmentName | Out-Null
                $applied.Add([pscustomobject]@{ EnvironmentName = $environmentName; Name = $name })
            }
        }
        foreach ($name in (Get-TfstateVariableNames)) {
            if ($ExistingRepositoryValues.ContainsKey($name)) { continue }
            Set-GitHubVariable `
                -Name $name `
                -Value ([string]$Values[$name]) `
                -RepoName $RepoName | Out-Null
            $applied.Add([pscustomobject]@{ EnvironmentName = ""; Name = $name })
        }
    } catch {
        $failure = $_
        $rollbackErrors = [System.Collections.Generic.List[string]]::new()
        for ($index = $applied.Count - 1; $index -ge 0; $index--) {
            $change = $applied[$index]
            try {
                $previousValues = if ([string]::IsNullOrWhiteSpace($change.EnvironmentName)) {
                    $ExistingRepositoryValues
                } else {
                    $ExistingVariableSets[$change.EnvironmentName]
                }
                if ($null -ne $previousValues -and $previousValues.ContainsKey($change.Name)) {
                    Set-GitHubVariable `
                        -Name $change.Name `
                        -Value ([string]$previousValues[$change.Name]) `
                        -RepoName $RepoName `
                        -EnvironmentName $change.EnvironmentName | Out-Null
                } else {
                    Remove-GitHubVariable `
                        -Name $change.Name `
                        -RepoName $RepoName `
                        -EnvironmentName $change.EnvironmentName | Out-Null
                }
            } catch {
                $rollbackErrors.Add("$($change.EnvironmentName)/$($change.Name): $($_.Exception.Message)")
            }
        }
        $message = "Failed to synchronize Terraform backend variables across environments: $($failure.Exception.Message)"
        if ($rollbackErrors.Count -gt 0) {
            $message += " Rollback also failed for: $($rollbackErrors -join '; ')."
        }
        throw $message
    }
    return $applied.Count
}

function New-GitHubAppViaManifest {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$AppName,
        [string]$RepoName,
        [string]$HomepageUrl,
        [int[]]$TryPorts = @(3000, 3001, 3002, 8080, 8081)
    )

    $port = $null
    foreach ($candidatePort in $TryPorts) {
        try {
            $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $candidatePort)
            $listener.Start()
            $listener.Stop()
            $port = $candidatePort
            break
        } catch {
            continue
        }
    }

    if (-not $port) {
        throw "No available local port in [$($TryPorts -join ', ')]. Free a port and retry."
    }

    $callbackUrl = "http://localhost:$port/callback"
    $state = [System.Guid]::NewGuid().ToString("N")

    $manifestObj = [ordered]@{
        name = $AppName
        url = $HomepageUrl
        redirect_url = $callbackUrl
        public = $false
        default_permissions = [ordered]@{
            contents = "read"
            metadata = "read"
            actions = "write"
            actions_variables = "write"
            # Required for github_actions_environment_variable (POST
            # /repos/{owner}/{repo}/environments/{env}/variables) — separate
            # from actions_variables, which only covers repo-scoped variables.
            # Missing this causes "403 Resource not accessible by integration"
            # on environment-scoped Terraform variable writes (dev/prod
            # workload main.tf).
            environments = "write"
        }
        default_events = @()
    }

    $manifestJson = $manifestObj | ConvertTo-Json -Compress -Depth 5
    $manifestHtmlSafe = $manifestJson -replace '&','&amp;' -replace '"','&quot;'

    $launchHtml = @"
<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>Creating CNA App...</title></head>
<body style="font-family:sans-serif;padding:2em;background:#0d1117;color:#e6edf3">
  <h2 style="color:#58a6ff">Creating GitHub App: $AppName</h2>
  <p>Submitting the app manifest to GitHub. A pre-filled creation form will open next.</p>
  <p style="color:#8b949e">Click <strong style="color:#3fb950">Create GitHub App</strong> on the GitHub page to continue.</p>
  <form id="f" action="https://github.com/settings/apps/new" method="post">
    <input type="hidden" name="state" value="$state" />
    <input type="hidden" name="manifest" value="$manifestHtmlSafe" />
  </form>
  <script>document.getElementById('f').submit();</script>
</body>
</html>
"@

    $successHtml = @"
<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>CNA App Created</title></head>
<body style="font-family:sans-serif;padding:2em;background:#0d1117;color:#e6edf3">
  <h2 style="color:#3fb950">&#x2705; $AppName created successfully</h2>
  <p>You can close this tab and return to the terminal.</p>
</body>
</html>
"@

    $http = [System.Net.HttpListener]::new()
    $http.Prefixes.Add("http://localhost:$port/")
    $http.Start()

    Write-Host ""
    Write-Host "  Opening browser for GitHub App creation." -ForegroundColor Cyan
    Write-Host "  App name    : $AppName" -ForegroundColor White
    Write-Host "  Permissions : Contents(read) · Metadata(read) · Actions(write) · Variables(write) · Environments(write)" -ForegroundColor White
    # NOTE: "Variables" maps to the GitHub App manifest permission key 'actions_variables', not 'variables'.
    Write-Host "  Repo scope  : $RepoName" -ForegroundColor White
    Write-Host ""
    Write-Host "  What you will see in the browser:" -ForegroundColor White
    Write-Host "    • A pre-filled 'Register new GitHub App' form on github.com" -ForegroundColor DarkGray
    Write-Host "    • Click the green 'Create GitHub App' button to continue" -ForegroundColor DarkGray
    Write-Host "    • The script captures the app credentials automatically after creation" -ForegroundColor DarkGray
    Write-Host ""

    if (-not $PSCmdlet.ShouldProcess($AppName, "open browser for GitHub App manifest flow")) {
        $http.Stop()
        Write-Warn "WhatIf: would serve manifest form on http://localhost:$port/ and open browser"
        return $null
    }

    Start-Process "http://localhost:$port/"
    Write-Host "  Waiting for GitHub callback on port $port (3-minute timeout)..." -ForegroundColor DarkGray

    $callbackData = [hashtable]::Synchronized(@{ Code = $null; State = $null; Error = $null })
    $launchHtmlCopy = $launchHtml
    $successHtmlCopy = $successHtml

    $runspace = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace()
    $runspace.Open()
    $runspace.SessionStateProxy.SetVariable('http', $http)
    $runspace.SessionStateProxy.SetVariable('callbackData', $callbackData)
    $runspace.SessionStateProxy.SetVariable('launchHtml', $launchHtmlCopy)
    $runspace.SessionStateProxy.SetVariable('successHtml', $successHtmlCopy)

    $powerShell = [System.Management.Automation.PowerShell]::Create()
    $powerShell.Runspace = $runspace
    $null = $powerShell.AddScript({
        function Send-Html {
            param($ctx, $body, [int]$status = 200)
            $bytes = [System.Text.Encoding]::UTF8.GetBytes($body)
            $ctx.Response.StatusCode = $status
            $ctx.Response.ContentType = 'text/html; charset=utf-8'
            $ctx.Response.ContentLength64 = $bytes.Length
            $ctx.Response.OutputStream.Write($bytes, 0, $bytes.Length)
            $ctx.Response.OutputStream.Close()
        }

        try {
            while ($true) {
                $ctx = $http.GetContext()
                $path = $ctx.Request.Url.AbsolutePath

                if ($path -eq '/') {
                    Send-Html $ctx $launchHtml
                    continue
                }

                if ($path -eq '/callback') {
                    $queryValues = @{}
                    foreach ($pair in (($ctx.Request.Url.Query.TrimStart('?')) -split '&')) {
                        if ([string]::IsNullOrWhiteSpace($pair)) { continue }
                        $kv = $pair -split '=', 2
                        $key = [Uri]::UnescapeDataString($kv[0])
                        $value = if ($kv.Count -gt 1) { [Uri]::UnescapeDataString($kv[1]) } else { "" }
                        $queryValues[$key] = $value
                    }
                    $callbackData.Code = $queryValues['code']
                    $callbackData.State = $queryValues['state']
                    Send-Html $ctx $successHtml
                    break
                }

                $ctx.Response.StatusCode = 404
                $ctx.Response.Close()
            }
        } catch {
            $callbackData.Error = $_.Exception.Message
        }
    })

    $handle = $powerShell.BeginInvoke()
    $deadline = [DateTime]::UtcNow.AddMinutes(3)
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($handle.IsCompleted -or $null -ne $callbackData.Code) {
            break
        }
        Start-Sleep -Milliseconds 300
    }

    $http.Stop()
    $powerShell.Dispose()
    $runspace.Close()

    if ($callbackData.Error) {
        throw "Listener error: $($callbackData.Error)"
    }

    $code = $callbackData.Code
    $retState = $callbackData.State
    if ([string]::IsNullOrWhiteSpace($code)) {
        throw "No callback code received within 3 minutes. Re-run the script and click 'Create GitHub App' promptly."
    }
    if ($retState -ne $state) {
        throw "State mismatch in GitHub callback. Re-run the script."
    }

    Write-Step "Exchanging code for GitHub App credentials"
    $responseJson = & gh api `
        -X POST `
        "app-manifests/$code/conversions" `
        -H "Accept: application/vnd.github+json" `
        -H "X-GitHub-Api-Version: 2022-11-28"
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($responseJson)) {
        throw "GitHub App manifest conversion failed. Ensure 'gh auth login' has been completed for an account that can create GitHub Apps."
    }
    $response = $responseJson | ConvertFrom-Json

    if (-not $response.id -or -not $response.pem) {
        throw "GitHub API did not return App ID or PEM key. Response: $($response | ConvertTo-Json -Depth 3)"
    }

    Write-Ok "GitHub App created: $($response.name) (ID: $([string]$response.id))"
    return [pscustomobject]@{
        AppId = [string]$response.id
        PrivateKey = [string]$response.pem
        Name = [string]$response.name
        Slug = [string]$response.slug
    }
}

function Get-GitHubAppInstallationByName {
    param(
        [string]$AppName,
        [string]$AppSlug
    )

    $json = & gh api "user/installations" --paginate 2>$null
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($json)) {
        return $null
    }

    $installations = @($json | ConvertFrom-Json)
    foreach ($installation in $installations) {
        foreach ($item in @($installation.installations)) {
            $matchesName = -not [string]::IsNullOrWhiteSpace($AppName) -and $item.app_slug -eq ($AppName.ToLowerInvariant() -replace '[^a-z0-9]+', '-').Trim('-')
            $matchesSlug = -not [string]::IsNullOrWhiteSpace($AppSlug) -and $item.app_slug -eq $AppSlug
            if ($matchesName -or $matchesSlug) {
                return [pscustomobject]@{
                    AppId          = [string]$item.app_id
                    AppSlug        = [string]$item.app_slug
                    InstallationId = [string]$item.id
                }
            }
        }
    }

    return $null
}

function Get-GitHubAppInstallationId {
    param(
        [string]$AppId,
        [string]$RepoName
    )

    if (-not [string]::IsNullOrWhiteSpace($RepoName)) {
        $repoInstallId = & gh api "repos/$RepoName/installation" --jq "select(.app_id == $AppId) | .id" 2>$null
        if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($repoInstallId)) {
            return [string]$repoInstallId.Trim()
        }
    }

    $installId = & gh api "user/installations" --jq ".installations[] | select(.app_id == $AppId) | .id" 2>$null
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($installId)) {
        return $null
    }

    return [string]$installId.Trim()
}

function ConvertTo-Base64Url {
    param([byte[]]$Bytes)

    return [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function New-GitHubAppJwt {
    param(
        [string]$AppId,
        [string]$PemText
    )

    $now = [DateTimeOffset]::UtcNow
    $header = @{ alg = "RS256"; typ = "JWT" } | ConvertTo-Json -Compress
    $payload = @{
        iat = $now.AddSeconds(-60).ToUnixTimeSeconds()
        exp = $now.AddMinutes(9).ToUnixTimeSeconds()
        iss = $AppId
    } | ConvertTo-Json -Compress

    $encodedHeader = ConvertTo-Base64Url -Bytes ([System.Text.Encoding]::UTF8.GetBytes($header))
    $encodedPayload = ConvertTo-Base64Url -Bytes ([System.Text.Encoding]::UTF8.GetBytes($payload))
    $unsignedToken = "$encodedHeader.$encodedPayload"

    $rsa = [System.Security.Cryptography.RSA]::Create()
    try {
        $rsa.ImportFromPem($PemText)
        $signature = $rsa.SignData(
            [System.Text.Encoding]::UTF8.GetBytes($unsignedToken),
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
        )
    } finally {
        $rsa.Dispose()
    }

    return "$unsignedToken.$(ConvertTo-Base64Url -Bytes $signature)"
}

function Get-GitHubAppRepositoryInstallationId {
    param(
        [string]$AppId,
        [string]$PemText,
        [string]$RepoName
    )

    if ([string]::IsNullOrWhiteSpace($PemText)) {
        return $null
    }

    try {
        $jwt = New-GitHubAppJwt -AppId $AppId -PemText $PemText
        $response = Invoke-RestMethod `
            -Uri "https://api.github.com/repos/$RepoName/installation" `
            -Method Get `
            -Headers @{
                Authorization = "Bearer $jwt"
                Accept = "application/vnd.github+json"
                "X-GitHub-Api-Version" = "2022-11-28"
            }
        if ($response.app_id -eq [int64]$AppId -and $response.id) {
            return [string]$response.id
        }
    } catch {
        return $null
    }

    return $null
}

function Wait-GitHubAppInstallation {
    [CmdletBinding()]
    param(
        [string]$AppId,
        [string]$AppSlug,
        [string]$RepoName,
        [string]$PemText,
        [int]$TimeoutMinutes = 3
    )

    $installUrl = "https://github.com/apps/$AppSlug/installations/new"
    Write-Step "Installing GitHub App on repository"
    Write-Host "  Opening browser for GitHub App installation." -ForegroundColor Cyan
    Write-Host "  Repo scope  : $RepoName" -ForegroundColor White
    Write-Host "  Install URL : $installUrl" -ForegroundColor White
    Write-Host "  Select 'Only select repositories' and choose this repo only." -ForegroundColor Yellow
    Write-Host "  The script will confirm installation using the GitHub App private key captured during creation." -ForegroundColor DarkGray
    Write-Host ""
    Start-Process $installUrl

    $deadline = [DateTime]::UtcNow.AddMinutes($TimeoutMinutes)
    while ([DateTime]::UtcNow -lt $deadline) {
        $installId = Get-GitHubAppRepositoryInstallationId -AppId $AppId -PemText $PemText -RepoName $RepoName
        if ([string]::IsNullOrWhiteSpace($installId)) {
            $installId = Get-GitHubAppInstallationId -AppId $AppId -RepoName $RepoName
        }
        if (-not [string]::IsNullOrWhiteSpace($installId)) {
            Write-Ok "GitHub App installation confirmed: $installId"
            return $installId
        }
        Start-Sleep -Seconds 5
    }

    throw "GitHub App installation was not confirmed within $TimeoutMinutes minutes. Re-run the script after installing it on the repository."
}

function Get-ExistingGitHubSecretNames {
    param(
        [string]$RepoName,
        # When set, lists the secrets of that GitHub environment instead.
        [string]$EnvironmentName = ""
    )
    $names = @{}
    if ([string]::IsNullOrWhiteSpace($EnvironmentName)) {
        $json = & gh secret list --repo $RepoName --json name 2>$null
    } else {
        $json = & gh secret list --repo $RepoName --env $EnvironmentName --json name 2>$null
    }
    if ($LASTEXITCODE -ne 0) {
        if ([string]::IsNullOrWhiteSpace($EnvironmentName)) {
            throw "Could not list GitHub secrets for '$RepoName'; refusing to assume GitHub App credentials are absent."
        }
        throw "Could not list GitHub secrets for '$RepoName' environment '$EnvironmentName'; refusing to assume its secrets are absent."
    }
    if ([string]::IsNullOrWhiteSpace($json)) { return $names }
    foreach ($item in ($json | ConvertFrom-Json)) {
        $names[$item.name] = $true
    }
    return $names
}

function Get-GitHubAppSetupAction {
    param(
        [bool]$HasAppId,
        [bool]$HasPrivateKey
    )

    if ($HasAppId -and $HasPrivateKey) { return "preserve" }
    if ($HasAppId -or $HasPrivateKey) {
        throw "Only one GitHub App credential exists. Restore the matching GH_APP_ID or GH_APP_PRIVATE_KEY before rerunning; existing credentials were not replaced."
    }
    return "create"
}

function Get-ExistingGitHubVariableValues {
    param([string]$RepoName)
    $values = @{}
    $json = & gh variable list --repo $RepoName --json name,value 2>$null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to list repository variables for '$RepoName'; refusing to continue with an incomplete subscription registry."
    }
    if ([string]::IsNullOrWhiteSpace(($json -join "`n"))) {
        throw "Repository variable listing for '$RepoName' returned an empty response."
    }
    try {
        $text = $json -join "`n"
        $parsed = $text | ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw "Repository variable listing for '$RepoName' returned malformed JSON."
    }
    if (-not $text.TrimStart().StartsWith("[")) {
        throw "Repository variable listing for '$RepoName' did not return a JSON array."
    }
    $items = if (($text -replace '\s', '') -eq '[]') { @() } elseif ($null -eq $parsed) {
        throw "Repository variable listing for '$RepoName' contained a malformed entry."
    } else { @($parsed) }
    foreach ($item in $items) {
        if ([string]::IsNullOrWhiteSpace([string]$item.name) -or $null -eq $item.value) {
            throw "Repository variable listing for '$RepoName' contained a malformed entry."
        }
        $values[$item.name] = [string]$item.value
    }
    return $values
}

function Get-SafeFederatedCredentialName {
    param([string]$RepoName, [string]$Label)
    $name = "cna-$($RepoName -replace '[^A-Za-z0-9-]', '-')-$($Label -replace '[^A-Za-z0-9-]', '-')"
    if ($name.Length -gt 120) {
        return $name.Substring(0, 120)
    }
    return $name
}

function Get-GitHubEnvironments {
    param([string]$RepoName)

    $json = & gh api --paginate --slurp "repos/$RepoName/environments" 2>$null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to list GitHub environments for '$RepoName'; refusing to assume they do not exist."
    }
    if ([string]::IsNullOrWhiteSpace(($json -join "`n"))) {
        throw "GitHub environment listing for '$RepoName' returned an empty response."
    }
    try {
        $text = $json -join "`n"
        $parsed = $text | ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw "GitHub environment listing for '$RepoName' returned malformed JSON."
    }
    if (-not $text.TrimStart().StartsWith("[")) {
        throw "GitHub environment listing for '$RepoName' did not return a non-empty array of pages."
    }
    $pages = if (($text -replace '\s', '') -eq '[]') { @() } elseif ($null -eq $parsed) {
        throw "GitHub environment listing for '$RepoName' contained a malformed page."
    } else { @($parsed) }
    # Windows PowerShell 5.1 unrolls a one-element array returned from an if
    # expression into a bare object; re-wrap before reading .Count.
    $pages = @($pages)
    if ($pages.Count -eq 0) {
        throw "GitHub environment listing for '$RepoName' did not return a non-empty array of pages."
    }

    $names = @()
    foreach ($page in $pages) {
        if ($null -eq $page -or $null -eq $page.environments -or $page.environments -isnot [array]) {
            throw "GitHub environment listing for '$RepoName' contained a page without an environments array."
        }
        foreach ($environment in $page.environments) {
            if ([string]::IsNullOrWhiteSpace([string]$environment.name)) {
                throw "GitHub environment listing for '$RepoName' contained an entry without a name."
            }
            $names += [string]$environment.name
        }
    }
    return @($names | Sort-Object -Unique)
}

function Get-GitHubEnvironmentVariableValues {
    param([string]$RepoName, [string]$EnvironmentName)

    $json = & gh variable list --repo $RepoName --env $EnvironmentName --json name,value 2>$null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to list variables for GitHub environment '$EnvironmentName'; refusing to continue."
    }
    $text = $json -join "`n"
    if ([string]::IsNullOrWhiteSpace($text) -or -not $text.TrimStart().StartsWith("[")) {
        throw "Variable listing for GitHub environment '$EnvironmentName' did not return a JSON array."
    }
    try {
        $parsed = $text | ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw "Variable listing for GitHub environment '$EnvironmentName' returned malformed JSON."
    }
    $values = @{}
    $items = if (($text -replace '\s', '') -eq '[]') { @() } else { @($parsed) }
    foreach ($item in $items) {
        if ($null -eq $item -or [string]::IsNullOrWhiteSpace([string]$item.name) -or $null -eq $item.value) {
            throw "Variable listing for GitHub environment '$EnvironmentName' contained a malformed entry."
        }
        $values[[string]$item.name] = [string]$item.value
    }
    return $values
}

# The Terraform state backend belongs to one environment, and dev and prod live
# in different subscriptions (#29), so its location is resolved and written per
# environment. A job with `environment:` reads the environment-scoped variable in
# preference to the repository one, and every job that reads TFSTATE_* declares
# one (dev, or hub for prod). Order of preference: the environment's own values;
# then a repository value that is this environment's derived resource group (a
# single-environment install written before #29); then, with no repository
# value at all, this environment's defaults. Any OTHER repository value is
# ambiguous: before #29 a dev-then-prod install kept prod's state (prod.* keys)
# in dev's account, and a custom resource group is a deliberate choice. Silently
# switching either to the defaults would point the environment at an empty
# backend and make the next 210 plan recreate the estate, so the operator must
# choose -ExistingTfstateBackend Adopt (keep it) or Separate (new, empty).
function Get-TfstateVariableNames { @("TFSTATE_RESOURCE_GROUP", "TFSTATE_STORAGE_ACCOUNT", "TFSTATE_CONTAINER") }

function Get-TfstateEnvironmentNames {
    param(
        [ValidateSet("dev", "prod")]
        [string]$EnvironmentName
    )

    if ($EnvironmentName -eq "prod") { return @("prod", "hub") }
    return @($EnvironmentName)
}

function Confirm-BootstrapRegionShort {
    param(
        [string]$RegionShort,
        [System.Collections.IDictionary]$RepositoryValues,
        [System.Collections.IDictionary]$EnvironmentVariableSets
    )

    # Environment-free jobs still use the repository region code. Do not
    # change it or provision a backend that those jobs would refuse.
    $repositoryRegionShort = ([string]$RepositoryValues["AZURE_REGION_SHORT"]).Trim()
    if ($repositoryRegionShort -and $repositoryRegionShort -cne $RegionShort) {
        throw "The selected -BootstrapRegionShort does not match the repository's AZURE_REGION_SHORT. Re-run with the configured code; changing it for an existing installation requires a separate migration."
    }
    foreach ($entry in $EnvironmentVariableSets.GetEnumerator()) {
        if ($entry.Value.Contains("AZURE_REGION_SHORT") -and [string]$entry.Value["AZURE_REGION_SHORT"] -cne $RegionShort) {
            throw "The selected -BootstrapRegionShort does not match AZURE_REGION_SHORT in GitHub environment '$($entry.Key)'. Reconcile the environment's region and backend before re-running."
        }
    }
}

function Confirm-TfstateResourceGroupContract {
    param(
        [string]$EnvironmentName,
        [string]$RegionShort,
        [string]$ResourceGroupName
    )

    $expectedResourceGroup = "rg-cna-$EnvironmentName-$RegionShort-tfstate"
    if ($ResourceGroupName -cne $expectedResourceGroup) {
        throw ("The configured Terraform backend resource group '$ResourceGroupName' is unsupported; deployment, " +
            "drift and teardown require '$expectedResourceGroup'. For a repository-level backend, rerun with " +
            "-ExistingTfstateBackend Separate. For an environment-scoped backend, remove that environment's " +
            "TFSTATE_* variables and rerun. Migrate any existing state into '$expectedResourceGroup' with " +
            "terraform init -migrate-state before the next 210.")
    }
}

function Resolve-TfstateEnvironmentValues {
    param(
        [string]$EnvironmentName,
        [System.Collections.IDictionary]$VariableSets
    )

    $backendVariableNames = @(Get-TfstateVariableNames)
    $resolved = @{}
    $resolvedScope = ""
    foreach ($scope in $VariableSets.Keys) {
        $scopeValues = $VariableSets[$scope]
        $configuredNames = @(
            $backendVariableNames | Where-Object {
                -not [string]::IsNullOrWhiteSpace([string]$scopeValues[$_])
            }
        )
        if ($configuredNames.Count -eq 0) { continue }
        if ($configuredNames.Count -ne $backendVariableNames.Count) {
            throw ("GitHub environment '$scope' has only some TFSTATE_* values. " +
                "Set all three backend values in '$scope', or delete the partial values before bootstrapping " +
                "$EnvironmentName.")
        }
        foreach ($name in $backendVariableNames) {
            $scopeValue = ([string]$scopeValues[$name]).Trim()
            if (-not [string]::IsNullOrWhiteSpace($resolvedScope) -and
                $scopeValue -cne ([string]$resolved[$name]).Trim()) {
                throw ("GitHub environments '$resolvedScope' and '$scope' have conflicting TFSTATE_* values for " +
                    "'$name' ('$($resolved[$name])' != '$scopeValue'). Synchronize the prod and hub backend before " +
                    "bootstrapping $EnvironmentName; production deployment must not switch state locations.")
            }
            if ([string]::IsNullOrWhiteSpace($resolvedScope)) {
                $resolved[$name] = $scopeValue
            }
        }
        if ([string]::IsNullOrWhiteSpace($resolvedScope)) { $resolvedScope = [string]$scope }
    }
    return $resolved
}

function Get-TfstateBackendSource {
    param(
        [hashtable]$EnvironmentValues,
        [hashtable]$RepositoryValues,
        [string]$DefaultResourceGroup,
        [string]$EnvironmentName,
        [string]$ExistingBackendChoice = ""
    )

    $backendVariableNames = @(Get-TfstateVariableNames)
    $repositoryBackendValues = @(
        $backendVariableNames | Where-Object {
            -not [string]::IsNullOrWhiteSpace([string]$RepositoryValues[$_])
        }
    )
    if ($repositoryBackendValues.Count -gt 0 -and $repositoryBackendValues.Count -ne $backendVariableNames.Count) {
        throw ("The repository has only some TFSTATE_* values. Set all three repository fallback values, or remove " +
            "the incomplete repository values before bootstrapping an environment.")
    }

    $environmentBackendValues = @(
        $backendVariableNames | Where-Object {
            -not [string]::IsNullOrWhiteSpace([string]$EnvironmentValues[$_])
        }
    )
    if ($environmentBackendValues.Count -gt 0) {
        if ($ExistingBackendChoice -eq "Separate") {
            # Separate only decides an AMBIGUOUS repository backend. Applied to an
            # environment's own backend it would silently drop a location that may
            # hold that environment's state (even a default-looking one can carry
            # a custom account or container), so name it and stop.
            throw ("-ExistingTfstateBackend Separate would replace GitHub environment '$EnvironmentName' backend " +
                "'$([string]$EnvironmentValues["TFSTATE_RESOURCE_GROUP"])/$([string]$EnvironmentValues["TFSTATE_STORAGE_ACCOUNT"])/$([string]$EnvironmentValues["TFSTATE_CONTAINER"])' " +
                "and leave any state in it behind. To keep it, re-run without -ExistingTfstateBackend (it is verified " +
                "and reused). To replace it, delete that environment's TFSTATE_* variables " +
                "(gh variable delete <name> --env $EnvironmentName) and re-run, then migrate its state into the new " +
                "backend (terraform init -migrate-state) after this run and before the next 210.")
        }
        if ($environmentBackendValues.Count -ne $backendVariableNames.Count) {
            throw ("GitHub environment '$EnvironmentName' has only some TFSTATE_* values. " +
                "Set all three backend values to keep the existing location, or delete them " +
                "(gh variable delete <name> --env $EnvironmentName) to let the installer choose one.")
        }
        return "environment"
    }

    $repositoryGroup = [string]$RepositoryValues["TFSTATE_RESOURCE_GROUP"]
    if ([string]::IsNullOrWhiteSpace($repositoryGroup)) { return "defaults" }
    if ($repositoryGroup -ieq $DefaultResourceGroup) {
        if ($ExistingBackendChoice -eq "Separate") { return "defaults" }
        return "repository"
    }
    if ($ExistingBackendChoice -eq "Adopt") { return "adopted" }
    if ($ExistingBackendChoice -eq "Separate") { return "defaults" }
    throw ("GitHub environment '$EnvironmentName' has no TFSTATE_* variables of its own, and the repository-level " +
        "backend '$repositoryGroup' is not this environment's default '$DefaultResourceGroup'. " +
        "It may hold this environment's existing Terraform state (an install from before the backend was per " +
        "environment) or be a custom choice. Re-run with -ExistingTfstateBackend Adopt to keep using it, or " +
        "-ExistingTfstateBackend Separate to create this environment's own backend; Separate starts from EMPTY " +
        "state, so migrate the state into it (terraform init -migrate-state) after this run and before the next 210, " +
        "or that plan recreates everything.")
}

function Resolve-TfstateBackendValues {
    param(
        [hashtable]$EnvironmentValues,
        [hashtable]$RepositoryValues,
        [System.Collections.IDictionary]$Defaults,
        [string]$EnvironmentName,
        [string]$ExistingBackendChoice = ""
    )

    $kind = Get-TfstateBackendSource `
        -EnvironmentValues $EnvironmentValues `
        -RepositoryValues $RepositoryValues `
        -DefaultResourceGroup ([string]$Defaults["TFSTATE_RESOURCE_GROUP"]) `
        -EnvironmentName $EnvironmentName `
        -ExistingBackendChoice $ExistingBackendChoice
    $source = switch ($kind) {
        "environment" { $EnvironmentValues }
        "repository" { $RepositoryValues }
        "adopted" { $RepositoryValues }
        default { $null }
    }
    $resolved = [ordered]@{}
    foreach ($name in (Get-TfstateVariableNames)) {
        $value = if ($null -ne $source) { [string]$source[$name] } else { "" }
        $resolved[$name] = if ([string]::IsNullOrWhiteSpace($value)) { ([string]$Defaults[$name]).Trim() } else { $value.Trim() }
    }
    return $resolved
}

function Confirm-ExistingConfiguredTfstateBackend {
    param(
        [string]$ConfigurationScope,
        [string]$SubscriptionId,
        [string]$ResourceGroupName,
        [string]$StorageAccountName,
        [string]$ContainerName
    )

    # Repository TFSTATE_* values are also the fallback for jobs without
    # `environment:` (100) and possibly for the peer environment.
    $repositoryNote = if ($ConfigurationScope -eq "repository scope") {
        " (they are the repository fallback: check the peer environment does not rely on them first)"
    } else { "" }
    $storageId = & az storage account show `
        --name $StorageAccountName `
        --resource-group $ResourceGroupName `
        --subscription $SubscriptionId `
        --query id -o tsv 2>$null
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($storageId)) {
        throw ("The existing Terraform backend configured at $ConfigurationScope " +
            "($ResourceGroupName/$StorageAccountName) could not be found in subscription $SubscriptionId; refusing to " +
            "rename or recreate it. " +
            "If it was never created or was torn down (330 with destroy_tfstate_backend), dispatch 000 with these " +
            "values to create it, or delete these TFSTATE_* variables and re-run$repositoryNote. If it holds state in another " +
            "subscription, delete these variables, re-run, and migrate that state into the new backend " +
            "(terraform init -migrate-state) before the next 210.")
    }

    $containerExists = & az storage container-rm exists `
        --name $ContainerName `
        --storage-account $StorageAccountName `
        --resource-group $ResourceGroupName `
        --subscription $SubscriptionId `
        --query exists --output tsv
    if ($LASTEXITCODE -ne 0 -or $containerExists -ne "true") {
        throw ("The existing Terraform backend container configured at $ConfigurationScope " +
            "($ResourceGroupName/$StorageAccountName/$ContainerName) could not be found; refusing to select a " +
            "different location. " +
            "If it was never created or was torn down (330 with destroy_tfstate_backend), dispatch 000 with these " +
            "values to create it, or delete these TFSTATE_* variables and re-run$repositoryNote. If it holds state in another " +
            "subscription, delete these variables, re-run, and migrate that state into the new backend " +
            "(terraform init -migrate-state) before the next 210.")
    }

    Write-Ok "Verified the existing Terraform backend at ${ConfigurationScope}: $ResourceGroupName/$StorageAccountName/$ContainerName"
}

function Get-GitHubEnvironmentVariableNames {
    param([string]$RepoName, [string]$EnvironmentName)

    $json = & gh variable list --repo $RepoName --env $EnvironmentName --json name 2>$null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to list variables for GitHub environment '$EnvironmentName'; refusing to continue."
    }
    if ([string]::IsNullOrWhiteSpace(($json -join "`n"))) {
        throw "Variable listing for GitHub environment '$EnvironmentName' returned an empty response."
    }
    try {
        $text = $json -join "`n"
        $parsed = $text | ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw "Variable listing for GitHub environment '$EnvironmentName' returned malformed JSON."
    }
    if (-not $text.TrimStart().StartsWith("[")) {
        throw "Variable listing for GitHub environment '$EnvironmentName' did not return a JSON array."
    }
    $items = if (($text -replace '\s', '') -eq '[]') { @() } elseif ($null -eq $parsed) {
        throw "Variable listing for GitHub environment '$EnvironmentName' contained a malformed entry."
    } else { @($parsed) }

    $names = @()
    foreach ($item in $items) {
        if ([string]::IsNullOrWhiteSpace([string]$item.name)) {
            throw "Variable listing for GitHub environment '$EnvironmentName' contained a malformed entry."
        }
        $names += [string]$item.name
    }
    return $names
}

function Confirm-GitHubEnvironment {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$RepoName,
        [string]$EnvironmentName,
        # When set, configure the environment with a required-reviewer protection
        # rule (manual approval gate). Used for the 'hub' environment that gates
        # the prod apply job in workflow 210. Reviewers are GitHub login names
        # (users); they are resolved to numeric IDs via the API.
        [string[]]$RequiredReviewers = @()
    )

    $existingEnvironments = Get-GitHubEnvironments -RepoName $RepoName
    $alreadyExists = $existingEnvironments -contains $EnvironmentName

    # Build the PUT body. A bare PUT (no body) creates an unprotected environment;
    # supplying reviewers adds a required-reviewer gate. PUT is idempotent, so we
    # re-apply the protection even if the environment already exists.
    if ($RequiredReviewers.Count -gt 0) {
        $reviewerObjects = @()
        foreach ($login in $RequiredReviewers) {
            $userId = (& gh api "users/$login" --jq '.id' 2>$null)
            if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($userId)) {
                Write-Warn "Could not resolve reviewer '$login' to a user id; skipping that reviewer."
                continue
            }
            $reviewerObjects += @{ type = "User"; id = [int]$userId }
        }
        if ($reviewerObjects.Count -eq 0) {
            throw "No required reviewers could be resolved for environment '$EnvironmentName'. Provide valid GitHub logins."
        }
        $body = @{ reviewers = $reviewerObjects } | ConvertTo-Json -Depth 5 -Compress

        if ($PSCmdlet.ShouldProcess($RepoName, "configure GitHub environment $EnvironmentName with required reviewers")) {
            $bodyFile = [System.IO.Path]::GetTempFileName()
            try {
                Set-Content -Path $bodyFile -Value $body -Encoding UTF8
                # Don't use Invoke-Gh here: required-reviewer protection rules are a
                # plan/repo-type-gated feature. On a private user-owned repo (even
                # GitHub Pro), GitHub rejects the rule with HTTP 422. Capture the
                # call instead of throwing so we can degrade to an unprotected
                # environment rather than aborting the whole bootstrap.
                $putOutput = & gh api -X PUT "repos/$RepoName/environments/$EnvironmentName" --input $bodyFile 2>&1
                $putExit = $LASTEXITCODE
            }
            finally {
                Remove-Item -Path $bodyFile -Force -ErrorAction SilentlyContinue
            }

            if ($putExit -ne 0) {
                $putText = ($putOutput | Out-String)
                if ($putText -match '422' -or $putText -match 'billing plan' -or $putText -match 'protection rule') {
                    Write-Warn "GitHub refused the required-reviewer protection rule for '$EnvironmentName' (HTTP 422)."
                    Write-Warn "Required reviewers need GitHub Team/Enterprise or a public repo; GitHub Pro does not enable them on a private personal repo."
                    Write-Warn "Falling back to creating '$EnvironmentName' WITHOUT an approval gate. The prod apply job will NOT pause for manual approval until the repo is moved to a Team org or made public."
                    if ($PSCmdlet.ShouldProcess($RepoName, "create GitHub environment $EnvironmentName (unprotected fallback)")) {
                        Invoke-Gh -Arguments @("api", "-X", "PUT", "repos/$RepoName/environments/$EnvironmentName") | Out-Null
                    }
                    Write-Ok "Created GitHub environment (unprotected): $EnvironmentName"
                    return (-not $alreadyExists)
                }
                throw "Failed to configure environment '$EnvironmentName' with required reviewers: $putText"
            }
        }
        Write-Ok "Configured GitHub environment with required reviewers: $EnvironmentName"
        return (-not $alreadyExists)
    }

    if ($alreadyExists) {
        Write-Ok "GitHub environment exists: $EnvironmentName"
        return $false
    }

    if ($PSCmdlet.ShouldProcess($RepoName, "create GitHub environment $EnvironmentName")) {
        Invoke-Gh -Arguments @("api", "-X", "PUT", "repos/$RepoName/environments/$EnvironmentName") | Out-Null
    }
    Write-Ok "Created GitHub environment: $EnvironmentName"
    return $true
}

function Write-BootstrapReport {
    [CmdletBinding()]
    param(
        [string]$Path,
        [object]$Account,
        [string]$RepoName,
        [string]$BranchName,
        [string]$EnvironmentName,
        [string]$AppDisplayName,
        [string]$AppId,
        [string]$TenantId,
        [string[]]$GitHubEnvironments,
        [string]$WorkloadResourceGroup,
        [string]$WorkloadResourceGroupStatus,
        [string]$TfstateResourceGroup,
        [string]$TfstateResourceGroupStatus,
        [string]$TfstateStorageAccount,
        [string]$TfstateStorageAccountStatus,
        [string]$TfstateContainer,
        [string]$TfstateContainerStatus,
        [string]$TfstateStorageRoleStatus,
        [string]$GitHubAppName,
        [string]$GitHubAppId,
        [string]$GitHubAppSlug,
        [string]$GitHubAppInstallationId,
        [string]$GitHubAppStatus,
        [int]$SecretsSet,
        [int]$SecretsKept,
        [int]$VariablesSet,
        [string[]]$CreatedGitHubEnvironments,
        [string[]]$OidcSubjectClaims,
        [string]$BootstrapLocation,
        [string]$BootstrapRegionShort,
        # Only set when a NEW local admin password was generated this run
        # (null when LOCAL_ADMIN_PASSWORD already existed and was kept as-is).
        # This is the ONLY place the plaintext is ever written down.
        [string]$LocalAdminPassword = $null
    )

    $reportDir = Split-Path -Parent $Path
    if (-not [string]::IsNullOrWhiteSpace($reportDir)) {
        New-Item -ItemType Directory -Path $reportDir -Force | Out-Null
    }

    $createdEnvsText = if ($CreatedGitHubEnvironments.Count -gt 0) { ($CreatedGitHubEnvironments -join ", ") } else { "none" }
    $credentialsText = if ($OidcSubjectClaims.Count -gt 0) { ($OidcSubjectClaims -join "`n") } else { "none" }
    $localAdminSection = if (-not [string]::IsNullOrWhiteSpace($LocalAdminPassword)) {
        @"

## Local Admin Credential (SHOWN ONCE — SAVE NOW)

Password: $LocalAdminPassword

This is the ONLY time this password is displayed. It is not stored anywhere
in plaintext — only its hash lives in the LOCAL_ADMIN_PASSWORD GitHub secret.
Use it to sign in at /local-admin only if Entra ID SSO is ever unavailable.
To rotate it later, delete the LOCAL_ADMIN_PASSWORD GitHub secret and
re-run this script.
"@
    } else {
        ""
    }

    $content = @"
# CNA Bootstrap Report

- Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')
- Repository: $RepoName
- Branch: $BranchName
- Environment: $EnvironmentName
- Azure subscription: $($Account.name) ($($Account.id))
- Azure tenant: $TenantId
- Entra app display name: $AppDisplayName
- Entra app client ID: $AppId
- GitHub App name: $GitHubAppName
- GitHub App status: $GitHubAppStatus
- GitHub App ID: $GitHubAppId
- GitHub App slug: $GitHubAppSlug
- GitHub App installation ID: $GitHubAppInstallationId
- Bootstrap location: $BootstrapLocation
- Bootstrap region short: $BootstrapRegionShort

## GitHub Integration

| Item | Value |
| --- | --- |
| GitHub environments present | $(@($GitHubEnvironments) -join ", ") |
| GitHub environments ensured | $createdEnvsText |
| Federated credential subjects | $(($OidcSubjectClaims.Count)) |
| GitHub App status | $GitHubAppStatus |
| GitHub App installation | $GitHubAppInstallationId |
| Secrets written | ``$SecretsSet`` |
| Secrets kept/skipped | ``$SecretsKept`` |
| Variables written | ``$VariablesSet`` |

## Azure Resources

| Resource | Value |
| --- | --- |
| Workload RG | ``$WorkloadResourceGroup`` (``$WorkloadResourceGroupStatus``) |
| Tfstate RG | ``$TfstateResourceGroup`` (``$TfstateResourceGroupStatus``) |
| Tfstate storage account | ``$TfstateStorageAccount`` (``$TfstateStorageAccountStatus``) |
| Tfstate container | ``$TfstateContainer`` (``$TfstateContainerStatus``) |
| Tfstate storage role | ``$TfstateStorageRoleStatus`` |
$localAdminSection
## Federated Credentials

$credentialsText

## CAF / Naming Notes

- Workload and platform resources stay in the CAF-style workload RG: ``$WorkloadResourceGroup``
- Terraform state remains in a separate CAF-named backend RG: ``$TfstateResourceGroup``
- GitHub OIDC subjects are created for the selected branch and GitHub environments
- GitHub App creation follows the manifest flow and scopes the installation to this repository

## Next Steps

1. Run workflow `100-validate-prereqs.yml`.
2. Run workflow `200-build-images.yml`.
3. Run workflow `210-deploy.yml`.
"@

    Set-Content -Path $Path -Value $content -Encoding UTF8
    Write-Ok "Wrote bootstrap report: $Path"
}

function Add-GitHubFederatedCredential {
    param(
        [string]$AppId,
        [string]$Name,
        [string]$Subject
    )

    $issuer = "https://token.actions.githubusercontent.com"
    $existingJson = & az ad app federated-credential list --id $AppId -o json 2>$null
    if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($existingJson)) {
        $existingCredentials = @($existingJson | ConvertFrom-Json)
        $existingByName = $existingCredentials | Where-Object { $_.name -eq $Name } | Select-Object -First 1
        if ($existingByName) {
            Write-Ok "Federated credential exists: $Name"
            return
        }

        $existingBySubject = $existingCredentials | Where-Object {
            $_.issuer -eq $issuer -and $_.subject -eq $Subject
        } | Select-Object -First 1
        if ($existingBySubject) {
            Write-Ok "Federated credential subject exists: $Subject ($($existingBySubject.name))"
            return
        }
    }

    $credential = @{
        name      = $Name
        issuer    = $issuer
        subject   = $Subject
        audiences = @("api://AzureADTokenExchange")
    } | ConvertTo-Json -Compress

    $credentialFile = [System.IO.Path]::GetTempFileName()
    try {
        Set-Content -Path $credentialFile -Value $credential -Encoding UTF8
        $credentialArg = "@$credentialFile"
        & az ad app federated-credential create --id $AppId --parameters "$credentialArg" --output none
        if ($LASTEXITCODE -ne 0) { throw "Failed to create federated credential $Name." }
        Write-Ok "Created federated credential: $Name"
    }
    finally {
        Remove-Item -Path $credentialFile -Force -ErrorAction SilentlyContinue
    }
}

# Role definition IDs the deploy identity is allowed to assign and remove. This
# is exactly the set of roles the Terraform in this repository assigns —
# azurerm_role_assignment in modules/identity, modules/runtime and both workload
# roots — and nothing else. Declared here, not spelled out at the call site, so
# the condition and the guard read one list.
#   scripts/ci/test_least_privilege_rbac.py fails the build when Terraform
#   assigns a role that is not in this table, or when the table drifts from the
#   condition the bootstrap actually sends.
# IDs confirmed against learn.microsoft.com/azure/role-based-access-control/built-in-roles
# on 2026-12-12.
$script:CnaTerraformAssignableRoles = [ordered]@{
    "Key Vault Secrets Officer"     = "b86a8fe4-44ce-4948-aee5-eccb2c155cd7"
    "Key Vault Secrets User"        = "4633458b-17de-408a-b874-0445c86b69e6"
    "Storage Blob Data Contributor" = "ba92f5b4-2d11-453d-a403-e96b0029c9fe"
    "Cognitive Services User"       = "a97b65f3-24c7-4388-baec-2e87135dc908"
    # Catalog v2 (AZURE #134): assigned only when image_registry_scope_id is
    # set, and this condition covers the workload RG only. A vendor registry
    # outside it needs its own, vendor-granted, role-assignment right.
    # ID confirmed against built-in-roles/containers on 2026-12-26.
    "AcrPull"                       = "7f951dda-4ed3-4680-a7ca-43fe172d538d"
}

# Display name -> service principal OBJECT id, filled in by New-DeployServicePrincipal.
#
# Workflow 100 needs these. It authenticates as a deploy service principal, which holds no
# Microsoft Graph permission at all, and `az role assignment list --assignee <appId>`
# resolves the assignee through Graph: Microsoft's own remedy is
# "--assignee-object-id ... Use this argument instead of '--assignee' to bypass Microsoft
# Graph query in case the logged-in account has no permission"
# (learn.microsoft.com/cli/azure/role/assignment, checked 2026-12-12). An app (client) id is
# not an object id, so passing one to --assignee-object-id matches nothing. The object id is
# not a credential — it is a directory identifier — so it travels as a GitHub variable.
$script:CnaDeployPrincipalObjectIds = [ordered]@{}

function Get-ConstrainedRoleAssignmentCondition {
    # The ABAC condition that turns "can assign any role, Owner included" into
    # "can assign only these roles" (Azure ARCH-10). Shape and operators are
    # Microsoft's "Constrain roles" delegation example, condition version 2.0:
    # learn.microsoft.com/azure/role-based-access-control/delegate-role-assignments-examples
    # (checked 2026-12-12). Two clauses, because the attribute source differs:
    # the create action reads the role id from the @Request, the delete action
    # from the @Resource. Without the delete clause the identity could still
    # remove any role assignment in scope, including its own constraints.
    [CmdletBinding()]
    param([string[]]$RoleDefinitionIds)

    if (-not $RoleDefinitionIds -or @($RoleDefinitionIds).Count -eq 0) {
        throw "Get-ConstrainedRoleAssignmentCondition needs at least one role definition ID."
    }
    $ids = ($RoleDefinitionIds -join ", ")
    return "((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})) OR (@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {$ids})) AND ((!(ActionMatches{'Microsoft.Authorization/roleAssignments/delete'})) OR (@Resource[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {$ids}))"
}

function New-DeployServicePrincipal {
    # Ensures (idempotently, by display name) an Entra app registration + service
    # principal used purely as a GitHub OIDC DEPLOY identity, and assigns the given
    # roles at the given scope. Returns the app (client) id. Separate from the
    # NextAuth OAuth app — these never hold a client secret.
    #
    # -RoleConditions maps a role name to an ABAC condition string. A role with a
    # condition is only considered already-assigned when the live assignment
    # carries that exact condition; an existing unconditioned assignment is
    # replaced, so re-running the bootstrap remediates clients installed before
    # the condition existed.
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$DisplayName,
        [string[]]$Roles,
        [string]$Scope,
        [hashtable]$RoleConditions = @{}
    )

    $existingApp = & az ad app list --display-name $DisplayName --query "[0].appId" -o tsv 2>$null
    if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($existingApp)) {
        $deployAppId = $existingApp.Trim()
        Write-Ok "Using existing deploy app: $DisplayName ($deployAppId)"
    } else {
        if ($PSCmdlet.ShouldProcess($DisplayName, "create deploy app registration")) {
            $deployAppId = (& az ad app create --display-name $DisplayName --query appId -o tsv).Trim()
            if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($deployAppId)) {
                throw "Failed to create deploy app registration: $DisplayName."
            }
        }
        Write-Ok "Created deploy app: $DisplayName ($deployAppId)"
    }

    $sp = & az ad sp list --filter "appId eq '$deployAppId'" --query "[0].id" -o tsv 2>$null
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($sp)) {
        if ($PSCmdlet.ShouldProcess($deployAppId, "create service principal")) {
            & az ad sp create --id $deployAppId --output none
            if ($LASTEXITCODE -ne 0) { throw "Failed to create service principal for $DisplayName." }
            Start-Sleep -Seconds 10
        }
        Write-Ok "Created service principal: $DisplayName"
        $sp = & az ad sp list --filter "appId eq '$deployAppId'" --query "[0].id" -o tsv 2>$null
    } else {
        Write-Ok "Service principal exists: $DisplayName"
    }

    # Record the OBJECT id (principal id), not the app id. Workflow 100 checks this
    # identity's role assignments with --assignee-object-id, which is the only form that
    # works from a principal with no Microsoft Graph permission; see
    # $script:CnaDeployPrincipalObjectIds above. Resolution failing is not fatal — the
    # preflight reports the check as unverified rather than failing a correct install.
    # Tested on the value, not on $LASTEXITCODE: the two branches above leave the exit code
    # of different commands behind, and a stale zero would record an empty object id.
    if (-not [string]::IsNullOrWhiteSpace($sp)) {
        $script:CnaDeployPrincipalObjectIds[$DisplayName] = ([string]$sp).Trim()
    } else {
        Write-Warn "Could not resolve the service principal object id for $DisplayName. Workflow 100 will report its role check as unverified until a later run resolves it."
    }

    foreach ($role in $Roles) {
        $condition = if ($RoleConditions.ContainsKey($role)) { [string]$RoleConditions[$role] } else { $null }

        $existing = & az role assignment list --assignee $deployAppId --role $role --scope $Scope `
            --query "[0].{id:id, condition:condition}" -o json 2>$null
        $existingAssignment = if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($existing)) {
            $existing | ConvertFrom-Json
        } else { $null }

        if ($null -ne $existingAssignment -and -not [string]::IsNullOrWhiteSpace([string]$existingAssignment.id)) {
            if ([string]::IsNullOrWhiteSpace($condition)) {
                Write-Ok "Role already assigned to ${DisplayName}: $role"
                continue
            }
            # Whitespace is not significant in an ABAC condition and Azure echoes
            # it back reformatted, so compare on the collapsed, case-folded text.
            $liveCondition = ([string]$existingAssignment.condition) -replace '\s', ''
            if ($liveCondition -ieq ($condition -replace '\s', '')) {
                Write-Ok "Role already assigned to ${DisplayName} with the expected condition: $role"
                continue
            }
            $state = if ([string]::IsNullOrWhiteSpace($liveCondition)) { "no condition" } else { "a different condition" }
            Write-Warn "${DisplayName} holds $role with $state; replacing it with the constrained assignment."
            if ($PSCmdlet.ShouldProcess($Scope, "replace the unconstrained $role assignment for $DisplayName ($deployAppId)")) {
                & az role assignment delete --ids ([string]$existingAssignment.id) --output none
                if ($LASTEXITCODE -ne 0) { throw "Failed to remove the existing $role assignment for $DisplayName before re-adding it with a condition." }
            }
        }

        if ($PSCmdlet.ShouldProcess($Scope, "assign $role to $DisplayName ($deployAppId)")) {
            if ([string]::IsNullOrWhiteSpace($condition)) {
                & az role assignment create --role $role --assignee $deployAppId --scope $Scope --output none
            } else {
                & az role assignment create --role $role --assignee $deployAppId --scope $Scope `
                    --condition $condition --condition-version "2.0" --output none
            }
            if ($LASTEXITCODE -ne 0) { throw "Failed to assign $role to $DisplayName." }
        }
        if ([string]::IsNullOrWhiteSpace($condition)) {
            Write-Ok "Assigned role to ${DisplayName}: $role"
        } else {
            Write-Ok "Assigned role to ${DisplayName} with a constrained-roles condition: $role"
        }
    }

    return $deployAppId
}

function Add-DeployFederatedCredentials {
    # Creates federated credentials on a deploy SP from an EXPLICIT allow-list of
    # OIDC subjects (never enumerates GitHub environments, so a stray 'copilot'
    # environment is never credentialed). Each entry is @{ Label = "..."; Subject = "..." }.
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$AppId,
        [string]$RepoName,
        [object[]]$SubjectMap
    )

    foreach ($cred in $SubjectMap) {
        $credentialName = Get-SafeFederatedCredentialName -RepoName $RepoName -Label $cred.Label
        if ($PSCmdlet.ShouldProcess($AppId, "ensure GitHub OIDC federated credential for $($cred.Subject)")) {
            Add-GitHubFederatedCredential -AppId $AppId -Name $credentialName -Subject $cred.Subject
        }
    }
}

function Get-AvailableStorageAccountName {
    [CmdletBinding()]
    param(
        [string]$BaseName,
        [string]$ResourceGroupName
    )

    $candidate = ($BaseName.ToLowerInvariant() -replace '[^a-z0-9]', '')
    if ($candidate.Length -gt 24) {
        $candidate = $candidate.Substring(0, 24)
    }

    for ($i = 0; $i -lt 20; $i++) {
        $name = if ($i -eq 0) {
            $candidate
        } else {
            $suffix = "{0:x2}" -f $i
            $prefixLength = [Math]::Min(24 - $suffix.Length, $candidate.Length)
            $candidate.Substring(0, $prefixLength) + $suffix
        }

        $existingId = & az storage account show --name $name --resource-group $ResourceGroupName --query id -o tsv 2>$null
        if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($existingId)) {
            return $name
        }

        $nameAvailable = & az storage account check-name --name $name --query nameAvailable -o tsv 2>$null
        if ($LASTEXITCODE -eq 0 -and $nameAvailable -eq "true") {
            return $name
        }
    }

    throw "Unable to find an available storage account name derived from '$BaseName'."
}

function Confirm-ResourceGroup {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$SubscriptionId,
        [string]$Location,
        [string]$ResourceGroupName,
        [string]$PurposeLabel
    )

    $exists = & az group exists --name $ResourceGroupName --subscription $SubscriptionId --output tsv
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to determine whether resource group '$ResourceGroupName' exists."
    }

    if ($exists -ne "true") {
        if ($PSCmdlet.ShouldProcess($ResourceGroupName, "create $PurposeLabel resource group")) {
            & az group create --name $ResourceGroupName --location $Location --subscription $SubscriptionId --output none
            if ($LASTEXITCODE -ne 0) { throw "Failed to create resource group '$ResourceGroupName'." }
        }
        Write-Ok "Created $PurposeLabel resource group: $ResourceGroupName"
        return "created"
    } else {
        Write-Ok "$PurposeLabel resource group exists: $ResourceGroupName"
        return "existing"
    }
}

# #41 / #157: the environment deploy identity's roles on the shared Terraform
# state account. Each is an explicit allow-list, not a wildcard minus
# exclusions: Microsoft.Storage/storageAccounts/* also carries
# blobServices/write (switch off versioning and soft-delete),
# managementPolicies/write (a lifecycle rule that deletes every version),
# localUsers/* and regenerateKey, none of which a state consumer needs.
# Steady state therefore holds no delete, no blob-service write and no
# lifecycle write on the state account or its containers; deleting the
# backend (330 destroy_tfstate_backend) is a separate, time-limited operator
# grant (README "Terraform state backend").
#
# Shared Key mode (allowSharedKeyAccess not false): the azurerm backend lists
# the account key, and workflow 000's Shared Key cutover writes
# allowSharedKeyAccess=false, so listKeys and storageAccounts/write stay.
$script:CnaStateOperatorRoleName = "CNA Terraform State Operator"
$script:CnaStateOperatorActions = @(
    "Microsoft.Authorization/*/read",
    "Microsoft.Resources/subscriptions/resourceGroups/read",
    "Microsoft.Storage/storageAccounts/read",
    "Microsoft.Storage/storageAccounts/write",
    "Microsoft.Storage/storageAccounts/listKeys/action",
    "Microsoft.Storage/storageAccounts/blobServices/read",
    "Microsoft.Storage/storageAccounts/blobServices/containers/read"
)
# Entra ID mode (Shared Key disabled on the account): read-only control plane.
# Without listKeys the key is unusable, and without storageAccounts/write the
# identity cannot turn Shared Key back on or change the account's encryption.
$script:CnaStateEntraOperatorRoleName = "CNA Terraform State Operator (Entra ID)"
$script:CnaStateEntraOperatorActions = @(
    "Microsoft.Authorization/*/read",
    "Microsoft.Resources/subscriptions/resourceGroups/read",
    "Microsoft.Storage/storageAccounts/read",
    "Microsoft.Storage/storageAccounts/blobServices/read",
    "Microsoft.Storage/storageAccounts/blobServices/containers/read"
)
# The state CONTAINER's data role: the built-in Storage Blob Data Contributor
# (https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/storage#storage-blob-data-contributor,
# checked 2026-12-22) minus containers/delete, containers/write,
# generateUserDelegationKey and the move/add data actions. blobs/delete stays:
# workflow 330 clears state blobs and the Entra probe deletes its probe blob.
# With versioning on, deleting a blob keeps it as a previous version, and
# deleting a previous version needs blobs/deleteBlobVersion/action, which this
# role does not hold
# (https://learn.microsoft.com/azure/storage/blobs/versioning-overview, checked 2026-12-22).
$script:CnaStateDataRoleName = "CNA Terraform State Data Operator"
$script:CnaStateDataActions = @(
    "Microsoft.Storage/storageAccounts/blobServices/containers/read"
)
$script:CnaStateDataDataActions = @(
    "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",
    "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write",
    "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete"
)
# Roles that must not remain on the environment deploy identity at the state
# account or container once the narrowed roles are in place.
$script:CnaStateLegacyRoleNames = @(
    "Storage Account Contributor",
    "Storage Blob Data Contributor"
)
# The definition #41 (PR #158) gave "CNA Terraform State Operator": the
# built-in Storage Account Contributor's actions minus account and container
# delete. A definition of EXACTLY this shape is narrowed in place to the
# allow-list above; any other difference is refused as drift.
$script:CnaSupersededStateOperatorActions = @(
    "Microsoft.Authorization/*/read",
    "Microsoft.Insights/alertRules/*",
    "Microsoft.Insights/diagnosticSettings/*",
    "Microsoft.Network/virtualNetworks/subnets/joinViaServiceEndpoint/action",
    "Microsoft.ResourceHealth/availabilityStatuses/read",
    "Microsoft.Resources/deployments/*",
    "Microsoft.Resources/subscriptions/resourceGroups/read",
    "Microsoft.Storage/storageAccounts/*",
    "Microsoft.Support/*"
)
$script:CnaSupersededStateOperatorNotActions = @(
    "Microsoft.Storage/storageAccounts/delete",
    "Microsoft.Storage/storageAccounts/blobServices/containers/delete"
)

function Get-CnaStateOperatorRoleName {
    param(
        [string]$SubscriptionId,
        [string]$BaseRoleName = $script:CnaStateOperatorRoleName
    )

    $scope = "/subscriptions/$SubscriptionId"
    $legacyScopes = & az role definition list --name $BaseRoleName --scope $scope --subscription $SubscriptionId --query "[0].assignableScopes" -o tsv 2>$null
    if ($LASTEXITCODE -ne 0) { throw "Failed to look up existing state role '$BaseRoleName' in the target subscription." }
    $scopes = @($legacyScopes | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($scopes.Count -eq 1 -and $scopes[0] -eq $scope) { return $BaseRoleName }
    return "$BaseRoleName $($SubscriptionId.ToLowerInvariant())"
}

function Get-CnaStateRoleNameCandidates {
    param(
        [string]$BaseRoleName,
        [string]$SubscriptionId
    )
    $candidates = @($BaseRoleName, "$BaseRoleName $($SubscriptionId.ToLowerInvariant())")
    return @($candidates | Select-Object -Unique)
}

function Confirm-CnaCustomRole {
    # Idempotently creates a custom RBAC role definition for permissions that
    # have no narrow built-in role equivalent (e.g. PostgreSQL Flexible Server
    # control plane — Azure has no granular built-in role for it, confirmed
    # against the Azure built-in roles reference). AssignableScopes is the
    # subscription so the definition can be referenced by name from a
    # RG-scoped role assignment; the definition itself grants nothing until
    # assigned somewhere.
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$Name,
        [string]$Description,
        [string[]]$Actions,
        [string]$SubscriptionScope,
        [string[]]$NotActions = @(),
        [string[]]$DataActions = @(),
        # Exact: an existing definition must match Actions, NotActions and
        # DataActions exactly (no missing, no extra), have no NotDataActions,
        # and be assignable at exactly $SubscriptionScope.
        [switch]$Exact
    )

    $existing = & az role definition list --name $Name --scope $SubscriptionScope --query "[0].roleName" -o tsv 2>$null
    if ($LASTEXITCODE -ne 0) { throw "Failed to look up custom role '$Name' in '$SubscriptionScope'." }
    if (-not [string]::IsNullOrWhiteSpace($existing)) {
        # An existing definition is not rewritten, so a role whose exclusions
        # were dropped by hand, or whose actions were widened, must stop the run
        # rather than be assigned.
        if ($Exact -or $NotActions.Count -gt 0) {
            $existingNotActions = & az role definition list --name $Name --scope $SubscriptionScope --query "[0].permissions[0].notActions" -o tsv 2>$null
            if ($LASTEXITCODE -ne 0) { throw "Failed to read NotActions of custom role '$Name'." }
            $missing = @($NotActions | Where-Object { @($existingNotActions) -notcontains $_ })
            if ($missing.Count -gt 0) {
                throw "Custom role '$Name' exists without required NotActions: $($missing -join ', '). Restore them before re-running."
            }
            $unexpectedNotActions = @(@($existingNotActions) | Where-Object { $_ -and $NotActions -notcontains $_ })
            if ($Exact -and $unexpectedNotActions.Count -gt 0) {
                throw "Custom role '$Name' exists with unexpected NotActions: $($unexpectedNotActions -join ', '). Restore the exact definition before re-running."
            }
            $existingActions = & az role definition list --name $Name --scope $SubscriptionScope --query "[0].permissions[0].actions" -o tsv 2>$null
            if ($LASTEXITCODE -ne 0) { throw "Failed to read Actions of custom role '$Name'." }
            $extra = @(@($existingActions) | Where-Object { $_ -and $Actions -notcontains $_ })
            if ($extra.Count -gt 0) {
                throw "Custom role '$Name' exists with actions outside its definition: $($extra -join ', '). Restore it before re-running."
            }
            $existingDataActions = & az role definition list --name $Name --scope $SubscriptionScope --query "[0].permissions[0].dataActions" -o tsv 2>$null
            if ($LASTEXITCODE -ne 0) { throw "Failed to read the data actions of custom role '$Name'." }
            $extraData = @(@($existingDataActions) | Where-Object { $_ -and $DataActions -notcontains $_ })
            if ($extraData.Count -gt 0) {
                throw "Custom role '$Name' exists with data actions outside its definition: $($extraData -join ', '). Restore it before re-running."
            }
            if ($Exact) {
                $missingActions = @($Actions | Where-Object { @($existingActions) -notcontains $_ })
                $missingDataActions = @($DataActions | Where-Object { @($existingDataActions) -notcontains $_ })
                $absent = @($missingActions) + @($missingDataActions)
                if ($absent.Count -gt 0) {
                    throw "Custom role '$Name' exists without required actions: $($absent -join ', '). Restore it before re-running."
                }
            }
            $existingShape = & az role definition list --name $Name --scope $SubscriptionScope --query "[0].{permissions: length(permissions), data: length(permissions[0].dataActions), notData: length(permissions[0].notDataActions), scopes: join(',', assignableScopes)}" -o json 2>$null
            if ($LASTEXITCODE -ne 0) { throw "Failed to read the permission blocks, data actions and scopes of custom role '$Name'." }
            $shape = ($existingShape -join "`n") | ConvertFrom-Json
            if ($shape.permissions -ne 1 -or $shape.data -ne @($DataActions).Count -or $shape.notData -ne 0 -or $shape.scopes -ne $SubscriptionScope) {
                throw "Custom role '$Name' exists with multiple permission blocks, data actions or assignable scopes outside its definition. Restore it before re-running."
            }
        }
        Write-Ok "Custom role exists: $Name"
        return
    }

    $definition = @{
        Name             = $Name
        IsCustom         = $true
        Description      = $Description
        Actions          = $Actions
        NotActions       = @($NotActions)
        DataActions      = @($DataActions)
        NotDataActions   = @()
        AssignableScopes = @($SubscriptionScope)
    } | ConvertTo-Json -Depth 5

    $definitionFile = [System.IO.Path]::GetTempFileName()
    try {
        Set-Content -Path $definitionFile -Value $definition -Encoding UTF8
        if ($PSCmdlet.ShouldProcess($Name, "create custom role definition")) {
            & az role definition create --role-definition $definitionFile --output none
            if ($LASTEXITCODE -ne 0) { throw "Failed to create custom role '$Name'." }
        }
        Write-Ok "Created custom role: $Name"
    }
    finally {
        Remove-Item -Path $definitionFile -Force -ErrorAction SilentlyContinue
    }
}

function Remove-CnaRoleAssignmentIfExists {
    # Revokes a legacy broad role assignment once a narrower replacement is in
    # place. Used to shrink Dev/Prod SPs from subscription-scope
    # Contributor/User Access Administrator down to RG-scoped least-privilege
    # roles without leaving the old grant behind alongside the new one.
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$AssigneeAppId,
        [string]$RoleName,
        [string]$Scope
    )

    $assignmentId = & az role assignment list --assignee $AssigneeAppId --role $RoleName --scope $Scope --query "[0].id" -o tsv 2>$null
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($assignmentId)) {
        return
    }
    if ($PSCmdlet.ShouldProcess($Scope, "remove legacy $RoleName assignment for $AssigneeAppId")) {
        & az role assignment delete --ids $assignmentId --output none
        if ($LASTEXITCODE -ne 0) { throw "Failed to remove legacy role assignment $RoleName for $AssigneeAppId." }
    }
    Write-Ok "Removed legacy $RoleName at $Scope from $AssigneeAppId"
}

function Confirm-NetworkWatcherAccess {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$SubscriptionId,
        [string]$Location,
        [string]$EnvClientId
    )

    Write-Step "Ensuring Network Watcher access for the environment deploy SP"
    # Azure auto-provisions one Network Watcher per region (NetworkWatcher_<region>
    # in NetworkWatcherRG) when the first VNet appears. The observability module
    # reads that watcher and parents the VNet flow log under it, so 210's plan and
    # apply need Microsoft.Network/networkWatchers read+write in NetworkWatcherRG —
    # outside the workload RG every env-SP role is scoped to. Ensure the RG and the
    # regional watcher exist (pre-creating matches Azure's own naming), then grant
    # Network Contributor scoped to just that RG.
    $exists = & az group exists --name "NetworkWatcherRG" --subscription $SubscriptionId --output tsv
    if ($exists -ne "true") {
        if ($PSCmdlet.ShouldProcess("NetworkWatcherRG", "create resource group")) {
            & az group create --name "NetworkWatcherRG" --location $Location --subscription $SubscriptionId --output none
            if ($LASTEXITCODE -ne 0) { throw "Failed to create NetworkWatcherRG." }
        }
        Write-Ok "Created NetworkWatcherRG"
    } else {
        Write-Ok "NetworkWatcherRG exists"
    }

    if ($PSCmdlet.ShouldProcess($Location, "enable Network Watcher")) {
        & az network watcher configure --locations $Location --enabled true --resource-group "NetworkWatcherRG" --subscription $SubscriptionId --output none 2>$null
        if ($LASTEXITCODE -ne 0) {
            Write-Warn "Could not pre-enable Network Watcher for $Location; Azure will auto-create it with the first VNet."
        } else {
            Write-Ok "Network Watcher enabled for $Location"
        }
    }

    $envObjectId = & az ad sp show --id $EnvClientId --query id --output tsv 2>$null
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($envObjectId)) {
        Write-Warn "Could not resolve environment deploy SP object ID for $EnvClientId. Grant Network Contributor on NetworkWatcherRG manually or re-run."
        return
    }
    $scope = "/subscriptions/$SubscriptionId/resourceGroups/NetworkWatcherRG"
    $assignmentCount = & az role assignment list `
        --assignee-object-id $envObjectId `
        --scope $scope `
        --subscription $SubscriptionId `
        --query "[?roleDefinitionName=='Network Contributor'] | length(@)" `
        --output tsv 2>$null
    if ($LASTEXITCODE -eq 0 -and $assignmentCount -eq "0") {
        if ($PSCmdlet.ShouldProcess("NetworkWatcherRG", "assign Network Contributor to environment deploy SP")) {
            & az role assignment create `
                --role "Network Contributor" `
                --assignee-object-id $envObjectId `
                --assignee-principal-type ServicePrincipal `
                --scope $scope `
                --subscription $SubscriptionId `
                --output none
            if ($LASTEXITCODE -ne 0) { throw "Failed to assign Network Contributor on NetworkWatcherRG to the environment deploy SP." }
        }
        Write-Ok "Assigned Network Contributor on NetworkWatcherRG to environment deploy SP"
    } else {
        Write-Ok "Environment deploy SP already has Network Contributor on NetworkWatcherRG"
    }
}

$script:CnaRoleAssignmentRetrySeconds = 10
# Built-in roles that, held at or above the state container, can delete it or
# its account. The installer never grants these to the environment identity on
# the state backend; ones found at a broader scope are reported (#157).
$script:CnaStateDeleteCapableRoleNames = @(
    "Owner",
    "Contributor",
    "Storage Account Contributor",
    "Storage Blob Data Contributor",
    "Storage Blob Data Owner"
)

function Get-CnaStateAccountAuthMode {
    # "entra-id" only when the account reads allowSharedKeyAccess=false; an
    # unset value means Shared Key is allowed. A failed read stops the run:
    # choosing the read-only role on a Shared Key account would break every
    # Shared Key `terraform init`, so nothing is guessed.
    param(
        [string]$StorageId,
        [string]$SubscriptionId
    )
    $allowed = & az storage account show --ids $StorageId --subscription $SubscriptionId --query allowSharedKeyAccess --output tsv
    if ($LASTEXITCODE -ne 0) { throw "Failed to read allowSharedKeyAccess on '$StorageId'; no state role was changed." }
    if ("$allowed".Trim() -eq "false") { return "entra-id" }
    return "shared-key"
}

function Grant-CnaRoleAssignment {
    # Ensures one assignment of $RoleName at exactly $Scope.
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$RoleName,
        [string]$ObjectId,
        [string]$Scope,
        [string]$SubscriptionId
    )
    $query = "[?roleDefinitionName=='$RoleName'].{id: id, principalId: principalId, scope: scope, condition: condition}"
    $listed = & az role assignment list --assignee-object-id $ObjectId --scope $Scope --subscription $SubscriptionId --query $query --output json
    if ($LASTEXITCODE -ne 0) { throw "Failed to list role assignments at '$Scope' for $ObjectId." }
    $assignments = if ([string]::IsNullOrWhiteSpace(($listed -join "`n"))) {
        @()
    } else {
        @((($listed -join "`n") | ConvertFrom-Json) | Where-Object {
            $_ -and $_.principalId -ieq $ObjectId -and $_.scope -ieq $Scope
        })
    }
    $unconditional = @($assignments | Where-Object { [string]::IsNullOrWhiteSpace([string]$_.condition) })
    if ($unconditional.Count -gt 0) {
        Write-Ok "$RoleName already assigned at $Scope"
        return
    }
    if (-not $PSCmdlet.ShouldProcess($Scope, "assign unconditional $RoleName to $ObjectId")) {
        if ($WhatIfPreference) {
            Write-Host "  Would assign unconditional $RoleName at $Scope"
            return
        }
        throw "Assignment of $RoleName at '$Scope' to $ObjectId was declined; no older grant was removed."
    }
    # A custom role created moments ago can take a while to resolve by name.
    # A final failure stops the run before any older grant is removed.
    $assigned = $false
    for ($attempt = 1; $attempt -le 6 -and -not $assigned; $attempt++) {
        & az role assignment create `
            --role $RoleName `
            --assignee-object-id $ObjectId `
            --assignee-principal-type ServicePrincipal `
            --scope $Scope `
            --subscription $SubscriptionId `
            --output none
        if ($LASTEXITCODE -eq 0) { $assigned = $true } elseif ($attempt -lt 6) { Start-Sleep -Seconds $script:CnaRoleAssignmentRetrySeconds }
    }
    if (-not $assigned) { throw "Failed to assign unconditional $RoleName at '$Scope' to $ObjectId; no older grant was removed." }

    $confirmed = $false
    for ($attempt = 1; $attempt -le 6 -and -not $confirmed; $attempt++) {
        $after = & az role assignment list --assignee-object-id $ObjectId --scope $Scope --subscription $SubscriptionId --query $query --output json
        if ($LASTEXITCODE -ne 0) { throw "Could not verify unconditional $RoleName at '$Scope' for $ObjectId; no older grant was removed." }
        $verified = @((($after -join "`n") | ConvertFrom-Json) | Where-Object {
            $_ -and $_.principalId -ieq $ObjectId -and $_.scope -ieq $Scope -and
                [string]::IsNullOrWhiteSpace([string]$_.condition)
        })
        $confirmed = $verified.Count -gt 0
        if (-not $confirmed -and $attempt -lt 6) { Start-Sleep -Seconds $script:CnaRoleAssignmentRetrySeconds }
    }
    if (-not $confirmed) { throw "Could not confirm an unconditional $RoleName at '$Scope' for $ObjectId; no older grant was removed." }
    Write-Ok "Assigned $RoleName at $Scope"
}

function Remove-CnaExactScopeRoleAssignment {
    # Removes every assignment of $RoleName to $ObjectId made at exactly
    # $Scope, then lists again and throws unless none is left. A listing
    # failure is never read as "nothing to remove".
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$ObjectId,
        [string]$RoleName,
        [string]$Scope,
        [string]$SubscriptionId
    )
    $query = "[?roleDefinitionName=='$RoleName'].{id: id, principalId: principalId, scope: scope}"
    $listed = & az role assignment list --assignee-object-id $ObjectId --scope $Scope --subscription $SubscriptionId --query $query --output json
    if ($LASTEXITCODE -ne 0) { throw "Failed to list $RoleName at '$Scope' for $ObjectId; cannot confirm it is absent." }
    $found = @(@(($listed -join "`n") | ConvertFrom-Json) | Where-Object {
        $_ -and $_.principalId -ieq $ObjectId -and $_.scope -ieq $Scope
    })
    if ($found.Count -eq 0) { return }
    foreach ($assignment in $found) {
        if ($PSCmdlet.ShouldProcess($Scope, "remove $RoleName from $ObjectId")) {
            & az role assignment delete --ids $assignment.id --output none
            if ($LASTEXITCODE -ne 0) { throw "Failed to remove $RoleName at '$Scope' from $ObjectId." }
        }
    }
    if ($WhatIfPreference) { return }
    $after = & az role assignment list --assignee-object-id $ObjectId --scope $Scope --subscription $SubscriptionId --query $query --output json
    if ($LASTEXITCODE -ne 0) { throw "Could not confirm that $RoleName was removed from $ObjectId at '$Scope'." }
    $left = @(@(($after -join "`n") | ConvertFrom-Json) | Where-Object {
        $_ -and $_.principalId -ieq $ObjectId -and $_.scope -ieq $Scope
    })
    if ($left.Count -gt 0) {
        throw "Could not confirm that $RoleName was removed from $ObjectId at '$Scope'. It can still delete or purge the shared Terraform state; remove it before relying on #41/#157."
    }
    Write-Ok "Removed $RoleName at $Scope"
}

function Write-CnaStateResidualGrantWarning {
    # Reports delete-capable built-in roles that still cover the state
    # container through a broader scope (resource group, subscription,
    # management group) or a group membership. This script did not grant them
    # there and does not remove them; an operator decides.
    param(
        [string]$ObjectId,
        [string]$Scope,
        [string]$SubscriptionId
    )
    $listed = & az role assignment list --assignee $ObjectId --scope $Scope --include-inherited --include-groups --subscription $SubscriptionId --query "[].{role: roleDefinitionName, scope: scope}" --output json
    if ($LASTEXITCODE -ne 0) {
        Write-Warn "Could not list the roles covering '$Scope' for $ObjectId. Check by hand that no delete-capable role ($($script:CnaStateDeleteCapableRoleNames -join ', ')) still covers the state container."
        return
    }
    $residual = @(@(($listed -join "`n") | ConvertFrom-Json) | Where-Object { $_ -and $script:CnaStateDeleteCapableRoleNames -contains $_.role })
    foreach ($grant in $residual) {
        Write-Warn "The environment deploy SP still holds '$($grant.role)' at '$($grant.scope)', which covers the state container and can delete or purge it (#157). This script did not grant it there; an operator must remove it."
    }
    if ($residual.Count -eq 0) {
        Write-Ok "No delete-capable built-in role covers the state container for the environment deploy SP"
    }
}

function Confirm-TfstateBlobProtection {
    # Blob versioning plus blob and container soft-delete on the state account
    # (#35). Set here, by the operator, because the steady-state identities no
    # longer hold blobServices/write (#157). Retention is only ever raised.
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$SubscriptionId,
        [string]$ResourceGroupName,
        [string]$StorageAccountName,
        [ValidateRange(1, 365)]
        [int]$RetentionDays
    )
    $query = "{versioning: isVersioningEnabled, blobEnabled: deleteRetentionPolicy.enabled, blobDays: deleteRetentionPolicy.days, containerEnabled: containerDeleteRetentionPolicy.enabled, containerDays: containerDeleteRetentionPolicy.days}"
    $raw = & az storage account blob-service-properties show --account-name $StorageAccountName --resource-group $ResourceGroupName --subscription $SubscriptionId --query $query --output json
    if ($LASTEXITCODE -ne 0) { throw "Failed to read blob-service properties of '$StorageAccountName'." }
    $current = ($raw -join "`n") | ConvertFrom-Json
    $blobDays = if ($current.blobEnabled -eq $true -and $current.blobDays) { [int]$current.blobDays } else { 0 }
    $containerDays = if ($current.containerEnabled -eq $true -and $current.containerDays) { [int]$current.containerDays } else { 0 }
    if ($current.versioning -eq $true -and $blobDays -ge $RetentionDays -and $containerDays -ge $RetentionDays) {
        Write-Ok "State account '$StorageAccountName' keeps versions and soft-deletes for $blobDays/$containerDays day(s) (blob/container)"
        return
    }
    $targetBlobDays = [Math]::Max($RetentionDays, $blobDays)
    $targetContainerDays = [Math]::Max($RetentionDays, $containerDays)
    if (-not $PSCmdlet.ShouldProcess($StorageAccountName, "enable versioning and $targetBlobDays/$targetContainerDays-day blob/container soft-delete")) {
        if ($WhatIfPreference) {
            Write-Host "  Would enable versioning and $targetBlobDays/$targetContainerDays-day blob/container soft-delete on '$StorageAccountName'"
            return
        }
        throw "Enabling versioning and soft-delete on '$StorageAccountName' was declined; environment state roles were not changed."
    }
    & az storage account blob-service-properties update `
        --account-name $StorageAccountName `
        --resource-group $ResourceGroupName `
        --subscription $SubscriptionId `
        --enable-versioning true `
        --enable-delete-retention true `
        --delete-retention-days $targetBlobDays `
        --enable-container-delete-retention true `
        --container-delete-retention-days $targetContainerDays `
        --output none
    if ($LASTEXITCODE -ne 0) { throw "Failed to enable versioning and soft-delete on '$StorageAccountName'." }
    $raw = & az storage account blob-service-properties show --account-name $StorageAccountName --resource-group $ResourceGroupName --subscription $SubscriptionId --query $query --output json
    if ($LASTEXITCODE -ne 0) { throw "Failed to re-read blob-service properties of '$StorageAccountName'." }
    $after = ($raw -join "`n") | ConvertFrom-Json
    if ($after.versioning -ne $true -or $after.blobEnabled -ne $true -or $after.containerEnabled -ne $true -or [int]$after.blobDays -lt $targetBlobDays -or [int]$after.containerDays -lt $targetContainerDays) {
        throw "Versioning and soft-delete on '$StorageAccountName' did not read back as enabled with at least $targetBlobDays/$targetContainerDays day(s)."
    }
    Write-Ok "Enabled versioning and $targetBlobDays/$targetContainerDays-day blob/container soft-delete on '$StorageAccountName'"
}

function Update-CnaSupersededStateOperatorRole {
    # Narrows the #158 definition of "CNA Terraform State Operator" to the
    # current allow-list, in place, so its existing assignments shrink rather
    # than the run stopping on drift. Matches only that exact shape; anything
    # else is left for Confirm-CnaCustomRole -Exact to refuse. Returns $true
    # only when the narrowing is pending because this is a -WhatIf preview.
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$SubscriptionScope,
        [string]$Name = $script:CnaStateOperatorRoleName
    )
    $raw = & az role definition list --name $name --scope $SubscriptionScope --custom-role-only true --query "[0]" --output json
    if ($LASTEXITCODE -ne 0) { throw "Failed to read custom role '$name'." }
    $text = ($raw -join "`n").Trim()
    if ([string]::IsNullOrWhiteSpace($text) -or $text -eq "null") { return $false }
    $definition = $text | ConvertFrom-Json
    $assignableScopes = @($definition.assignableScopes | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($assignableScopes.Count -ne 1 -or $assignableScopes[0] -ine $SubscriptionScope) {
        throw "Custom role '$Name' has assignable scopes outside '$SubscriptionScope'; refusing to narrow a role that may affect other subscriptions."
    }
    $permissions = @($definition.permissions)
    if ($permissions.Count -ne 1) {
        return $false
    }
    $permission = $permissions[0]
    $sameSet = {
        param($left, $right)
        $l = @($left | Where-Object { $_ } | Sort-Object -Unique)
        $r = @($right | Where-Object { $_ } | Sort-Object -Unique)
        return (($l -join "`n") -ceq ($r -join "`n"))
    }
    $isSuperseded = (& $sameSet $permission.actions $script:CnaSupersededStateOperatorActions) -and
        (& $sameSet $permission.notActions $script:CnaSupersededStateOperatorNotActions) -and
        @($permission.dataActions).Count -eq 0 -and @($permission.notDataActions).Count -eq 0
    if (-not $isSuperseded) { return $false }
    $permission.actions = @($script:CnaStateOperatorActions)
    $permission.notActions = @()
    $definitionFile = [System.IO.Path]::GetTempFileName()
    try {
        Set-Content -Path $definitionFile -Value ($definition | ConvertTo-Json -Depth 8) -Encoding UTF8 -WhatIf:$false
        if ($PSCmdlet.ShouldProcess($name, "narrow the #158 definition to the #157 allow-list")) {
            & az role definition update --role-definition $definitionFile --output none
            if ($LASTEXITCODE -ne 0) { throw "Failed to narrow custom role '$name' from its #158 definition." }
            Write-Ok "Narrowed custom role '$name' from its #158 definition to the #157 allow-list"
            return $false
        }
        if ($WhatIfPreference) {
            Write-Host "  Would narrow custom role '$name' from its #158 definition to the #157 allow-list"
            return $true
        }
        throw "Narrowing custom role '$name' from its #158 definition was declined; refusing to proceed without the exact allow-list."
    }
    finally {
        Remove-Item -Path $definitionFile -Force -ErrorAction SilentlyContinue -WhatIf:$false
    }
}

function Confirm-TfstateBackendResources {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$SubscriptionId,
        [string]$Location,
        [string]$ResourceGroupName,
        [string]$StorageAccountName,
        [string]$ContainerName,
        [string]$ClientId,
        [string]$EnvClientId = "",
        [ValidateRange(1, 365)]
        [int]$SoftDeleteRetentionDays = 30
    )

    Write-Step "Ensuring Terraform backend prerequisites"
    $resourceGroupStatus = Confirm-ResourceGroup -SubscriptionId $SubscriptionId -Location $Location -ResourceGroupName $ResourceGroupName -PurposeLabel "tfstate"

    $storageId = & az storage account show --name $StorageAccountName --resource-group $ResourceGroupName --subscription $SubscriptionId --query id -o tsv 2>$null
    $storageAccountStatus = "existing"
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($storageId)) {
        if ($PSCmdlet.ShouldProcess($StorageAccountName, "create tfstate storage account")) {
            & az storage account create `
                --name $StorageAccountName `
                --resource-group $ResourceGroupName `
                --subscription $SubscriptionId `
                --location $Location `
                --sku Standard_LRS `
                --min-tls-version TLS1_2 `
                --allow-blob-public-access false `
                --https-only true `
                --output none
            if ($LASTEXITCODE -ne 0) { throw "Failed to create tfstate storage account '$StorageAccountName'." }
        }
        Write-Ok "Created tfstate storage account: $StorageAccountName"
        $storageAccountStatus = "created"
        $storageId = & az storage account show --name $StorageAccountName --resource-group $ResourceGroupName --subscription $SubscriptionId --query id -o tsv
        if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($storageId)) {
            throw "Failed to resolve storage account ID for '$StorageAccountName' after creation."
        }
    } else {
        Write-Ok "Tfstate storage account exists: $StorageAccountName"
    }

    # The container is read and created through the control plane
    # (`az storage container-rm`, Microsoft.Storage resource provider), so no
    # account key is listed or placed on a command line, and this works whether
    # or not Shared Key is enabled on the account. `exists` returns an error for
    # anything other than "not found", so an authorization failure stops here
    # rather than being read as "missing, create it".
    $containerExists = & az storage container-rm exists `
        --name $ContainerName `
        --storage-account $StorageAccountName `
        --resource-group $ResourceGroupName `
        --subscription $SubscriptionId `
        --query exists `
        --output tsv
    if ($LASTEXITCODE -ne 0 -or ($containerExists -ne "true" -and $containerExists -ne "false")) {
        throw "Failed to determine whether tfstate blob container '$ContainerName' exists."
    }
    $containerStatus = "existing"
    if ($containerExists -eq "false") {
        if ($PSCmdlet.ShouldProcess($ContainerName, "create tfstate blob container")) {
            & az storage container-rm create `
                --name $ContainerName `
                --storage-account $StorageAccountName `
                --resource-group $ResourceGroupName `
                --subscription $SubscriptionId `
                --public-access off `
                --output none
            if ($LASTEXITCODE -ne 0) { throw "Failed to create tfstate blob container '$ContainerName'." }
        }
        Write-Ok "Created tfstate blob container: $ContainerName"
        $containerStatus = "created"
    } else {
        Write-Ok "Tfstate blob container exists: $ContainerName"
    }

    # The installer runs as an operator who can write blob-service settings;
    # the steady-state identities below cannot (#157), so versioning and
    # soft-delete are established here and workflow 000 only verifies them.
    Confirm-TfstateBlobProtection -SubscriptionId $SubscriptionId `
        -ResourceGroupName $ResourceGroupName `
        -StorageAccountName $StorageAccountName `
        -RetentionDays $SoftDeleteRetentionDays

    # Storage Blob Data Contributor is granted on the state CONTAINER, not the
    # account: an identity that runs `terraform init` needs data access to its
    # state and nothing else in the account, and it is what Entra ID
    # (use_azuread_auth / TFSTATE_USE_AZUREAD_AUTH=true) authorizes against.
    # Account-scope grants made by earlier versions of this script are left in
    # place on purpose; removing them is a later, reviewed operator step (README
    # "Terraform state backend"). `az role assignment list --scope` without
    # --include-inherited returns only assignments at exactly this scope. That
    # is deliberate here (unlike workflow 000, which only needs an EFFECTIVE
    # grant and usually cannot assign roles): this script runs as an operator
    # who can, and it ensures the container-scoped grant exists so that the
    # older account-scope grants can later be removed without breaking state
    # access. An exact container-scope grant is never duplicated.
    $containerScope = "$storageId/blobServices/default/containers/$ContainerName"

    $storageRoleStatus = "unknown"
    $clientObjectId = & az ad sp show --id $ClientId --query id --output tsv 2>$null
    if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($clientObjectId)) {
        $assignmentCount = & az role assignment list `
            --assignee-object-id $clientObjectId `
            --scope $containerScope `
            --subscription $SubscriptionId `
            --query "[?roleDefinitionName=='Storage Blob Data Contributor'] | length(@)" `
            --output tsv 2>$null
        if ($LASTEXITCODE -eq 0 -and $assignmentCount -eq "0") {
            if ($PSCmdlet.ShouldProcess("$StorageAccountName/$ContainerName", "assign Storage Blob Data Contributor on the tfstate container to CI identity")) {
                & az role assignment create `
                    --role "Storage Blob Data Contributor" `
                    --assignee-object-id $clientObjectId `
                    --assignee-principal-type ServicePrincipal `
                    --scope $containerScope `
                    --subscription $SubscriptionId `
                    --output none
                if ($LASTEXITCODE -ne 0) { throw "Failed to assign Storage Blob Data Contributor on tfstate container '$ContainerName'." }
            }
            Write-Ok "Assigned Storage Blob Data Contributor on tfstate container to CI identity"
            $storageRoleStatus = "created"
        } elseif ($LASTEXITCODE -eq 0) {
            Write-Ok "CI identity already has Storage Blob Data Contributor on tfstate container"
            $storageRoleStatus = "existing"
        } else {
            Write-Warn "Could not list role assignments on tfstate container '$ContainerName' for the CI identity. Workflow 000 assigns it on its next run."
        }
    } else {
        Write-Warn "Could not resolve service principal object ID for $ClientId. Workflow 000 may need to assign storage RBAC itself."
    }

    # The ENVIRONMENT deploy SP also needs the tfstate storage account: 210's
    # plan/apply jobs (and the drift workflows) run under environment:<env> and
    # `terraform init` must reach the state. Its other roles are scoped to the
    # WORKLOAD resource group, which does not cover this account in the
    # -tfstate RG. Dev and prod normally share this account, so whatever this
    # identity holds here it holds over the other environment's state too
    # (#41, #157). It therefore gets only:
    #   - on the ACCOUNT, "CNA Terraform State Operator" while Shared Key is
    #     enabled (listKeys for the backend, storageAccounts/write for 000's
    #     cutover), or the read-only "CNA Terraform State Operator (Entra ID)"
    #     once Shared Key is disabled;
    #   - on the CONTAINER, "CNA Terraform State Data Operator" (blob read,
    #     write, delete; no container delete, no version delete).
    # Role definitions reuse the base names only when their assignable scope is
    # exactly this subscription; otherwise the name is suffixed with its
    # lowercase ID. Cleanup checks both names for this subscription, but only
    # removes this principal's assignments at the exact target scope.
    # Order: assign the replacement, then remove the delete-capable grants an
    # earlier version made, then confirm they are gone. A failure before the
    # removal leaves the old grants in place (access is never lost); a removal
    # that cannot be confirmed stops the run. Deleting the backend (330
    # destroy_tfstate_backend) is never a steady-state right: it needs a
    # separate, time-limited operator grant (README "Terraform state backend").
    if (-not [string]::IsNullOrWhiteSpace($EnvClientId)) {
        $envObjectId = & az ad sp show --id $EnvClientId --query id --output tsv 2>$null
        if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($envObjectId)) {
            $subscriptionScope = "/subscriptions/$SubscriptionId"
            $authMode = Get-CnaStateAccountAuthMode -StorageId $storageId -SubscriptionId $SubscriptionId
            $sharedRoleName = Get-CnaStateOperatorRoleName -SubscriptionId $SubscriptionId -BaseRoleName $script:CnaStateOperatorRoleName
            $entraRoleName = Get-CnaStateOperatorRoleName -SubscriptionId $SubscriptionId -BaseRoleName $script:CnaStateEntraOperatorRoleName
            $dataRoleName = Get-CnaStateOperatorRoleName -SubscriptionId $SubscriptionId -BaseRoleName $script:CnaStateDataRoleName
            if ($authMode -eq "entra-id") {
                $stateRoleName = $entraRoleName
                $stateRoleActions = $script:CnaStateEntraOperatorActions
            } else {
                $stateRoleName = $sharedRoleName
                $stateRoleActions = $script:CnaStateOperatorActions
            }
            Write-Ok "State account '$StorageAccountName' is in $authMode mode; the environment deploy SP gets '$stateRoleName'"

            $narrowPending = Update-CnaSupersededStateOperatorRole -SubscriptionScope $subscriptionScope -Name $sharedRoleName
            # A -WhatIf preview of the #41 upgrade leaves the wildcard in place;
            # -Exact would read it as drift, so the preview skips that one check.
            if ($narrowPending -and $stateRoleName -eq $sharedRoleName) {
                Write-Host "  Would then verify '$stateRoleName' against its allow-list"
            }
            else {
                Confirm-CnaCustomRole -Name $stateRoleName `
                    -Description "CNA environment deploy identity on the Terraform state storage account ($authMode mode). No delete, no blob-service or lifecycle write (#41, #157)." `
                    -Actions $stateRoleActions `
                    -SubscriptionScope $subscriptionScope `
                    -Exact
            }
            Confirm-CnaCustomRole -Name $dataRoleName `
                -Description "CNA environment deploy identity on its Terraform state container: blob read, write, delete. No container delete, no blob version delete (#157)." `
                -Actions $script:CnaStateDataActions `
                -DataActions $script:CnaStateDataDataActions `
                -SubscriptionScope $subscriptionScope `
                -Exact

            Grant-CnaRoleAssignment -RoleName $stateRoleName -ObjectId $envObjectId -Scope $storageId -SubscriptionId $SubscriptionId
            Grant-CnaRoleAssignment -RoleName $dataRoleName -ObjectId $envObjectId -Scope $containerScope -SubscriptionId $SubscriptionId

            # Only after both replacements exist, remove known legacy grants.
            $removals = @(
                @{ Role = "Storage Account Contributor"; Scope = $storageId },
                @{ Role = "Storage Blob Data Contributor"; Scope = $storageId },
                @{ Role = "Storage Blob Data Contributor"; Scope = $containerScope }
            )
            foreach ($removal in $removals) {
                Remove-CnaExactScopeRoleAssignment -ObjectId $envObjectId -RoleName $removal.Role -Scope $removal.Scope -SubscriptionId $SubscriptionId
            }
            $accountRoleNames = @()
            foreach ($baseName in @($script:CnaStateOperatorRoleName, $script:CnaStateEntraOperatorRoleName)) {
                $accountRoleNames += Get-CnaStateRoleNameCandidates -BaseRoleName $baseName -SubscriptionId $SubscriptionId
            }
            foreach ($legacyName in @($accountRoleNames | Select-Object -Unique)) {
                if ($legacyName -ne $stateRoleName) {
                    Remove-CnaExactScopeRoleAssignment -ObjectId $envObjectId -RoleName $legacyName -Scope $storageId -SubscriptionId $SubscriptionId
                }
            }
            foreach ($legacyName in (Get-CnaStateRoleNameCandidates -BaseRoleName $script:CnaStateDataRoleName -SubscriptionId $SubscriptionId)) {
                if ($legacyName -ne $dataRoleName) {
                    Remove-CnaExactScopeRoleAssignment -ObjectId $envObjectId -RoleName $legacyName -Scope $containerScope -SubscriptionId $SubscriptionId
                }
            }

            Write-CnaStateResidualGrantWarning -ObjectId $envObjectId -Scope $containerScope -SubscriptionId $SubscriptionId
        } else {
            throw "Could not resolve environment deploy SP object ID for $EnvClientId. State role migration and cleanup were not completed; resolve the service principal lookup and rerun this installer for this environment."
        }
    }
    return [pscustomobject]@{
        ResourceGroupStatus  = $resourceGroupStatus
        StorageAccountStatus  = $storageAccountStatus
        ContainerStatus       = $containerStatus
        StorageRoleStatus     = $storageRoleStatus
    }
}

if (-not $PSBoundParameters.ContainsKey('Environment')) {
    # This script bootstraps exactly ONE environment per run — it never
    # creates/touches both the Dev and Prod deploy service principals in the
    # same invocation, so a stray run can't widen or duplicate the other
    # environment's identity. Run it again with the other choice (or
    # -Environment prod/dev) to bootstrap the other one.
    Write-Step "Selecting target environment"
    $Environment = $null
    while (-not $Environment) {
        $envChoice = (Read-Host "Which environment are you bootstrapping? [D]evelopment / [P]roduction").Trim()
        if ($envChoice -match '^(d|dev|development)$') { $Environment = "dev" }
        elseif ($envChoice -match '^(p|prod|production)$') { $Environment = "prod" }
        else { Write-Warn "Enter 'Development' or 'Production' (or d/p)." }
    }
    Write-Ok "Target environment: $Environment"
}

Write-Step "Checking local prerequisites"
Assert-Command "gh"
if (-not $SkipAzureSetup) {
    Assert-Command "az"
}

if (-not $Repo) {
    $Repo = (& gh repo view --json nameWithOwner -q .nameWithOwner 2>$null)
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($Repo)) {
        $Repo = Read-TextValue -Name "Repo" -Prompt "GitHub repo in owner/name format" -Required
    }
}
Write-Ok "GitHub repo: $Repo"

if (-not $AppDisplayName) {
    $AppDisplayName = "CNA Assessment Tool"
    Write-Info "Using default Entra app display name: $AppDisplayName"
}

Invoke-Gh -Arguments @("auth", "status")
$existingSecrets = Get-ExistingGitHubSecretNames -RepoName $Repo
$githubAppSetupAction = Get-GitHubAppSetupAction `
    -HasAppId ($existingSecrets.ContainsKey("GH_APP_ID")) `
    -HasPrivateKey ($existingSecrets.ContainsKey("GH_APP_PRIVATE_KEY"))
$existingVariables = Get-ExistingGitHubVariableValues -RepoName $Repo
$githubEnvironments = Get-GitHubEnvironments -RepoName $Repo
$subscriptionRegistryVariableNames = @(
    "CNA_AZURE_SUBSCRIPTION_ID_DEV",
    "CNA_AZURE_SUBSCRIPTION_ID_PROD"
)
foreach ($githubEnvironment in @("dev", "prod", "hub")) {
    if ($githubEnvironments -notcontains $githubEnvironment) { continue }
    $environmentVariableNames = Get-GitHubEnvironmentVariableNames -RepoName $Repo -EnvironmentName $githubEnvironment
    foreach ($variableName in $environmentVariableNames) {
        if ($subscriptionRegistryVariableNames -contains $variableName) {
            throw "$variableName is set on the '$githubEnvironment' environment. It must be a repository variable only; delete the environment-scoped one (gh variable delete $variableName --repo $Repo --env $githubEnvironment) and re-run."
        }
    }
}
# Region is never assumed for you. If you did not pass -BootstrapLocation /
# -BootstrapRegionShort, ask now, before any value is used. These feed your
# resource-group names, the tfstate backend and the GitHub variables below.
#
# Normalize (trim + lowercase) and validate against the SAME contracts the
# Terraform variables enforce, so a bad value is caught here -- before any
# resource group or state backend is created -- instead of failing a later plan.
#   location     : lowercase letters/digits (e.g. eastus)
#   region_short : ^[a-z0-9]{2,8}$ (e.g. eus) -- mirrors variables.tf
Write-Step "Choosing your Azure region"
$BootstrapLocation = $BootstrapLocation.Trim().ToLowerInvariant()
while ($BootstrapLocation -notmatch '^[a-z0-9]+$') {
    if (-not [string]::IsNullOrWhiteSpace($BootstrapLocation)) {
        Write-Warn "'$BootstrapLocation' is not a valid Azure region id (lowercase letters/digits, e.g. eastus)."
    }
    Write-Info "Pick any region from https://learn.microsoft.com/azure/reliability/regions-list"
    $BootstrapLocation = (Read-TextValue -Name "BootstrapLocation" -Prompt "Azure region (e.g. eastus)" -Required).Trim().ToLowerInvariant()
}
$BootstrapRegionShort = $BootstrapRegionShort.Trim().ToLowerInvariant()
while ($BootstrapRegionShort -notmatch '^[a-z0-9]{2,8}$') {
    if (-not [string]::IsNullOrWhiteSpace($BootstrapRegionShort)) {
        Write-Warn "'$BootstrapRegionShort' is not a valid short code (2-8 lowercase letters/digits, no hyphens, e.g. eus)."
    }
    Write-Info "Pick a short lowercase code for that region; it goes into resource names."
    $BootstrapRegionShort = (Read-TextValue -Name "BootstrapRegionShort" -Prompt "Short region code (e.g. eus for eastus)" -Required).Trim().ToLowerInvariant()
}
Write-Ok "Region: $BootstrapLocation (short code: $BootstrapRegionShort)"

# Decide where this environment's Terraform state lives BEFORE anything that
# cannot be undone (the GitHub App, Entra secrets, role assignments): an
# ambiguous repository backend must stop the run while stopping is free (#29).
$selectedEnvironmentVariableSets = [ordered]@{}
foreach ($tfstateEnvironmentName in (Get-TfstateEnvironmentNames -EnvironmentName $Environment)) {
    $selectedEnvironmentVariableSets[$tfstateEnvironmentName] = if ($githubEnvironments -contains $tfstateEnvironmentName) {
        Get-GitHubEnvironmentVariableValues -RepoName $Repo -EnvironmentName $tfstateEnvironmentName
    } else {
        @{}
    }
}
Confirm-BootstrapRegionShort `
    -RegionShort $BootstrapRegionShort `
    -RepositoryValues $existingVariables `
    -EnvironmentVariableSets $selectedEnvironmentVariableSets
$selectedEnvironmentVariables = Resolve-TfstateEnvironmentValues `
    -EnvironmentName $Environment `
    -VariableSets $selectedEnvironmentVariableSets
$tfstateBackendSource = Get-TfstateBackendSource `
    -EnvironmentValues $selectedEnvironmentVariables `
    -RepositoryValues $existingVariables `
    -DefaultResourceGroup "rg-cna-$Environment-$BootstrapRegionShort-tfstate" `
    -EnvironmentName $Environment `
    -ExistingBackendChoice $ExistingTfstateBackend
if ($tfstateBackendSource -eq "environment") {
    $effectiveTfstateResourceGroup = [string]$selectedEnvironmentVariables["TFSTATE_RESOURCE_GROUP"]
} elseif ($tfstateBackendSource -in @("repository", "adopted")) {
    $effectiveTfstateResourceGroup = [string]$existingVariables["TFSTATE_RESOURCE_GROUP"]
} else {
    $effectiveTfstateResourceGroup = "rg-cna-$Environment-$BootstrapRegionShort-tfstate"
}
Confirm-TfstateResourceGroupContract `
    -EnvironmentName $Environment `
    -RegionShort $BootstrapRegionShort `
    -ResourceGroupName $effectiveTfstateResourceGroup
Write-Info "Terraform state backend for ${Environment}: $tfstateBackendSource"

$legacyDockerHubSecretName = "DOCKERHUB" + "_USERNAME"
$hadLegacyDockerHubSecret = $existingSecrets.ContainsKey($legacyDockerHubSecretName)
Remove-GitHubSecretIfExists -Name $legacyDockerHubSecretName -RepoName $Repo -ExistingSecrets $existingSecrets | Out-Null
$existingSecrets.Remove($legacyDockerHubSecretName)
$createdGitHubEnvironments = [System.Collections.Generic.List[string]]::new()
foreach ($environmentName in @("dev", "prod")) {
    if (Confirm-GitHubEnvironment -RepoName $Repo -EnvironmentName $environmentName) {
        $createdGitHubEnvironments.Add($environmentName) | Out-Null
    }
}

# 'hub' is the approval gate for the prod apply job in workflow 210. It must
# require a manual reviewer so prod never deploys unattended. Default the reviewer
# to the repository owner; override by setting CNA_HUB_REVIEWERS (comma-separated
# GitHub logins) in the environment before running this script.
$hubReviewers = if (-not [string]::IsNullOrWhiteSpace($env:CNA_HUB_REVIEWERS)) {
    @($env:CNA_HUB_REVIEWERS -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
} else {
    @(($Repo -split '/')[0])
}
if (Confirm-GitHubEnvironment -RepoName $Repo -EnvironmentName "hub" -RequiredReviewers $hubReviewers) {
    $createdGitHubEnvironments.Add("hub") | Out-Null
}
$githubEnvironments = Get-GitHubEnvironments -RepoName $Repo

$tenantId = ""
$resolvedSubscriptionId = ""
$resolvedSubscriptionName = ""
$appId = ""
$entraClientSecret = $null
$entraAppCreated = $false
$federatedCredentialSubjects = [System.Collections.Generic.List[string]]::new()
$bootstrapWorkloadResourceGroup = ""
$workloadResourceGroupScope = ""
$bootstrapWorkloadResourceGroupStatus = "not-run"

if (-not $SkipAzureSetup) {
    Write-Step "Preparing Azure OIDC app registration"
    $account = Initialize-AzLogin

    $account = Select-AzSubscription -CurrentAccount $account
    $selectedSubscriptionId = [string]$account.id
    if (-not (Test-NonzeroUuid -Value $selectedSubscriptionId)) {
        throw "The selected Azure account did not contain a valid nonzero subscription UUID."
    }
    & az account set --subscription $account.id | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to switch to subscription $($account.id)."
    }
    $account = Invoke-AzJson -Arguments @("account", "show")
    if (-not $account -or [string]$account.id -ine $selectedSubscriptionId) {
        throw "The active Azure subscription does not match the selected subscription '$selectedSubscriptionId'; refusing to create resources."
    }

    $tenantId = [string]$account.tenantId
    $resolvedSubscriptionId = [string]$account.id
    $resolvedSubscriptionName = [string]$account.name
    Write-Ok "Azure subscription: $($account.name) ($resolvedSubscriptionId)"
    Write-Ok "Azure tenant: $tenantId"

    $subscriptionRegistryValues = Resolve-SubscriptionRegistry `
        -EnvironmentName $Environment `
        -CurrentSubscriptionId $resolvedSubscriptionId `
        -ExistingVariables $existingVariables

    # Existing configured backends are authoritative only when the complete
    # location is present and the account/container are visible in the selected
    # subscription. Otherwise fail before creating identities or resources; do
    # not silently select a new account for existing state.
    if ($tfstateBackendSource -in @("environment", "repository", "adopted")) {
        $existingBackendValues = if ($tfstateBackendSource -eq "environment") {
            $selectedEnvironmentVariables
        } else {
            $existingVariables
        }
        $backendConfigurationScope = if ($tfstateBackendSource -eq "environment") {
            if ($Environment -eq "prod") {
                "production environments 'prod' and 'hub'"
            } else {
                "environment '$Environment'"
            }
        } else {
            "repository scope"
        }
        Confirm-ExistingConfiguredTfstateBackend `
            -ConfigurationScope $backendConfigurationScope `
            -SubscriptionId $resolvedSubscriptionId `
            -ResourceGroupName ([string]$existingBackendValues["TFSTATE_RESOURCE_GROUP"]) `
            -StorageAccountName ([string]$existingBackendValues["TFSTATE_STORAGE_ACCOUNT"]) `
            -ContainerName ([string]$existingBackendValues["TFSTATE_CONTAINER"])
    }

    if ($tfstateBackendSource -eq "adopted") {
        $adoptedTfstateGroup = [string]$existingVariables["TFSTATE_RESOURCE_GROUP"]
        $adoptedTfstateAccount = [string]$existingVariables["TFSTATE_STORAGE_ACCOUNT"]
        Write-Ok "Adopting the existing Terraform state backend $adoptedTfstateGroup/$adoptedTfstateAccount"
    }
} elseif ($tfstateBackendSource -eq "adopted") {
    throw "-ExistingTfstateBackend Adopt cannot be verified with -SkipAzureSetup (the account must be in the subscription being installed); run without -SkipAzureSetup, or use -ExistingTfstateBackend Separate."
}

$githubAppName = "CNA Assessment Tool"
Write-Info "Using GitHub App name: $githubAppName"
$githubAppId = ""
$githubAppSlug = ""
$githubAppInstallationId = ""
$githubAppStatus = "not-configured"
$githubAppPrivateKey = $null
if ($githubAppSetupAction -eq "preserve") {
    $githubAppStatus = "preserved-existing"
    Write-Step "Preserving GitHub App"
    Write-Info "Both existing GitHub App secrets are kept unchanged. Their installation and upstream access are not verified by this run."
} else {
    Write-Step "Creating GitHub App"
    Write-Info "The script will create a new GitHub App named '$githubAppName'."
    Write-Info "If GitHub reports that the app name is taken, delete the existing app in GitHub Developer Settings and rerun this script."
    $repoUrl = "https://github.com/$Repo"
    $githubApp = New-GitHubAppViaManifest -AppName $githubAppName -RepoName $Repo -HomepageUrl $repoUrl
    $githubAppId = $githubApp.AppId
    $githubAppSlug = $githubApp.Slug
    $githubAppPrivateKey = $githubApp.PrivateKey
    $githubAppInstallationId = Wait-GitHubAppInstallation -AppId $githubAppId -AppSlug $githubAppSlug -RepoName $Repo -PemText $githubAppPrivateKey
    $githubAppStatus = "created"
}

if (-not $SkipAzureSetup) {
    # Created here (before the deploy SPs below) rather than at its old spot
    # further down, so the Dev/Prod SP for the environment THIS run targets
    # can be scoped to this RG instead of the whole subscription. See the
    # least-privilege comment above the deploy SP creation block.
    $bootstrapWorkloadResourceGroup = "rg-cna-$Environment-$BootstrapRegionShort"
    Write-Step "Ensuring workload resource group"
    $bootstrapWorkloadResourceGroupStatus = Confirm-ResourceGroup `
        -SubscriptionId $resolvedSubscriptionId `
        -Location $BootstrapLocation `
        -ResourceGroupName $bootstrapWorkloadResourceGroup `
        -PurposeLabel "workload"
    $workloadResourceGroupScope = "/subscriptions/$resolvedSubscriptionId/resourceGroups/$bootstrapWorkloadResourceGroup"

    $existingApp = & az ad app list --display-name $AppDisplayName --query "[0].appId" -o tsv 2>$null
    if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($existingApp)) {
        $appId = $existingApp.Trim()
        Write-Ok "Using existing app registration: $AppDisplayName ($appId)"
    } else {
        if ($PSCmdlet.ShouldProcess($AppDisplayName, "create Entra app registration")) {
            $appId = (& az ad app create --display-name $AppDisplayName --query appId -o tsv).Trim()
            if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($appId)) {
                throw "Failed to create Entra app registration."
            }
        }
        # A freshly created app invalidates BOTH stored halves of the NextAuth
        # identity: the CNA_ENTRA_CLIENT_ID variable (points at the deleted
        # app → AADSTS700016 at sign-in) and the CNA_ENTRA_CLIENT_SECRET
        # secret (credentials die with the app). Both are force-refreshed
        # below instead of following the usual keep-existing convention.
        $entraAppCreated = $true
        Write-Ok "Created app registration: $AppDisplayName ($appId)"
    }

    # The app above ($appId / $AppDisplayName, default "CNA Assessment Tool") is the
    # NextAuth OAuth app for end-user sign-in only — it keeps the redirect URI and
    # client secret below. It is NOT a deploy identity and gets no federated
    # credentials or subscription roles.
    #
    # This bootstrap is the SINGLE authoritative manager of the NextAuth redirect
    # URI (set on the application object, per Microsoft guidance — never on a
    # service principal). The deploy pipeline is least-privilege and has no Graph
    # app-management rights, so it never touches this app. See docs/adr/0003.
    #
    # Deploy OIDC uses TWO separate, least-privilege service principals per run:
    #   - Main: repo-level jobs on main (policy-gates/000/100/320) — ref:refs/heads/main
    #   - {Environment}: 210 plan/apply for the environment THIS run targets,
    #     plus (for prod only) the hub approval gate.
    # This bootstrap only ever creates/touches ONE of Dev/Prod per invocation —
    # see the environment-selection prompt above. Run it again for the other
    # environment; it will never widen or duplicate the one just created here.
    # Subjects are an explicit allow-list (never enumerated from GitHub environments),
    # so a stray auto-created 'copilot' environment is never credentialed.
    $subscriptionScope = "/subscriptions/$resolvedSubscriptionId"

    Write-Step "Creating deploy service principals (Main / $Environment)"

    # Main (shared) — repo-level jobs validate/scan and need to create the tfstate
    # backend (000). Contributor at subscription scope covers backend creation;
    # User Access Administrator is not needed for the shared identity.
    $mainAppId = New-DeployServicePrincipal -DisplayName "CNA Assessment Tool - Main" `
        -Roles @("Contributor") -Scope $subscriptionScope
    Add-DeployFederatedCredentials -AppId $mainAppId -RepoName $Repo -SubjectMap @(
        @{ Label = "cna-oidc-main"; Subject = "repo:$Repo`:ref:refs/heads/$Branch" }
    )
    $federatedCredentialSubjects.Add("repo:$Repo`:ref:refs/heads/$Branch") | Out-Null

    # {Environment} — scoped to just this environment's workload resource group
    # (created above) instead of the whole subscription. Built-in roles cover
    # every resource type Terraform manages here except PostgreSQL Flexible
    # Server, which has no narrow built-in role — see $cnaCustomRoleName.
    # Role Based Access Control Administrator replaces User Access
    # Administrator: it can create/delete role assignments (so Terraform can
    # wire up its own managed identities' RBAC) but, unlike User Access
    # Administrator, has no access to the rest of Microsoft.Authorization/*
    # (policy assignments, locks, etc).
    #
    # It is assigned WITH an ABAC condition (Azure ARCH-10). Unconditioned, the
    # role can grant any role to any principal in the resource group — Owner
    # included — which is a path from deploy rights to ownership of the
    # appliance RG. The condition narrows it to the five roles Terraform
    # actually assigns ($script:CnaTerraformAssignableRoles) for both the create
    # and the delete action.
    $cnaCustomRoleName = "CNA Terraform Workload Extras $($resolvedSubscriptionId.ToLowerInvariant())"
    Confirm-CnaCustomRole -Name $cnaCustomRoleName `
        -Description "PostgreSQL Flexible Server control plane + workload RG tag updates for CNA Terraform deploy identities. Azure has no built-in role granular to PostgreSQL Flexible Server management." `
        -Actions @(
            "Microsoft.DBforPostgreSQL/flexibleServers/*",
            "Microsoft.DBforPostgreSQL/locations/*",
            "Microsoft.Resources/subscriptions/resourceGroups/read",
            "Microsoft.Resources/subscriptions/resourceGroups/write",
            "Microsoft.Resources/deployments/*"
        ) `
        -SubscriptionScope $subscriptionScope

    $cnaWorkloadDeployRoles = @(
        "Network Contributor",
        "Storage Account Contributor",
        "Container Apps Contributor",
        # Container Apps *Jobs* (Microsoft.App/jobs/*) are a separate resource
        # type from container apps; 210's migration step creates/starts a
        # Container Apps Job and fails with AuthorizationFailed without this.
        "Container Apps Jobs Contributor",
        "Container Apps ManagedEnvironments Contributor",
        "Key Vault Contributor",
        "Cognitive Services Contributor",
        "Managed Identity Contributor",
        # Managed Identity Operator carries userAssignedIdentities/assign/action,
        # which Contributor does not: attaching the UAI to Container Apps and the
        # migrator job fails with LinkedAuthorizationFailed without it.
        "Managed Identity Operator",
        "Log Analytics Contributor",
        "Monitoring Contributor",
        "CDN Profile Contributor",
        $cnaCustomRoleName,
        "Role Based Access Control Administrator"
    )

    $cnaWorkloadDeployRoleConditions = @{
        "Role Based Access Control Administrator" = Get-ConstrainedRoleAssignmentCondition `
            -RoleDefinitionIds @($script:CnaTerraformAssignableRoles.Values)
    }

    $envDisplayName = if ($Environment -eq "prod") { "Prod" } else { "Dev" }
    $envAppId = New-DeployServicePrincipal -DisplayName "CNA Assessment Tool - $envDisplayName" `
        -Roles $cnaWorkloadDeployRoles -Scope $workloadResourceGroupScope `
        -RoleConditions $cnaWorkloadDeployRoleConditions

    # Subscription-scope Reader on top of the RG-scoped write roles: enabling
    # Traffic Analytics on the VNet flow log validates the enabling principal
    # against a wide set of */read actions across network resource types
    # (learn.microsoft.com/azure/network-watcher/rbac-permissions#traffic-analytics)
    # and fails with TAUserDoesNotHavePermissions when they are held only at RG
    # scope. Reader is read-only everywhere; the non-read actions the same doc
    # table requires (workspace shared keys, data-collection rules/endpoints)
    # are carried by the custom role below — RG-scoped Log Analytics /
    # Monitoring Contributor proved insufficient for TA's subscription-scope
    # check (confirmed empirically on the 2026-08-28 dev rebuild: Reader alone
    # still failed TAUserDoesNotHavePermissions after propagation).
    New-DeployServicePrincipal -DisplayName "CNA Assessment Tool - $envDisplayName" `
        -Roles @("Reader") -Scope $subscriptionScope | Out-Null

    $cnaTaRoleName = "CNA Traffic Analytics Enabler $($resolvedSubscriptionId.ToLowerInvariant())"
    Confirm-CnaCustomRole -Name $cnaTaRoleName `
        -Description "Non-read actions Traffic Analytics enablement requires at subscription scope; Reader supplies the reads. See learn.microsoft.com/azure/network-watcher/rbac-permissions#traffic-analytics." `
        -Actions @(
            "Microsoft.OperationalInsights/workspaces/read",
            "Microsoft.OperationalInsights/workspaces/sharedkeys/action",
            "Microsoft.Insights/dataCollectionRules/read",
            "Microsoft.Insights/dataCollectionRules/write",
            "Microsoft.Insights/dataCollectionRules/delete",
            "Microsoft.Insights/dataCollectionEndpoints/read",
            "Microsoft.Insights/dataCollectionEndpoints/write",
            "Microsoft.Insights/dataCollectionEndpoints/delete"
        ) `
        -SubscriptionScope $subscriptionScope
    New-DeployServicePrincipal -DisplayName "CNA Assessment Tool - $envDisplayName" `
        -Roles @($cnaTaRoleName) -Scope $subscriptionScope | Out-Null

    # Shrink from any previous run's subscription-scope grant now that the
    # RG-scoped roles above are in place — otherwise this SP would accumulate
    # both the old broad grant and the new narrow one instead of replacing it.
    Remove-CnaRoleAssignmentIfExists -AssigneeAppId $envAppId -RoleName "Contributor" -Scope $subscriptionScope
    Remove-CnaRoleAssignmentIfExists -AssigneeAppId $envAppId -RoleName "User Access Administrator" -Scope $subscriptionScope

    $envSubjectMap = if ($Environment -eq "prod") {
        @(
            @{ Label = "cna-oidc-prod"; Subject = "repo:$Repo`:environment:prod" },
            @{ Label = "cna-oidc-hub"; Subject = "repo:$Repo`:environment:hub" }
        )
    } else {
        @(
            @{ Label = "cna-oidc-dev"; Subject = "repo:$Repo`:environment:dev" }
        )
    }
    Add-DeployFederatedCredentials -AppId $envAppId -RepoName $Repo -SubjectMap $envSubjectMap
    foreach ($subjectEntry in $envSubjectMap) {
        $federatedCredentialSubjects.Add($subjectEntry.Subject) | Out-Null
    }

    # Downstream code (GitHub secret/report writing) reads both variables;
    # only the one matching this run's environment is non-null, so the
    # existing "skip if blank" checks leave the other environment's
    # GitHub secret and report fields untouched.
    $devAppId = if ($Environment -eq "dev") { $envAppId } else { $null }
    $prodAppId = if ($Environment -eq "prod") { $envAppId } else { $null }

    $nextAuthUrlForRedirect = if ($existingVariables.ContainsKey("CNA_NEXTAUTH_URL")) {
        [string]$existingVariables["CNA_NEXTAUTH_URL"]
    } else {
        "none"
    }
    Write-Info "Using CNA_NEXTAUTH_URL = $nextAuthUrlForRedirect"
    if ($nextAuthUrlForRedirect -ne "none") {
        if (-not ($nextAuthUrlForRedirect -match '^https?://')) {
            throw "CNA_NEXTAUTH_URL must be 'none' or start with http:// or https://."
        }
        $redirectUri = "$($nextAuthUrlForRedirect.TrimEnd('/'))/api/auth/callback/microsoft-entra-id"
        $app = Invoke-AzJson -Arguments @("ad", "app", "show", "--id", $appId)
        $redirectUris = @($app.web.redirectUris)
        if (-not ($redirectUris -contains $redirectUri)) {
            $updatedUris = @($redirectUris + $redirectUri)
            if ($PSCmdlet.ShouldProcess($appId, "add redirect URI $redirectUri")) {
                & az ad app update --id $appId --web-redirect-uris @updatedUris --output none
                if ($LASTEXITCODE -ne 0) { throw "Failed to update redirect URI." }
            }
            Write-Ok "Added redirect URI: $redirectUri"
        } else {
            Write-Ok "Redirect URI already present: $redirectUri"
        }
    } else {
        Write-Host "    [INFO] CNA_NEXTAUTH_URL is 'none'. The first deploy (210) creates Front Door and writes the real host to the CNA_NEXTAUTH_URL repo variable via Terraform. Re-run this bootstrap after that first deploy to add the redirect URI (idempotent)."
    }
} else {
    Write-Step "Collecting Azure values without Azure setup"
    $appId = Read-TextValue -Name "AZURE_CLIENT_ID" -Prompt "Azure OIDC app registration client ID" -Required
    $tenantId = Read-TextValue -Name "AZURE_TENANT_ID" -Prompt "Azure tenant ID" -Required
    $resolvedSubscriptionId = Read-TextValue -Name "AZURE_SUBSCRIPTION_ID" -Prompt "Azure subscription ID" -Required
    $subscriptionRegistryValues = Resolve-SubscriptionRegistry `
        -EnvironmentName $Environment `
        -CurrentSubscriptionId $resolvedSubscriptionId `
        -ExistingVariables $existingVariables
    $resolvedSubscriptionName = Read-TextValue -Name "AZURE_TARGET_SUBSCRIPTION_NAME" -Prompt "Azure subscription name (optional, for human-readable validation)" -Default "none"
    $nextAuthUrlForRedirect = if ($existingVariables.ContainsKey("CNA_NEXTAUTH_URL")) { [string]$existingVariables["CNA_NEXTAUTH_URL"] } else { "none" }
    # Without Azure setup we cannot create the three deploy SPs; fall back to the
    # single prompted client id for all scopes (degenerate single-SP behaviour).
    $mainAppId = $appId
    $devAppId = $appId
    $prodAppId = $appId
}

Write-Step "Collecting GitHub secret values"

if ($githubAppStatus -eq "created") {
    $secretValues = [ordered]@{}
    $secretValues["GH_APP_ID"] = $githubAppId
    $secretValues["GH_APP_PRIVATE_KEY"] = $githubAppPrivateKey
} else {
    $secretValues = [ordered]@{}
}

# $entraAppCreated forces rotation: a client secret kept from a prior app
# registration is dead the moment that app is deleted, so "keep existing"
# would seed the new app's deployment with an unusable credential.
if ($entraAppCreated -or -not $existingSecrets.ContainsKey("CNA_ENTRA_CLIENT_SECRET")) {
    if (-not $SkipAzureSetup) {
        if ($PSCmdlet.ShouldProcess($appId, "create Entra client secret for NextAuth")) {
            $entraClientSecret = (& az ad app credential reset --id $appId --append --display-name "cna-nextauth-$Environment-$(Get-Date -Format yyyyMMddHHmmss)" --years 2 --query password -o tsv).Trim()
            if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($entraClientSecret)) {
                throw "Failed to create Entra client secret."
            }
        }
        Write-Ok "Created Entra client secret for NextAuth"
    }
}
if ($null -eq $entraClientSecret) {
    $entraClientSecret = Read-SecretValue -Name "CNA_ENTRA_CLIENT_SECRET" -Description "Entra OAuth client secret used by NextAuth" -Exists $existingSecrets.ContainsKey("CNA_ENTRA_CLIENT_SECRET") -Required
}

# Repo-level AZURE_CLIENT_ID = the Main deploy SP. A job with no GitHub
# `environment:` key can read only repo-level secrets and authenticates via the
# ref:refs/heads/main subject, which only the Main SP trusts. Today 100 is the
# only such job — it is a repo-level preflight; 000, 210 (policy-gates
# included), 220, 320, 330 and the 350/360 drift workflows all carry an
# `environment:` key and so resolve the environment-scoped client id instead.
# Do not read the list as the contract: the contract is the presence or absence
# of the `environment:` key on the job. The Dev/Prod SP client ids are written as ENVIRONMENT-scoped
# secrets below so plan/apply pick up the right identity per environment.
$secretValues["AZURE_CLIENT_ID"] = $mainAppId
$secretValues["AZURE_TENANT_ID"] = $tenantId
$secretValues["AZURE_SUBSCRIPTION_ID"] = $resolvedSubscriptionId
$secretValues["CNA_ENTRA_CLIENT_SECRET"] = $entraClientSecret
$secretValues["CNA_POSTGRES_ADMIN_PASSWORD"] = Read-SecretValue -Name "CNA_POSTGRES_ADMIN_PASSWORD" -Description "PostgreSQL admin password" -Exists $existingSecrets.ContainsKey("CNA_POSTGRES_ADMIN_PASSWORD") -GenerateBytes 18 -Required
$secretValues["CNA_NEXTAUTH_SECRET"] = Read-SecretValue -Name "CNA_NEXTAUTH_SECRET" -Description "Auth.js signing secret" -Exists $existingSecrets.ContainsKey("CNA_NEXTAUTH_SECRET") -GenerateBytes 32 -Required
$secretValues["CNA_CREDENTIAL_ENCRYPTION_KEY"] = Read-SecretValue -Name "CNA_CREDENTIAL_ENCRYPTION_KEY" -Description "base64 32-byte AES key for stored cloud credentials" -Exists $existingSecrets.ContainsKey("CNA_CREDENTIAL_ENCRYPTION_KEY") -GenerateBytes 32 -Required

# Break-glass local admin: unlike the other generated secrets above, GitHub
# never stores the plaintext password — only its PBKDF2 hash. The plaintext
# is shown exactly once in the bootstrap report below and then discarded.
# If LOCAL_ADMIN_PASSWORD already exists, this is a no-op (this script's
# established rotation UX: delete the GitHub secret and re-run to rotate).
# Nothing is seeded unless -ProvisionBreakGlassAdmin is passed (#38).
$localAdminPlaintextPassword = $null
if ($ProvisionBreakGlassAdmin -and -not $existingSecrets.ContainsKey("LOCAL_ADMIN_PASSWORD")) {
    $localAdminPlaintextPassword = New-RandomBase64 -Bytes 24
    $secretValues["LOCAL_ADMIN_PASSWORD"] = ConvertTo-Pbkdf2Hash -PlainText $localAdminPlaintextPassword
} else {
    $secretValues["LOCAL_ADMIN_PASSWORD"] = $null
}
$secretValues["FRONTDOOR_CERTIFICATE_PFX_PASSWORD"] = Read-SecretValue -Name "FRONTDOOR_CERTIFICATE_PFX_PASSWORD" -Description "optional custom TLS certificate PFX password" -Exists $existingSecrets.ContainsKey("FRONTDOOR_CERTIFICATE_PFX_PASSWORD")
$secretValues["CNA_AWS_ROLE_ARN"] = Read-SecretValue -Name "CNA_AWS_ROLE_ARN" -Description "optional AWS OIDC role ARN for portal publishing" -Exists $existingSecrets.ContainsKey("CNA_AWS_ROLE_ARN")
$secretValues["CNA_PUBLISH_BUCKET"] = Read-SecretValue -Name "CNA_PUBLISH_BUCKET" -Description "optional S3 bucket for portal publishing" -Exists $existingSecrets.ContainsKey("CNA_PUBLISH_BUCKET")

Write-Step "Collecting GitHub variable values"
$storageSuffix = ($resolvedSubscriptionId -replace '[^A-Za-z0-9]', '')
if ($storageSuffix.Length -gt 6) { $storageSuffix = $storageSuffix.Substring(0, 6) }
if ([string]::IsNullOrWhiteSpace($storageSuffix)) { $storageSuffix = "state" }
$defaultTfstateStorage = "stcna$($storageSuffix.ToLowerInvariant())tfstate"
if ($defaultTfstateStorage.Length -gt 24) { $defaultTfstateStorage = $defaultTfstateStorage.Substring(0, 24) }

$resolvedDrawioMcpUrl = if ([string]::IsNullOrWhiteSpace($nextAuthUrlForRedirect) -or $nextAuthUrlForRedirect -eq "none") {
    "none"
} else {
    "$($nextAuthUrlForRedirect.TrimEnd('/'))/api/drawio-mcp"
}

$variableDefaults = [ordered]@{
    AZURE_REGION_SHORT            = $BootstrapRegionShort
    DOCKERHUB_NAMESPACE           = Read-DockerHubNamespace -ExistingValue $(if ($existingVariables.ContainsKey("DOCKERHUB_NAMESPACE")) { [string]$existingVariables["DOCKERHUB_NAMESPACE"] } else { "" })
    TFSTATE_RESOURCE_GROUP         = "rg-cna-$Environment-$BootstrapRegionShort-tfstate"
    TFSTATE_STORAGE_ACCOUNT        = $defaultTfstateStorage
    TFSTATE_CONTAINER              = "tfstate"
    AZURE_TARGET_SUBSCRIPTION_NAME = "none"
    CNA_ENTRA_CLIENT_ID            = $appId
    CNA_NEXTAUTH_URL               = $nextAuthUrlForRedirect
    CNA_AI_ENGINE_DEFAULT          = "azure-openai"
    CNA_AZURE_MCP_ENDPOINT         = "https://mcp.azure.com"
    CNA_AZURE_MCP_TRANSPORT        = "streamable-http"
    CNA_AWS_MCP_ENDPOINT           = "https://aws-mcp.us-east-1.api.aws/mcp"
    CNA_AWS_MCP_TRANSPORT          = "streamable-http"
    CNA_DRAWIO_MCP_URL             = $resolvedDrawioMcpUrl
    # Service principal OBJECT ids, so workflow 100 can read each identity's role
    # assignments with --assignee-object-id and never touch Microsoft Graph, which these
    # identities have no permission for. Not credentials; see
    # $script:CnaDeployPrincipalObjectIds. "none" until a run resolves them, and the
    # per-environment one is only filled for the environment that run targets, so a client
    # that has bootstrapped only dev keeps "none" for prod and 100 reports that check as
    # unverified rather than failing it.
    AZURE_SHARED_PRINCIPAL_OBJECT_ID_X = "none"
    AZURE_DEV_PRINCIPAL_OBJECT_ID    = "none"
    AZURE_PROD_PRINCIPAL_OBJECT_ID   = "none"
    APPLICATION_INSIGHTS_NAME      = "none"
    KEY_VAULT_NAME                 = "none"
    FRONTDOOR_CERTIFICATE_NAME     = "none"
    FRONTDOOR_CERTIFICATE_PFX_PATH = "none"
}

$variableValues = [ordered]@{}
foreach ($entry in $variableDefaults.GetEnumerator()) {
    $exists = $existingVariables.ContainsKey($entry.Key)
    $existingValue = if ($exists) { [string]$existingVariables[$entry.Key] } else { "" }
    $variableValues[$entry.Key] = Get-DesiredTextValue -Name $entry.Key -ExistingValue $existingValue -DefaultValue ([string]$entry.Value)
}
$tfstateValues = Resolve-TfstateBackendValues `
    -EnvironmentValues $selectedEnvironmentVariables `
    -RepositoryValues $existingVariables `
    -Defaults $variableDefaults `
    -EnvironmentName $Environment `
    -ExistingBackendChoice $ExistingTfstateBackend
foreach ($entry in $tfstateValues.GetEnumerator()) {
    Write-Info "Resolved $($entry.Key) for $Environment = $($entry.Value)"
    $variableValues[$entry.Key] = $entry.Value
}

# A repository-level name cannot identify which environment it was set for.
# Disable that optional check there; each selected environment gets its own
# resolved name below, while the repository-level subscription ID remains checked.
$variableValues["AZURE_TARGET_SUBSCRIPTION_NAME"] = "none"

# CNA_ENTRA_CLIENT_ID is exempt from the keep-existing convention above: this
# script just resolved (or created) the NextAuth app registration by display
# name, so $appId is authoritative. Keeping a stored value from a deleted app
# sends sign-in to a nonexistent identifier (AADSTS700016) — which is exactly
# what happened when a teardown removed the old app and the next bootstrap
# created a fresh one but "kept" the stale variable.
if (-not $SkipAzureSetup -and -not [string]::IsNullOrWhiteSpace($appId)) {
    if ([string]$variableValues["CNA_ENTRA_CLIENT_ID"] -ne $appId) {
        Write-Info "Overriding CNA_ENTRA_CLIENT_ID with resolved app id $appId (stored value was stale)"
        $variableValues["CNA_ENTRA_CLIENT_ID"] = $appId
    }
}

# The deploy principals' object ids are exempt from the keep-existing convention for the
# same reason as CNA_ENTRA_CLIENT_ID: this run just resolved (or created) the service
# principals by display name, so what it resolved is authoritative and a stored value from
# a deleted app would make workflow 100 check a principal that no longer exists. Only the
# environment this run targeted is touched; the sibling environment keeps whatever it had.
if (-not $SkipAzureSetup) {
    $envPrincipalVariable = if ($Environment -eq "prod") {
        "AZURE_PROD_PRINCIPAL_OBJECT_ID"
    } else {
        "AZURE_DEV_PRINCIPAL_OBJECT_ID"
    }
    $principalVariableNames = [ordered]@{
        "AZURE_SHARED_PRINCIPAL_OBJECT_ID" = "CNA Assessment Tool - Main"
        $envPrincipalVariable              = "CNA Assessment Tool - $(if ($Environment -eq 'prod') { 'Prod' } else { 'Dev' })"
    }
    foreach ($principalEntry in $principalVariableNames.GetEnumerator()) {
        $resolvedObjectId = [string]$script:CnaDeployPrincipalObjectIds[$principalEntry.Value]
        if ([string]::IsNullOrWhiteSpace($resolvedObjectId)) { continue }
        if ([string]$variableValues[$principalEntry.Key] -ne $resolvedObjectId) {
            Write-Info "Setting $($principalEntry.Key) to the resolved object id of '$($principalEntry.Value)'"
            $variableValues[$principalEntry.Key] = $resolvedObjectId
        }
    }
}

foreach ($registryEntry in $subscriptionRegistryValues.GetEnumerator()) {
    $variableValues[$registryEntry.Key] = [string]$registryEntry.Value
}

$dockerHubSecretValues = Read-DockerHubSecretValues `
    -Namespace ([string]$variableValues["DOCKERHUB_NAMESPACE"]) `
    -TokenExists ($existingSecrets.ContainsKey("DOCKERHUB_TOKEN") -and -not $hadLegacyDockerHubSecret)
$secretValues["DOCKERHUB_TOKEN"] = $dockerHubSecretValues.Token

if ([string]::IsNullOrWhiteSpace($bootstrapWorkloadResourceGroup)) {
    # Only reached with -SkipAzureSetup, where the early "Ensuring workload
    # resource group" step (which normally sets this) never ran.
    $bootstrapWorkloadResourceGroup = "rg-cna-$Environment-$BootstrapRegionShort"
}
$bootstrapTfstateResourceGroup = [string]$variableValues["TFSTATE_RESOURCE_GROUP"]
$bootstrapTfstateContainer = [string]$variableValues["TFSTATE_CONTAINER"]
$bootstrapTfstateStorageAccount = if ($tfstateBackendSource -in @("adopted", "environment", "repository")) {
    # Never rename an adopted account: a "taken" name is the account itself.
    [string]$variableValues["TFSTATE_STORAGE_ACCOUNT"]
} else {
    Get-AvailableStorageAccountName -BaseName ([string]$variableValues["TFSTATE_STORAGE_ACCOUNT"]) -ResourceGroupName $bootstrapTfstateResourceGroup
}
$variableValues["TFSTATE_STORAGE_ACCOUNT"] = $bootstrapTfstateStorageAccount
Write-Info "Resolved TFSTATE_STORAGE_ACCOUNT = $bootstrapTfstateStorageAccount"
$bootstrapTfstateResourceStatus = [pscustomobject]@{
    ResourceGroupStatus  = "not-run"
    StorageAccountStatus = "not-run"
    ContainerStatus      = "not-run"
    StorageRoleStatus    = "not-run"
}

Write-Step "Writing GitHub Secrets"
$setSecretCount = 0
$keptSecretCount = 0
foreach ($entry in $secretValues.GetEnumerator()) {
    if ($null -eq $entry.Value) {
        $keptSecretCount++
        Write-Host "    [KEEP/SKIP] $($entry.Key)"
        continue
    }
    if (Set-GitHubSecret -Name $entry.Key -Value $entry.Value -RepoName $Repo) {
        $setSecretCount++
        Write-Ok "Set secret: $($entry.Key)"
    }
}

# Environment-scoped AZURE_CLIENT_ID per deploy SP. A job with a GitHub
# `environment:` key reads the environment-scoped secret in preference to the
# repo-level one, so 210 plan/apply authenticate as the Dev or Prod SP while the
# repo-level value (Main SP) still serves the no-environment jobs. The hub gate
# (prod apply) authenticates as the Prod SP, so hub gets the Prod client id.
$envClientIds = [ordered]@{
    dev  = $devAppId
    prod = $prodAppId
    hub  = $prodAppId
}
foreach ($envEntry in $envClientIds.GetEnumerator()) {
    if ([string]::IsNullOrWhiteSpace($envEntry.Value)) { continue }
    if (Set-GitHubSecret -Name "AZURE_CLIENT_ID" -Value $envEntry.Value -RepoName $Repo -EnvironmentName $envEntry.Key) {
        $setSecretCount++
        Write-Ok "Set env secret: AZURE_CLIENT_ID (env:$($envEntry.Key))"
    }
}

# Environment jobs resolve this secret in preference to the repository-scoped
# value. Prod's approval-gated apply runs in `hub`, so it must use the same
# subscription as the prod environment. Leave the other target environment's
# secret untouched so a one-environment bootstrap cannot rewrite its identity.
foreach ($subscriptionSecret in (Get-SubscriptionSecretEnvironments `
    -EnvironmentName $Environment `
    -SubscriptionId $resolvedSubscriptionId)) {
    if (Set-GitHubSecret -Name "AZURE_SUBSCRIPTION_ID" `
        -Value $subscriptionSecret.SubscriptionId `
        -RepoName $Repo `
        -EnvironmentName $subscriptionSecret.EnvironmentName) {
        $setSecretCount++
        Write-Ok "Set env secret: AZURE_SUBSCRIPTION_ID (env:$($subscriptionSecret.EnvironmentName))"
    }
}

# CORE #346 / AZURE #188: the independent BYO provider keyring is scoped to the
# environment whose jobs consume it (dev, or hub for prod: every prod job of
# 210 and 360 runs under the `hub` approval gate), never to the repository nor
# to the ungated `prod` environment, so dev and prod cannot share one and the
# prod key never sits outside the gate. It is generated separately from the
# cloud key, and only when the target lacks it: a rerun never replaces an
# in-use key.
$byoKeyTargets = @(if ($Environment -eq "prod") { "hub" } else { "dev" })
$byoKeyTargetSecrets = @($byoKeyTargets | ForEach-Object { Get-ExistingGitHubSecretNames -RepoName $Repo -EnvironmentName $_ })
$byoKeyPresent = @($byoKeyTargets | Where-Object {
    $byoKeyTargetSecrets[[array]::IndexOf($byoKeyTargets, $_)].ContainsKey("CNA_BYO_KEY_ENCRYPTION_KEY")
})
# A repository-scoped copy is what every environment job falls back to when its
# environment lacks the secret, so it may be the key in use by EITHER
# environment, not only the one this run targets: delete it only once every
# consuming environment (dev and hub) holds its own copy of that secret, and
# never generate a fresh key beside it. 210's byo-keyring-scope job refuses
# while one exists.
$byoKeyConsumers = @("dev", "hub")
# Listed only when a repository copy exists. An environment whose secrets
# cannot be listed (for example, not created yet) counts as lacking the copy.
$byoKeyConsumerSecrets = @()
if (@("CNA_BYO_KEY_ENCRYPTION_KEY", "CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS" | Where-Object { $existingSecrets.ContainsKey($_) }).Count -gt 0) {
    $byoKeyConsumerSecrets = @($byoKeyConsumers | ForEach-Object {
        try { Get-ExistingGitHubSecretNames -RepoName $Repo -EnvironmentName $_ } catch { @{} }
    })
}
$sharedByoKeyNames = @("CNA_BYO_KEY_ENCRYPTION_KEY", "CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS")
$sharedByoKeyBlocked = $false
foreach ($sharedByoKeyName in $sharedByoKeyNames) {
    if (-not $existingSecrets.ContainsKey($sharedByoKeyName)) {
        continue
    }
    $uncovered = @($byoKeyConsumers | Where-Object {
        -not $byoKeyConsumerSecrets[[array]::IndexOf($byoKeyConsumers, $_)].ContainsKey($sharedByoKeyName)
    })
    if ($uncovered.Count -eq 0) {
        Remove-GitHubSecretIfExists -Name $sharedByoKeyName -RepoName $Repo -ExistingSecrets $existingSecrets | Out-Null
    } else {
        $sharedByoKeyBlocked = $true
        Write-Warn ("$sharedByoKeyName is set at repository scope and environment(s) $($uncovered -join ',') " +
            "lack their own copy, so it may be the key in use there. Copy its value by hand only into an " +
            "environment that ran byo-api with it (its database holds rows under that key); give any other " +
            "environment a freshly generated key of its own, so dev and hub never share one. Then rerun to " +
            "delete the repository copy (README, BYO provider keyring). 210 refuses byo-api until then.")
    }
}
if ($sharedByoKeyBlocked -and $byoKeyPresent.Count -ne $byoKeyTargets.Count) {
    Write-Warn "Not generating CNA_BYO_KEY_ENCRYPTION_KEY while a repository-scoped copy may be the key in use."
} elseif ($byoKeyPresent.Count -eq $byoKeyTargets.Count) {
    $keptSecretCount++
    Write-Host "    [KEEP] CNA_BYO_KEY_ENCRYPTION_KEY (env:$($byoKeyTargets -join ','))"
} elseif ($byoKeyPresent.Count -gt 0) {
    Write-Warn ("CNA_BYO_KEY_ENCRYPTION_KEY exists on $($byoKeyPresent -join ',') but not on every target " +
        "environment ($($byoKeyTargets -join ',')). Not generating a new key: copy the existing key to the " +
        "missing environment by hand (README, BYO provider keyring).")
} else {
    $byoKey = New-RandomBase64 -Bytes 32
    foreach ($byoKeyEnvironment in $byoKeyTargets) {
        if (Set-GitHubSecret -Name "CNA_BYO_KEY_ENCRYPTION_KEY" -Value $byoKey -RepoName $Repo -EnvironmentName $byoKeyEnvironment) {
            $setSecretCount++
            Write-Ok "Set env secret: CNA_BYO_KEY_ENCRYPTION_KEY (env:$byoKeyEnvironment)"
        }
    }
    $byoKey = $null
}

Write-Step "Writing GitHub Variables"
$setVariableCount = 0
foreach ($entry in $variableValues.GetEnumerator()) {
    # The repository copy of the backend location is only a fallback for jobs
    # without `environment:` (workflow 100). Never overwrite one that exists:
    # it may name the peer environment's backend.
    if ((Get-TfstateVariableNames) -contains $entry.Key) {
        if ($existingVariables.ContainsKey($entry.Key)) {
            Write-Host "    [KEEP] $($entry.Key) (repository fallback; the environment copy is written below)"
        }
        continue
    }
    if (Set-GitHubVariable -Name $entry.Key -Value $entry.Value -RepoName $Repo) {
        $setVariableCount++
        Write-Ok "Set variable: $($entry.Key) = $($entry.Value)"
    }
}

$environmentSubscriptionName = if ([string]::IsNullOrWhiteSpace($resolvedSubscriptionName)) { "none" } else { $resolvedSubscriptionName.Trim() }
$environmentSubscriptionTargets = @(Get-SubscriptionSecretEnvironments `
    -EnvironmentName $Environment `
    -SubscriptionId $resolvedSubscriptionId)
foreach ($subscriptionSecret in $environmentSubscriptionTargets) {
    if (Set-GitHubVariable -Name "AZURE_TARGET_SUBSCRIPTION_NAME" `
        -Value $environmentSubscriptionName `
        -RepoName $Repo `
        -EnvironmentName $subscriptionSecret.EnvironmentName) {
        $setVariableCount++
        Write-Ok "Set env variable: AZURE_TARGET_SUBSCRIPTION_NAME (env:$($subscriptionSecret.EnvironmentName))"
    }
}
$synchronizedTfstateVariableCount = Set-SynchronizedTfstateEnvironmentVariables `
    -EnvironmentNames @($environmentSubscriptionTargets.EnvironmentName) `
    -Values $variableValues `
    -ExistingVariableSets $selectedEnvironmentVariableSets `
    -ExistingRepositoryValues $existingVariables `
    -RepoName $Repo
$setVariableCount += $synchronizedTfstateVariableCount
foreach ($environmentName in @($environmentSubscriptionTargets.EnvironmentName)) {
    foreach ($tfstateName in (Get-TfstateVariableNames)) {
        Write-Ok "Synchronized env variable: $tfstateName (env:$environmentName)"
    }
}

if (-not $SkipAzureSetup) {
    # Assign tfstate-blob RBAC to the MAIN deploy SP, not $appId. $appId is the
    # NextAuth OAuth app (end-user sign-in) — an app registration with no service
    # principal and no subscription roles, so `az ad sp show --id $appId` can't
    # resolve an object id and the role assignment is skipped. $mainAppId is the
    # repo-level AZURE_CLIENT_ID, used by jobs that declare no `environment:`.
    # Workflow 000 DOES run under `environment:` (dev, or `hub` for prod), so it
    # authenticates as that environment's AZURE_CLIENT_ID when one is defined
    # (written above: $devAppId / $prodAppId) and falls back to the repo-level
    # secret only when the environment defines none. That environment deploy SP
    # is $envAppId here (for the -Environment this run targets), which is why it also gets CNA Terraform State Data Operator
    # on the tfstate container below: 000 itself usually cannot create role
    # assignments in the tfstate RG and fails if no grant covers the container.
    $bootstrapTfstateResourceStatus = Confirm-TfstateBackendResources `
        -SubscriptionId $resolvedSubscriptionId `
        -Location $BootstrapLocation `
        -ResourceGroupName $bootstrapTfstateResourceGroup `
        -StorageAccountName $bootstrapTfstateStorageAccount `
        -ContainerName $bootstrapTfstateContainer `
        -ClientId $mainAppId `
        -EnvClientId $envAppId `
        -SoftDeleteRetentionDays $TfstateSoftDeleteRetentionDays

    Confirm-NetworkWatcherAccess `
        -SubscriptionId $resolvedSubscriptionId `
        -Location $BootstrapLocation `
        -EnvClientId $envAppId
}

if (-not $SkipBootstrapDispatch) {
    Write-Step "Step 1: Run workflow 000 bootstrap"
    $bootstrapWorkflow = "000-bootstrap-backend.yml"
    $bootstrapInputs = @{
        environment              = $Environment
        location                 = $BootstrapLocation
        region_short             = $BootstrapRegionShort
        tfstate_resource_group   = $bootstrapTfstateResourceGroup
        tfstate_storage_account  = $bootstrapTfstateStorageAccount
        tfstate_container        = $bootstrapTfstateContainer
    }

    $shouldDispatchBootstrap = Read-YesNo -Prompt "Step 1: Run workflow 000-bootstrap-backend.yml for '$Environment' now?" -DefaultYes $false
    if (-not $shouldDispatchBootstrap) {
        Write-Warn "Step 1 skipped by user. Workflow 000 was not enabled or dispatched."
        Write-Host "  gh workflow run $bootstrapWorkflow --repo $Repo --ref $Branch -f environment=$Environment -f location=$BootstrapLocation -f region_short=$BootstrapRegionShort -f tfstate_resource_group=$bootstrapTfstateResourceGroup -f tfstate_storage_account=$bootstrapTfstateStorageAccount -f tfstate_container=$bootstrapTfstateContainer" -ForegroundColor White
    } elseif (Enable-GitHubWorkflowIfDisabled -RepoName $Repo -Workflow $bootstrapWorkflow) {
        try {
            Start-GitHubWorkflow -RepoName $Repo -Workflow $bootstrapWorkflow -Ref $Branch -Inputs $bootstrapInputs
            Write-Ok "Dispatched 000-bootstrap-backend.yml for environment '$Environment'"
        } catch {
            Write-Warn $_.Exception.Message
            Write-Warn "Bootstrap dispatch failed. Run manually after enabling the workflow:"
            Write-Host "  gh workflow run $bootstrapWorkflow --repo $Repo --ref $Branch -f environment=$Environment -f location=$BootstrapLocation -f region_short=$BootstrapRegionShort -f tfstate_resource_group=$bootstrapTfstateResourceGroup -f tfstate_storage_account=$bootstrapTfstateStorageAccount -f tfstate_container=$bootstrapTfstateContainer" -ForegroundColor White
        }
    } else {
        Write-Warn "Bootstrap workflow was not active, so dispatch was skipped."
        Write-Host "  gh workflow enable $bootstrapWorkflow --repo $Repo" -ForegroundColor White
    }
}

Write-BootstrapReport -Path (Join-Path $ReportDirectory "$((Get-Date).ToString('yyyyMMdd-HHmmss'))-$Environment-bootstrap-report.md") `
    -Account $account `
    -RepoName $Repo `
    -BranchName $Branch `
    -EnvironmentName $Environment `
    -AppDisplayName $AppDisplayName `
    -AppId $appId `
    -TenantId $tenantId `
    -GitHubEnvironments @($githubEnvironments) `
    -WorkloadResourceGroup $bootstrapWorkloadResourceGroup `
    -WorkloadResourceGroupStatus $bootstrapWorkloadResourceGroupStatus `
    -TfstateResourceGroup $bootstrapTfstateResourceGroup `
    -TfstateResourceGroupStatus $bootstrapTfstateResourceStatus.ResourceGroupStatus `
    -TfstateStorageAccount $bootstrapTfstateStorageAccount `
    -TfstateStorageAccountStatus $bootstrapTfstateResourceStatus.StorageAccountStatus `
    -TfstateContainer $bootstrapTfstateContainer `
    -TfstateContainerStatus $bootstrapTfstateResourceStatus.ContainerStatus `
    -TfstateStorageRoleStatus $bootstrapTfstateResourceStatus.StorageRoleStatus `
    -GitHubAppName $githubAppName `
    -GitHubAppId $githubAppId `
    -GitHubAppSlug $githubAppSlug `
    -GitHubAppInstallationId $githubAppInstallationId `
    -GitHubAppStatus $githubAppStatus `
    -SecretsSet $setSecretCount `
    -SecretsKept $keptSecretCount `
    -VariablesSet $setVariableCount `
    -CreatedGitHubEnvironments @($createdGitHubEnvironments) `
    -OidcSubjectClaims @($federatedCredentialSubjects) `
    -BootstrapLocation $BootstrapLocation `
    -BootstrapRegionShort $BootstrapRegionShort `
    -LocalAdminPassword $localAdminPlaintextPassword

Write-Step "Summary"
Write-Host "Repository:       $Repo"
Write-Host "Branch:           $Branch"
Write-Host "Environment:      $Environment"
Write-Host "App registration: $AppDisplayName ($appId)"
Write-Host "GitHub App:       $githubAppName ($githubAppStatus)"
    Write-Host "Workload RG:      $bootstrapWorkloadResourceGroup"
    Write-Host "Tfstate RG:       $bootstrapTfstateResourceGroup"
    Write-Host "Secrets set:      $setSecretCount"
    Write-Host "Secrets kept/skipped: $keptSecretCount"
    Write-Host "Variables set:    $setVariableCount"
    Write-Host "Workload RG status: $bootstrapWorkloadResourceGroupStatus"
    Write-Host "Tfstate RG status:  $($bootstrapTfstateResourceStatus.ResourceGroupStatus)"
    Write-Host "Tfstate account status: $($bootstrapTfstateResourceStatus.StorageAccountStatus)"
    Write-Host "Tfstate container status: $($bootstrapTfstateResourceStatus.ContainerStatus)"
    Write-Host "Tfstate storage role status: $($bootstrapTfstateResourceStatus.StorageRoleStatus)"
    Write-Host "GitHub envs created: $(@($createdGitHubEnvironments).Count)"
    Write-Host "GitHub App ID:    $githubAppId"
    Write-Host "GitHub App slug:  $githubAppSlug"
    Write-Host "GitHub App install: $githubAppInstallationId"
    Write-Host "OIDC subjects ensured: $(@($federatedCredentialSubjects).Count)"
Write-Host ""
Write-Host "Next steps:"
if ($SkipBootstrapDispatch) {
    Write-Host "1. Run workflow 000 to create the workload RG, provision the tfstate backend in its own RG, and import the workload RG into Terraform state using the TFSTATE_* values."
    Write-Host "2. Run workflow 100 to validate secrets, variables, OIDC, and Azure access."
    Write-Host "3. Run workflow 200, then workflow 210 for the first deployment."
} else {
    Write-Host "1. Monitor workflow 000 and confirm the bootstrap completes successfully."
    Write-Host "2. Run workflow 100 to validate secrets, variables, OIDC, and Azure access."
    Write-Host "3. Run workflow 200, then workflow 210 for the first deployment."
}
