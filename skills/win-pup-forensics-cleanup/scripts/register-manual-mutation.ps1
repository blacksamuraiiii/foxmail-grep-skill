# Register a manual / out-of-script change in last-mutation.json without modifying any results.json.
# Use after any manual deletion or registry edit so the next final review's time threshold moves past it.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$CaseDir,
    [Parameter(Mandatory=$true)][string]$Reason,
    [string[]]$TargetsSummary = @(),
    [string]$CaseId = '',
    [string]$PlanHash = '',
    [switch]$RebootRequired,
    [switch]$HasPending
)
$suppliedCaseId = $CaseId
$suppliedPlanHash = $PlanHash
. (Join-Path $PSScriptRoot 'common.ps1')
$CaseId = $suppliedCaseId
$PlanHash = $suppliedPlanHash
try {
    if ([string]::IsNullOrWhiteSpace($Reason)) { throw 'Reason must be non-empty' }
    $caseFull = Resolve-TargetPath $CaseDir
    if (-not (Test-Path -LiteralPath $caseFull -PathType Container)) { throw "CaseDir does not exist: $CaseDir" }
    $markerPath = Join-Path $caseFull 'last-mutation.json'
    $prev = $null
    if (Test-Path -LiteralPath $markerPath -PathType Leaf) {
        $prev = [IO.File]::ReadAllText($markerPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
    }
    $curSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $cid = if ($prev -and (Get-Field $prev 'caseId' '')) { [string]$prev.caseId } elseif ($CaseId) { $CaseId } else { throw 'caseId missing: supply -CaseId when no last-mutation.json exists' }
    $comp = if ($prev -and (Get-Field $prev 'computer' '')) { [string]$prev.computer } else { $env:COMPUTERNAME }
    $sid = if ($prev -and (Get-Field $prev 'userSid' '')) { [string]$prev.userSid } else { $curSid }
    if ($prev -and ((Get-Field $prev 'computer' $comp) -ne $env:COMPUTERNAME -or (Get-Field $prev 'userSid' $curSid) -ne $curSid)) {
        throw 'Existing last-mutation.json computer/userSid differs from current session'
    }
    $pHash = if ($PlanHash) { $PlanHash } elseif ($prev) { [string](Get-Field $prev 'planHash' '') } else { '' }
    $prevRunId = if ($prev) { [string](Get-Field $prev 'runId' '') } else { '' }
    $now = [DateTimeOffset]::Now.ToString('o')
    $marker = [pscustomobject]@{
        caseId = $cid
        computer = $comp
        userSid = $sid
        stage = 'manual'
        runId = $prevRunId
        planHash = $pHash
        lastChangeKind = 'manual'
        updatedAt = $now
        reason = $Reason
        targetsSummary = @($TargetsSummary)
        rebootRequired = [bool]$RebootRequired
        hasPending = [bool]$HasPending
    }
    Write-TextFile $markerPath ($marker | ConvertTo-Json -Depth 8)
    $auditPath = Join-Path $caseFull 'manual-mutations.jsonl'
    $line = ($marker | ConvertTo-Json -Compress -Depth 8) + "`r`n"
    [IO.File]::AppendAllText($auditPath, $line, (New-Object Text.UTF8Encoding $false))
    Write-Host "Manual mutation registered at $now (lastChangeKind=manual). Update reviewContext for the new final batch."
    Write-Host $markerPath
} catch {
    Write-Error $_
    exit 1
}
exit 0
