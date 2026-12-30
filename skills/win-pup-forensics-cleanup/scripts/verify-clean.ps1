# Read-only scope verification. Exit 0=covered/clean, 1=FAIL/ERROR, 2=SKIP.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Config,
    [Parameter(Mandatory=$true)][string]$CaseDir,
    [ValidateSet('baseline','final')][string]$Phase = 'final',
    [string]$ReviewFile = '',
    [string]$BaselineVerifyDir = '',
    [int]$ReviewMtimeToleranceSeconds = 0
)
. (Join-Path $PSScriptRoot 'common.ps1')
try {
    Assert-Admin
    $plan = Read-Plan $Config
    Assert-CaseLocation $CaseDir $plan
    [void](Start-CaseRun $CaseDir 'verify' $Config $PSCommandPath)
    $script:VerificationPhase = $Phase
    $script:OrphanBaselinePath = $BaselineVerifyDir
} catch { Write-Error $_; exit 1 }
function Check-Surface([string]$Name, [scriptblock]$Query) {
    try {
        $hits = @(& $Query)
        if ($hits.Count) { Add-Result $Name 'FAIL' ($hits -join '; ') }
        else { Add-Result $Name 'PASS' }
    } catch { Add-Result $Name 'ERROR' $_.Exception.Message }
}
function Get-TaskActionText($Task) {
    # ComHandler actions have no Execute property; under strict mode a direct read throws.
    # Classify instead.
    $parts = New-Object 'System.Collections.Generic.List[string]'
    foreach ($action in @($Task.Actions)) {
        if ($null -eq $action) { $parts.Add('(null action)'); continue }
        $execute = if ($action.PSObject.Properties['Execute']) { [string]$action.Execute } else { '' }
        $arguments = if ($action.PSObject.Properties['Arguments']) { [string]$action.Arguments } else { '' }
        if ($execute) { $parts.Add(($execute + ' ' + $arguments).Trim()) }
        else {
            $className = if ($action.PSObject.Properties['CimClass']) { [string]$action.CimClass.CimClassName } else { 'Unknown' }
            $parts.Add('(' + $className + '; no Execute)')
        }
    }
    return ($parts -join ' ; ')
}
foreach ($entry in @(Get-Field $plan 'paths' @())) {
    Check-Surface "path:$($entry.path)" {
        $path = Resolve-TargetPath $entry.path
        if (Test-Path -LiteralPath $path) { $path }
    }
}
foreach ($keyEntry in @(Get-Field $plan 'registryKeys' @())) {
    $key = Get-RegKeyEntryPath $keyEntry
    Check-Surface "registry-key:$key" { if (Test-Path -LiteralPath $key) { $key } }
}
foreach ($entry in @(Get-Field $plan 'registryValues' @())) {
    Check-Surface "registry-value:$($entry.key)::$($entry.name)" {
        if ((Test-Path -LiteralPath $entry.key) -and $entry.name -in (Get-Item -LiteralPath $entry.key).GetValueNames()) { $entry.name }
    }
}
foreach ($entry in @(Get-Field $plan 'services' @()) + @(Get-Field $plan 'drivers' @())) {
    Check-Surface "service/driver:$($entry.name)" {
        $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$($entry.name)"
        if (Test-Path -LiteralPath $key) { $key }
        # A deleted registration does not prove an in-memory driver is unloaded.
        foreach ($className in @('Win32_Service','Win32_SystemDriver')) {
            Get-CimInstance $className | Where-Object { $_.Name -eq $entry.name } |
                ForEach-Object { "$className $($_.Name) $($_.State)" }
        }
    }
}
# Orphan/zombie shape across ALL running services and drivers. Confirmed missing registration key or
# missing resolved binary/ServiceDll file is FAIL; genuinely unresolved objects are listed separately.
$orphanScan = Get-OrphanServiceDriverScan
$problems = @($orphanScan.problems)
$unknown = @($orphanScan.unknown)
$queryErrors = @($orphanScan.queryErrors)
$orphanExtra = @{ problems = [string[]]$problems }
if ($queryErrors.Count -gt 0) {
    Add-Result 'orphan:running-services-and-drivers' 'ERROR' ($queryErrors -join '; ') $orphanExtra
} elseif ($BaselineVerifyDir) {
    $basePath = $BaselineVerifyDir
    if (Test-Path -LiteralPath $basePath -PathType Container) { $basePath = Join-Path $basePath 'results.json' }
    if (-not (Test-Path -LiteralPath $basePath -PathType Leaf)) {
        Add-Result 'orphan:running-services-and-drivers' 'ERROR' "Baseline results.json not found: $BaselineVerifyDir" $orphanExtra
    } else {
        $baseDoc = $null
        $baseDocOkay = $false
        try {
            $baseDoc = [IO.File]::ReadAllText($basePath, [Text.Encoding]::UTF8) | ConvertFrom-Json
            if ($null -eq $baseDoc -or $baseDoc -isnot [System.Management.Automation.PSCustomObject] -or -not $baseDoc.PSObject.Properties['results']) {
                throw 'Baseline results.json is null/empty or lacks a results object'
            }
            $baseDocOkay = $true
        } catch {
            Add-Result 'orphan:running-services-and-drivers' 'ERROR' "Baseline results.json is unreadable or invalid: $($_.Exception.Message)" $orphanExtra
        }
        if ($baseDocOkay) {
        $script:OrphanBaselinePath = (Resolve-Path -LiteralPath $basePath).Path
        $baseOrphan = @((Get-Field $baseDoc 'results' @()) | Where-Object { (Get-Field $_ 'target' '') -eq 'orphan:running-services-and-drivers' }) | Select-Object -First 1
        if ($null -eq $baseOrphan) {
            Add-Result 'orphan:running-services-and-drivers' 'ERROR' "Baseline results.json has no orphan:running-services-and-drivers entry: $basePath" $orphanExtra
        } else {
            $baseProblems = @()
            if ($baseOrphan.PSObject.Properties['problems'] -and $null -ne $baseOrphan.problems) {
                $baseProblems = @($baseOrphan.problems | ForEach-Object { [string]$_ })
            } elseif ([string](Get-Field $baseOrphan 'detail' '')) {
                $baseProblems = @(([string]$baseOrphan.detail) -split '; ' | Where-Object { $_ })
            }
            $newProblems = @($problems | Where-Object { $_ -notin $baseProblems })
            $orphanExtra.newProblems = [string[]]$newProblems
            $orphanExtra.baselineProblemCount = $baseProblems.Count
            $orphanDetail = "currentProblems=$($problems.Count) baselineProblems=$($baseProblems.Count) NEW problems=$($newProblems.Count)"
            if ($newProblems.Count) { $orphanDetail += ': ' + ($newProblems -join '; ') }
            Add-Result 'orphan:running-services-and-drivers' $(if ($newProblems.Count) { 'FAIL' } else { 'PASS' }) $orphanDetail $orphanExtra
            Add-Result 'orphan:baseline-new-problems' 'INFO' ("NEW problems (" + $newProblems.Count + "): " + ($newProblems -join '; ')) @{ newProblems = [string[]]$newProblems }
        }
        }
    }
} else {
    $orphanDetail = if ($problems.Count) { $problems -join '; ' } else { '' }
    Add-Result 'orphan:running-services-and-drivers' $(if ($problems.Count) { 'FAIL' } else { 'PASS' }) $orphanDetail $orphanExtra
}
if ($unknown.Count) {
    Add-Result 'orphan:unknown-services-and-drivers' 'INFO' ($unknown -join '; ') @{ unknown = [string[]]$unknown }
}
foreach ($entry in @(Get-Field $plan 'tasks' @())) {
    Check-Surface "task:$($entry.path)$($entry.name)" {
        Get-ScheduledTask | Where-Object { $_.TaskPath -eq $entry.path -and $_.TaskName -eq $entry.name } |
            ForEach-Object { "$($_.TaskPath)$($_.TaskName)" }
    }
}
foreach ($entry in @(Get-Field $plan 'processes' @())) {
    Check-Surface "process:$($entry.path)" {
        Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -eq (Resolve-TargetPath $entry.path) } |
            ForEach-Object { "$($_.Name):$($_.ProcessId)" }
    }
}
foreach ($entry in @(Get-Field $plan 'svchostGroups' @())) {
    Check-Surface "svchost:$($entry.name)" {
        $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Svchost'
        if ($entry.name -in (Get-Item -LiteralPath $key).GetValueNames()) { $entry.name }
        if (Test-Path -LiteralPath "$key\$($entry.name)") { "$key\$($entry.name)" }
    }
}
Check-Surface 'pending-reboot-deletions' {
    $key = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    if ('PendingFileRenameOperations' -in $key.GetValueNames()) {
        $pending = @($key.GetValue('PendingFileRenameOperations'))
        if ($pending.Count % 2) { throw 'Malformed pending rename list' }
        foreach ($entry in @(Get-Field $plan 'paths' @())) {
            $path = Resolve-TargetPath $entry.path
            foreach ($p in $pending) {
                $candidate = $p -replace '^\\\?\?\\','' -replace '^!',''
                if ($candidate -eq $path -or (Test-Within $candidate $path)) { $candidate }
            }
        }
    }
}
$pattern = Get-Field $plan 'pupPattern' ''
if ($pattern) {
    Check-Surface 'scan:uninstall' {
        foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')) {
            if (Test-Path -LiteralPath $root) {
                Get-ChildItem -LiteralPath $root | ForEach-Object {
                    $item = Get-ItemProperty -LiteralPath $_.PSPath
                    $text = "$(Get-Field $item 'DisplayName' '') $(Get-Field $item 'InstallLocation' '') $(Get-Field $item 'UninstallString' '')"
                    if ($text -match $pattern) { $text }
                }
            }
        }
    }
    Check-Surface 'scan:directories' {
        foreach ($root in @($env:APPDATA,$env:LOCALAPPDATA,$env:ProgramData,$env:ProgramFiles,${env:ProgramFiles(x86)}) | Where-Object { $_ }) {
            if (Test-Path -LiteralPath $root) {
                Get-ChildItem -LiteralPath $root -Directory -Force | Where-Object { $_.Name -match $pattern } | ForEach-Object FullName
            }
        }
    }
    Check-Surface 'scan:processes' {
        Get-CimInstance Win32_Process | Where-Object { "$($_.Name) $($_.ExecutablePath) $($_.CommandLine)" -match $pattern } |
            ForEach-Object { "$($_.Name):$($_.ProcessId)" }
    }
    Check-Surface 'scan:tasks' {
        Get-ScheduledTask | Where-Object { (Get-TaskActionText $_) -match $pattern } |
            ForEach-Object { "$($_.TaskPath)$($_.TaskName)" }
    }
    foreach ($class in @('Win32_Service','Win32_SystemDriver')) {
        Check-Surface "scan:$class" {
            Get-CimInstance $class | Where-Object { "$($_.Name) $($_.DisplayName) $($_.PathName)" -match $pattern } |
                ForEach-Object { "$($_.Name) $($_.PathName)" }
        }
    }
    Check-Surface 'scan:loaded-user-run' {
        $bases = @('HKLM:\SOFTWARE','HKLM:\SOFTWARE\WOW6432Node')
        $bases += @(Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } |
            ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)\SOFTWARE" })
        foreach ($base in $bases) {
            foreach ($rel in @('Microsoft\Windows\CurrentVersion\Run','Microsoft\Windows\CurrentVersion\RunOnce',
                'Microsoft\Windows\CurrentVersion\Policies\Explorer\Run')) {
                $key = "$base\$rel"
                if (Test-Path -LiteralPath $key) {
                    $item = Get-Item -LiteralPath $key
                    foreach ($name in $item.GetValueNames()) {
                        if ([string]$item.GetValue($name) -match $pattern) { "${key}::$name" }
                    }
                }
            }
        }
    }
    Check-Surface 'scan:shortcuts' {
        $shell = New-Object -ComObject WScript.Shell
        foreach ($root in @([Environment]::GetFolderPath('Desktop'),[Environment]::GetFolderPath('CommonDesktopDirectory'),
            [Environment]::GetFolderPath('Programs'),[Environment]::GetFolderPath('CommonPrograms'))) {
            if ($root -and (Test-Path -LiteralPath $root)) {
                Get-ChildItem -LiteralPath $root -Recurse -Filter '*.lnk' | ForEach-Object {
                    $link = $shell.CreateShortcut($_.FullName)
                    if ("$($link.TargetPath) $($link.Arguments)" -match $pattern) { $_.FullName }
                }
            }
        }
    }
} else { Add-Result 'discovery-sweep' 'SKIP' 'No pupPattern supplied; exact targets checked only' }

# Review context and manualChecks: either from -ReviewFile (recommended; plan.json hash unchanged) or plan.json.
$reviewInput = $plan
if ($ReviewFile) {
    try {
        if (-not (Test-Path -LiteralPath $ReviewFile -PathType Leaf)) { throw "ReviewFile not found: $ReviewFile" }
        $rfFull = (Resolve-Path -LiteralPath $ReviewFile).Path
        $script:ReviewFileSha256 = Get-FileSha256Text $rfFull
        $rfDoc = [IO.File]::ReadAllText($rfFull, [Text.Encoding]::UTF8).TrimStart([char]0xFEFF) | ConvertFrom-Json
        foreach ($prop in $rfDoc.PSObject.Properties) {
            if ($prop.Name -notin @('reviewContext','manualChecks','caseId','planHash')) { throw "Unknown review-record field: $($prop.Name)" }
        }
        if ((Get-Field $rfDoc 'caseId' '') -and (Get-Field $rfDoc 'caseId') -ne $plan.caseId) { throw 'ReviewFile caseId does not match plan caseId' }
        if ((Get-Field $rfDoc 'planHash' '') -and (Get-Field $rfDoc 'planHash') -ne $script:PlanHash) { throw 'ReviewFile planHash does not match approved plan hash' }
        $rfCtx = Get-Field $rfDoc 'reviewContext'
        if (-not $rfCtx) { throw 'ReviewFile requires reviewContext' }
        $reviewInput = [pscustomobject]@{
            caseId = $plan.caseId; computer = $plan.computer; userSid = $plan.userSid;
            reviewContext = $rfCtx; manualChecks = @(Get-Field $rfDoc 'manualChecks' @())
        }
    } catch {
        Add-Result 'review-context' 'ERROR' $_.Exception.Message
        $threshold = $null
    }
}
$threshold = $null
if (-not ($ReviewFile -and @($script:RunResultList | Where-Object { $_.target -eq 'review-context' }).Count)) {
    try { $threshold = Get-ReviewThreshold $reviewInput $CaseDir $Phase }
    catch { Add-Result 'review-context' 'SKIP' $_.Exception.Message }
}
$manualList = Get-Field $reviewInput 'manualChecks' @()
$reviewCtx = Get-Field $reviewInput 'reviewContext'
foreach ($name in @('browser-policies-extensions','shell-com-bho','injection-wmi-winsock','other-user-profiles','post-reboot-observation','preserved-software')) {
    $review = @($manualList | Where-Object { (Get-Field $_ 'name' '') -eq $name })
    try {
        if ($review.Count -ne 1 -or $null -eq $threshold) { throw 'Current evidence-backed manual review required' }
        $out = Assert-CurrentReview $review[0] $reviewCtx $Phase $threshold $CaseDir $name $ReviewMtimeToleranceSeconds
        Add-Result "review:$name" $out.status $out.detail $out.extra
    } catch { Add-Result "review:$name" 'SKIP' $_.Exception.Message }
}
$code = Finish-CaseRun 'verify'
if ($code -eq 0) {
    if ($unknown.Count) { Write-Host "No confirmed residue in the declared and reviewed scope; $($unknown.Count) unresolved orphan item(s) listed as INFO for manual review." }
    else { Write-Host 'No residue found in the declared and reviewed scope.' }
}
else { Write-Host 'Verification incomplete; see FAIL/ERROR/SKIP results.' }
exit $code
