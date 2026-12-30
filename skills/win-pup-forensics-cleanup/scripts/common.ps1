# Shared helpers. ASCII-only for Windows PowerShell 5.1.
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$script:RunDir = $null
$script:RunResultList = $null
$script:RunId = ''
$script:RunStage = ''
$script:SkillVersion = ''
$script:RunScriptSha256 = ''
$script:PlanHash = ''
$script:VerificationPhase = ''
$script:ReviewFileSha256 = ''
$script:OrphanBaselinePath = ''
$script:CaseRoot = ''

function Get-Field($Object, [string]$Name, $Default = $null) {
    if ($null -ne $Object -and $Object.PSObject.Properties[$Name]) { return $Object.$Name }
    return $Default
}

function Resolve-TargetPath([string]$Path) {
    $expanded = [Environment]::ExpandEnvironmentVariables($Path)
    if ([string]::IsNullOrWhiteSpace($expanded) -or $expanded -match '%[^%]+%' -or
        $expanded -notmatch '^[A-Za-z]:\\' -or $expanded -match '[*?]' -or $expanded.Substring(2).Contains(':')) {
        throw "Expected a local absolute literal path: $Path"
    }
    foreach ($segment in ($expanded.Substring(3) -split '\\')) {
        if ($segment -in @('.','..','')) { continue }
        if ($segment -match '[. ]$' -or $segment -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)') {
            throw "Ambiguous Windows path segment: $segment"
        }
    }
    return [IO.Path]::GetFullPath($expanded).TrimEnd('\')
}

function Test-Within([string]$Child, [string]$Parent) {
    return $Child.StartsWith($Parent.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)
}

function Assert-SafeTarget([string]$Path, [string[]]$AllowedRoots) {
    $full = Resolve-TargetPath $Path
    $protected = @($env:SystemRoot, $env:USERPROFILE, $env:APPDATA, $env:LOCALAPPDATA,
        $env:ProgramData, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:TEMP,
        (Join-Path $env:SystemDrive 'Users')) | Where-Object { $_ }
    if ($full -match '^[A-Za-z]:$') { throw "Drive root forbidden: $full" }
    foreach ($base in $protected) {
        $base = Resolve-TargetPath $base
        if ($full -eq $base -or (Test-Within $base $full)) { throw "Protected root/ancestor: $full" }
    }
    if (Test-Within $full (Resolve-TargetPath $env:SystemRoot)) { throw "Windows directory forbidden: $full" }
    $allowed = $false
    foreach ($root in $AllowedRoots) {
        $rootFull = Resolve-TargetPath $root
        # Nested roots must not let a listed root itself become a deletion target.
        if ($full -eq $rootFull) { throw "Allowed root itself cannot be deleted: $full" }
        if (Test-Within $full $rootFull) { $allowed = $true }
    }
    if (-not $allowed) { throw "Outside allowedRoots (must be a strict descendant): $full" }
    # Check existing ancestors without following junctions/symlinks.
    $cursor = $full
    while ($cursor) {
        if (Test-Path -LiteralPath $cursor) {
            $item = Get-Item -LiteralPath $cursor -Force
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse point forbidden: $cursor" }
        }
        $cursor = [IO.Path]::GetDirectoryName($cursor)
    }
    return $full
}

function Get-SafeTree([string]$Path) {
    # Enumerate one level at a time; never traverse a reparse point.
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse point forbidden: $Path" }
    $item
    if ($item.PSIsContainer) {
        foreach ($child in @(Get-ChildItem -LiteralPath $Path -Force)) { Get-SafeTree $child.FullName }
    }
}

$script:DangerousProgIds = @(
    'exefile','batfile','comfile','cmdfile','piffile','lnkfile','vbsfile','jsfile','scriptletfile',
    'directory','folder','drive','file','*','allfilesystemobjects','unknown','clsid','wow6432node',
    'shell','shellex','typelib','interface','appid','systemfileassociations',
    'record','mime','propertybag','persistenthandler','previewhandler'
)

function Get-RegKeyEntryPath($Entry) {
    if ($Entry -is [string]) { return $Entry }
    $k = [string](Get-Field $Entry 'key' '')
    if (-not $k) { $k = [string](Get-Field $Entry 'path' '') }
    if (-not $k) { throw 'registryKeys object entry requires a non-empty key property' }
    return $k
}

function Assert-PlannedRegKeyValue($Entry) {
    # Object entries may bind the expected default value so an already-claimed ProgID is not deleted blindly.
    if ($Entry -is [string]) { return }
    if (-not $Entry.PSObject.Properties['expectedData']) { return }
    $key = Get-RegKeyEntryPath $Entry
    if (-not (Test-Path -LiteralPath $key)) { return }
    $item = Get-Item -LiteralPath $key
    $actual = $item.GetValue('', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if (($actual | ConvertTo-Json -Compress) -cne ($Entry.expectedData | ConvertTo-Json -Compress)) {
        throw "Registry key default value changed: $key"
    }
}

function Assert-RegKey([string]$Path) {
    # Only product keys / explicit persistence leaves are accepted.
    if ($Path -notmatch '^(HKLM|HKCU):\\SOFTWARE\\.+|^Registry::HKEY_USERS\\S-1-5-21-[\d-]+\\SOFTWARE\\.+') {
        throw "Registry path not allowed: $Path"
    }
    $tail = ($Path -replace '^.*?SOFTWARE\\', '').TrimEnd('\')
    # WOW6432Node selects a view, not a product. Check shared roots after stripping it.
    if ($tail -eq 'WOW6432Node') { throw "Registry view root forbidden: $Path" }
    $tail = $tail -replace '^WOW6432Node\\', ''
    # CLSID redirection also uses Classes\WOW6432Node, including the user hive.
    if ($tail -eq 'Classes\WOW6432Node') { throw "Classes view root forbidden: $Path" }
    $tail = $tail -replace '^Classes\\WOW6432Node\\', 'Classes\'
    $root = ($tail -split '\\')[0]
    if (-not $tail -or $tail.StartsWith('\') -or $root -eq '' -or ($tail -split '\\') -contains '' -or $tail.Contains('/') -or $root -in @('WOW6432Node','Policies','Clients',
        'RegisteredApplications','App Paths','Environment','ODBC','Description','Windows','Windows NT')) {
        throw "Shared registry branch forbidden: $Path"
    }
    $literalStarLeaf = $tail -match '^(WOW6432Node\\)?Classes\\\*\\(shell|shellex)\\[^\\]+(\\.+)?$'
    if (($tail -match '[*?]' -and -not $literalStarLeaf) -or $tail -match '(^|\\)\.\.?($|\\)' -or
        $tail -match '^(WOW6432Node\\)?(Microsoft|Classes)(\\)?$' -or
        $tail -match '^(WOW6432Node\\)?Microsoft\\(Windows|Windows NT)(\\CurrentVersion)?(\\)?$' -or
        $tail -match '(?i)\\(CLSID|Browser Helper Objects|Run|RunOnce|Policies|shell|shellex)\\?$') {
        throw "Broad registry container forbidden: $Path"
    }
    $isAppPathsLeaf = $tail -match '^Microsoft\\Windows\\CurrentVersion\\App Paths\\[^\\]+$'
    if ($isAppPathsLeaf) {
        $leaf = ($tail -split '\\')[-1]
        if ($leaf -match '[. ]$') { throw "App Paths leaf name cannot end with dot or space: $Path" }
        return
    }
    if ($tail -match '^(WOW6432Node\\)?Microsoft\\' -and
        $tail -notmatch '^(WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects\\\{[0-9a-fA-F-]{36}\}(\\.*)?$' -and
        $tail -notmatch '^(WOW6432Node\\)?Microsoft\\Windows NT\\CurrentVersion\\Svchost\\[^\\]+$') {
        throw "Microsoft registry keys require a narrow supported persistence leaf: $Path"
    }
    if ($tail -match '^(WOW6432Node\\)?Classes\\') {
        $isClsid = $tail -match '^Classes\\CLSID\\\{[0-9a-fA-F-]{36}\}(\\.*)?$'
        $isShellLeaf = $tail -match '^Classes\\(\*|Directory|Folder|Drive|AllFilesystemObjects)(\\Background)?\\(shell|shellex)\\[^\\]+(\\.+)?$'
        $isProgIdLeaf = $tail -match '^Classes\\[^\\]+$'
        if ($isProgIdLeaf) {
            $progId = ($tail -split '\\')[-1]
            if ($progId -match '[. ]$' -or $script:DangerousProgIds -contains $progId) {
                throw "ProgID leaf is on the shared/system blacklist: $Path"
            }
        } elseif (-not $isClsid -and -not $isShellLeaf) {
            throw "Classes removal requires an explicit CLSID, shell leaf or non-blacklisted ProgID leaf: $Path"
        }
    }
}

function Read-Plan([string]$Path) {
    # Parse and hash the same immutable in-memory bytes, then archive those bytes.
    $script:PlanBytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Path).Path)
    $hasher = [Security.Cryptography.SHA256]::Create()
    try { $script:PlanHash = ([BitConverter]::ToString($hasher.ComputeHash($script:PlanBytes))).Replace('-','') }
    finally { $hasher.Dispose() }
    $plan = [Text.Encoding]::UTF8.GetString($script:PlanBytes).TrimStart([char]0xFEFF) | ConvertFrom-Json
    if ((Get-Field $plan 'schemaVersion') -ne 1) { throw 'Expected schemaVersion=1' }
    if ([string]::IsNullOrWhiteSpace((Get-Field $plan 'caseId' ''))) { throw 'caseId required' }
    if (-not (Get-Field $plan 'computer' '') -or (Get-Field $plan 'userSid' '') -notmatch '^S-1-5-21-[\d-]+$') { throw 'computer and target userSid required' }
    $known = @('schemaVersion','caseId','computer','userSid','pupPattern','allowedRoots','paths','registryKeys',
        'registryValues','services','drivers','tasks','processes','svchostGroups','manualChecks','reviewContext')
    foreach ($property in $plan.PSObject.Properties) {
        if ($property.Name -notin $known) { throw "Unknown plan field: $($property.Name)" }
    }
    $pattern = Get-Field $plan 'pupPattern' ''
    if ($pattern) { [void][regex]::new($pattern) }
    foreach ($entry in @(Get-Field $plan 'paths' @())) {
        [void](Assert-SafeTarget (Get-Field $entry 'path' '') @(Get-Field $plan 'allowedRoots' @()))
        if ((Get-Field $entry 'kind') -notin @('file','directory','shortcut')) { throw 'Invalid path kind' }
        if ((Get-Field $entry 'kind') -eq 'shortcut' -and -not (Get-Field $entry 'expectedTarget' '')) { throw 'Shortcut expectedTarget required' }
    }
    foreach ($entry in @(Get-Field $plan 'registryKeys' @())) { $k = Get-RegKeyEntryPath $entry; Assert-RegKey $k; Assert-PlannedRegKeyValue $entry }
    foreach ($entry in @(Get-Field $plan 'registryValues' @())) {
        $key = Get-Field $entry 'key' ''
        if ($key -notmatch '^(HKLM|HKCU):\\SOFTWARE\\.+|^Registry::HKEY_USERS\\S-1-5-21-[\d-]+\\SOFTWARE\\.+') { throw "Invalid value key: $key" }
        if ($key -match '[*?]' -or $key -match '(^|\\)\.\.?($|\\)') { throw "Invalid value key: $key" }
        if (-not $entry.PSObject.Properties['name'] -or $null -eq $entry.name) { throw 'Registry value name required (empty string means the default value)' }
        if (-not $entry.PSObject.Properties['expectedData']) { throw 'Registry expectedData required' }
    }
    foreach ($entry in @(Get-Field $plan 'services' @()) + @(Get-Field $plan 'drivers' @())) {
        if ((Get-Field $entry 'name' '') -notmatch '^[A-Za-z0-9_.-]+$' -or
            [string]::IsNullOrWhiteSpace((Get-Field $entry 'expectedPath' ''))) { throw 'Service name and expectedPath required' }
    }
    foreach ($entry in @(Get-Field $plan 'tasks' @())) {
        if ((Get-Field $entry 'path' '') -notmatch '^\\.*\\$|^\\$' -or
            [string]::IsNullOrWhiteSpace((Get-Field $entry 'name' '')) -or
            [string]::IsNullOrWhiteSpace((Get-Field $entry 'expectedActions' ''))) { throw 'Task identity and expectedActions required' }
    }
    foreach ($entry in @(Get-Field $plan 'processes' @())) {
        [void](Assert-SafeTarget (Get-Field $entry 'path' '') @(Get-Field $plan 'allowedRoots' @()))
    }
    foreach ($entry in @(Get-Field $plan 'svchostGroups' @())) {
        if ((Get-Field $entry 'name' '') -notmatch '^[A-Za-z0-9_.-]+$' -or
            @(Get-Field $entry 'expectedMembers' @()).Count -eq 0) { throw 'Svchost group name and expectedMembers required' }
        foreach ($member in @(Get-Field $entry 'expectedMembers' @())) {
            if ($member -notin @(@(Get-Field $plan 'services' @()) | ForEach-Object { $_.name })) {
                throw "Svchost group includes an unapproved service: $member"
            }
        }
    }
    $script:CaseId = $plan.caseId
    return $plan
}

function Assert-Admin {
    if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated; use the target user identity' }
    if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell' }
}

function Assert-CaseLocation([string]$CaseDir, $Plan) {
    if ($Plan.computer -ne $env:COMPUTERNAME -or $Plan.userSid -ne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) {
        throw 'Plan computer/userSid differs from this session; use the target account, not alternate admin credentials'
    }
    $casePath = Resolve-TargetPath $CaseDir
    foreach ($entry in @(Get-Field $Plan 'paths' @())) {
        $target = Resolve-TargetPath $entry.path
        if ($casePath -eq $target -or (Test-Within $casePath $target)) { throw 'Case directory must be outside deletion targets' }
    }
}

function Remove-PlannedValue($Entry, [bool]$Preview) {
    if (-not (Test-Path -LiteralPath $Entry.key)) { Write-Host 'Already absent'; return }
    $item = Get-Item -LiteralPath $Entry.key
    if ($Entry.name -notin $item.GetValueNames()) { Write-Host 'Already absent'; return }
    $actual = $item.GetValue($Entry.name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if (($actual | ConvertTo-Json -Compress) -cne ($Entry.expectedData | ConvertTo-Json -Compress)) { throw 'Registry value changed' }
    if ($Preview) { Write-Host "[would] delete value $($Entry.key)::$($Entry.name)"; return }
    Backup-Reg $Entry.key
    Mark-Mutation
    # Registry API accepts the empty name used by a default value.
    $writable = Open-WritableRegistryKey $Entry.key
    if ($null -eq $writable) { throw 'Cannot open writable registry key' }
    try { $writable.DeleteValue([string]$Entry.name, $false) } finally { $writable.Dispose() }
    if ($Entry.name -in (Get-Item -LiteralPath $Entry.key).GetValueNames()) { throw 'Registry value remains' }
}

function Open-WritableRegistryKey([string]$Path) {
    if ($Path -match '^HKLM:\\(.+)$') { $base = [Microsoft.Win32.Registry]::LocalMachine; $sub = $matches[1] }
    elseif ($Path -match '^HKCU:\\(.+)$') { $base = [Microsoft.Win32.Registry]::CurrentUser; $sub = $matches[1] }
    elseif ($Path -match '^Registry::HKEY_USERS\\(.+)$') { $base = [Microsoft.Win32.Registry]::Users; $sub = $matches[1] }
    else { throw 'Unsupported registry value path' }
    return $base.OpenSubKey($sub, $true)
}

function Stop-PlannedProcess($Entry, [bool]$Preview) {
    $path = Resolve-TargetPath $Entry.path
    $candidates = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -eq $path })
    foreach ($process in $candidates) {
        if ($process.ProcessId -eq $PID) { throw 'Refusing to terminate the current process' }
        if ($Preview) { Write-Host "[would] stop $($process.ProcessId) $path"; continue }
        $fresh = Get-CimInstance Win32_Process -Filter "ProcessId=$($process.ProcessId)"
        if (-not $fresh) { continue }
        if ($fresh.ExecutablePath -ne $path -or $fresh.CreationDate -ne $process.CreationDate) { throw 'Process identity changed' }
        Mark-Mutation
        Stop-Process -Id $process.ProcessId -Force
    }
}

function Get-BinaryPath([string]$Command) {
    # Expand a raw ImagePath/PathName into the executable path; no existence check.
    if ([string]::IsNullOrWhiteSpace($Command) -or $Command -eq '(absent)') { return '' }
    $p = [Environment]::ExpandEnvironmentVariables($Command.Trim())
    if ($p -match '^"([^"]+)"') { $p = $matches[1] }
    elseif ($p -match '^(.+?\.(exe|sys|dll))(\s|$)') { $p = $matches[1] }
    $p = $p -replace '^\\\?\?\\',''
    $p = $p -replace '^\\\\\?\\',''
    $p = $p -replace '^\\SystemRoot(?=\\)', $env:SystemRoot
    if ($p -match '^SystemRoot\\') { $p = Join-Path $env:SystemRoot ($p.Substring(11)) }
    if ($p -match '^\\+System32\\') { $p = Join-Path $env:SystemRoot ('System32\' + ($p -replace '^\\+System32\\','')) }
    if ($p -match '^System32\\') { $p = Join-Path $env:SystemRoot $p }
    if ($p -match '^drivers\\') { $p = Join-Path $env:SystemRoot ('System32\' + $p) }
    return $p
}

function Resolve-DriverBinaryPath([string]$Raw) {
    if ([string]::IsNullOrWhiteSpace($Raw)) { return '' }
    return (Get-BinaryPath $Raw)
}

function Test-BinaryFileExists([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    return [bool](Test-Path -LiteralPath $Path -PathType Leaf)
}

function Get-ServiceKeyValueRaw([string]$KeyPath, [string]$ValueName) {
    $item = Get-Item -LiteralPath $KeyPath -ErrorAction Stop
    return [string]($item.GetValue($ValueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames))
}

function Get-HostedServiceDllRaw([string]$KeyPath) {
    # Instance ServiceDll (root or Parameters) first; fall back to per-user template service key.
    $dll = Get-ServiceKeyValueRaw $KeyPath 'ServiceDll'
    $parameters = Join-Path $KeyPath 'Parameters'
    if (-not $dll -and (Test-Path -LiteralPath $parameters)) {
        $dll = Get-ServiceKeyValueRaw $parameters 'ServiceDll'
    }
    if ($dll) { return $dll }
    $svcName = Split-Path $KeyPath -Leaf
    if ($svcName -match '^([A-Za-z0-9]+)_[0-9A-Fa-f]{3,8}$') {
        $baseName = $matches[1]
        $templateKey = Join-Path (Split-Path $KeyPath -Parent) $baseName
        if (Test-Path -LiteralPath $templateKey) {
            $dll = Get-ServiceKeyValueRaw $templateKey 'ServiceDll'
            $tParams = Join-Path $templateKey 'Parameters'
            if (-not $dll -and (Test-Path -LiteralPath $tParams)) {
                $dll = Get-ServiceKeyValueRaw $tParams 'ServiceDll'
            }
        }
    }
    return $dll
}

function Get-OrphanServiceDriverScan {
    # Returns confirmed problems (missing registration key or missing resolved binary/ServiceDll file),
    # unresolved unknown items, and enumeration queryErrors. Normal inbox drivers and per-user templates pass.
    $problems = New-Object 'System.Collections.Generic.List[string]'
    $unknown = New-Object 'System.Collections.Generic.List[string]'
    $queryErrors = New-Object 'System.Collections.Generic.List[string]'
    foreach ($className in @('Win32_Service','Win32_SystemDriver')) {
        try {
            $runningList = @(Get-CimInstance $className | Where-Object { $_.State -eq 'Running' })
        } catch {
            $queryErrors.Add("$className enumeration: $($_.Exception.Message)")
            continue
        }
        foreach ($running in $runningList) {
            $name = [string]$running.Name
            $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
            try {
                if (-not (Test-Path -LiteralPath $key)) {
                    $problems.Add("$className ${name}: registration key missing")
                    continue
                }
                $raw = Get-ServiceKeyValueRaw $key 'ImagePath'
                if ([string]::IsNullOrWhiteSpace($raw)) {
                    $wmiPath = [string](Get-Field $running 'PathName' '')
                    if (-not [string]::IsNullOrWhiteSpace($wmiPath)) { $raw = $wmiPath }
                }
                if (-not [string]::IsNullOrWhiteSpace($raw)) {
                    $binary = Resolve-DriverBinaryPath $raw
                    if ($binary -notmatch '^[A-Za-z]:\\') {
                        $unknown.Add("$className ${name}: unresolved binary path $raw")
                        continue
                    }
                    if (-not (Test-BinaryFileExists $binary)) {
                        $problems.Add("$className ${name}: file missing $binary")
                        continue
                    }
                    if ($className -eq 'Win32_Service' -and (Split-Path -Leaf $binary) -ieq 'svchost.exe') {
                        $dll = Get-HostedServiceDllRaw $key
                        if (-not $dll) {
                            $unknown.Add("$className ${name}: ServiceDll unavailable after instance/template lookup")
                            continue
                        }
                        $dllPath = Resolve-DriverBinaryPath $dll
                        if ($dllPath -notmatch '^[A-Za-z]:\\') {
                            $unknown.Add("$className ${name}: unresolved ServiceDll $dll")
                            continue
                        }
                        if (-not (Test-BinaryFileExists $dllPath)) {
                            $problems.Add("$className ${name}: ServiceDll missing $dllPath")
                        }
                    }
                    continue
                }
                # Neither ImagePath nor WMI PathName exists: normal inbox drivers default to System32\drivers\<name>.sys.
                if ($className -eq 'Win32_SystemDriver') {
                    $defaultSys = Join-Path $env:SystemRoot ('System32\drivers\' + $name + '.sys')
                    if (Test-BinaryFileExists $defaultSys) { continue }
                    $problems.Add("Win32_SystemDriver ${name}: file missing $defaultSys (default driver path)")
                } else {
                    $unknown.Add("Win32_Service ${name}: ImagePath and PathName unavailable")
                }
            } catch {
                $unknown.Add("$className ${name}: registry/read error $($_.Exception.Message)")
            }
        }
    }
    $pArr = [string[]]@($problems.ToArray())
    $uArr = [string[]]@($unknown.ToArray())
    $qArr = [string[]]@($queryErrors.ToArray())
    return [pscustomobject]@{ problems=$pArr; unknown=$uArr; queryErrors=$qArr }
}

function Get-TaskActionsText($Task) {
    # Returns $null when any action has no Execute (ComHandler and other non-Exec
    # actions cannot be matched or removed by this workflow).
    if (-not $Task.PSObject.Properties['Actions'] -or $null -eq $Task.Actions) { return $null }
    $parts = New-Object 'System.Collections.Generic.List[string]'
    foreach ($action in @($Task.Actions)) {
        if ($null -eq $action -or -not $action.PSObject.Properties['Execute']) { return $null }
        $execute = [string]$action.Execute
        $arguments = if ($action.PSObject.Properties['Arguments']) { [string]$action.Arguments } else { '' }
        $parts.Add($execute + ' ' + $arguments)
    }
    return ($parts -join ' ; ')
}

function Remove-PlannedTask($Entry, [bool]$Preview) {
    $found = @(Get-ScheduledTask | Where-Object { $_.TaskPath -eq $Entry.path -and $_.TaskName -eq $Entry.name })
    if (-not $found.Count) { Write-Host 'Already absent'; return }
    $actions = Get-TaskActionsText $found[0]
    if ($null -eq $actions) { throw 'Task uses non-Exec actions; remove manually after review' }
    if ($actions -cne $Entry.expectedActions) { throw "Task actions changed: $actions" }
    if ($Preview) { Write-Host "[would] remove task $actions"; return }
    $xml = Export-ScheduledTask -TaskPath $Entry.path -TaskName $Entry.name
    if ([string]::IsNullOrWhiteSpace($xml)) { throw 'Task XML export empty; deletion blocked' }
    $parsed = $null
    try { $parsed = [xml]$xml } catch { throw 'Task XML export unparsable; deletion blocked' }
    if ($null -eq $parsed.DocumentElement -or $parsed.DocumentElement.LocalName -ne 'Task' -or
        $parsed.DocumentElement.ChildNodes.Count -eq 0) {
        throw 'Task XML export has no Task body; deletion blocked'
    }
    $file = Join-Path $script:RunDir ('task-' + [guid]::NewGuid().ToString('N') + '.xml')
    [IO.File]::WriteAllText($file, $xml, [Text.Encoding]::Unicode)
    if (-not (Test-Path -LiteralPath $file) -or (Get-Item -LiteralPath $file).Length -eq 0) {
        throw 'Task XML backup empty; deletion blocked'
    }
    [IO.File]::AppendAllText((Join-Path $script:RunDir 'backup-index.txt'), "$file`t$($Entry.path)$($Entry.name)`r`n", [Text.Encoding]::UTF8)
    Mark-Mutation
    Unregister-ScheduledTask -TaskPath $Entry.path -TaskName $Entry.name -Confirm:$false
    if (@(Get-ScheduledTask | Where-Object { $_.TaskPath -eq $Entry.path -and $_.TaskName -eq $Entry.name }).Count) { throw 'Task remains' }
}

function Write-TextFile([string]$Path, [string]$Text) {
    # Write beside the target and swap; a partial write never replaces the old file.
    $tmp = Join-Path (Split-Path -Parent $Path) ('tmp-' + [guid]::NewGuid().ToString('N') + '.tmp')
    [IO.File]::WriteAllText($tmp, $Text, (New-Object Text.UTF8Encoding $false))
    if (Test-Path -LiteralPath $Path) {
        try { [IO.File]::Replace($tmp, $Path, [NullString]::Value); return }
        catch { [IO.File]::Delete($Path) }
    }
    [IO.File]::Move($tmp, $Path)
}

function Get-SkillVersion {
    try {
        $managed = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\.ops-client-managed'))
        if ([IO.File]::Exists($managed)) {
            $meta = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($managed)).TrimStart([char]0xFEFF) | ConvertFrom-Json
            $v = [string](Get-Field $meta 'version' '')
            if ($v) { return $v }
        }
    } catch { }
    return 'unknown'
}

function Get-Sha256Hex([string]$Path) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
        try { return ([System.BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '') }
        finally { $stream.Dispose() }
    } finally { $sha.Dispose() }
}

function Get-FileSha256Text([string]$Path) {
    try {
        if ($Path -and [IO.File]::Exists($Path)) {
            return (Get-Sha256Hex $Path)
        }
    } catch { }
    return ''
}

function Save-RunResults([string]$Stage, [bool]$Completed, [bool]$DryRun, [bool]$RebootRequired) {
    if (-not $script:RunDir -or $null -eq $script:RunResultList) { return }
    $bad = @($script:RunResultList | Where-Object { $_.status -in @('ERROR','FAIL') }).Count
    $skipped = @($script:RunResultList | Where-Object { $_.status -in @('SKIP','PENDING') }).Count
    $pendingCount = @($script:RunResultList | Where-Object { $_.status -eq 'PENDING' }).Count
    $reb = [bool]($RebootRequired -or $pendingCount -gt 0)
    $summary = [pscustomobject]@{
        stage=$Stage;dryRun=$DryRun;completed=[bool]$Completed;rebootRequired=$reb;verificationPhase=$script:VerificationPhase;
        planHash=$script:PlanHash;computer=$env:COMPUTERNAME;userSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;
        errors=$bad;skipped=$skipped;results=@($script:RunResultList.ToArray());time=(Get-Date).ToString('o')
    }
    if (-not [string]::IsNullOrEmpty($script:RunId)) { $summary | Add-Member -NotePropertyName runId -NotePropertyValue $script:RunId -Force }
    if (-not [string]::IsNullOrEmpty($script:SkillVersion)) { $summary | Add-Member -NotePropertyName skillVersion -NotePropertyValue $script:SkillVersion -Force }
    if (-not [string]::IsNullOrEmpty($script:RunScriptSha256)) { $summary | Add-Member -NotePropertyName scriptSha256 -NotePropertyValue $script:RunScriptSha256 -Force }
    if (-not [string]::IsNullOrEmpty($script:ReviewFileSha256)) { $summary | Add-Member -NotePropertyName reviewFileSha256 -NotePropertyValue $script:ReviewFileSha256 -Force }
    if (-not [string]::IsNullOrEmpty($script:OrphanBaselinePath)) { $summary | Add-Member -NotePropertyName baselineVerifyFile -NotePropertyValue $script:OrphanBaselinePath -Force }
    Write-TextFile (Join-Path $script:RunDir 'results.json') ($summary | ConvertTo-Json -Depth 12)
}

function Start-CaseRun([string]$CaseDir, [string]$Stage, [string]$PlanPath, [string]$ScriptPath = '') {
    $dir = Join-Path $CaseDir ($Stage + '-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8))
    [void](New-Item -ItemType Directory -Path $dir -Force)
    [IO.File]::WriteAllBytes((Join-Path $dir 'plan.json'), $script:PlanBytes)
    $script:RunDir = $dir
    $script:CaseRoot = Resolve-TargetPath $CaseDir
    $script:RunStage = $Stage
    $script:RunId = Split-Path $dir -Leaf
    $script:VerificationPhase = ''
    $script:MutationAttempted = $false
    $script:RunResultList = New-Object 'System.Collections.Generic.List[object]'
    $script:BackupIndex = 0
    $script:SkillVersion = Get-SkillVersion
    $script:ReviewFileSha256 = ''
    $script:OrphanBaselinePath = ''
    $scriptSha = Get-FileSha256Text $ScriptPath
    $script:RunScriptSha256 = $scriptSha
    $startedAt = (Get-Date).ToString('o')
    $runStarted = [pscustomobject]@{
        runId=$script:RunId;pid=$PID;startedAt=$startedAt;planHash=$script:PlanHash;stage=$Stage;
        scriptPath=$ScriptPath;scriptSha256=$scriptSha;skillVersion=$script:SkillVersion
    }
    Write-TextFile (Join-Path $dir 'run-started.json') ($runStarted | ConvertTo-Json -Depth 6)
    $script:RunDryRunMode = $false
    Save-RunResults $Stage $false $false $false
    Start-Transcript -Path (Join-Path $dir 'transcript.txt') | Out-Null
    Write-Host "RunId: $script:RunId"
    Write-Host "Run started at: $startedAt (PID $PID)"
    Write-Host "Script SHA256: $scriptSha"
    Write-Host "Skill version: $script:SkillVersion"
    return $dir
}

function Test-CaseRunCompleted([string]$RunDir) {
    # True only when results.json exists and marks completed=true. Legacy runs without a
    # completed field require the Finish-CaseRun end marker in transcript.txt.
    $resPath = Join-Path $RunDir 'results.json'
    if (-not [IO.File]::Exists($resPath)) { return $false }
    try { $r = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($resPath)).TrimStart([char]0xFEFF) | ConvertFrom-Json }
    catch { return $false }
    if ($null -eq $r) { return $false }
    if ($r.PSObject.Properties['completed']) { return [bool]$r.completed }
    $trPath = Join-Path $RunDir 'transcript.txt'
    if (-not [IO.File]::Exists($trPath)) { return $false }
    $tr = [IO.File]::ReadAllText($trPath, [Text.Encoding]::UTF8)
    return ($tr -match '(?m)^Results:\s+\S+')
}

function Mark-Mutation {
    # Invalidate older reviews BEFORE any mutation attempt; write failure blocks it.
    $marker = [pscustomobject]@{caseId=$script:CaseId;computer=$env:COMPUTERNAME;
        userSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;
        stage=$script:RunStage;runId=$script:RunId;planHash=$script:PlanHash;
        lastChangeKind='script';updatedAt=[DateTimeOffset]::Now.ToString('o')}
    $text = $marker | ConvertTo-Json
    Write-TextFile (Join-Path $script:CaseRoot 'last-mutation.json') $text
    $script:MutationAttempted = $true
}

function Get-LastBootUpTime {
    # Overrideable in tests (Mock) or via -LastBootTime parameter on Assert-CurrentReview.
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop | Select-Object -First 1
    if ($null -eq $os -or $null -eq $os.LastBootUpTime) { throw 'LastBootUpTime unavailable' }
    $v = $os.LastBootUpTime
    if ($v -is [DateTimeOffset]) { return $v }
    if ($v -is [datetime]) { return [DateTimeOffset]$v }
    return [DateTimeOffset]::Parse([string]$v, [Globalization.CultureInfo]::InvariantCulture)
}

function Get-LastMutationTime([string]$CaseDir) {
    $markerPath = Join-Path $CaseDir 'last-mutation.json'
    if (-not (Test-Path -LiteralPath $markerPath)) { return $null }
    $marker = [IO.File]::ReadAllText($markerPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
    $u = Get-Field $marker 'updatedAt' ''
    if (-not $u) { return $null }
    return (Parse-ReviewTime $u)
}

function Get-MutationRebootInfo([string]$CaseDir) {
    # Marker runId is maintained as the latest official run pointer (every script mutation refreshes it).
    # NA is allowed only when the latest registered manual change AND the referenced/latest official
    # run have no rebootRequired and no PENDING items, and every referenced/latest official run completed.
    $reboot = $false
    $pending = $false
    $markerPath = Join-Path $CaseDir 'last-mutation.json'
    $markerRunId = ''
    if ([IO.File]::Exists($markerPath)) {
        $marker = [IO.File]::ReadAllText($markerPath, [Text.Encoding]::UTF8) | ConvertFrom-Json
        if ((Get-Field $marker 'lastChangeKind' '') -eq 'manual') {
            $reboot = [bool](Get-Field $marker 'rebootRequired' $false)
            $pending = [bool](Get-Field $marker 'hasPending' $false)
        }
        $markerRunId = [string](Get-Field $marker 'runId' '')
    }
    $checkOfficialRun = {
        param([string]$RunDirectory, [string]$Label)
        $resFile = Join-Path $RunDirectory 'results.json'
        if (-not [IO.File]::Exists($resFile)) { throw "Official run results.json missing (interrupted): $Label" }
        if (-not (Test-CaseRunCompleted $RunDirectory)) { throw "Latest official run is not completed: $Label" }
        $r = [IO.File]::ReadAllText($resFile, [Text.Encoding]::UTF8) | ConvertFrom-Json
        $runReboot = [bool](Get-Field $r 'rebootRequired' $false)
        $runPending = @((Get-Field $r 'results' @()) | Where-Object { $_.status -eq 'PENDING' }).Count -gt 0
        return [pscustomobject]@{ dryRun=[bool](Get-Field $r 'dryRun' $false); rebootRequired=$runReboot; hasPending=$runPending }
    }
    if ($markerRunId -and $markerRunId -notmatch '[/\\]') {
        $off = & $checkOfficialRun (Join-Path $CaseDir $markerRunId) $markerRunId
        if (-not $off.dryRun) {
            if ($off.rebootRequired) { $reboot = $true }
            if ($off.hasPending) { $pending = $true }
        }
        return [pscustomobject]@{ rebootRequired=$reboot; hasPending=$pending }
    }
    # No runId available on marker: inspect the latest non-DryRun official cleanup/unprotect run directory.
    $cands = New-Object 'System.Collections.Generic.List[object]'
    foreach ($dirPath in [IO.Directory]::GetDirectories($CaseDir)) {
        $nm = [IO.Path]::GetFileName($dirPath)
        if ($nm -notmatch '^(cleanup|unprotect)-') { continue }
        $rf = Join-Path $dirPath 'results.json'
        $mtime = if ([IO.File]::Exists($rf)) { [IO.File]::GetLastWriteTimeUtc($rf) } else { [IO.Directory]::GetLastWriteTimeUtc($dirPath) }
        $isDry = $false
        if ([IO.File]::Exists($rf)) {
            try { $tmpR = [IO.File]::ReadAllText($rf, [Text.Encoding]::UTF8) | ConvertFrom-Json; $isDry = [bool](Get-Field $tmpR 'dryRun' $false) } catch { }
        }
        if (-not $isDry) { $cands.Add([pscustomobject]@{ dir=$dirPath; mtime=$mtime }) }
    }
    if ($cands.Count -gt 0) {
        $latest = @($cands | Sort-Object -Property mtime -Descending)[0]
        $off = & $checkOfficialRun $latest.dir ([IO.Path]::GetFileName($latest.dir))
        if (-not $off.dryRun) {
            if ($off.rebootRequired) { $reboot = $true }
            if ($off.hasPending) { $pending = $true }
        }
    }
    return [pscustomobject]@{ rebootRequired=$reboot; hasPending=$pending }
}

function Parse-ReviewTime($Value) {
    if ($Value -is [datetime]) { return [DateTimeOffset]$Value }
    if ($Value -is [DateTimeOffset]) { return $Value }
    $text = [string]$Value
    $parsed = [DateTimeOffset]::MinValue
    if ($text -notmatch '^\d{4}-\d{2}-\d{2}T.+(Z|[+-]\d{2}:\d{2})$' -or
        -not [DateTimeOffset]::TryParse($text,[Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::None,[ref]$parsed)) { throw 'Expected ISO 8601 time with offset' }
    return $parsed
}

function Get-ReviewThreshold($Plan, [string]$CaseDir, [string]$Phase) {
    $context = Get-Field $Plan 'reviewContext'
    if (-not (Get-Field $context 'id' '') -or (Get-Field $context 'phase' '') -ne $Phase) {
        throw 'Missing/mismatched reviewContext id or phase'
    }
    $threshold = Parse-ReviewTime (Get-Field $context 'notBefore' '')
    if ($threshold -gt [DateTimeOffset]::UtcNow) { throw 'Review context starts in the future' }
    $markerPath = Join-Path $CaseDir 'last-mutation.json'
    if ($Phase -eq 'final' -and (Test-Path -LiteralPath $markerPath)) {
        $marker = [IO.File]::ReadAllText($markerPath,[Text.Encoding]::UTF8) | ConvertFrom-Json
        if ((Get-Field $marker 'caseId') -ne $Plan.caseId -or (Get-Field $marker 'computer') -ne $Plan.computer -or
            (Get-Field $marker 'userSid') -ne $Plan.userSid) { throw 'Mutation marker identity mismatch' }
        $last = Parse-ReviewTime (Get-Field $marker 'updatedAt' '')
        if ($last -gt $threshold) { $threshold = $last }
    }
    return $threshold
}

function Test-EvidenceAnchor([string]$Content, [string]$Anchor) {
    if ([string]::IsNullOrWhiteSpace($Anchor)) { return $false }
    foreach ($line in ($Content -split "`r?`n")) {
        $t = $line.Trim()
        if ($t -match '^#{1,6}\s+') {
            $h = ($t -replace '^#{1,6}\s+', '' -replace '(?:\s+#+)?\s*$', '').Trim()
            if ($h -ceq $Anchor) { return $true }
        }
    }
    return $false
}

function Assert-CurrentReview($Review, $Context, [string]$Phase, [DateTimeOffset]$Threshold, [string]$CaseDir, [string]$CheckName = '', [int]$MtimeToleranceSeconds = 0, $LastBootTime = $null) {
    $status = [string](Get-Field $Review 'status' '')
    $name = if ($CheckName) { $CheckName } else { [string](Get-Field $Review 'name' '') }
    if ($status -notin @('PASS','FAIL','NA') -or
        (Get-Field $Review 'phase' '') -ne $Phase -or
        (Get-Field $Review 'contextId' '') -ne (Get-Field $Context 'id' '')) { throw 'Review status/phase/contextId missing or stale' }
    if ($MtimeToleranceSeconds -lt 0) { throw 'MtimeToleranceSeconds must be non-negative' }
    $time = Parse-ReviewTime (Get-Field $Review 'reviewedAt' '')
    if ($time -lt $Threshold -or $time -gt [DateTimeOffset]::UtcNow) { throw 'Review predates current phase/mutation or is future-dated' }

    $evidenceSha = ''
    $evidenceMtime = ''
    $evidenceDetail = ''
    $evidence = [string](Get-Field $Review 'evidence' '')
    if ($status -eq 'NA') {
        if ($name -ne 'post-reboot-observation') { throw "NA status is only allowed for post-reboot-observation: $name" }
        $reason = [string](Get-Field $Review 'reason' '')
        if ([string]::IsNullOrWhiteSpace($reason)) { throw 'NA manualCheck requires a non-empty reason' }
        $rebInfo = Get-MutationRebootInfo $CaseDir
        if ($rebInfo.rebootRequired -or $rebInfo.hasPending) { throw 'NA not allowed: latest mutation still has rebootRequired or PENDING items' }
        $extra = @{ reason = $reason; evidenceSha256 = ''; evidenceMtime = '' }
        if ($evidence) {
            # Optional supporting evidence is validated with the same integrity rules when supplied.
            $er = Assert-CurrentReviewEvidence $evidence $time $CaseDir $MtimeToleranceSeconds
            $evidenceDetail = $er.detail
            $extra.evidenceSha256 = $er.sha256
            $extra.evidenceMtime = $er.mtime
        }
        $detail = "NA (not applicable): $reason"
        if ($evidenceDetail) { $detail += " | $evidenceDetail" }
        $extra.reviewedAtIso = $time.ToString('o')
        return [pscustomobject]@{ status = 'NA'; detail = $detail; extra = $extra }
    }

    if ($status -eq 'PASS' -and $name -eq 'post-reboot-observation') {
        $boot = $LastBootTime
        if ($null -eq $boot) { $boot = Get-LastBootUpTime }
        if ($boot -isnot [DateTimeOffset]) { $boot = [DateTimeOffset]$boot }
        $lastMut = Get-LastMutationTime $CaseDir
        $anchorTime = if ($null -ne $lastMut) { $lastMut } else { $Threshold }
        if ($boot -le $anchorTime) { throw 'post-reboot-observation PASS rejected: LastBootUpTime is not after last mutation / phase start' }
        if ($time -lt $boot) { throw 'post-reboot-observation PASS rejected: reviewedAt is earlier than LastBootUpTime' }
    }

    $ev = Assert-CurrentReviewEvidence $evidence $time $CaseDir $MtimeToleranceSeconds
    $extra = @{ evidenceSha256 = $ev.sha256; evidenceMtime = $ev.mtime; reviewedAtIso = $time.ToString('o') }
    $detail = $ev.detail + ' @ ' + $time.ToString('o')
    return [pscustomobject]@{ status = $status; detail = $detail; extra = $extra }
}

function Assert-CurrentReviewEvidence([string]$Evidence, [DateTimeOffset]$ReviewTime, [string]$CaseDir, [int]$MtimeToleranceSeconds = 0) {
    $parts = $Evidence -split '#', 2
    $file = $parts[0]
    $anchor = if ($parts.Count -gt 1) { [string]$parts[1] } else { '' }
    if ($parts.Count -gt 1 -and [string]::IsNullOrWhiteSpace($anchor)) { throw 'Evidence anchor after # must be non-empty' }
    if (-not $file -or [IO.Path]::IsPathRooted($file)) { throw 'Evidence must name a case-relative file' }
    $path = Assert-SafeTarget (Join-Path $CaseDir $file) @($CaseDir)
    if (-not (Test-Path -LiteralPath $path)) { throw 'Evidence file missing' }
    $item = Get-Item -LiteralPath $path
    if ($item.PSIsContainer -or $item.Length -eq 0) { throw 'Evidence must be a nonempty file' }
    $mtimeUtc = $item.LastWriteTimeUtc
    if ($mtimeUtc -gt $ReviewTime.UtcDateTime.AddSeconds($MtimeToleranceSeconds)) {
        throw "Evidence file LastWriteTime is later than reviewedAt (tolerance ${MtimeToleranceSeconds}s)"
    }
    if ($anchor) {
        $reader = New-Object System.IO.StreamReader($path, [Text.Encoding]::UTF8, $true)
        try { $text = $reader.ReadToEnd() } finally { $reader.Dispose() }
        if (-not (Test-EvidenceAnchor $text $anchor)) { throw "Evidence anchor heading not found in file: $anchor" }
    }
    $sha = Get-Sha256Hex $path
    $detail = $Evidence + ' [mtime=' + $mtimeUtc.ToString('o') + ', sha256=' + $sha + ']'
    return [pscustomobject]@{ sha256 = $sha; mtime = $mtimeUtc.ToString('o'); detail = $detail }
}

function Add-Result([string]$Target, [string]$Status, [string]$Detail = '', $Extra = $null) {
    $item = [pscustomobject]@{target=$Target;status=$Status;detail=$Detail;time=(Get-Date).ToString('o')}
    if ($Extra) {
        foreach ($k in $Extra.Keys) {
            $item | Add-Member -NotePropertyName ([string]$k) -NotePropertyValue $Extra[$k] -Force
        }
    }
    $script:RunResultList.Add($item)
    if (-not [string]::IsNullOrEmpty($script:RunDir) -and $null -ne $script:RunResultList) {
        $dry = $false
        $dryVar = Get-Variable -Name DryRun -Scope Script -ErrorAction Ignore
        if ($dryVar) { $dry = [bool]$dryVar.Value }
        Save-RunResults $script:RunStage $false $dry $false
    }
    Write-Host "[$Status] $Target $Detail"
}

function Invoke-Checked([string]$Target, [scriptblock]$Action) {
    try { & $Action; Add-Result $Target 'PASS' }
    catch { Add-Result $Target 'ERROR' $_.Exception.Message }
}

function Backup-Reg([string]$Path) {
    $script:BackupIndex++
    $file = Join-Path $script:RunDir ("backup-{0:D4}.reg" -f $script:BackupIndex)
    $native = $Path -replace '^Registry::', '' -replace '^(HKLM|HKCU):\\','$1\'
    $output = & reg.exe export $native $file /y 2>&1
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $file) -or (Get-Item -LiteralPath $file).Length -eq 0) {
        throw "Backup failed; mutation blocked: $Path $output"
    }
    $header = ''
    try { $header = [string](Get-Content -LiteralPath $file -TotalCount 1 -ErrorAction Stop) } catch { }
    if ($header -notmatch 'Windows Registry Editor|REGEDIT4') {
        throw "Backup is not a registry export; mutation blocked: $Path"
    }
    [IO.File]::AppendAllText((Join-Path $script:RunDir 'backup-index.txt'), "$file`t$Path`r`n", [Text.Encoding]::UTF8)
}

function Invoke-Sc([string[]]$Arguments, [int[]]$AllowedCodes = @(0)) {
    $output = & sc.exe @Arguments 2>&1
    $code = $LASTEXITCODE
    Write-Host ($output -join "`n")
    if ($code -notin $AllowedCodes) { throw "sc.exe failed ($code): $($Arguments -join ' ')" }
}

function Finish-CaseRun([string]$Stage, [bool]$DryRun = $false, [bool]$RebootRequired = $false) {
    if ($script:MutationAttempted) { Mark-Mutation }
    Save-RunResults $Stage $true $DryRun $RebootRequired
    Write-Host "Results: $script:RunDir"
    try { Stop-Transcript | Out-Null } catch { }
    $bad = @($script:RunResultList | Where-Object { $_.status -in @('ERROR','FAIL') }).Count
    $skipped = @($script:RunResultList | Where-Object { $_.status -in @('SKIP','PENDING') }).Count
    if ($bad) { return 1 }
    if ($skipped -or $RebootRequired) { return 2 }
    return 0
}
