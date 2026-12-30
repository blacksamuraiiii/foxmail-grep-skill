# Contract-focused offline regression tests (App Paths/ProgID whitelist, orphan resolution,
# incremental results, manual mutation registration, NA/review-record integrity, collector flags).
# Pure ASCII; only Temp fixtures and Mock functions are used; no real registry/system mutations.

function Get-TestSha256Hex([string]$Path) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $st = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        try { return ([BitConverter]::ToString($sha.ComputeHash($st))).Replace('-', '') }
        finally { $st.Dispose() }
    } finally { $sha.Dispose() }
}

# -- 1. Orphan service/driver resolution & baseline NEW problems --

$orphanFixtureRoot = Join-Path $run 'orphan-fixtures'
[void](New-Item -ItemType Directory -Path $orphanFixtureRoot -Force)
$orphanToolDir = Join-Path $orphanFixtureRoot 'tools'
[void](New-Item -ItemType Directory -Path $orphanToolDir -Force)
foreach ($name in @('common.ps1', 'verify-clean.ps1', 'cleanup-residue.ps1', 'unprotect.ps1')) {
    Copy-Item -LiteralPath (Join-Path $source "scripts/$name") -Destination $orphanToolDir
}

$orphanMocks = @'
$global:FixtureData = [IO.File]::ReadAllText($env:PUP_ORPHAN_FIXTURE) | ConvertFrom-Json
function Assert-Admin { }
function Test-Path {
    param([string]$LiteralPath,[string]$Path,[string]$PathType,[switch]$Force)
    $p = if ($LiteralPath) { $LiteralPath } else { $Path }
    if ($p -match '^(HKLM|HKCU|Registry)::?') { return (@($global:FixtureData.registryKeys) -contains $p) }
    if ($PathType) { return (Microsoft.PowerShell.Management\Test-Path -LiteralPath $p -PathType $PathType) }
    return (Microsoft.PowerShell.Management\Test-Path -LiteralPath $p)
}
function Mock-GetVal([string]$MockPath, [string]$Name, $Default) {
    foreach ($kv in @($global:FixtureData.registryValues)) {
        if ($kv.path -eq $MockPath -and $kv.name -eq $Name) { return $kv.data }
    }
    return $Default
}
function Get-Item {
    param([string]$LiteralPath,[switch]$Force)
    if ($LiteralPath -match '^(HKLM|HKCU|Registry)::?') {
        $obj = [pscustomobject]@{ MockPath = $LiteralPath }
        $obj | Add-Member ScriptMethod GetValue { param($name,$default,$options) return (Mock-GetVal $this.MockPath $name $default) }
        $obj | Add-Member ScriptMethod GetValueNames { param() $names=@(); foreach($kv in @($global:FixtureData.registryValues)){ if($kv.path -eq $this.MockPath){$names+=$kv.name} }; return $names }
        return $obj
    }
    return (Microsoft.PowerShell.Management\Get-Item -LiteralPath $LiteralPath -Force:$Force)
}
function Get-ChildItem {
    param([string]$LiteralPath,[string]$Path,[switch]$Directory,[switch]$Force,[switch]$Recurse,[string]$Filter)
    $p = if ($LiteralPath) { $LiteralPath } else { $Path }
    if ($p -and $p -match '^(HKLM|HKCU|Registry)::?') { return @() }
    if ($p -and $p.StartsWith($env:PUP_ORPHAN_ROOT, [StringComparison]::OrdinalIgnoreCase)) {
        return (Microsoft.PowerShell.Management\Get-ChildItem -LiteralPath $p -Force:$Force)
    }
    return @()
}
function Get-CimInstance {
    param([string]$ClassName,[string]$Filter)
    if ($ClassName -eq 'Win32_Service') { return @($global:FixtureData.services) }
    if ($ClassName -eq 'Win32_SystemDriver') { return @($global:FixtureData.drivers) }
    if ($ClassName -eq 'Win32_Process') { return @($global:FixtureData.processes) }
    if ($ClassName -eq 'Win32_OperatingSystem') { return @() }
    return @()
}
function Get-ScheduledTask { return @() }
function Get-ItemProperty { param([string]$LiteralPath) return $null }
function Get-LastBootUpTime { return [DateTimeOffset]::Parse([string]$global:FixtureData.lastBootTime) }
'@
[IO.File]::AppendAllText((Join-Path $orphanToolDir 'common.ps1'), "`n" + $orphanMocks, [Text.Encoding]::ASCII)
$env:PUP_ORPHAN_ROOT = $orphanFixtureRoot

function New-OrphanScenario {
    $root = Join-Path $orphanFixtureRoot ('case-' + [guid]::NewGuid().ToString('N').Substring(0,8))
    $binDir = Join-Path $root 'mockbin'
    $sysDir = Join-Path $root 'mockwin\System32\drivers'
    $paramDir = Join-Path $root 'mockwin\System32'
    [void](New-Item -ItemType Directory -Path $binDir,$sysDir -Force)
    $caseDir = Join-Path $root 'case'
    [void](New-Item -ItemType Directory -Path $caseDir -Force)
    return [pscustomobject]@{ root=$root; caseDir=$caseDir; binDir=$binDir; sysDir=$sysDir; dataPath=(Join-Path $root 'fixture.json') }
}

function New-OrphanPlan([string]$CaseDir) {
    $ctxId = [guid]::NewGuid().ToString('N')
    $evFile = Join-Path $CaseDir 'evidence.md'
    $names = @('browser-policies-extensions','shell-com-bho','injection-wmi-winsock','other-user-profiles','preserved-software')
    $body = ($names | ForEach-Object { "## $_`ntested at fixture" }) -join "`n`n"
    [IO.File]::WriteAllText($evFile, $body, (New-Object Text.UTF8Encoding $false))
    [IO.File]::SetLastWriteTimeUtc($evFile, (Get-Date).ToUniversalTime().AddMinutes(-10))
    $now = (Get-Date).ToUniversalTime()
    $reviews = $names | ForEach-Object {
        [pscustomobject]@{ name=$_; status='PASS'; evidence=("evidence.md#" + $_); reviewedAt=$now.AddMinutes(-2).ToString('o'); phase='final'; contextId=$ctxId }
    }
    $reviews += [pscustomobject]@{ name='post-reboot-observation'; status='NA'; reason='Synthetic fixture: rebootRequired=false, no PENDING items'; evidence=''; reviewedAt=$now.AddMinutes(-1).ToString('o'); phase='final'; contextId=$ctxId }
    return [pscustomobject]@{
        schemaVersion=1; caseId='orphan-fixture'; computer=$env:COMPUTERNAME;
        userSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value; pupPattern='(?!)';
        allowedRoots=@($CaseDir); paths=@(); registryKeys=@(); registryValues=@(); services=@(); drivers=@(); tasks=@();
        processes=@(); svchostGroups=@(); manualChecks=@($reviews);
        reviewContext=[pscustomobject]@{ id=$ctxId; phase='final'; notBefore=$now.AddMinutes(-30).ToString('o') }
    }
}

function Invoke-OrphanVerify($Sc, $Plan, $Fixture, [string[]]$Extra = @()) {
    [IO.File]::WriteAllText($Sc.dataPath, ($Fixture | ConvertTo-Json -Depth 12), (New-Object Text.UTF8Encoding $false))
    $env:PUP_ORPHAN_FIXTURE = $Sc.dataPath
    $planPath = Join-Path $Sc.caseDir 'plan.json'
    [IO.File]::WriteAllText($planPath, ($Plan | ConvertTo-Json -Depth 20), (New-Object Text.UTF8Encoding $false))
    $shell = (Get-Process -Id $PID).Path
    $saved = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $out = & $shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $orphanToolDir 'verify-clean.ps1') -Config $planPath -CaseDir $Sc.caseDir @Extra 2>&1
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $saved }
    $files = @(Get-ChildItem -LiteralPath $Sc.caseDir -Directory -Filter 'verify-*' | Sort-Object Name)
    $runDir = $files[-1].FullName
    $summary = [IO.File]::ReadAllText((Join-Path $runDir 'results.json'), [Text.Encoding]::UTF8) | ConvertFrom-Json
    return [pscustomobject]@{ code=$code; summary=$summary; runDir=$runDir; output=($out -join "`n"); planPath=$planPath }
}

Test-Case 'orphan-normal-inbox-driver-and-peruser-template-pass-exit0' {
    $sc = New-OrphanScenario
    $sysRoot = Join-Path $sc.root 'mockwin'
    # Simulate SystemRoot inside fixture by using explicit paths in ImagePath/PathName.
    $beepSys = Join-Path $sysRoot 'System32\drivers\Beep.sys'
    $dllFile = Join-Path $sc.binDir 'svc.dll'
    [IO.File]::WriteAllText($beepSys, 'fixture driver')
    [IO.File]::WriteAllText($dllFile, 'fixture dll')
    $keyBeep = 'HKLM:\SYSTEM\CurrentControlSet\Services\BeepFixture'
    # Use real inbox-like name Ntfs plus custom paths under Temp so Test-Path hits Temp files.
    $keyN = 'HKLM:\SYSTEM\CurrentControlSet\Services\Ntfs'
    $keySvc = 'HKLM:\SYSTEM\CurrentControlSet\Services\cbdhsvc_AB12C'
    $keyTpl = 'HKLM:\SYSTEM\CurrentControlSet\Services\cbdhsvc'
    $keyTplParams = Join-Path $keyTpl 'Parameters'
    $keyInst = 'HKLM:\SYSTEM\CurrentControlSet\Services\WpnUserService_DEF01'
    $keyTpl2 = 'HKLM:\SYSTEM\CurrentControlSet\Services\WpnUserService'
    $keyTpl2Params = Join-Path $keyTpl2 'Parameters'
    $keys = @($keyN,$keySvc,$keyTpl,$keyTplParams,$keyInst,$keyTpl2,$keyTpl2Params)
    $vals = @(
        [pscustomobject]@{path=$keySvc;name='ImagePath';data='%SystemRoot%\System32\svchost.exe -k ClipboardSvcGroup'},
        [pscustomobject]@{path=$keyInst;name='ImagePath';data='C:\Windows\system32\svchost.exe -k UnistackSvcGroup'},
        [pscustomobject]@{path=$keyTplParams;name='ServiceDll';data=$dllFile},
        [pscustomobject]@{path=$keyTpl2Params;name='ServiceDll';data=$dllFile}
    )
    # Registry ImagePath empty for built-in driver -> falls back to CIM PathName (relative System32 mapped only for real env, so use \SystemRoot via env override not needed: test explicit relative path with mocked real file).
    # For Beep without ImagePath and without CIM PathName default path uses $env:SystemRoot; instead put ImagePath with relative 'drivers\' resolved via SystemRoot -> test default separately below.
    $vals += [pscustomobject]@{path=$keyN;name='ImagePath';data=''}
    $drivers = @([pscustomobject]@{ Name='Ntfs'; State='Running'; DisplayName='Ntfs'; PathName=$beepSys })
    $svcs = @(
        [pscustomobject]@{ Name='cbdhsvc_AB12C'; State='Running'; DisplayName='Clip'; PathName='' },
        [pscustomobject]@{ Name='WpnUserService_DEF01'; State='Running'; DisplayName='Wpn'; PathName='' }
    )
    # Instance svchost path must exist on real FS or resolve to existing file: create mock svchost.exe under root and point relative path via Test-Path? Use explicit absolute mock path for svchost:
    $mockSvchost = Join-Path $sc.binDir 'svchost.exe'
    [IO.File]::WriteAllText($mockSvchost, 'fixture svchost')
    $vals[0].data = $mockSvchost + ' -k ClipboardSvcGroup'
    $vals[1].data = $mockSvchost + ' -k UnistackSvcGroup'
    $fx = [pscustomobject]@{ registryKeys=$keys; registryValues=$vals; services=$svcs; drivers=$drivers; processes=@(); lastBootTime=(Get-Date).ToUniversalTime().ToString('o') }
    $res = Invoke-OrphanVerify $sc (New-OrphanPlan $sc.caseDir) $fx
    Assert ($res.code -eq 0) $res.output
    $orph = @($res.summary.results | Where-Object target -eq 'orphan:running-services-and-drivers')[0]
    Assert ($orph.status -eq 'PASS') ('Expected orphan PASS, got: ' + ($orph | ConvertTo-Json -Compress))
    Assert (-not (@($res.summary.results | Where-Object status -eq 'ERROR').Count)) 'Unexpected ERROR result'
}

Test-Case 'orphan-built-in-default-driver-binary-path-and-wmi-fallback' {
    # Unit-level check of default System32\drivers\<name>.sys rule with Test-BinaryFileExists Mock in isolated scope.
    & {
        . (Join-Path $source 'scripts/common.ps1')
        function Get-CimInstance { param([string]$ClassName) if ($ClassName -eq 'Win32_SystemDriver') { return @([pscustomobject]@{ Name='Beep'; State='Running'; PathName=''; DisplayName='Fixture' }) }; return @() }
        function Test-Path { param([string]$LiteralPath,[string]$PathType) if ($LiteralPath -like 'HKLM:*') { return $true }; return $false }
        function Get-Item { param([string]$LiteralPath)
            $o = [pscustomobject]@{}
            $o | Add-Member ScriptMethod GetValue { param($n,$d,$opts) return '' }
            return $o
        }
        function Test-BinaryFileExists([string]$Path) { return ($Path -like '*System32\drivers\Beep.sys') }
        $s = Get-OrphanServiceDriverScan
        Assert ($s.problems.Count -eq 0 -and $s.unknown.Count -eq 0 -and $s.queryErrors.Count -eq 0) ('Built-in default binary not accepted: ' + ($s | ConvertTo-Json -Compress))
    }
}

Test-Case 'orphan-missing-registration-key-is-fail-exit1' {
    $sc = New-OrphanScenario
    $fx = [pscustomobject]@{
        registryKeys=@(); registryValues=@(); services=@([pscustomobject]@{ Name='MissingKeySvc'; State='Running'; PathName='C:\Temp\x.exe'; DisplayName='Fixture' });
        drivers=@(); processes=@(); lastBootTime=(Get-Date).ToUniversalTime().ToString('o')
    }
    $res = Invoke-OrphanVerify $sc (New-OrphanPlan $sc.caseDir) $fx
    Assert ($res.code -eq 1) $res.output
    $orph = @($res.summary.results | Where-Object target -eq 'orphan:running-services-and-drivers')[0]
    Assert ($orph.status -eq 'FAIL' -and ($orph.detail -match 'registration key missing')) ($orph | ConvertTo-Json -Compress)
}

Test-Case 'orphan-missing-binary-and-missing-dll-are-fail-exit1' {
    $sc = New-OrphanScenario
    $exeFile = Join-Path $sc.binDir 'svchost.exe'
    [IO.File]::WriteAllText($exeFile, 'exists')
    $missingExe = Join-Path $sc.binDir 'missing.exe'
    $missingDll = Join-Path $sc.binDir 'missing.dll'
    $k1 = 'HKLM:\SYSTEM\CurrentControlSet\Services\MissingBinSvc'
    $k2 = 'HKLM:\SYSTEM\CurrentControlSet\Services\MissingDllSvc'
    $fx = [pscustomobject]@{
        registryKeys=@($k1,$k2);
        registryValues=@(
            [pscustomobject]@{path=$k1;name='ImagePath';data=$missingExe},
            [pscustomobject]@{path=$k2;name='ImagePath';data=($exeFile + ' -k Test')},
            [pscustomobject]@{path=$k2;name='ServiceDll';data=$missingDll}
        );
        services=@(
            [pscustomobject]@{ Name='MissingBinSvc'; State='Running'; PathName=$missingExe; DisplayName='Fixture' },
            [pscustomobject]@{ Name='MissingDllSvc'; State='Running'; PathName=$exeFile; DisplayName='Fixture' }
        );
        drivers=@(); processes=@(); lastBootTime=(Get-Date).ToUniversalTime().ToString('o')
    }
    $res = Invoke-OrphanVerify $sc (New-OrphanPlan $sc.caseDir) $fx
    Assert ($res.code -eq 1) $res.output
    $orph = @($res.summary.results | Where-Object target -eq 'orphan:running-services-and-drivers')[0]
    Assert ($orph.status -eq 'FAIL') $orph.detail
    Assert ($orph.detail.Contains('file missing') -and $orph.detail.Contains('ServiceDll missing')) $orph.detail
}

Test-Case 'orphan-unresolved-unknown-reported-separately-not-as-fail' {
    $sc = New-OrphanScenario
    $k = 'HKLM:\SYSTEM\CurrentControlSet\Services\UnresolvedDllSvc'
    $svchost = Join-Path $sc.binDir 'svchost.exe'
    [IO.File]::WriteAllText($svchost, 'fixture')
    $fx = [pscustomobject]@{
        registryKeys=@($k); registryValues=@([pscustomobject]@{path=$k;name='ImagePath';data=($svchost + ' -k FixtureGp')});
        services=@([pscustomobject]@{ Name='UnresolvedDllSvc'; State='Running'; PathName=$svchost; DisplayName='Fixture' }); drivers=@(); processes=@();
        lastBootTime=(Get-Date).ToUniversalTime().ToString('o')
    }
    $res = Invoke-OrphanVerify $sc (New-OrphanPlan $sc.caseDir) $fx
    Assert ($res.code -eq 0) ('Unresolved unknown should not fail PASS contract: ' + $res.output)
    $u = @($res.summary.results | Where-Object target -eq 'orphan:unknown-services-and-drivers')
    Assert ($u.Count -eq 1 -and $u[0].status -eq 'INFO' -and $u[0].unknown.Count -eq 1) ($res.summary.results | ConvertTo-Json -Depth 5)
}

Test-Case 'orphan-baseline-diff-new-problems-only-fail' {
    $sc = New-OrphanScenario
    $oldMissing = Join-Path $sc.binDir 'old-missing.exe'
    $newMissing = Join-Path $sc.binDir 'new-missing.exe'
    $k1 = 'HKLM:\SYSTEM\CurrentControlSet\Services\OldMissingSvc'
    $k2 = 'HKLM:\SYSTEM\CurrentControlSet\Services\NewMissingSvc'
    # Baseline run: only OldMissingSvc missing -> exit 1 (FAIL).
    $fxBase = [pscustomobject]@{
        registryKeys=@($k1); registryValues=@([pscustomobject]@{path=$k1;name='ImagePath';data=$oldMissing});
        services=@([pscustomobject]@{ Name='OldMissingSvc'; State='Running'; PathName=$oldMissing; DisplayName='Fixture' }); drivers=@(); processes=@();
        lastBootTime=(Get-Date).ToUniversalTime().ToString('o')
    }
    $baseRes = Invoke-OrphanVerify $sc (New-OrphanPlan $sc.caseDir) $fxBase
    Assert ($baseRes.code -eq 1) 'Baseline with old problem should FAIL without baseline param'
    # Current run has same old problem + no new -> NEW problems = 0 -> exit 0 with -BaselineVerifyDir.
    $fxSame = $fxBase
    $resSame = Invoke-OrphanVerify $sc (New-OrphanPlan $sc.caseDir) $fxSame @('-BaselineVerifyDir', $baseRes.runDir)
    Assert ($resSame.code -eq 0) ('Same-as-baseline problem should pass delta: ' + $resSame.output)
    # Current run adds NewMissingSvc -> NEW problems > 0 -> FAIL exit 1.
    $fxNew = [pscustomobject]@{
        registryKeys=@($k1,$k2); registryValues=@([pscustomobject]@{path=$k1;name='ImagePath';data=$oldMissing},[pscustomobject]@{path=$k2;name='ImagePath';data=$newMissing});
        services=@([pscustomobject]@{ Name='OldMissingSvc'; State='Running'; PathName=$oldMissing; DisplayName='Fixture' },[pscustomobject]@{ Name='NewMissingSvc'; State='Running'; PathName=$newMissing; DisplayName='Fixture' });
        drivers=@(); processes=@(); lastBootTime=(Get-Date).ToUniversalTime().ToString('o')
    }
    # Pass results.json file path directly
    $resNew = Invoke-OrphanVerify $sc (New-OrphanPlan $sc.caseDir) $fxNew @('-BaselineVerifyDir', (Join-Path $baseRes.runDir 'results.json'))
    Assert ($resNew.code -eq 1) ('New problem relative to baseline must FAIL: ' + $resNew.output)
    $diff = @($resNew.summary.results | Where-Object target -eq 'orphan:baseline-new-problems')[0]
    Assert ($diff -and $diff.newProblems.Count -eq 1 -and $diff.newProblems[0] -like '*NewMissingSvc*') ($diff | ConvertTo-Json -Compress)
    # results.json field compatible: completed=true on all finished runs
    Assert ($baseRes.summary.completed -eq $true -and $resNew.summary.completed -eq $true) 'Finished runs must set completed=true'
}

# -- 2. Assert-RegKey whitelist & expectedData object support --

Test-Case 'regkey-app-paths-and-progid-leaves-allowed' {
    foreach ($k in @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\FixturePup.exe',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\FixturePup.exe',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\FixturePup.exe',
        'HKCU:\SOFTWARE\Classes\FixturePupProgId',
        'HKLM:\SOFTWARE\Classes\FixturePupProgId',
        'HKCU:\SOFTWARE\Classes\WOW6432Node\FixturePupProgId'
    )) { Assert-RegKey $k }
}

Test-Case 'regkey-app-paths-roots-progid-blacklist-and-containers-rejected' {
    $bad = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\*.exe',
        'HKLM:\SOFTWARE\App Paths',
        'HKCU:\SOFTWARE\Classes\WOW6432Node',
        'HKCU:\SOFTWARE\Classes\WOW6432Node\exefile',
        'HKLM:\SOFTWARE\Policies', 'HKCU:\SOFTWARE\Clients', 'HKLM:\SOFTWARE\RegisteredApplications'
    )
    foreach ($p in @('exefile','batfile','comfile','cmdfile','piffile','lnkfile','vbsfile','jsfile','scriptletfile','directory','folder','drive','file','*')) {
        $bad += "HKCU:\SOFTWARE\Classes\$p"
        $bad += "HKCU:\SOFTWARE\Classes\$($p.ToUpperInvariant())"
    }
    $bad += 'HKCU:\SOFTWARE\Classes\Fixture*'
    foreach ($k in $bad) { Reject { Assert-RegKey $k } }
}

Test-Case 'regkey-expecteddata-binding-blocks-mismatched-key-before-delete' {
    # Pure Assert-PlannedRegKeyValue check with stateful Mock registry via Run-Stateful (stateful-mocks).
    $plan = Make-Plan
    $state = New-State
    $plan.registryKeys = @([pscustomobject]@{ key='HKCU:\SOFTWARE\FixtureProduct'; expectedData='old-default' })
    $rOk = Run-Stateful $plan $state 'cleanup-residue.ps1' 'regkey-expdata-ok' @('-DryRun')
    Assert ($rOk.code -eq 0) $rOk.output
    $plan2 = Make-Plan
    $state2 = New-State
    $plan2.registryKeys = @([pscustomobject]@{ key='HKCU:\SOFTWARE\FixtureProduct'; expectedData='WRONG-EXPECTED' })
    $rBad = Run-Stateful $plan2 $state2 'cleanup-residue.ps1' 'regkey-expdata-bad'
    Assert ($rBad.code -eq 1) $rBad.output
    Assert (-not ($rBad.state.events -contains 'key-delete:HKCU:\SOFTWARE\FixtureProduct')) 'Mismatched default value key was deleted'
}

# -- 3. Incremental results, run-started.json, Test-CaseRunCompleted, register-manual-mutation --

Test-Case 'run-started-and-incremental-results-completed-flags' {
    $skillRoot = Join-Path $run ('skill-layout-' + [guid]::NewGuid().ToString('N').Substring(0,6))
    $sScripts = Join-Path $skillRoot 'scripts'
    [void](New-Item -ItemType Directory -Path $sScripts -Force)
    Copy-Item (Join-Path $source 'scripts/common.ps1') $sScripts
    $fixtureScript = Join-Path $sScripts 'dummy-entry.ps1'
    [IO.File]::WriteAllText($fixtureScript, '# fixture script', [Text.Encoding]::ASCII)
    $verStr = '9.9.9-synthetic'
    [IO.File]::WriteAllText((Join-Path $skillRoot '.ops-client-managed'), ('{"version":"' + $verStr + '"}'), [Text.Encoding]::ASCII)
    & {
        . (Join-Path $sScripts 'common.ps1')
        $caseDir = Join-Path $skillRoot 'case'
        [void](New-Item -ItemType Directory -Path $caseDir -Force)
        $planFile = Join-Path $caseDir 'plan.json'
        [IO.File]::WriteAllText($planFile, '{"schemaVersion":1}', [Text.Encoding]::UTF8)
        $script:PlanBytes = [IO.File]::ReadAllBytes($planFile)
        $script:PlanHash = (Get-TestSha256Hex $planFile)
        $rd = Start-CaseRun $caseDir 'cleanup' $planFile $fixtureScript
        Assert (Test-Path -LiteralPath (Join-Path $rd 'run-started.json')) 'run-started.json missing at Start-CaseRun'
        $rs = [IO.File]::ReadAllText((Join-Path $rd 'run-started.json')) | ConvertFrom-Json
        Assert ($rs.scriptSha256 -eq (Get-TestSha256Hex $fixtureScript) -and $rs.skillVersion -eq $verStr -and $rs.planHash -eq $script:PlanHash -and $rs.pid -gt 0 -and (-not $rs.PSObject.Properties['completed'])) ($rs | ConvertTo-Json -Compress)
        $r0 = [IO.File]::ReadAllText((Join-Path $rd 'results.json')) | ConvertFrom-Json
        Assert ($r0.completed -eq $false -and $r0.results.Count -eq 0) 'Initial results.json must have completed=false'
        Assert (-not (Test-CaseRunCompleted $rd)) 'Unfinished run reported as completed'
        Add-Result 'fixture:item1' 'PASS'
        $r1 = [IO.File]::ReadAllText((Join-Path $rd 'results.json')) | ConvertFrom-Json
        Assert ($r1.completed -eq $false -and $r1.results.Count -eq 1) 'Incremental results.json not updated after item 1'
        Invoke-Checked 'fixture:item2' { throw 'synthetic error' }
        $r2 = [IO.File]::ReadAllText((Join-Path $rd 'results.json')) | ConvertFrom-Json
        Assert ($r2.results.Count -eq 2 -and $r2.errors -eq 1 -and $r2.completed -eq $false) 'Incremental error count wrong'
        Assert (-not (Test-CaseRunCompleted $rd)) 'completed=false run must not be complete'
        Stop-Transcript | Out-Null
        $trTxt = [IO.File]::ReadAllText((Join-Path $rd 'transcript.txt'))
        Assert ($trTxt.Contains('Script SHA256: ' + $rs.scriptSha256) -and $trTxt.Contains('Skill version: ' + $verStr)) 'Transcript header missing script SHA256 or skill version'
        # Legacy dir without completed field and without end marker -> false; with end marker -> true
        $legacyDir = Join-Path $caseDir 'legacy-check'
        [void](New-Item -ItemType Directory -Path $legacyDir -Force)
        [IO.File]::WriteAllText((Join-Path $legacyDir 'results.json'), '{"stage":"cleanup","errors":0}', [Text.Encoding]::UTF8)
        Assert (-not (Test-CaseRunCompleted $legacyDir)) 'Legacy no-results-end-marker dir must not be complete'
        [IO.File]::WriteAllText((Join-Path $legacyDir 'transcript.txt'), "some line`nResults: $legacyDir`n", [Text.Encoding]::UTF8)
        Assert (Test-CaseRunCompleted $legacyDir) 'Legacy completed transcript end marker not recognized'
        # Missing results.json -> false
        $emptyDir = Join-Path $caseDir 'no-results-dir'
        [void](New-Item -ItemType Directory -Path $emptyDir -Force)
        Assert (-not (Test-CaseRunCompleted $emptyDir)) 'Missing results.json must not be complete'
        # skill version fallback unknown
        $otherSkill = Join-Path $run 'no-managed-skill\scripts'
        [void](New-Item -ItemType Directory -Path $otherSkill -Force)
        Copy-Item (Join-Path $source 'scripts/common.ps1') $otherSkill
        & {
            . (Join-Path $otherSkill 'common.ps1')
            Assert (Get-SkillVersion -eq 'unknown') 'Missing .ops-client-managed must yield skill version unknown'
        }
        # Note: dot-sourced common.ps1 above resets script vars in this block only; no mutation interfaces touched.
    }
}

Test-Case 'register-manual-mutation-updates-marker-without-rewriting-results' {
    $caseDir = Join-Path $run ('manual-mut-' + [guid]::NewGuid().ToString('N').Substring(0,8))
    [void](New-Item -ItemType Directory -Path $caseDir -Force)
    $runId = 'cleanup-20261230-120000-000-abcdef12'
    $runDir = Join-Path $caseDir $runId
    [void](New-Item -ItemType Directory -Path $runDir -Force)
    $resFile = Join-Path $runDir 'results.json'
    $oldResJson = '{"stage":"cleanup","completed":true,"rebootRequired":false,"errors":0,"skipped":0,"results":[]}'
    [IO.File]::WriteAllText($resFile, $oldResJson, (New-Object Text.UTF8Encoding $false))
    $resHashBefore = Get-TestSha256Hex $resFile
    $oldTime = (Get-Date).ToUniversalTime().AddHours(-1).ToString('o')
    $marker = [pscustomobject]@{
        caseId='fixture-case'; computer=$env:COMPUTERNAME; userSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;
        stage='cleanup'; runId=$runId; planHash='ABC123'; updatedAt=$oldTime
    }
    [IO.File]::WriteAllText((Join-Path $caseDir 'last-mutation.json'), ($marker | ConvertTo-Json), [Text.Encoding]::UTF8)

    $regScript = Join-Path $source 'scripts/register-manual-mutation.ps1'
    $shell = (Get-Process -Id $PID).Path
    $savedPref = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $o1 = & $shell -NoProfile -ExecutionPolicy Bypass -File $regScript -CaseDir $caseDir -Reason 'Synthetic manual step 1' -TargetsSummary 'HKCU:\SOFTWARE\FixtureA' 2>&1
        $rc1 = $LASTEXITCODE
    } finally { $ErrorActionPreference = $savedPref }
    Assert ($rc1 -eq 0) ($o1 -join "`n")
    $m1 = [IO.File]::ReadAllText((Join-Path $caseDir 'last-mutation.json')) | ConvertFrom-Json
    Assert ($m1.lastChangeKind -eq 'manual' -and $m1.reason -eq 'Synthetic manual step 1' -and $m1.caseId -eq 'fixture-case' -and $m1.planHash -eq 'ABC123') ($m1 | ConvertTo-Json -Compress)
    Assert ($m1.targetsSummary.Count -ge 1 -and ([string]$m1.targetsSummary[0]).Contains('FixtureA') -and $m1.rebootRequired -eq $false -and $m1.hasPending -eq $false) ($m1 | ConvertTo-Json -Compress)
    Assert ((Parse-ReviewTime $m1.updatedAt) -gt (Parse-ReviewTime $oldTime)) 'updatedAt did not advance past previous mutation'
    Assert ((Get-TestSha256Hex $resFile) -eq $resHashBefore) 'register-manual-mutation must never rewrite existing results.json'
    $audit1 = @(Get-Content -LiteralPath (Join-Path $caseDir 'manual-mutations.jsonl'))
    Assert ($audit1.Count -eq 1) 'manual-mutations.jsonl should have 1 line after first registration'

    Start-Sleep -Milliseconds 30
    try {
        $ErrorActionPreference = 'Continue'
        $o2 = & $shell -NoProfile -ExecutionPolicy Bypass -File $regScript -CaseDir $caseDir -Reason 'Synthetic manual step 2' -RebootRequired -TargetsSummary 'Temp\file-b' 2>&1
        $rc2 = $LASTEXITCODE
        $o3 = & $shell -NoProfile -ExecutionPolicy Bypass -File $regScript -CaseDir $caseDir -Reason '   ' 2>&1
        $rc3 = $LASTEXITCODE
        [void](New-Item -ItemType Directory -Path (Join-Path $run 'brand-new-empty-case-no-marker') -Force)
        $oNoId = & $shell -NoProfile -ExecutionPolicy Bypass -File $regScript -CaseDir (Join-Path $run 'brand-new-empty-case-no-marker') -Reason 'no id and no marker' 2>&1
        $rcNoId = $LASTEXITCODE
    } finally { $ErrorActionPreference = $savedPref }
    $m2 = [IO.File]::ReadAllText((Join-Path $caseDir 'last-mutation.json')) | ConvertFrom-Json
    Assert ($rc2 -eq 0 -and $m2.rebootRequired -eq $true -and (Parse-ReviewTime $m2.updatedAt) -ge (Parse-ReviewTime $m1.updatedAt)) 'Second registration failed or rebootRequired flag missing'
    $audit2 = @(Get-Content -LiteralPath (Join-Path $caseDir 'manual-mutations.jsonl'))
    Assert ($audit2.Count -eq 2) 'manual-mutations.jsonl should have 2 lines'
    Assert ($rc3 -ne 0) 'Empty reason must be rejected'
    Assert ($rcNoId -ne 0) 'No marker and missing -CaseId must be rejected'
}

Test-Case 'manual-review-unit-anchor-mtime-and-na-rules' {
    $tmpCase = Join-Path $run ('acr-unit-' + [guid]::NewGuid().ToString('N').Substring(0,8))
    [void](New-Item -ItemType Directory -Path $tmpCase -Force)
    & {
        . (Join-Path $source 'scripts/common.ps1')
        $caseDir = $tmpCase
        $evPath = Join-Path $caseDir 'review-ev.md'
        [IO.File]::WriteAllText($evPath, "# Report`n`n## sec-alpha`ncontent line`n", [Text.Encoding]::UTF8)
        $now = [DateTimeOffset]::Now
        [IO.File]::SetLastWriteTimeUtc($evPath, $now.UtcDateTime.AddMinutes(-5))
        $ctx = [pscustomobject]@{ id='ctx-1'; phase='final' }
        $threshold = $now.AddHours(-1)
        $base = [pscustomobject]@{ name='browser-policies-extensions'; status='PASS'; evidence='review-ev.md#sec-alpha'; reviewedAt=$now.AddMinutes(-2).ToString('o'); phase='final'; contextId='ctx-1' }

        # Valid anchor + hash/mtime output
        $ok = Assert-CurrentReview $base $ctx 'final' $threshold $caseDir 'browser-policies-extensions' 0
        Assert ($ok.status -eq 'PASS' -and $ok.extra.evidenceSha256.Length -eq 64 -and $ok.extra.evidenceMtime) ($ok | ConvertTo-Json -Depth 5)

        # Missing anchor rejected
        $badA = $base | ConvertTo-Json | ConvertFrom-Json
        $badA.evidence = 'review-ev.md#no-such-heading'
        Reject { Assert-CurrentReview $badA $ctx 'final' $threshold $caseDir 'browser-policies-extensions' 0 }

        # mtime newer than reviewedAt rejected at default tolerance 0, allowed with explicit tolerance
        $futureMtime = $now.AddMinutes(5).UtcDateTime
        [IO.File]::SetLastWriteTimeUtc($evPath, $futureMtime)
        $badM = $base | ConvertTo-Json | ConvertFrom-Json
        Reject { Assert-CurrentReview $badM $ctx 'final' $threshold $caseDir 'browser-policies-extensions' 0 }
        $tolOk = Assert-CurrentReview $badM $ctx 'final' $threshold $caseDir 'browser-policies-extensions' 600
        Assert ($tolOk.status -eq 'PASS') 'Explicit positive tolerance should accept small mtime skew'

        # NA rules
        $na = [pscustomobject]@{ name='post-reboot-observation'; status='NA'; reason='No reboot required and no PENDING items'; evidence=''; reviewedAt=$now.AddMinutes(-1).ToString('o'); phase='final'; contextId='ctx-1' }
        $naOk = Assert-CurrentReview $na $ctx 'final' $threshold $caseDir 'post-reboot-observation'
        Assert ($naOk.status -eq 'NA' -and $naOk.extra.reason) ($naOk | ConvertTo-Json -Depth 4)
        $naNoReason = $na | ConvertTo-Json | ConvertFrom-Json; $naNoReason.reason = ''
        Reject { Assert-CurrentReview $naNoReason $ctx 'final' $threshold $caseDir 'post-reboot-observation' }
        $naWrongName = $na | ConvertTo-Json | ConvertFrom-Json; $naWrongName.name = 'shell-com-bho'
        Reject { Assert-CurrentReview $naWrongName $ctx 'final' $threshold $caseDir 'shell-com-bho' }

        # NA blocked when latest official run has rebootRequired=true or PENDING items, and when incomplete
        $runId = 'cleanup-run-1'
        $rDir = Join-Path $caseDir $runId
        [void](New-Item -ItemType Directory -Path $rDir -Force)
        $mk = [pscustomobject]@{ caseId='x'; runId=$runId; updatedAt=$now.AddMinutes(-30).ToString('o') }
        [IO.File]::WriteAllText((Join-Path $caseDir 'last-mutation.json'), ($mk | ConvertTo-Json), [Text.Encoding]::UTF8)
        [IO.File]::WriteAllText((Join-Path $rDir 'results.json'), '{"completed":true,"rebootRequired":true,"results":[]}', [Text.Encoding]::UTF8)
        Reject { Assert-CurrentReview $na $ctx 'final' $threshold $caseDir 'post-reboot-observation' }
        [IO.File]::WriteAllText((Join-Path $rDir 'results.json'), '{"completed":true,"rebootRequired":false,"results":[{"status":"PENDING"}]}', [Text.Encoding]::UTF8)
        Reject { Assert-CurrentReview $na $ctx 'final' $threshold $caseDir 'post-reboot-observation' }
        [IO.File]::WriteAllText((Join-Path $rDir 'results.json'), '{"completed":false,"rebootRequired":false,"results":[]}', [Text.Encoding]::UTF8)
        Reject { Assert-CurrentReview $na $ctx 'final' $threshold $caseDir 'post-reboot-observation' }
        [IO.File]::WriteAllText((Join-Path $rDir 'results.json'), '{"completed":true,"rebootRequired":false,"results":[]}', [Text.Encoding]::UTF8)
        $naOk2 = Assert-CurrentReview $na $ctx 'final' $threshold $caseDir 'post-reboot-observation'
        Assert ($naOk2.status -eq 'NA') 'Clean completed run should allow NA'

        # post-reboot-observation PASS: injected LastBootTime must be after last mutation and <= reviewedAt
        $mutTime = [DateTimeOffset]::Parse((Get-Date).ToUniversalTime().AddHours(-2).ToString('o'))
        [IO.File]::WriteAllText((Join-Path $caseDir 'last-mutation.json'), (@{caseId='x';updatedAt=$mutTime.ToString('o')} | ConvertTo-Json), [Text.Encoding]::UTF8)
        $bootTime = $mutTime.AddMinutes(20)
        [IO.File]::SetLastWriteTimeUtc($evPath, $mutTime.AddMinutes(25).UtcDateTime)
        $pr = [pscustomobject]@{ name='post-reboot-observation'; status='PASS'; evidence='review-ev.md'; reviewedAt=$mutTime.AddMinutes(40).ToString('o'); phase='final'; contextId='ctx-1' }
        $prThr = $mutTime.AddMinutes(-10)
        $prOk = Assert-CurrentReview $pr $ctx 'final' $prThr $caseDir 'post-reboot-observation' 0 $bootTime
        Assert ($prOk.status -eq 'PASS') 'Valid post-reboot observation rejected'
        Reject { Assert-CurrentReview $pr $ctx 'final' $prThr $caseDir 'post-reboot-observation' 0 $mutTime.AddMinutes(-5) }
        Reject { Assert-CurrentReview $pr $ctx 'final' $prThr $caseDir 'post-reboot-observation' 0 $mutTime.AddMinutes(50) }
        # last-mutation marker missing -> boot must be after phase threshold
        Remove-Item -LiteralPath (Join-Path $caseDir 'last-mutation.json') -Force
        $prBootAfterThr = $prThr.AddMinutes(10)
        [IO.File]::SetLastWriteTimeUtc($evPath, $prThr.AddMinutes(12).UtcDateTime)
        $pr2 = $pr | ConvertTo-Json | ConvertFrom-Json; $pr2.reviewedAt = $prThr.AddMinutes(30).ToString('o')
        $ok2 = Assert-CurrentReview $pr2 $ctx 'final' $prThr $caseDir 'post-reboot-observation' 0 $prBootAfterThr
        Assert ($ok2.status -eq 'PASS') 'Fallback threshold anchor rejected valid boot'
    }
}

Test-Case 'verify-with-reviewfile-preserves-approved-plan-hash-and-records-evidence-hashes' {
    $sc = New-OrphanScenario
    # Use orphan mocks environment for child verify run (no services/drivers/processes in fixture).
    $fx = [pscustomobject]@{ registryKeys=@(); registryValues=@(); services=@(); drivers=@(); processes=@(); lastBootTime=(Get-Date).ToUniversalTime().AddMinutes(-20).ToString('o') }
    [IO.File]::WriteAllText($sc.dataPath, ($fx | ConvertTo-Json -Depth 12), [Text.Encoding]::UTF8)
    $env:PUP_ORPHAN_FIXTURE = $sc.dataPath
    $plan = New-OrphanPlan $sc.caseDir
    # Remove embedded review fields from plan.json (pure approval object)
    $planObj = [pscustomobject]@{}
    foreach ($p in $plan.PSObject.Properties) {
        if ($p.Name -notin @('manualChecks','reviewContext')) { $planObj | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value }
    }
    $planPath = Join-Path $sc.caseDir 'plan.json'
    [IO.File]::WriteAllText($planPath, ($planObj | ConvertTo-Json -Depth 20), (New-Object Text.UTF8Encoding $false))
    $planShaBefore = Get-TestSha256Hex $planPath

    $rf = [pscustomobject]@{
        caseId = $planObj.caseId; planHash = $planShaBefore;
        reviewContext = $plan.reviewContext; manualChecks = $plan.manualChecks
    }
    $rfPath = Join-Path $sc.caseDir 'review-record.json'
    [IO.File]::WriteAllText($rfPath, ($rf | ConvertTo-Json -Depth 20), (New-Object Text.UTF8Encoding $false))
    $rfSha = Get-TestSha256Hex $rfPath

    $shell = (Get-Process -Id $PID).Path
    $saved = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $out = & $shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $orphanToolDir 'verify-clean.ps1') -Config $planPath -CaseDir $sc.caseDir -ReviewFile $rfPath 2>&1
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $saved }
    Assert ($code -eq 0) ($out -join "`n")
    Assert ((Get-TestSha256Hex $planPath) -eq $planShaBefore) 'Approved plan.json was modified during verify'
    $files = @(Get-ChildItem -LiteralPath $sc.caseDir -Directory -Filter 'verify-*' | Sort-Object Name)
    $summary = [IO.File]::ReadAllText((Join-Path $files[-1].FullName 'results.json')) | ConvertFrom-Json
    Assert ($summary.planHash -eq $planShaBefore -and $summary.reviewFileSha256 -eq $rfSha -and $summary.completed -eq $true) ($summary | ConvertTo-Json -Depth 3)
    $naRes = @($summary.results | Where-Object target -eq 'review:post-reboot-observation')[0]
    Assert ($naRes.status -eq 'NA' -and $summary.skipped -eq 0 -and $summary.errors -eq 0) ($naRes | ConvertTo-Json -Compress)
    $passRes = @($summary.results | Where-Object target -eq 'review:browser-policies-extensions')[0]
    $evPath = Join-Path $sc.caseDir 'evidence.md'
    Assert ($passRes.evidenceSha256 -eq (Get-TestSha256Hex $evPath) -and $passRes.evidenceMtime) ($passRes | ConvertTo-Json -Depth 4)
    Assert ($passRes.detail.Contains('sha256=') -and $passRes.detail.Contains('mtime=')) $passRes.detail

    # Mismatched planHash in review-record -> exit 1 ERROR
    $rf.planHash = '0000000000000000000000000000000000000000000000000000000000000000'
    [IO.File]::WriteAllText($rfPath, ($rf | ConvertTo-Json -Depth 20), (New-Object Text.UTF8Encoding $false))
    try {
        $ErrorActionPreference = 'Continue'
        $out2 = & $shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $orphanToolDir 'verify-clean.ps1') -Config $planPath -CaseDir $sc.caseDir -ReviewFile $rfPath 2>&1
        $code2 = $LASTEXITCODE
    } finally { $ErrorActionPreference = $saved }
    Assert ($code2 -eq 1) ('ReviewFile planHash mismatch must fail: ' + ($out2 -join "`n"))

    # LastWriteTime later than reviewedAt in child run -> SKIP for that check (default tolerance 0)
    $rf.planHash = $planShaBefore
    [IO.File]::WriteAllText($rfPath, ($rf | ConvertTo-Json -Depth 20), (New-Object Text.UTF8Encoding $false))
    [IO.File]::SetLastWriteTimeUtc($evPath, (Get-Date).ToUniversalTime().AddMinutes(10))
    try {
        $ErrorActionPreference = 'Continue'
        $out3 = & $shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $orphanToolDir 'verify-clean.ps1') -Config $planPath -CaseDir $sc.caseDir -ReviewFile $rfPath 2>&1
        $code3 = $LASTEXITCODE
    } finally { $ErrorActionPreference = $saved }
    Assert ($code3 -eq 2) ('Evidence mtime after reviewedAt must SKIP (exit 2): ' + ($out3 -join "`n"))
}

Test-Case 'post-reboot-na-blocked-when-manual-registration-has-reboot-pending' {
    $caseDir = Join-Path $run ('na-manual-gate-' + [guid]::NewGuid().ToString('N').Substring(0,8))
    [void](New-Item -ItemType Directory -Path $caseDir -Force)
    $shell = (Get-Process -Id $PID).Path
    $savedPref2 = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        & $shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $source 'scripts/register-manual-mutation.ps1') -CaseDir $caseDir -CaseId 'gate-case' -Reason 'Manual locked-file scheduling' -RebootRequired -HasPending | Out-Null
        $naRc = $LASTEXITCODE
    } finally { $ErrorActionPreference = $savedPref2 }
    Assert ($naRc -eq 0) 'Registration failed'
    & {
        . (Join-Path $source 'scripts/common.ps1')
        $ctx = [pscustomobject]@{ id='g1'; phase='final' }
        $thr = [DateTimeOffset]::UtcNow.AddHours(-1)
        $na = [pscustomobject]@{ name='post-reboot-observation'; status='NA'; reason='Claim not applicable'; reviewedAt=[DateTimeOffset]::UtcNow.ToString('o'); phase='final'; contextId='g1' }
        Reject { Assert-CurrentReview $na $ctx 'final' $thr $caseDir 'post-reboot-observation' }
    }
}

# -- 5. Collector finished/complete and PASS_WITH_ITEM_ERRORS semantics --

Test-Case 'collector-mid-run-status-not-finished-and-clean-final-complete-true' {
    . Initialize-CollectorFixture @('W','Save','Get-EvidenceHashList','Write-CollectionState','Complete-Collection')
    $OutDir = Join-Path $run ('col-clean-' + [guid]::NewGuid().ToString('N').Substring(0,6))
    [void](New-Item -ItemType Directory -Path $OutDir -Force)
    $sections = New-Object 'System.Collections.Generic.List[object]'
    $script:StartedAt = (Get-Date).ToString('o')
    W 'row-a'; Save 'a.txt'
    $mid = [IO.File]::ReadAllText((Join-Path $OutDir 'collection-status.json')) | ConvertFrom-Json
    Assert ($mid.finished -eq $false -and $mid.complete -eq $false) ('Mid-run status must have finished=false and complete=false: ' + ($mid | ConvertTo-Json -Compress))
    Assert (-not (Test-Path -LiteralPath (Join-Path $OutDir 'collection-done.json'))) 'DONE marker before completion'
    $rc = Complete-Collection
    Assert ($rc -eq 0) 'Complete-Collection should return 0'
    $fin = [IO.File]::ReadAllText((Join-Path $OutDir 'collection-status.json')) | ConvertFrom-Json
    $done = [IO.File]::ReadAllText((Join-Path $OutDir 'collection-done.json')) | ConvertFrom-Json
    Assert ($fin.finished -eq $true -and $fin.complete -eq $true) 'Clean final status must be finished=true, complete=true'
    Assert ($done.finished -eq $true -and $done.complete -eq $true -and $done.errors -eq 0 -and $done.partial -eq 0 -and $done.hashErrors -eq 0) ($done | ConvertTo-Json -Compress)
}

Test-Case 'collector-error-section-done-finished-true-complete-false-and-honest-text' {
    . Initialize-CollectorFixture @('W','Save','Get-EvidenceHashList','Write-CollectionState','Complete-Collection')
    $OutDir = Join-Path $run ('col-err-' + [guid]::NewGuid().ToString('N').Substring(0,6))
    [void](New-Item -ItemType Directory -Path $OutDir -Force)
    $sections = New-Object 'System.Collections.Generic.List[object]'
    $script:StartedAt = (Get-Date).ToString('o')
    $Error.Clear()
    Write-Error 'Simulated permission denied for fixture' -ErrorAction SilentlyContinue
    Save '08-injection-like.txt'
    Assert ($sections[0].status -eq 'ERROR' -and $sections[0].dataState -eq 'ERROR') ('Denied section must be status/dataState ERROR: ' + ($sections[0] | ConvertTo-Json -Compress))
    $txt = [IO.File]::ReadAllText((Join-Path $OutDir '08-injection-like.txt'))
    Assert ($txt.Contains('section acquisition failed or was denied') -and -not $txt.Contains('acquisition succeeded')) 'Misleading acquisition succeeded text still present'
    $rc = Complete-Collection
    Assert ($rc -eq 0) 'Complete-Collection with hashable files writes marker'
    $done = [IO.File]::ReadAllText((Join-Path $OutDir 'collection-done.json')) | ConvertFrom-Json
    Assert ($done.finished -eq $true -and $done.complete -eq $false -and $done.errors -eq 1) ($done | ConvertTo-Json -Compress)
    $st = [IO.File]::ReadAllText((Join-Path $OutDir 'collection-status.json')) | ConvertFrom-Json
    Assert ($st.finished -eq $true -and $st.complete -eq $false -and $st.errors -eq 1) 'Status JSON complete must be false on errors'
}

Test-Case 'collector-pass-with-item-errors-status-resume-and-complete' {
    . Initialize-CollectorFixture @('W','Save','Get-EvidenceHashList','Write-CollectionState','Complete-Collection','Get-ResumePlan','Get-CollectorParameters')
    $OutDir = Join-Path $run ('col-item-' + [guid]::NewGuid().ToString('N').Substring(0,6))
    [void](New-Item -ItemType Directory -Path $OutDir -Force)
    $sections = New-Object 'System.Collections.Generic.List[object]'
    $script:StartedAt = (Get-Date).ToString('o')
    $script:ItemErrors.Add('Fixture: simulated per-item registry value error')
    W 'row1'; Save '06-autostart.txt'
    Assert ($sections[0].status -eq 'PASS_WITH_ITEM_ERRORS' -and @($sections[0].itemErrors).Count -eq 1) ($sections[0] | ConvertTo-Json -Compress)
    W 'row2'; Save '01-clean.txt'
    [void](Complete-Collection)
    $done = [IO.File]::ReadAllText((Join-Path $OutDir 'collection-done.json')) | ConvertFrom-Json
    Assert ($done.complete -eq $true -and $done.errors -eq 0 -and $done.partial -eq 0) 'Item errors should not be counted as section error or partial'

    $prev = [pscustomobject]@{
        computer=$env:COMPUTERNAME; userSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        parameters=(Get-CollectorParameters)
        sections=@([pscustomobject]@{file='06-autostart.txt';status='PASS_WITH_ITEM_ERRORS'},[pscustomobject]@{file='01-clean.txt';status='PASS'})
    }
    $ResumeDir = Join-Path $run ('col-resume-' + [guid]::NewGuid().ToString('N').Substring(0,6))
    [void](New-Item -ItemType Directory -Path $ResumeDir -Force)
    foreach ($fn in @('06-autostart.txt','01-clean.txt','evidence-hashes.json')) { Copy-Item -LiteralPath (Join-Path $OutDir $fn) -Destination $ResumeDir }
    [IO.File]::WriteAllText((Join-Path $ResumeDir 'collection-status.json'), ($prev | ConvertTo-Json -Depth 8), [Text.Encoding]::UTF8)
    $rp = Get-ResumePlan $ResumeDir
    Assert (-not $rp.refused -and (@($rp.skip) -join ',') -eq '06-autostart.txt,01-clean.txt') ('Resume plan must accept PASS_WITH_ITEM_ERRORS: ' + ($rp | ConvertTo-Json -Compress))
}

Test-Case 'collector-partial-counts-vs-disabled-skip-in-complete-flag' {
    . Initialize-CollectorFixture @('W','Save','Get-EvidenceHashList','Write-CollectionState','Complete-Collection')
    $OutDir = Join-Path $run ('col-partial-' + [guid]::NewGuid().ToString('N').Substring(0,6))
    [void](New-Item -ItemType Directory -Path $OutDir -Force)
    $sections = New-Object 'System.Collections.Generic.List[object]'
    $script:StartedAt = (Get-Date).ToString('o')
    W 'p'; Save 'part.txt' $true 'PARTIAL'
    W 'x'; Save 'clean.txt'
    [void](Complete-Collection)
    $d1 = [IO.File]::ReadAllText((Join-Path $OutDir 'collection-done.json')) | ConvertFrom-Json
    Assert ($d1.finished -eq $true -and $d1.complete -eq $false -and $d1.partial -eq 1) ($d1 | ConvertTo-Json -Compress)

    $OutDir = Join-Path $run ('col-skip-' + [guid]::NewGuid().ToString('N').Substring(0,6))
    [void](New-Item -ItemType Directory -Path $OutDir -Force)
    $sections = New-Object 'System.Collections.Generic.List[object]'
    $script:StartedAt = (Get-Date).ToString('o')
    Save 'disabled-opt.txt' $false
    W 'y'; Save 'main.txt'
    Assert ($sections[0].status -eq 'SKIP' -and $sections[0].dataState -eq 'NOT_ENABLED') 'Disabled section must be SKIP/NOT_ENABLED'
    [void](Complete-Collection)
    $d2 = [IO.File]::ReadAllText((Join-Path $OutDir 'collection-done.json')) | ConvertFrom-Json
    Assert ($d2.complete -eq $true -and $d2.partial -eq 0 -and $d2.skipped -eq 1) ($d2 | ConvertTo-Json -Compress)
}


Test-Case 'regkey-double-backslash-and-shared-progid-containers-rejected' {
    . (Join-Path $source 'scripts/common.ps1')
    $bad = @(
        'HKCU:\SOFTWARE\\Classes\exefile',
        'HKLM:\SOFTWARE\WOW6432Node\\Classes\exefile',
        'HKCU:\SOFTWARE\\Vendor',
        'HKCU:\SOFTWARE\Vendor\\Fixture',
        'HKCU:\SOFTWARE\Classes\TypeLib',
        'HKCU:\SOFTWARE\Classes\Interface',
        'HKCU:\SOFTWARE\Classes\AppID',
        'HKCU:\SOFTWARE\Classes\SystemFileAssociations',
        'HKCU:\SOFTWARE\Classes\Record',
        'HKCU:\SOFTWARE\Classes\MIME',
        'HKCU:\SOFTWARE\Classes\WOW6432Node\TypeLib'
    )
    foreach ($b in $bad) {
        $threw = $false
        try { Assert-RegKey $b } catch { $threw = $true }
        Assert $threw "Expected Assert-RegKey rejection: $b"
    }
    # Valid narrow leaves still pass
    Assert-RegKey 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\FixtureApp.exe'
    Assert-RegKey 'HKCU:\SOFTWARE\Classes\FixturePup.ProgID.1'

    # expectedData mismatch after planning blocks deletion (TOCTOU check)
    $kvDir = Join-Path $run ('reg-val-mock-' + [guid]::NewGuid().ToString('N').Substring(0,6))
    [void](New-Item -ItemType Directory -Path $kvDir -Force)
    & {
        function Test-Path { param([string]$LiteralPath) return $true }
        function Get-Item { param([string]$LiteralPath)
            $o = [pscustomobject]@{}
            $o | Add-Member ScriptMethod GetValue { param($n,$d,$opts) return 'CurrentOwner.exe' }
            return $o
        }
        $entry = [pscustomobject]@{ key = 'HKCU:\SOFTWARE\Classes\FixturePup.ProgID.1'; expectedData = 'OriginalOwner.exe' }
        Reject { Assert-PlannedRegKeyValue $entry }
        $entryOk = [pscustomobject]@{ key = 'HKCU:\SOFTWARE\Classes\FixturePup.ProgID.1'; expectedData = 'CurrentOwner.exe' }
        Assert-PlannedRegKeyValue $entryOk
    }
}

Test-Case 'orphan-default-driver-missing-sys-file-is-fail-exit1' {
    # Unit: default path missing -> recorded in problems, never in unknown
    & {
        . (Join-Path $source 'scripts/common.ps1')
        $drvName = 'FixtureAbsentDefaultDrv99'
        function Test-Path { param([string]$LiteralPath,[string]$PathType)
            if ($LiteralPath -like 'HKLM:*') { return $true }
            return $false
        }
        function Get-Item { param([string]$LiteralPath)
            $o = [pscustomobject]@{}
            $o | Add-Member ScriptMethod GetValue { param($n,$d,$opts) return '' }
            return $o
        }
        function Get-CimInstance { param([string]$ClassName)
            if ($ClassName -eq 'Win32_SystemDriver') { return @([pscustomobject]@{ Name=$drvName; DisplayName=$drvName; State='Running'; PathName='' }) }
            return @()
        }
        $s = Get-OrphanServiceDriverScan
        Assert ($s.problems.Count -eq 1 -and $s.problems[0].Contains('MissingDefaultSysDrv') -eq $false -and $s.problems[0].Contains($drvName) -and $s.unknown.Count -eq 0) ($s | ConvertTo-Json -Compress)
    }

    # End-to-end: verify-clean exit code 1 and orphan item FAIL (real Test-Path read-only on nonexistent fixture name)
    $sc = New-OrphanScenario
    $name = 'FixtureAbsentDefaultDrv' + [guid]::NewGuid().ToString('N').Substring(0,8)
    $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
    $fx = [pscustomobject]@{
        registryKeys=@($k); registryValues=@();
        services=@(); drivers=@([pscustomobject]@{ Name=$name; State='Running'; PathName=''; DisplayName='FixtureDefaultMissing' });
        processes=@(); lastBootTime=(Get-Date).ToUniversalTime().ToString('o')
    }
    $res = Invoke-OrphanVerify $sc (New-OrphanPlan $sc.caseDir) $fx
    Assert ($res.code -eq 1) ('Expected exit 1 for missing default driver file: ' + $res.output)
    $orph = @($res.summary.results | Where-Object target -eq 'orphan:running-services-and-drivers')[0]
    Assert ($orph.status -eq 'FAIL' -and $orph.detail.Contains($name + '.sys')) ($orph | ConvertTo-Json -Compress)
    Assert (@($res.summary.results | Where-Object target -eq 'orphan:unknown-services-and-drivers').Count -eq 0) 'Missing default driver must not be listed as unknown INFO'
}

Test-Case 'manual-na-gate-marker-cannot-hide-incomplete-or-pending-official-run' {
    $tmpCase = Join-Path $run ('na-gate-' + [guid]::NewGuid().ToString('N').Substring(0,8))
    [void](New-Item -ItemType Directory -Path $tmpCase -Force)
    & {
        . (Join-Path $source 'scripts/common.ps1')
        $caseDir = $tmpCase
        $now = [DateTimeOffset]::Now
        $ctx = [pscustomobject]@{ id='ctx-1'; phase='final' }
        $na = [pscustomobject]@{ name='post-reboot-observation'; status='NA'; reason='Synthetic NA gate test'; evidence=''; reviewedAt=$now.AddMinutes(-1).ToString('o'); phase='final'; contextId='ctx-1' }
        $mkBase = @{ caseId='x'; computer=$env:COMPUTERNAME; userSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value; updatedAt=$now.AddMinutes(-30).ToString('o') }

        # 1. Script marker runId with missing results.json -> NA rejected
        $m1 = $mkBase.Clone(); $m1.runId = 'cleanup-missing-res'
        [void](New-Item -ItemType Directory -Path (Join-Path $caseDir 'cleanup-missing-res') -Force)
        [IO.File]::WriteAllText((Join-Path $caseDir 'last-mutation.json'), ($m1 | ConvertTo-Json), [Text.Encoding]::UTF8)
        Reject { Assert-CurrentReview $na $ctx 'final' $now.AddHours(-1) $caseDir 'post-reboot-observation' }

        # 2. Manual marker without flags but retained official runId with completed=false -> NA rejected
        $offDir = Join-Path $caseDir 'cleanup-off-inc'
        [void](New-Item -ItemType Directory -Path $offDir -Force)
        [IO.File]::WriteAllText((Join-Path $offDir 'results.json'), '{"completed":false,"rebootRequired":false,"results":[]}', [Text.Encoding]::UTF8)
        $m2 = $mkBase.Clone(); $m2.runId = 'cleanup-off-inc'; $m2.lastChangeKind = 'manual'; $m2.rebootRequired = $false; $m2.hasPending = $false
        [IO.File]::WriteAllText((Join-Path $caseDir 'last-mutation.json'), ($m2 | ConvertTo-Json), [Text.Encoding]::UTF8)
        Reject { Assert-CurrentReview $na $ctx 'final' $now.AddHours(-1) $caseDir 'post-reboot-observation' }

        # 3. Manual marker without flags but official run has rebootRequired=true -> NA rejected
        [IO.File]::WriteAllText((Join-Path $offDir 'results.json'), '{"completed":true,"rebootRequired":true,"results":[]}', [Text.Encoding]::UTF8)
        Reject { Assert-CurrentReview $na $ctx 'final' $now.AddHours(-1) $caseDir 'post-reboot-observation' }

        # 4. Manual marker without flags but official run has PENDING -> NA rejected
        [IO.File]::WriteAllText((Join-Path $offDir 'results.json'), '{"completed":true,"rebootRequired":false,"results":[{"status":"PENDING"}]}', [Text.Encoding]::UTF8)
        Reject { Assert-CurrentReview $na $ctx 'final' $now.AddHours(-1) $caseDir 'post-reboot-observation' }

        # 5. Clean completed official run + clean manual marker -> NA allowed
        [IO.File]::WriteAllText((Join-Path $offDir 'results.json'), '{"completed":true,"rebootRequired":false,"results":[]}', [Text.Encoding]::UTF8)
        $ok = Assert-CurrentReview $na $ctx 'final' $now.AddHours(-1) $caseDir 'post-reboot-observation'
        Assert ($ok.status -eq 'NA') 'Clean manual+official combination must allow NA'

        # 6. No marker at all, but latest official cleanup run completed=false -> NA rejected
        Remove-Item -LiteralPath (Join-Path $caseDir 'last-mutation.json') -Force
        $noMkDir = Join-Path $run ('na-nomk-' + [guid]::NewGuid().ToString('N').Substring(0,6))
        [void](New-Item -ItemType Directory -Path (Join-Path $noMkDir 'cleanup-20261230-100000-000-aaa') -Force)
        $incSub = Join-Path $noMkDir 'cleanup-20261230-100000-000-aaa'
        [IO.File]::WriteAllText((Join-Path $incSub 'results.json'), '{"completed":false,"rebootRequired":false,"results":[]}', [Text.Encoding]::UTF8)
        $caseDir2 = $noMkDir
        & {
            param($cd, $c, $n, $nw)
            . (Join-Path $source 'scripts/common.ps1')
            Reject { Assert-CurrentReview $n $c 'final' $nw.AddHours(-1) $cd 'post-reboot-observation' }
            # Also missing results.json in latest official run dir -> NA rejected
            $d2 = Join-Path $cd 'cleanup-20261231-100000-000-bbb'
            [void](New-Item -ItemType Directory -Path $d2 -Force)
            [IO.File]::SetLastWriteTimeUtc((Join-Path $cd 'cleanup-20261230-100000-000-aaa\results.json'), (Get-Date).ToUniversalTime().AddHours(-2))
            Reject { Assert-CurrentReview $n $c 'final' $nw.AddHours(-1) $cd 'post-reboot-observation' }
        } $caseDir2 $ctx $na $now
    }
}

Test-Case 'anchor-title-only-empty-anchor-and-na-evidence-fields-contract' {
    $tmpCase = Join-Path $run ('anchor-only-' + [guid]::NewGuid().ToString('N').Substring(0,8))
    [void](New-Item -ItemType Directory -Path $tmpCase -Force)
    & {
        . (Join-Path $source 'scripts/common.ps1')
        $caseDir = $tmpCase
        $evPath = Join-Path $caseDir 'plain.md'
        # Contains a plain body line equal to the anchor text, but NO markdown heading for it
        [IO.File]::WriteAllText($evPath, "# RealTitle`n`nPlainBodyAnchor`n", [Text.Encoding]::UTF8)
        $now = [DateTimeOffset]::Now
        [IO.File]::SetLastWriteTimeUtc($evPath, $now.UtcDateTime.AddMinutes(-10))
        $ctx = [pscustomobject]@{ id='ctx-1'; phase='final' }
        $thr = $now.AddHours(-1)
        $rPlain = [pscustomobject]@{ name='browser-policies-extensions'; status='PASS'; evidence='plain.md#PlainBodyAnchor'; reviewedAt=$now.AddMinutes(-2).ToString('o'); phase='final'; contextId='ctx-1' }
        Reject { Assert-CurrentReview $rPlain $ctx 'final' $thr $caseDir 'browser-policies-extensions' 0 }
        $rEmpty = $rPlain | ConvertTo-Json | ConvertFrom-Json; $rEmpty.evidence = 'plain.md#'
        Reject { Assert-CurrentReview $rEmpty $ctx 'final' $thr $caseDir 'browser-policies-extensions' 0 }
        $rReal = $rPlain | ConvertTo-Json | ConvertFrom-Json; $rReal.evidence = 'plain.md#RealTitle'
        $okR = Assert-CurrentReview $rReal $ctx 'final' $thr $caseDir 'browser-policies-extensions' 0
        Assert ($okR.status -eq 'PASS') 'Markdown heading anchor must pass'
        # Case-sensitive anchor match and C# trailing hash not stripped without preceding space
        Assert (-not (Test-EvidenceAnchor ([IO.File]::ReadAllText($evPath)) 'realtitle')) 'Anchor comparison must be case-sensitive'
        Assert (Test-EvidenceAnchor "## Topic C ##`n" 'Topic C') 'Closing hashes preceded by space are stripped'
        Assert (Test-EvidenceAnchor "## Topic C#`n" 'Topic C#') 'Trailing C# without space before hashes must not be stripped'

        # NA without evidence still carries evidenceSha256 and evidenceMtime keys
        $na = [pscustomobject]@{ name='post-reboot-observation'; status='NA'; reason='No reboot needed in synthetic fixture'; evidence=''; reviewedAt=$now.AddMinutes(-1).ToString('o'); phase='final'; contextId='ctx-1' }
        $naOut = Assert-CurrentReview $na $ctx 'final' $thr $caseDir 'post-reboot-observation'
        Assert ($naOut.extra.Keys -contains 'evidenceSha256' -and $naOut.extra.Keys -contains 'evidenceMtime') 'NA extra must contain both hash/mtime keys'
        Assert ($naOut.extra.evidenceSha256 -eq '' -and $naOut.extra.evidenceMtime -eq '') 'Empty NA evidence fields must be empty strings'

        # Get-BinaryPath prefix and quoting variants
        $sr = $env:SystemRoot
        $cases = @(
            @('"C:\Tools\Demo.exe" /svc', 'C:\Tools\Demo.exe'),
            @('C:\Tools\Demo.exe -k params', 'C:\Tools\Demo.exe'),
            @('\??\C:\Tools\Demo.exe', 'C:\Tools\Demo.exe'),
            @('\SystemRoot\System32\ntdll.dll', (Join-Path $sr 'System32\ntdll.dll')),
            @('SystemRoot\System32\kernel32.dll', (Join-Path $sr 'System32\kernel32.dll')),
            @('\System32\drivers\Beep.sys', (Join-Path $sr 'System32\drivers\Beep.sys')),
            @('System32\drivers\Beep.sys', (Join-Path $sr 'System32\drivers\Beep.sys')),
            @('drivers\Beep.sys', (Join-Path $sr 'System32\drivers\Beep.sys')),
            @('%SystemRoot%\System32\ntdll.dll', (Join-Path $sr 'System32\ntdll.dll')),
            @(([char]92 + [char]92 + '?'+ [char]92 + 'C:\Tools\Demo.exe'), 'C:\Tools\Demo.exe')
        )
        foreach ($pair in $cases) {
            $got = Get-BinaryPath $pair[0]
            Assert ($got -ieq $pair[1]) "Get-BinaryPath '$($pair[0])' => '$got', expected '$($pair[1])'"
        }
        $notPrefix = Get-BinaryPath '\SystemRootFoo\x.exe'
        Assert ($notPrefix -notlike "$sr*") 'SystemRootFoo without separator boundary must not map into SystemRoot'

        # Test-CaseRunCompleted on a finished new-style run dir and transcript containing Results: end line
        $script:PlanHash = 'HASHXYZ'
        $script:PlanBytes = [Text.Encoding]::UTF8.GetBytes('{"schemaVersion":1}')
        $rd = Start-CaseRun $caseDir 'cleanup' (Join-Path $caseDir 'p.json') (Join-Path $source 'scripts/verify-clean.ps1')
        [void](Add-Result 't:1' 'PASS')
        $code = Finish-CaseRun 'cleanup' $false $false
        Assert ($code -eq 0) 'Finish-CaseRun with all PASS should return 0'
        Assert (Test-CaseRunCompleted $rd) 'Finished run directory must satisfy Test-CaseRunCompleted'
        $rJson = [IO.File]::ReadAllText((Join-Path $rd 'results.json')) | ConvertFrom-Json
        $rsJson = [IO.File]::ReadAllText((Join-Path $rd 'run-started.json')) | ConvertFrom-Json
        Assert ($rJson.completed -eq $true -and $rJson.scriptSha256.Length -eq 64 -and $rJson.skillVersion) 'results.json missing scriptSha256/skillVersion'
        Assert (-not $rsJson.PSObject.Properties['completed']) 'run-started.json is a start snapshot and must not carry a stale completed=false field'
        $trText = [IO.File]::ReadAllText((Join-Path $rd 'transcript.txt'))
        Assert ($trText -match '(?m)^Results:\s+\S+') 'Transcript should contain the Results: end line (written before Stop-Transcript)'
    }
}

Test-Case 'baseline-corrupted-json-records-error-and-completes-run' {
    $sc = New-OrphanScenario
    $plan = New-OrphanPlan $sc.caseDir
    $badBase = Join-Path $sc.root 'corrupt-baseline.json'
    [IO.File]::WriteAllText($badBase, '{ this is : not valid json ', [Text.Encoding]::UTF8)
    $fx = [pscustomobject]@{
        registryKeys=@(); registryValues=@(); services=@(); drivers=@(); processes=@()
        lastBootTime = (Get-Date).ToUniversalTime().AddHours(-2).ToString('o')
    }
    $res = Invoke-OrphanVerify $sc $plan $fx @('-BaselineVerifyDir', $badBase)
    Assert ($res.code -eq 1) ('Corrupted baseline should yield exit code 1 (ERROR), got ' + $res.code)
    $oEntry = @($res.summary.results | Where-Object { $_.target -eq 'orphan:running-services-and-drivers' })[0]
    Assert ($oEntry.status -eq 'ERROR' -and $res.summary.completed -eq $true) ($oEntry | ConvertTo-Json -Compress)
    # Legal JSON null / empty array / empty file must also be ERROR (never skip orphan check or exit 0)
    foreach ($payload in @('null', '[]', '')) {
        $badPayloadFile = Join-Path $sc.root ('bad-baseline-' + [guid]::NewGuid().ToString('N').Substring(0,6) + '.json')
        [IO.File]::WriteAllText($badPayloadFile, $payload, [Text.Encoding]::UTF8)
        $rb = Invoke-OrphanVerify $sc (New-OrphanPlan $sc.caseDir) $fx @('-BaselineVerifyDir', $badPayloadFile)
        $oe = @($rb.summary.results | Where-Object { $_.target -eq 'orphan:running-services-and-drivers' })
        Assert ($rb.code -eq 1 -and $oe.Count -eq 1 -and $oe[0].status -eq 'ERROR' -and $rb.summary.completed -eq $true) ("payload=$payload => " + $rb.summary | ConvertTo-Json -Compress)
    }

    # Unknown-only orphans still exit 0 and console explicitly flags INFO items for manual review
    $svchost = Join-Path $sc.binDir 'svchost.exe'
    [IO.File]::WriteAllText($svchost, 'fixture')
    $k2 = 'HKLM:\SYSTEM\CurrentControlSet\Services\UnknownOnlySvc'
    $fx2 = [pscustomobject]@{
        registryKeys=@($k2); registryValues=@([pscustomobject]@{path=$k2;name='ImagePath';data=($svchost + ' -k FixtureGp')});
        services=@([pscustomobject]@{ Name='UnknownOnlySvc'; State='Running'; PathName=$svchost; DisplayName='Fixture' }); drivers=@(); processes=@();
        lastBootTime=(Get-Date).ToUniversalTime().ToString('o')
    }
    $res2 = Invoke-OrphanVerify $sc (New-OrphanPlan $sc.caseDir) $fx2
    Assert ($res2.code -eq 0 -and $res2.output.Contains('unresolved orphan item(s) listed as INFO')) $res2.output
}


Test-Case 'register-manual-mutation-explicit-caseid-planhash-params-not-overwritten' {
    $newCase = Join-Path $run ('regm-fresh-' + [guid]::NewGuid().ToString('N').Substring(0,6))
    [void](New-Item -ItemType Directory -Path $newCase -Force)
    $regScript = Join-Path $source 'scripts/register-manual-mutation.ps1'
    $shell = (Get-Process -Id $PID).Path
    $savedPref = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $o = & $shell -NoProfile -ExecutionPolicy Bypass -File $regScript -CaseDir $newCase -CaseId 'explicit-case-id-42' -PlanHash 'EXPLICIT_PLAN_HASH_ABC' -Reason 'Synthetic explicit id test' 2>&1
        $rc = $LASTEXITCODE
    } finally { $ErrorActionPreference = $savedPref }
    Assert ($rc -eq 0) ($o -join "`n")
    $m = [IO.File]::ReadAllText((Join-Path $newCase 'last-mutation.json')) | ConvertFrom-Json
    Assert ($m.caseId -eq 'explicit-case-id-42' -and $m.planHash -eq 'EXPLICIT_PLAN_HASH_ABC') ($m | ConvertTo-Json -Compress)
}
