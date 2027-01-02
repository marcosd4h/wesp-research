#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Exercise selected esptool commands and options.

.DESCRIPTION
  Copy the smoke scripts and esptool.exe to the test system. Use the
  repository layout with ..\rules or place rules\ next to this script.
  Run elevated. SYSTEM hops use scheduled tasks. Each case writes
  stdout plus EXIT= under -OutDir and a TSV/JSON summary.

  Expected results depend on the caller and the signing policy.
  Several cases assume Local System with SeTcbPrivilege and test signing.
  By default, a monitor run fails if it receives no notifications.
  Use --expect-zero to require zero deliveries or --allow-zero to permit them.

.PARAMETER Exe
  Path to esptool.exe. Default: esptool.exe next to this script,
  then C:\tools\esptool.exe.

.PARAMETER Dll
  Path to espclient.dll. Default: C:\Windows\System32\espclient.dll.

.PARAMETER RulesDir
  Rule XML directory. Default: rules\ next to this script (packaged
  layout), then ..\rules (repository layout), then
  C:\tools\esptool-rules.

.PARAMETER OutDir
  Result directory. Default: results\ next to this script.

.PARAMETER SkipIsolated
  Skip exercise --isolated (one child per export).

.PARAMETER SkipHeavy
  Skip diskpart VHD volume mount and dismount pumps.

.PARAMETER DenyOnly
  Run host facts, --help, and the native 33-event Block + EventModify 1..4
  deny matrix only. Used to retest deny scoring without the full suite.
#>
param(
    [string]$Exe,
    [string]$Dll = 'C:\Windows\System32\espclient.dll',
    [string]$RulesDir,
    [string]$OutDir,
    [switch]$SkipIsolated,
    [switch]$SkipHeavy,
    [switch]$DenyOnly
)

$ErrorActionPreference = 'Continue'
$script:Root = $PSScriptRoot
if (-not $script:Root) { $script:Root = (Get-Location).Path }

$evidence = Join-Path $script:Root 'EsptoolSmokeEvidence.ps1'
if (-not (Test-Path -LiteralPath $evidence)) {
    Write-Error 'Smoke evidence helpers missing'
    exit 2
}
. $evidence
function Resolve-Existing([string[]]$Candidates) {
    foreach ($path in $Candidates) {
        if ($path -and (Test-Path -LiteralPath $path)) { return $path }
    }
    return $null
}

function Resolve-RulesDir([string[]]$Candidates) {
    foreach ($path in $Candidates) {
        if (-not $path -or -not (Test-Path -LiteralPath $path)) { continue }
        $xml = @(Get-ChildItem -LiteralPath $path -Filter '*.xml' -ErrorAction SilentlyContinue)
        if ($xml.Count -gt 0) { return $path }
    }
    return $null
}

if (-not $Exe) {
    $Exe = Resolve-Existing @(
        (Join-Path $script:Root 'esptool.exe')
        (Join-Path (Split-Path -Parent $script:Root) 'esptool.exe')
        (Join-Path (Split-Path -Parent $script:Root) 'esptool\build\bin\Release\esptool.exe')
        'C:\tools\esptool.exe'
    )
}
if (-not $RulesDir) {
    $RulesDir = Resolve-RulesDir @(
        (Join-Path $script:Root 'rules')
        (Join-Path $script:Root '..\rules')
        'C:\tools\esptool-rules'
    )
}
if (-not $OutDir) {
    $OutDir = Join-Path $script:Root 'results'
}

if (-not $Exe -or -not (Test-Path -LiteralPath $Exe)) {
    Write-Error 'esptool.exe not found. Pass -Exe or place esptool.exe next to this script.'
    exit 2
}
if (-not $RulesDir -or -not (Test-Path -LiteralPath $RulesDir)) {
    Write-Error 'rules directory not found. Pass -RulesDir or place rules\ next to smoke\.'
    exit 2
}
if (-not (Test-Path -LiteralPath $Dll)) {
    Write-Error ("espclient.dll not found: {0}" -f $Dll)
    exit 2
}

$Exe = (Resolve-Path -LiteralPath $Exe).Path
$RulesDir = (Resolve-Path -LiteralPath $RulesDir).Path
$Dll = (Resolve-Path -LiteralPath $Dll).Path
$OutDir = [System.IO.Path]::GetFullPath($OutDir)

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$script:RewriteDir = Join-Path $OutDir 'rewritten-rules'
New-Item -ItemType Directory -Force -Path $script:RewriteDir | Out-Null
$script:SummaryTsv = Join-Path $OutDir 'summary.tsv'
$script:SummaryJson = Join-Path $OutDir 'summary.json'
$script:CoverageJson = Join-Path $OutDir 'coverage.json'
$script:Cases = New-Object System.Collections.Generic.List[object]
$script:RulesUsed = New-Object 'System.Collections.Generic.HashSet[string]'
$script:ActiveRuleLeaf = ''
Set-Content -LiteralPath $script:SummaryTsv -Value "case`twant`tgot`tverdict`tgroup`tnote" -Encoding UTF8
$script:TaskPrefix = 'Esptool-Smoke-'
$script:Wd = Split-Path -Parent $Exe
if (-not $script:Wd) { $script:Wd = 'C:\tools' }
$script:SkipHeavy = [bool]$SkipHeavy
$script:LastRulesError = ''

function Add-Case {
    param(
        [string]$Name,
        [string]$Want,
        $Got,
        [string]$Group,
        [string]$Note = ''
    )
    if ($Got -is [System.Array]) { $Got = $Got | Select-Object -Last 1 }
    if ($null -eq $Got) { $Got = -1 }
    $Got = [int]$Got
    $verdict = if (Test-SmokeExit $Want $Got) { 'PASS' } else { 'FAIL' }
    if ($Got -lt 0) { $Note = ("$Note runner-failure-or-no-exit").Trim() }
    $row = [pscustomobject]@{
        name      = $Name
        want      = $Want
        got       = $Got
        verdict   = $verdict
        group     = $Group
        note      = $Note
        rule_leaf = [string]$script:ActiveRuleLeaf
    }
    $script:Cases.Add($row)
    $line = "{0}`t{1}`t{2}`t{3}`t{4}`t{5}" -f $Name, $Want, $Got, $verdict, $Group, ($Note -replace "`t", ' ')
    Add-Content -LiteralPath $script:SummaryTsv -Value $line -Encoding UTF8
    Write-Output ("RESULT {0} want={1} got={2} {3} [{4}] {5}" -f $Name, $Want, $Got, $verdict, $Group, $Note)
    $script:ActiveRuleLeaf = ''
}

function Start-SystemCmd {
    param([string]$TaskName, [string]$CmdFile, [switch]$NoPsExec)
    $psexec = $null
    if ($env:ESPTOOL_USE_PSEXEC -and -not $NoPsExec) {
        foreach ($cand in @('C:\tools\PsExec64.exe', (Join-Path $script:Wd 'PsExec64.exe'))) {
            if (Test-Path -LiteralPath $cand) { $psexec = $cand; break }
        }
    }
    if ($psexec) {
        # -d keeps monitor+trigger overlapping. The wrapper writes EXIT=.
        cmd.exe /c "`"$psexec`" -accepteula -nobanner -d -s -w `"$script:Wd`" cmd.exe /c `"$CmdFile`"" | Out-Null
        return
    }
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    $action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument ("/c `"$CmdFile`"") -WorkingDirectory $script:Wd
    $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $TaskName -Action $action -Principal $principal -Settings $settings -Force | Out-Null
    Start-ScheduledTask -TaskName $TaskName | Out-Null
}

function Wait-Out {
    param([string]$Path, [int]$Seconds)
    $deadline = (Get-Date).AddSeconds($Seconds)
    do {
        Start-Sleep -Milliseconds 250
        if (Test-Path -LiteralPath $Path) {
            $text = Get-Content -LiteralPath $Path -Raw -ErrorAction SilentlyContinue
            if ($text -match '(?m)^EXIT=-?\d+[ \t]*\r?\n?\z') { return $true }
        }
    } while ((Get-Date) -lt $deadline)
    return $false
}

function Stop-SmokeTasks {
    Get-ScheduledTask -ErrorAction SilentlyContinue |
        Where-Object { $_.TaskName -like ($script:TaskPrefix + '*') } |
        ForEach-Object {
            Unregister-ScheduledTask -TaskName $_.TaskName -Confirm:$false -ErrorAction SilentlyContinue
        }
}

$script:AltitudeSeq = 710000
function New-UniqueRules {
    param(
        [string]$Src,
        [hashtable]$Replace = @{}
    )
    $script:LastRulesError = ''
    if (-not $Src -or -not (Test-Path -LiteralPath $Src)) {
        $script:LastRulesError = 'rules-src-missing'
        return $null
    }
    if ((Get-Item -LiteralPath $Src).Length -le 0) {
        $script:LastRulesError = 'rules-src-empty'
        return $null
    }
    $leaf = [System.IO.Path]::GetFileNameWithoutExtension($Src)
    $dst = Join-Path $script:RewriteDir ($leaf + '-' + $script:AltitudeSeq + '.xml')
    $name = 'esptool-sm-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
    $alt = [string]$script:AltitudeSeq
    $script:AltitudeSeq += 10
    $text = [System.IO.File]::ReadAllText($Src)
    # Static [regex]::Replace(..., 1) is RegexOptions, not a replace count.
    # Documents with <collections> have multiple name= attributes; only the
    # client identity must change.
    $clientName = [regex]'<client(?<pre>[^>]*)\bname="[^"]+"'
    $text = $clientName.Replace($text, {
            param($match)
            return ('<client{0}name="{1}"' -f $match.Groups['pre'].Value, $name)
        }, 1)
    $altitudeRx = [regex]'altitude="[^"]+"'
    $text = $altitudeRx.Replace($text, ('altitude="{0}"' -f $alt), 1)
    if ($Replace) {
        foreach ($key in $Replace.Keys) {
            $text = $text.Replace([string]$key, [string]$Replace[$key])
        }
    }
    [System.IO.File]::WriteAllText($dst, $text, [System.Text.UTF8Encoding]::new($false))
    $written = ''
    if (Test-Path -LiteralPath $dst) {
        $written = [System.IO.File]::ReadAllText($dst)
    }
    if ((-not $written) -or ($written -notmatch '<esptool\b') -or
        ((Get-Item -LiteralPath $dst).Length -le 0)) {
        $script:LastRulesError = 'rules-rewrite-empty'
        Remove-Item -LiteralPath $dst -Force -ErrorAction SilentlyContinue
        return $null
    }
    if ($null -ne $script:RulesUsed) {
        $srcLeaf = [System.IO.Path]::GetFileName($Src)
        [void]$script:RulesUsed.Add($srcLeaf)
        $script:ActiveRuleLeaf = $srcLeaf
    }
    return $dst
}

function Test-RuleHasFilterChild {
    param([string]$Inner)
    return [bool]($Inner -match '<filter\b' -or $Inner -match '<and\b' -or $Inner -match '<or\b' -or $Inner -match '<xor\b' -or $Inner -match '<not\b')
}

function Test-RuleMatchesBindKind {
    param([string]$Attrs, [string]$Kind)
    $eventType = -1
    $eventName = ''
    if ($Attrs -match 'eventType="(\d+)"') { $eventType = [int]$Matches[1] }
    if ($Attrs -match 'event="([^"]+)"') { $eventName = $Matches[1] }
    switch ($Kind) {
        'process' {
            return ($eventType -eq 1000) -or ($eventName -eq 'ProcessCreate')
        }
        'fileobject' {
            return (($eventType -ge 2000) -and ($eventType -le 2004)) -or
                ($eventName -match '^(Fo|fo_|FileCreate)')
        }
        'registry' {
            return ($eventType -eq 7000) -or ($eventName -ieq 'RegCreateKey')
        }
        default { return $false }
    }
}

function Add-UniqueEqualsFilter {
    param(
        [string]$XmlText,
        [ValidateSet('process', 'fileobject', 'registry')]
        [string]$Kind,
        [string]$Value
    )
    $leaf = switch ($Kind) {
        'process' { '<filter type="10" comparand="1" property="20" value="{0}"/>' -f $Value }
        'fileobject' { '<filter type="6" comparand="1" property="1" value="{0}"/>' -f $Value }
        'registry' { '<filter type="8" comparand="1" property="1" value="{0}"/>' -f $Value }
    }
    $rx = [regex]'(?s)<rule\b(?<attrs>[^>]*?)(?:/>|>(?<inner>.*?)</rule>)'
    $inserted = $false
    $builder = New-Object System.Text.StringBuilder
    $last = 0
    foreach ($match in $rx.Matches($XmlText)) {
        [void]$builder.Append($XmlText.Substring($last, $match.Index - $last))
        $attrs = $match.Groups['attrs'].Value
        $inner = $match.Groups['inner'].Value
        $chunk = $match.Value
        if ((Test-RuleMatchesBindKind $attrs $Kind) -and -not (Test-RuleHasFilterChild $inner)) {
            $chunk = ('<rule{0}>{1}{2}</rule>' -f $attrs, $inner, $leaf)
            $inserted = $true
        }
        [void]$builder.Append($chunk)
        $last = $match.Index + $match.Length
    }
    [void]$builder.Append($XmlText.Substring($last))
    return [pscustomobject]@{
        Text     = $builder.ToString()
        Inserted = $inserted
    }
}

function New-TriggerImage {
    $leaf = 'esptool-sm-trig-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.exe'
    $path = Join-Path $OutDir $leaf
    Copy-Item -LiteralPath 'C:\Windows\System32\cmd.exe' -Destination $path -Force
    return [pscustomobject]@{
        Path     = $path
        Leaf     = $leaf
        NtFilter = ('$nt:' + $path)
        CmdLine  = ('"' + $path + '" /c echo esptool-smoke-process-trigger')
    }
}

function New-RegProbe {
    $leaf = 'esptool-sm-reg-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    return [pscustomobject]@{
        Leaf      = $leaf
        Hkcu      = ('HKCU\Software\' + $leaf)
        Hklm      = ('HKLM\Software\' + $leaf)
        NtMachine = ('\REGISTRY\MACHINE\SOFTWARE\' + $leaf)
    }
}

function Split-CommandLineArgs {
    param([string]$Line)
    $result = New-Object System.Collections.Generic.List[string]
    if ([string]::IsNullOrWhiteSpace($Line)) {
        return ,$result.ToArray()
    }
    $sb = New-Object System.Text.StringBuilder
    $inQuotes = $false
    $hasToken = $false
    for ($i = 0; $i -lt $Line.Length; $i++) {
        $ch = $Line[$i]
        if ($ch -eq '\' -and ($i + 1) -lt $Line.Length -and $Line[$i + 1] -eq '"') {
            [void]$sb.Append('"')
            $hasToken = $true
            $i++
            continue
        }
        if ($ch -eq '"') {
            $inQuotes = -not $inQuotes
            $hasToken = $true
            continue
        }
        if (-not $inQuotes -and [char]::IsWhiteSpace($ch)) {
            if ($hasToken) {
                $result.Add($sb.ToString())
                [void]$sb.Clear()
                $hasToken = $false
            }
            continue
        }
        [void]$sb.Append($ch)
        $hasToken = $true
    }
    if ($hasToken) {
        $result.Add($sb.ToString())
    }
    return ,$result.ToArray()
}

function Invoke-AdminEsp {
    param([string]$Title, [string]$ArgLine)
    Write-Output ""
    Write-Output ("===== admin:" + $Title + " =====")
    if ($null -ne $script:RulesUsed -and $ArgLine -match '--rules(?:\s+|=)(?:"([^"]+)"|(\S+))') {
        $rPath = $(if ($Matches[1]) { $Matches[1] } else { $Matches[2] })
        $rLeaf = ([System.IO.Path]::GetFileName($rPath)) -replace '-\d+(?=\.xml$)', ''
        if (Test-Path -LiteralPath (Join-Path $RulesDir $rLeaf)) {
            [void]$script:RulesUsed.Add($rLeaf)
            $script:ActiveRuleLeaf = $rLeaf
        }
    }
    $stdout = Join-Path $OutDir ("admin_{0}.out" -f $Title)
    Remove-Item -LiteralPath $stdout -Force -ErrorAction SilentlyContinue
    $argArray = @(Split-CommandLineArgs $ArgLine)
    & $Exe @argArray > $stdout 2>&1
    $code = [int]$LASTEXITCODE
    "EXIT=$code" | Add-Content -LiteralPath $stdout
    Get-Content -LiteralPath $stdout -ErrorAction SilentlyContinue | Select-Object -First 12
    return $code
}

function Invoke-SystemEsp {
    param(
        [string]$Title,
        [string]$ArgLine,
        [int]$WaitSeconds = 45,
        [string]$ExpectText = ''
    )
    Write-Output ""
    Write-Output ("===== system:" + $Title + " =====")
    if ($null -ne $script:RulesUsed -and $ArgLine -match '--rules(?:\s+|=)(?:"([^"]+)"|(\S+))') {
        $rPath = $(if ($Matches[1]) { $Matches[1] } else { $Matches[2] })
        $rLeaf = ([System.IO.Path]::GetFileName($rPath)) -replace '-\d+(?=\.xml$)', ''
        if (Test-Path -LiteralPath (Join-Path $RulesDir $rLeaf)) {
            [void]$script:RulesUsed.Add($rLeaf)
            $script:ActiveRuleLeaf = $rLeaf
        }
    }
    $stdout = Join-Path $OutDir ("sys_{0}.out" -f $Title)
    $wrapper = Join-Path $env:TEMP ("esptool_smoke_{0}.cmd" -f $Title)
    Remove-Item -LiteralPath $stdout -Force -ErrorAction SilentlyContinue
    @(
        '@echo off'
        "cd /d `"$script:Wd`""
        "`"$Exe`" $ArgLine > `"$stdout`" 2>&1"
        "echo EXIT=%ERRORLEVEL% >> `"$stdout`""
    ) -join "`r`n" | Set-Content -LiteralPath $wrapper -Encoding ASCII
    $task = $script:TaskPrefix + $Title
    Start-SystemCmd $task $wrapper
    $finished = Wait-Out $stdout $WaitSeconds
    $code = -1
    $text = ''
    if (Test-Path -LiteralPath $stdout) {
        $text = Get-Content -LiteralPath $stdout -Raw
        if ($finished) { $code = Get-SmokeExitCode $text }
        Get-Content -LiteralPath $stdout |
            Select-String -Pattern 'EXIT=|EspRegisterClient|EspCreateRule|EspUpdateRules|received |total |faulted |attribute:|error|fail |ppl:|service |ref created|EspCreateProcess|EspCreateFile|EspCreateRegistry|EspCreateEvent|EspCreateThread|EspCreateDesktop|EspCreateCollection|EspOpenCollection|EspEnumerateCollection|EspQuery|EspIs|not exported|collection |registered-clients |persist-rules |resolved |open-queue ' |
            ForEach-Object { Write-Output $_.Line }
    } else {
        Write-Output 'stdout missing'
    }
    if (!$finished) {
        Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
    }
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $wrapper -Force -ErrorAction SilentlyContinue
    if (!$finished) {
        Write-Output 'runner timeout or missing exit marker'
        return -1
    }
    if ($ArgLine -match '(?:^|\s)--expect-zero(?:\s|$)' -and
        !(Test-SmokeZeroObservation $text)) {
        Write-Output 'missing successful zero-count observation'
        return -1
    }
    if ($ExpectText) {
        if (-not $text -or [string]::IsNullOrWhiteSpace($text)) {
            Write-Output 'expect-text: empty stdout'
            return -1
        }
        if ($text -notmatch $ExpectText) {
            Write-Output ('expect-text missed: ' + $ExpectText)
            return -1
        }
    }
    return [int]$code
}

function Invoke-SystemScript {
    param([string]$Title, [string[]]$BodyLines, [int]$WaitSeconds = 45)
    Write-Output ""
    Write-Output ("===== system-script:" + $Title + " =====")
    $stdout = Join-Path $OutDir ("sys_{0}.out" -f $Title)
    $wrapper = Join-Path $env:TEMP ("esptool_smoke_{0}.cmd" -f $Title)
    Remove-Item -LiteralPath $stdout -Force -ErrorAction SilentlyContinue
    $lines = @('@echo off', "cd /d `"$script:Wd`"") + $BodyLines + @(
        "echo EXIT=%ERRORLEVEL% >> `"$stdout`""
    )
    $lines -join "`r`n" | Set-Content -LiteralPath $wrapper -Encoding ASCII
    $task = $script:TaskPrefix + $Title
    Start-SystemCmd $task $wrapper
    $finished = Wait-Out $stdout $WaitSeconds
    $code = -1
    if (Test-Path -LiteralPath $stdout) {
        $text = Get-Content -LiteralPath $stdout -Raw
        if ($finished) { $code = Get-SmokeExitCode $text }
        Get-Content -LiteralPath $stdout |
            Select-String -Pattern 'EXIT=|attribute:|present |absent |error' |
            ForEach-Object { Write-Output $_.Line }
    } else {
        Write-Output 'stdout missing'
    }
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $wrapper -Force -ErrorAction SilentlyContinue
    return [int]$code
}

function Invoke-TriggerBatch {
    param(
        [string]$TaskTag,
        [string]$CmdFile,
        [string]$OutFile,
        [string[]]$Lines,
        [string]$DoneMarker,
        [string]$ExpectedDeniedHresult = '',
        [switch]$RequireOperation,
        [switch]$DirectAdmin,
        [int]$WaitSec = 25
    )
    if (!$Lines.Count -or @($Lines | Where-Object { [string]::IsNullOrWhiteSpace($_) }).Count) { return $false }
    $innerCmd = $CmdFile + '.inner.cmd'
    Remove-Item -LiteralPath $OutFile, $innerCmd -Force -ErrorAction SilentlyContinue
    $innerBody = @(
        '@echo off'
        "cd /d `"$script:Wd`""
        'if errorlevel 1 exit /b 1'
    ) + @(New-SmokeTriggerSteps $Lines $DoneMarker)
    $innerBody -join "`r`n" | Set-Content -LiteralPath $innerCmd -Encoding ASCII
    $outerBody = @(
        '@echo off'
        "call `"$innerCmd`" >> `"$OutFile`" 2>&1"
        "echo $DoneMarker=%ERRORLEVEL% >> `"$OutFile`""
    )
    $outerBody -join "`r`n" | Set-Content -LiteralPath $CmdFile -Encoding ASCII
    try {
        if ($DirectAdmin) {
            cmd.exe /c "`"$CmdFile`"" | Out-Null
        } else {
            $tName = $script:TaskPrefix + $TaskTag
            Start-SystemCmd $tName $CmdFile -NoPsExec
            $dl = (Get-Date).AddSeconds($WaitSec)
            $raw = ""
            $terminal = '(?m)^' + [regex]::Escape($DoneMarker) + '=-?\d+[ \t]*\r?\n?\z'
            do {
                Start-Sleep -Milliseconds 150
                if (Test-Path -LiteralPath $OutFile) {
                    $raw = Get-Content -LiteralPath $OutFile -Raw -ErrorAction SilentlyContinue
                    if ($raw -match $terminal) { break }
                }
            } while ((Get-Date) -lt $dl)
            if ($raw -notmatch $terminal) {
                Stop-ScheduledTask -TaskName $tName -ErrorAction SilentlyContinue
                Unregister-ScheduledTask -TaskName $tName -Confirm:$false -ErrorAction SilentlyContinue
                return $false
            }
            Unregister-ScheduledTask -TaskName $tName -Confirm:$false -ErrorAction SilentlyContinue
        }
        $result = Get-Content -LiteralPath $OutFile -Raw -ErrorAction SilentlyContinue
        return (Test-SmokeTrigger $result $DoneMarker $Lines.Count $ExpectedDeniedHresult -RequireOperation:$RequireOperation)
    } finally {
        Remove-Item -LiteralPath $CmdFile, $innerCmd -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-MonitorTrigger {
    param(
        [string]$Title,
        [string]$RulesPath,
        [string[]]$TriggerLines,
        [string[]]$NegativeTriggerLines = @(),
        [string]$NegativeHresult = '',
        [int]$DurationMs = 7000,
        [string]$Want = '0',
        [switch]$Iocp,
        [switch]$ExpectZero,
        [string]$StateCallback = '',
        [string]$QueueGuid = '',
        [int]$MaxWorkers = 0,
        [int]$QueueBuffers = 0,
        [switch]$DirectAdminTrigger,
        [string]$ExpectEvent = '',
        [string]$ExpectName = '',
        [string]$ExpectProps = '',
        [hashtable]$Replace = @{},
        [switch]$BindProcessImage,
        [switch]$BindFileObject,
        [switch]$BindRegistry,
        [string]$BindValue = '',
        [string]$BindFileValue = '',
        [string]$BindRegValue = '',
        [int]$MaxNotifications = 0,
        [int]$TriggerDelaySec = 1,
        [string]$ExpectText = ''
    )
    if ($NegativeTriggerLines.Count -gt 0) {
        $control = New-SmokeNegativeControl $PSBoundParameters
        Invoke-MonitorTrigger @control
    }
    Write-Output ""
    Write-Output ("===== monitor:" + $Title + " =====")
    $ruleLeaf = [System.IO.Path]::GetFileName($RulesPath)
    if (!$ExpectZero -and $Want -eq '0' -and $ruleLeaf -like 'filter_*' -and $NegativeTriggerLines.Count -eq 0) {
        Add-Case ("monitor_" + $Title) '0' 1 'monitor' 'missing-negative-control'
        return
    }
    if ($MaxNotifications -le 0) {
        if ($Want -eq '0' -and $ExpectEvent -and ($ExpectEvent -notmatch ',')) {
            $MaxNotifications = 1
        } else {
            $MaxNotifications = 30
        }
    }
    $monOut = Join-Path $OutDir ("mon_{0}.out" -f $Title)
    $monLog = Join-Path $OutDir ("mon_{0}.log" -f $Title)
    $trigOut = Join-Path $OutDir ("trig_{0}.out" -f $Title)
    $monCmd = Join-Path $env:TEMP ("esptool_smoke_mon_{0}.cmd" -f $Title)
    $trigCmd = Join-Path $env:TEMP ("esptool_smoke_trig_{0}.cmd" -f $Title)
    Remove-Item -LiteralPath $monOut, $monLog, $trigOut -Force -ErrorAction SilentlyContinue
    $bindNote = ''
    $unique = New-UniqueRules -Src $RulesPath -Replace $Replace
    if (-not $unique) {
        Add-Case ("monitor_" + $Title) '0' 1 'monitor' $script:LastRulesError
        return
    }
    $xmlText = [System.IO.File]::ReadAllText($unique)
    $bindKinds = @()
    if ($BindProcessImage) { $bindKinds += @{ Kind = 'process'; Value = $BindValue } }
    if ($BindFileObject) {
        $bindKinds += @{ Kind = 'fileobject'; Value = $(if ($BindFileValue) { $BindFileValue } else { $BindValue }) }
    }
    if ($BindRegistry) {
        $bindKinds += @{ Kind = 'registry'; Value = $(if ($BindRegValue) { $BindRegValue } else { $BindValue }) }
    }
    foreach ($bind in $bindKinds) {
        if (-not $bind.Value) {
            Add-Case ("monitor_" + $Title) '0' 1 'monitor' 'bind-missing-value'
            return
        }
        $bound = Add-UniqueEqualsFilter -XmlText $xmlText -Kind $bind.Kind -Value $bind.Value
        $xmlText = $bound.Text
        if ($bound.Inserted) { $bindNote = 'bind-inserted' }
    }
    if ($bindKinds.Count -gt 0) {
        [System.IO.File]::WriteAllText($unique, $xmlText, [System.Text.UTF8Encoding]::new($false))
    }
    $iocpFlag = $(if ($Iocp) { ' --iocp' } else { '' })
    $stateCbFlag = $(if ($StateCallback) { ' --state-callback ' + $StateCallback } else { '' })
    $qGuidFlag = $(if ($QueueGuid) { ' --queue-guid ' + $QueueGuid } else { '' })
    $maxWFlag = $(if ($MaxWorkers -gt 0) { ' --max-workers ' + $MaxWorkers } else { '' })
    $qBufFlag = $(if ($QueueBuffers -gt 0) { ' --queue-buffers ' + $QueueBuffers } else { '' })
    $waitSec = [int]([Math]::Ceiling($DurationMs / 1000.0) + 18)
    $observation = if ($ExpectZero) { ' --expect-zero --json' } else { '' }
    @(
        '@echo off'
        "cd /d `"$script:Wd`""
        "`"$Exe`" --worker monitor$observation --duration $DurationMs --max $MaxNotifications --rules `"$unique`" --no-provision --dll `"$Dll`" --log `"$monLog`"$iocpFlag$stateCbFlag$qGuidFlag$maxWFlag$qBufFlag > `"$monOut`" 2>&1"
        "echo EXIT=%ERRORLEVEL% >> `"$monOut`""
    ) -join "`r`n" | Set-Content -LiteralPath $monCmd -Encoding ASCII

    Start-SystemCmd ($script:TaskPrefix + 'M-' + $Title) $monCmd -NoPsExec
    $armed = $false
    $readyDeadline = (Get-Date).AddSeconds(12)
    do {
        Start-Sleep -Milliseconds 150
        if (Test-Path -LiteralPath $monLog) {
            $lt = Get-Content -LiteralPath $monLog -Raw -ErrorAction SilentlyContinue
            if ($lt -match 'monitor: receive armed') {
                $armed = $true
                break
            }
        }
        if (Test-Path -LiteralPath $monOut) {
            $ot = Get-Content -LiteralPath $monOut -Raw -ErrorAction SilentlyContinue
            if ($ot -and ($ot -match 'EXIT=')) { break }
        }
    } while ((Get-Date) -lt $readyDeadline)
    Start-Sleep -Milliseconds 150

    $triggerOk = $false
    if ($armed) {
        $marker = if ($ExpectZero) { 'NEG_TRIGGER_DONE' } else { 'POS_TRIGGER_DONE' }
        $denied = if ($ExpectZero) { $NegativeHresult } else { '' }
        $triggerOk = Invoke-TriggerBatch -TaskTag ('T-' + $Title) -CmdFile $trigCmd -OutFile $trigOut -Lines $TriggerLines -DoneMarker $marker -DirectAdmin:$DirectAdminTrigger -WaitSec $waitSec -ExpectedDeniedHresult $denied
        if ($ExpectZero) {
            # Require the entire trigger to complete while the receive is active.
            $log = Get-Content -LiteralPath $monLog -Raw -ErrorAction SilentlyContinue
            if (!$log -or $log -match 'notification pump received') { $triggerOk = $false }
        }
    }
    $finished = Wait-Out $monOut $waitSec
    $code = -1
    $note = $(if ($bindNote) { $bindNote } else { '' })
    $text = ''
    if (Test-Path -LiteralPath $monOut) {
        $text = Get-Content -LiteralPath $monOut -Raw
        if ($finished) { $code = Get-SmokeExitCode $text }
        if ($text -match 'received (\d+)') { $note = ($note + ' received=' + $Matches[1]).Trim() }
        $events = [regex]::Matches($text, '(?m)^\[INFO \] notification \d+ id=\d+ [^\r\n]*? event=(\d+)\(') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique
        if ($events) { $note = ($note + ' events=' + ($events -join ',')).Trim() }
        if ($text -match 'pid=(\d+)') { $note = ($note + ' pid=' + $Matches[1]).Trim() }
        if ($text -match 'name=(\S+)') { $note = ($note + ' name=' + $Matches[1]).Trim() }
        if ($text -match 'prop\[([^\]]+)\]') { $note = ($note + ' props=' + $Matches[1]).Trim() }
        if ($text -match 'EspUpdateRules\s+(\S+)') { $note = ($note + ' update=' + $Matches[1]).Trim() }
        Get-Content -LiteralPath $monOut |
            Select-String -Pattern 'EXIT=|received |EspCreateRule|EspUpdateRules|event=|ref created|EspQuery|EspIs|EspCreateProcess|EspCreateFile|EspCreateEvent|not exported|prop\[' |
            ForEach-Object { Write-Output $_.Line }
    }
    if (!$finished) {
        Stop-ScheduledTask -TaskName ($script:TaskPrefix + 'M-' + $Title) -ErrorAction SilentlyContinue
    }
    Unregister-ScheduledTask -TaskName ($script:TaskPrefix + 'M-' + $Title) -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $monCmd -Force -ErrorAction SilentlyContinue

    if (!$armed -or !$triggerOk -or !$finished) {
        $code = -1
        $note = "$note armed=$armed trigger=$triggerOk exit=$finished"
    } elseif ($ExpectZero) {
        if (!(Test-SmokeZeroObservation $text)) {
            $code = 1
            $note += ' incomplete-zero-observation'
        } else {
            $note += ' armed-zero-through-timeout'
        }
    } elseif ((!$ExpectEvent -and !$ExpectName) -or
              !(Test-SmokeDelivery $text $ExpectEvent $ExpectName $ExpectProps)) {
        $code = 1
        $note += " delivery-miss events=$ExpectEvent name=$ExpectName props=$ExpectProps"
    }
    if ($code -eq 0 -and $Want -eq '0' -and $ExpectText) {
        if ($text -notmatch $ExpectText) {
            $code = 1
            $note = ($note + ' text-miss:' + $ExpectText).Trim()
        }
    }
    Add-Case ("monitor_" + $Title) $Want $code 'monitor' $note
    $script:ActiveRuleLeaf = ''
}

function Invoke-SmokeIpcMonitor {
    param([string]$Pipe, [string]$HostOutput)
    $ErrorActionPreference = 'Stop'
    $leaf = 'esptool-ipc-' + [guid]::NewGuid().ToString('N') + '.txt'
    $target = Join-Path $OutDir $leaf
    $out = Join-Path $OutDir 'admin_ipc_monitor.out'
    $client = $null
    $ok = $false
    $note = 'no confirmed delivery'
    $clean = $false
    try {
        $rules = New-UniqueRules (Join-Path $RulesDir 'monitor_fo_create.xml')
        if (!$rules) { throw $script:LastRulesError }
        $value = [Security.SecurityElement]::Escape('$nt:' + $target)
        $bound = Add-UniqueEqualsFilter ([IO.File]::ReadAllText($rules)) 'fileobject' $value
        if (!$bound.Inserted) { throw 'missing IPC file filter' }
        [IO.File]::WriteAllText($rules, $bound.Text, [Text.UTF8Encoding]::new($false))

        # Ignore activity from earlier requests on this foreground service.
        $prior = [string](Get-Content -LiteralPath $HostOutput -Raw)
        $start = [Diagnostics.ProcessStartInfo]::new()
        $start.FileName = $Exe
        $start.Arguments = '--pipe "' + $Pipe + '" ipc monitor "' + $rules + '" --duration 6000 --max 1 --json'
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $client = [Diagnostics.Process]::Start($start)
        $stdout = $client.StandardOutput.ReadToEndAsync()
        $stderr = $client.StandardError.ReadToEndAsync()
        $deadline = (Get-Date).AddSeconds(12)
        $armed = $false
        while (!$client.HasExited -and (Get-Date) -lt $deadline) {
            $current = [string](Get-Content -LiteralPath $HostOutput -Raw)
            if (!$current.StartsWith($prior, [StringComparison]::Ordinal)) { throw 'foreground log reset' }
            $new = $current.Substring($prior.Length)
            if ($new -match '(?m)^\[INFO \] monitor: receive armed\r*$') {
                if ($new -match 'notification pump received' -or $client.HasExited) { break }
                $armed = $true
                $prior = $current
                [IO.File]::Open($target, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write).Dispose()
                break
            }
            Start-Sleep -Milliseconds 100
        }
        if (!$client.WaitForExit(22000)) { throw 'IPC monitor timed out' }
        $text = $stdout.Result.TrimEnd() + [Environment]::NewLine + 'EXIT=' + $client.ExitCode
        Set-Content -LiteralPath $out -Value $text -Encoding UTF8
        Set-Content -LiteralPath ($out + '.err') -Value $stderr.Result -Encoding UTF8
        $log = [string](Get-Content -LiteralPath $HostOutput -Raw)
        $ok = $armed -and $log.StartsWith($prior, [StringComparison]::Ordinal) -and
            (Test-SmokeIpcMonitor $text $log.Substring($prior.Length) $leaf)
        $note = "positional XML, armed=$armed target=$leaf"
    } catch {
        $note = $_.Exception.Message
    } finally {
        try {
            if ($client -and !$client.HasExited) { $client.Kill(); [void]$client.WaitForExit(5000) }
            if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Force }
            $clean = (!$client -or $client.HasExited) -and !(Test-Path -LiteralPath $target)
        } catch {
            $note += ' cleanup failed'
        }
        if ($client) { $client.Dispose() }
    }
    Add-Case 'admin_ipc_monitor' '0' ([int](!$ok)) 'ipc' $note
    Add-Case 'admin_ipc_monitor_cleanup' '0' ([int](!$clean)) 'cleanup' 'IPC monitor process and trigger file'
}

function New-PendingTrigger {
    param([string]$Mode, [string]$ObjectName = '')
    $work = Join-Path $OutDir 'pending'
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    $extra = ''
    if ($ObjectName) { $extra = ' -ObjectName "' + $ObjectName + '"' }
    return "powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-Pending.ps1`" -WorkDir `"$work`" -Mode $Mode$extra"
}

function Invoke-SerializeRules {
    param([string]$Title, [string]$XmlLeaf, [string]$ExpectUpdate = '0x80070057')
    $src = Join-Path $RulesDir $XmlLeaf
    $unique = New-UniqueRules $src
    if (-not $unique) {
        Add-Case $Title '0' 1 'gap' $script:LastRulesError
        $script:ActiveRuleLeaf = ''
        return 1
    }
    $stdout = Join-Path $OutDir ("sys_{0}.out" -f $Title)
    $planCode = Invoke-AdminEsp ($Title + '_plan') "plan --json --rules `"$unique`""
    $planPath = Join-Path $OutDir ("admin_{0}_plan.out" -f $Title)
    $planText = Get-Content -LiteralPath $planPath -Raw -ErrorAction SilentlyContinue
    if (($planCode | Select-Object -Last 1) -ne 0 -or !(Test-SmokePlan $planText)) {
        Add-Case $Title '0' 1 'gap' 'offline plan failed'
        return 1
    }
    $code = Invoke-SystemEsp $Title "--worker rules --json --no-provision --dll `"$Dll`" --rules `"$unique`"" 40
    $text = Get-Content -LiteralPath $stdout -Raw -ErrorAction SilentlyContinue
    $ok = (($code | Select-Object -Last 1) -ge 0) -and
          (Test-SmokeRuleSubmission $planText $text $ExpectUpdate)
    Add-Case $Title '0' ($(if ($ok) { 0 } else { 1 })) 'gap' ("all top-level IDs, expected update " + $ExpectUpdate)
    return $code
}

$denyMatrixScript = Join-Path $script:Root 'Invoke-EsptoolDenyMatrix.ps1'
if (-not (Test-Path -LiteralPath $denyMatrixScript)) {
    Write-Error ("deny matrix script missing: {0}" -f $denyMatrixScript)
    exit 2
}
. $denyMatrixScript
$xmlOnDisk = @(Get-ChildItem -LiteralPath $RulesDir -Filter '*.xml')
$manifestPath = Join-Path $script:Root 'rules.manifest.json'
if (-not (Test-Path -LiteralPath $manifestPath)) {
    Add-Case 'xml_rules_present' '0' 1 'coverage' 'manifest-missing'
} else {
    $xmlWant = [int]((Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json).count)
    $xmlPresentCode = $(if ($xmlOnDisk.Count -eq $xmlWant -and $xmlOnDisk.Count -gt 0) { 0 } else { 1 })
    Add-Case 'xml_rules_present' '0' $xmlPresentCode 'coverage' ('have=' + $xmlOnDisk.Count + ' want=' + $xmlWant)
}

Write-Output '=== host facts ==='
$item = Get-Item -LiteralPath $Exe
Write-Output ("exe={0} bytes={1} mtime={2}" -f $Exe, $item.Length, $item.LastWriteTimeUtc)
Write-Output ("dll={0}" -f $Dll)
Write-Output ("rules={0}" -f $RulesDir)
Get-ChildItem -LiteralPath $RulesDir -Filter '*.xml' | ForEach-Object { Write-Output $_.Name }
Write-Output '=== fltmc ==='
fltmc.exe filters
Get-Service -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like 'esptool-sm*' -or $_.Name -eq 'esptool-smoke-svc' } |
    ForEach-Object {
        Write-Output ("cleanup service " + $_.Name)
        sc.exe stop $_.Name | Out-Null
        sc.exe delete $_.Name | Out-Null
    }
Stop-SmokeTasks

if ($DenyOnly) {
    $code = Invoke-AdminEsp 'help' '--help'
    Add-Case 'cli_help' '0' $code 'cli' '--help'
    Invoke-DenyCoverageSuite
}

if (-not $DenyOnly) {
# ---------------------------------------------------------------------------
# CLI parse and usage
# ---------------------------------------------------------------------------
$code = Invoke-AdminEsp 'help' '--help'
Add-Case 'cli_help' '0' $code 'cli' '--help'
$code = Invoke-AdminEsp 'help_h' '-h'
Add-Case 'cli_help_h' '0' $code 'cli' '-h'
$code = Invoke-AdminEsp 'no_command' ''
Add-Case 'cli_no_command' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'unknown_cmd' 'not-a-command'
Add-Case 'cli_unknown_cmd' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'unknown_opt' 'status --not-an-option'
Add-Case 'cli_unknown_opt' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'helpfulness' 'status --helpfulness'
Add-Case 'cli_helpfulness' '2' $code 'cli' 'must not match --help'
$code = Invoke-AdminEsp 'missing_duration' 'monitor --duration'
Add-Case 'cli_missing_duration' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_dll' 'exports --dll'
Add-Case 'cli_missing_dll' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_rules_eq' 'rules --rules'
Add-Case 'cli_missing_rules' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_max' 'monitor --max'
Add-Case 'cli_missing_max' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_permission' 'connect --permission'
Add-Case 'cli_missing_permission' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_pipe' 'ipc ping --pipe'
Add-Case 'cli_missing_pipe' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_service' 'service install --service'
Add-Case 'cli_missing_service' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_log' 'status --log'
Add-Case 'cli_missing_log' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_level' 'status --level'
Add-Case 'cli_missing_level' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_event_opt' 'capabilities --event'
Add-Case 'cli_missing_event_opt' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_guid' 'unregister --guid'
Add-Case 'cli_missing_guid' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_kind' 'query --kind'
Add-Case 'cli_missing_kind' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_pid' 'refs --pid'
Add-Case 'cli_missing_pid' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_tid' 'refs --tid'
Add-Case 'cli_missing_tid' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_path' 'refs --path'
Add-Case 'cli_missing_path' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_file_id' 'refs --file-id'
Add-Case 'cli_missing_file_id' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_volume' 'refs --volume'
Add-Case 'cli_missing_volume' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_stream' 'refs --stream'
Add-Case 'cli_missing_stream' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_name' 'refs --name'
Add-Case 'cli_missing_name' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_event_id' 'refs --event-id'
Add-Case 'cli_missing_event_id' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_properties' 'query --properties'
Add-Case 'cli_missing_properties' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_supported' 'query --supported'
Add-Case 'cli_missing_supported' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_type' 'collections --type'
Add-Case 'cli_missing_type' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'missing_lifetime' 'collections --lifetime'
Add-Case 'cli_missing_lifetime' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'invalid_type' 'collections --type xyz'
Add-Case 'cli_invalid_type' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'invalid_lifetime' 'collections --lifetime xyz'
Add-Case 'cli_invalid_lifetime' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'invalid_duration' 'monitor --duration xyz'
Add-Case 'cli_invalid_duration' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'invalid_max' 'monitor --max xyz'
Add-Case 'cli_invalid_max' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'conflict_prov_force' 'monitor --no-provision --force-provision'
Add-Case 'cli_conflict_prov_force' '2' $code 'cli' 'rejects --no-provision + --force-provision'
$code = Invoke-AdminEsp 'conflict_prov_perm' 'monitor --no-provision --permission restricted'
Add-Case 'cli_conflict_prov_perm' '2' $code 'cli' 'rejects --no-provision + --permission'
$code = Invoke-AdminEsp 'conflict_hop' 'monitor --no-hop --force-hop'
Add-Case 'cli_conflict_hop' '2' $code 'cli' 'rejects --no-hop + --force-hop'
$code = Invoke-AdminEsp 'dashdash' '-- connect'
Add-Case 'cli_dashdash' '2' $code 'cli' '-- eats the command'
$code = Invoke-AdminEsp 'dll_missing_file' "exports --dll C:\this\does\not\exist\espclient.dll"
Add-Case 'cli_dll_missing_file' '2' $code 'cli' ''
$code = Invoke-AdminEsp 'status_levels_trace' "status --dll `"$Dll`" --level TRACE --verbose -v --json --log `"$OutDir\status_trace.log`""
Add-Case 'cli_status_level_TRACE' '0' $code 'cli' 'case-insensitive log level'
$jsonRaw = ''
$jsonOk = $false
try {
    $rawLines = @(Get-Content -LiteralPath (Join-Path $OutDir 'admin_status_levels_trace.out') | Where-Object { $_ -match '^\s*\{' })
    $jsonRaw = ($rawLines | Select-Object -Last 1).Trim()
    $parsedJson = $jsonRaw | ConvertFrom-Json
    $jsonOk = ($null -ne $parsedJson -and $parsedJson.ok -eq $true -and $parsedJson.command -eq 'status')
} catch {
    $jsonOk = $false
}
Add-Case 'cli_json_rfc8259_parse' '0' ($(if ($jsonOk) { 0 } else { 1 })) 'cli' 'RFC 8259 JSON parsed'
$code = Invoke-AdminEsp 'bad_state_cb' 'monitor --state-callback 50:80'
Add-Case 'cli_invalid_state_callback' '2' $code 'cli' 'rec >= mem rejected fail-closed'
$code = Invoke-AdminEsp 'bad_mvi_guid' 'connect --mvi-guid={12345678-0000-4000-8000-000000000001}'
Add-Case 'cli_invalid_mvi_guid' '2' $code 'cli' 'Data1 != 0x4D564900 rejected fail-closed'
$code = Invoke-AdminEsp 'status_levels_debug' "status --dll `"$Dll`" --level DEBUG"
Add-Case 'cli_status_level_DEBUG' '0' $code 'cli' ''
$code = Invoke-AdminEsp 'status_levels_warn' "status --dll `"$Dll`" --level warn"
Add-Case 'cli_status_level_warn' '0' $code 'cli' ''
$code = Invoke-AdminEsp 'status_levels_error' "status --dll `"$Dll`" --level error"
Add-Case 'cli_status_level_error' '0' $code 'cli' ''
$code = Invoke-AdminEsp 'status_levels_info' "status --dll `"$Dll`" --level info"
Add-Case 'cli_status_level_info' '0' $code 'cli' ''
$code = Invoke-AdminEsp 'status_levels_bogus' "status --dll `"$Dll`" --level not-a-level"
Add-Case 'cli_status_level_unknown' '2' $code 'cli' 'unknown --level rejected fail-closed'
$code = Invoke-AdminEsp 'exports_eq' ("exports --dll=`"" + $Dll + "`"")
Add-Case 'cli_exports_equals_dll' '0' $code 'cli' '--flag=value'
$code = Invoke-AdminEsp 'status_log_eq' ("status --dll `"$Dll`" --log=`"" + $OutDir + '\status_log_eq.log"')
Add-Case 'cli_status_log_eq' '0' $code 'cli' '--log=value'
$code = Invoke-AdminEsp 'status_level_eq' "status --dll `"$Dll`" --level=DEBUG"
Add-Case 'cli_status_level_eq' '0' $code 'cli' '--level=value'
$code = Invoke-AdminEsp 'match_pattern_ok' "match-pattern --dll `"$Dll`" --pattern `"*cmd.exe`" --input `"C:\Windows\System32\CMD.EXE`" --ignore-case"
Add-Case 'admin_match_pattern' '0' $code 'esp' 'offline EspStringMatchesPattern'
$code = Invoke-AdminEsp 'match_pattern_alt' "match-pattern --dll `"$Dll`" --pattern `"notepad.exe|*cmd.exe`" --input `"C:\Windows\System32\CMD.EXE`" --ignore-case"
Add-Case 'admin_match_pattern_alternator' '0' $code 'esp' '|* alternator + --ignore-case'
$code = Invoke-AdminEsp 'match_pattern_nomatch' "match-pattern --dll `"$Dll`" --pattern `"*notepad.exe`" --input `"C:\Windows\System32\CMD.EXE`" --ignore-case"
$nmExit = [int]($code | Select-Object -Last 1)
$nmText = Get-Content -LiteralPath (Join-Path $OutDir 'admin_match_pattern_nomatch.out') -Raw -ErrorAction SilentlyContinue
$nmCode = $(if ($nmExit -eq 0 -and $nmText -match 'matched=false') { 0 } else { 1 })
Add-Case 'admin_match_pattern_nomatch' '0' $nmCode 'esp' 'non-matching pattern emits matched=false'
$code = Invoke-AdminEsp 'ifeo_set_and_clear' 'ifeo-tag esptool_smoke_probe.exe:1'
Add-Case 'admin_ifeo_tag_set' '0' $code 'esp' 'IFEO WespPermissions=1'
$code = Invoke-AdminEsp 'ifeo_clear' 'ifeo-tag esptool_smoke_probe.exe:clear'
Add-Case 'admin_ifeo_tag_clear' '0' $code 'esp' 'IFEO WespPermissions cleared'
$code = Invoke-AdminEsp 'exports_admin' "exports --dll `"$Dll`" --verbose -v"
Add-Case 'admin_exports' '0' $code 'esp' 'no hop'
$code = Invoke-AdminEsp 'status_admin' "status --dll `"$Dll`""
Add-Case 'admin_status' '0' $code 'esp' 'no hop'

# ---------------------------------------------------------------------------
# ppl / token / provision as admin (denied or local)
# ---------------------------------------------------------------------------
$code = Invoke-AdminEsp 'ppl_missing' 'ppl'
Add-Case 'admin_ppl_missing' '2' $code 'ppl' ''
$code = Invoke-AdminEsp 'ppl_unknown' 'ppl not-a-sub'
Add-Case 'admin_ppl_unknown' '2' $code 'ppl' ''
$code = Invoke-AdminEsp 'ppl_status' 'ppl status'
Add-Case 'admin_ppl_status' '0' $code 'ppl' ''

$code = Invoke-AdminEsp 'token_missing' 'token'
Add-Case 'admin_token_missing' '2' $code 'token' ''
$code = Invoke-AdminEsp 'token_unknown' 'token not-a-sub'
Add-Case 'admin_token_unknown' '2' $code 'token' 'argument validation rejects unknown subcommand'
$code = Invoke-AdminEsp 'token_status' 'token status'
Add-Case 'admin_token_status' '0' $code 'token' ''
$code = Invoke-AdminEsp 'token_bad_perm' 'token set not-a-perm'
Add-Case 'admin_token_bad_perm' '2' $code 'token' 'argument validation rejects invalid permission'
$code = Invoke-AdminEsp 'token_set_denied' 'token set restricted'
Add-Case 'admin_token_set_denied' '1' $code 'token' 'admin lacks SYSTEM+TCB'
$code = Invoke-AdminEsp 'token_clear_denied' 'token clear'
Add-Case 'admin_token_clear_denied' '1' $code 'token' ''

$code = Invoke-AdminEsp 'provision_admin' 'provision'
Add-Case 'admin_provision_hop' '1' $code 'provision' 'hop requires SYSTEM+TCB'
$code = Invoke-AdminEsp 'connect_denied' "connect --force-provision --dll `"$Dll`""
Add-Case 'admin_connect_hop' '1' $code 'esp' 'token provisioning requires SYSTEM+TCB'
$code = Invoke-AdminEsp 'query_denied' "query --force-provision --dll `"$Dll`""
Add-Case 'admin_query_hop' '1' $code 'esp' ''
$code = Invoke-AdminEsp 'refs_denied' "refs process --pid self --force-provision --dll `"$Dll`""
Add-Case 'admin_refs_hop' '1' $code 'esp' ''
$code = Invoke-AdminEsp 'collections_denied' "collections --force-provision --dll `"$Dll`""
Add-Case 'admin_collections_hop' '1' $code 'esp' ''
$code = Invoke-AdminEsp 'context_denied' "context --force-provision --dll `"$Dll`""
Add-Case 'admin_context_hop' '1' $code 'esp' ''
$code = Invoke-AdminEsp 'monitor_denied' "monitor --rules `"$RulesDir\monitor_process_create.xml`" --duration 1500 --force-provision --dll `"$Dll`""
Add-Case 'admin_monitor_hop' '1' $code 'monitor' ''
$code = Invoke-AdminEsp 'exercise_denied' "exercise --force-provision --dll `"$Dll`""
Add-Case 'admin_exercise_hop' '1' $code 'esp' ''
$code = Invoke-AdminEsp 'clients_denied' "clients --force-provision --dll `"$Dll`""
Add-Case 'admin_clients_hop' '1' $code 'session' 'hop requires SYSTEM+TCB'
$code = Invoke-AdminEsp 'unregister_denied' "unregister --force-provision --guid $([guid]::NewGuid().ToString('B'))"
Add-Case 'admin_unregister_hop' '1' $code 'session' ''
$code = Invoke-AdminEsp 'enum_rules_denied' "enum-rules --force-provision --dll `"$Dll`""
Add-Case 'admin_enum_rules_hop' '1' $code 'session' ''
$code = Invoke-AdminEsp 'remove_rules_denied' "remove-rules --force-provision --dll `"$Dll`""
Add-Case 'admin_remove_rules_hop' '1' $code 'session' ''
$code = Invoke-AdminEsp 'persist_denied' "persist-rules --force-provision --dll `"$Dll`" --rules `"$RulesDir\persist_process_create_empty_deny.xml`""
Add-Case 'admin_persist_rules_hop' '1' $code 'session' ''
$code = Invoke-AdminEsp 'open_queue_denied' "open-queue --force-provision --dll `"$Dll`""
Add-Case 'admin_open_queue_hop' '1' $code 'session' ''
$code = Invoke-AdminEsp 'trust_denied' "trust --force-provision --dll `"$Dll`""
Add-Case 'admin_trust_hop' '1' $code 'session' ''
$code = Invoke-AdminEsp 'call_one_missing' 'call-one'
Add-Case 'admin_call_one_missing' '2' $code 'esp' 'argument validation returns 2'
$code = Invoke-AdminEsp 'call_one_missing_worker' '--worker call-one'
Add-Case 'admin_call_one_missing_worker' '2' $code 'esp' 'argument validation returns 2'

$code = Invoke-AdminEsp 'rules_missing' 'rules'
Add-Case 'admin_rules_missing_hop' '2' $code 'rules' 'argument validation returns 2'
$code = Invoke-AdminEsp 'ipc_missing' 'ipc'
Add-Case 'admin_ipc_missing' '2' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_unknown' 'ipc not-a-sub'
Add-Case 'admin_ipc_unknown' '2' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_ping_noserver' 'ipc ping'
Add-Case 'admin_ipc_ping_noserver' '1' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_status_noserver' 'ipc status'
Add-Case 'admin_ipc_status_noserver' '1' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_exports_noserver' 'ipc exports'
Add-Case 'admin_ipc_exports_noserver' '1' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_exercise_noserver' 'ipc exercise'
Add-Case 'admin_ipc_exercise_noserver' '1' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_rules_nopath' 'ipc rules'
Add-Case 'admin_ipc_rules_nopath' '2' $code 'ipc' ''
$code = Invoke-AdminEsp 'service_missing' 'service'
Add-Case 'admin_service_missing' '2' $code 'service' ''
$code = Invoke-AdminEsp 'service_unknown' 'service not-a-sub'
Add-Case 'admin_service_unknown' '2' $code 'service' ''

# ---------------------------------------------------------------------------
# SYSTEM: token lifecycle in one process, provision, hop vs worker
# ---------------------------------------------------------------------------
$code = Invoke-SystemEsp 'call_one_missing' '--worker call-one' 20
Add-Case 'sys_call_one_missing' '2' $code 'esp' ''

$code = Invoke-SystemEsp 'token_unknown' 'token not-a-sub' 20
Add-Case 'sys_token_unknown' '2' $code 'token' ''
$code = Invoke-SystemEsp 'token_bad_perm' 'token set not-a-perm' 20
Add-Case 'sys_token_bad_perm' '2' $code 'token' ''
$code = Invoke-SystemEsp 'token_set_r' 'token set restricted' 20
Add-Case 'sys_token_set_restricted' '0' $code 'token' ''
$code = Invoke-SystemEsp 'token_set_full' 'token set full' 20
Add-Case 'sys_token_set_full' '0' $code 'token' ''
$code = Invoke-SystemEsp 'token_set_default' 'token set' 20
Add-Case 'sys_token_set_default' '0' $code 'token' 'default permission'
$code = Invoke-SystemEsp 'token_set_perm_eq' '--permission=restricted token set' 20
Add-Case 'sys_token_set_permission_eq' '0' $code 'token' 'option form, no positional'
$code = Invoke-SystemEsp 'token_set_perm_sp' '--permission restricted token set' 20
Add-Case 'sys_token_set_permission_space' '0' $code 'token' 'space-separated option'
$code = Invoke-SystemEsp 'token_set_perm_full_eq' '--permission=full token set' 20
Add-Case 'sys_token_set_permission_full_eq' '0' $code 'token' ''
$code = Invoke-SystemEsp 'token_clear_fresh' 'token clear' 20
Add-Case 'sys_token_clear_fresh' '1' $code 'token' 'claim is per-process; absent is 0xC0000225'

$code = Invoke-SystemEsp 'provision_noprov_fresh' '--worker provision --no-provision' 20
Add-Case 'sys_provision_noprov_fresh' '1' $code 'provision' 'absent claim is exit 1'

$code = Invoke-SystemScript 'provision_after_set' @(
    "`"$Exe`" token set restricted > `"$OutDir\sys_provision_after_set.out`" 2>&1"
    "if errorlevel 1 goto done"
    "`"$Exe`" --worker provision --permission restricted >> `"$OutDir\sys_provision_after_set.out`" 2>&1"
    ':done'
) 30
Add-Case 'sys_provision_after_set' '0' $code 'provision' ''

$code = Invoke-SystemEsp 'unregister_all' "--worker unregister --all --no-provision --dll `"$Dll`"" 120
Add-Case 'sys_unregister_all' '0' $code 'session' 'clear leftover registered clients'
$code = Invoke-SystemEsp 'exports' "--worker exports --dll `"$Dll`" --verbose --log `"$OutDir\exports.log`"" 30 -ExpectText 'resolved [1-9][0-9]* of [1-9][0-9]*'
Add-Case 'sys_exports' '0' $code 'esp' 'resolved N of M'
$code = Invoke-SystemEsp 'status' "--worker status --dll `"$Dll`" --level info" 30 -ExpectText 'dll:'
Add-Case 'sys_status' '0' $code 'esp' 'dll: line'
$code = Invoke-SystemEsp 'connect_noprov' "--worker connect --no-provision --dll `"$Dll`" --log `"$OutDir\connect_np.log`"" 40 -ExpectText 'ok\s+EspConnectClient\s+0x00000000'
Add-Case 'sys_connect_noprov' '0' $code 'esp' 'after unregister-all'
$code = Invoke-SystemEsp 'connect_restricted' "--worker connect --permission restricted --dll `"$Dll`"" 40
Add-Case 'sys_connect_restricted' '0' $code 'esp' 'test signing admits a restricted claim'
$code = Invoke-SystemEsp 'connect_full' "--worker connect --permission full --dll `"$Dll`"" 40
Add-Case 'sys_connect_full' '0' $code 'esp' 'test signing admits a full claim'
$code = Invoke-SystemEsp 'hop_connect_noprov' "connect --no-provision --dll `"$Dll`" --log `"$OutDir\hop_connect.log`"" 50 -ExpectText 'ok\s+EspConnectClient\s+0x00000000'
Add-Case 'sys_hop_connect_noprov' '0' $code 'esp' 'hop forwards --log; after unregister-all'
$code = Invoke-SystemEsp 'hop_connect_auto' "connect --dll `"$Dll`" --log `"$OutDir\hop_connect_auto.log`"" 50 -ExpectText 'ok\s+EspConnectClient\s+0x00000000'
Add-Case 'sys_hop_connect_auto' '0' $code 'esp' 'auto-no-provision on test-signing without manual flags'
$code = Invoke-SystemEsp 'hop_connect_perm' "connect --permission restricted --dll `"$Dll`"" 50
Add-Case 'sys_hop_connect_permission' '0' $code 'esp' 'hop forwards --permission; test signing admits it'
$code = Invoke-SystemEsp 'hop_provision' 'provision' 40
Add-Case 'sys_hop_provision' '0' $code 'provision' 'worker provisions the token'
$code = Invoke-SystemEsp 'query' "--worker query --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_query' '0' $code 'esp' ''
$code = Invoke-SystemEsp 'hop_query' "query --no-provision --dll `"$Dll`"" 50
Add-Case 'sys_hop_query' '0' $code 'esp' ''
$code = Invoke-SystemEsp 'refs' "--worker refs process --pid self --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_refs' '0' $code 'esp' ''
$code = Invoke-SystemEsp 'hop_refs' "refs process --pid self --no-provision --dll `"$Dll`"" 50
Add-Case 'sys_hop_refs' '0' $code 'esp' ''
$code = Invoke-SystemEsp 'collections' "--worker collections --no-provision --dll `"$Dll`"" 40 -ExpectText 'collection-entries-after-clear 0'
Add-Case 'sys_collections' '0' $code 'esp' 'string create + 0x1 clear verified'
$code = Invoke-SystemEsp 'hop_collections' "collections --no-provision --dll `"$Dll`"" 50
Add-Case 'sys_hop_collections' '0' $code 'esp' ''
$code = Invoke-SystemEsp 'refs_nokind' '--worker refs --no-provision' 20
Add-Case 'sys_refs_missing_kind' '2' $code 'esp' 'argument validation requires a kind'
$code = Invoke-SystemEsp 'refs_props' "--worker refs process --pid self --properties 6 --supported 6 --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_refs_props' '0' $code 'esp' 'create plus query and support probe'
$code = Invoke-SystemEsp 'refs_ctx_set' "--worker refs process --pid self --context-set --context-enum --properties 6,context:1 --supported 6 --no-provision --dll `"$Dll`"" 40 -ExpectText 'event-object-context-keys [1-9]'
Add-Case 'sys_refs_context_set_and_query' '0' $code 'esp' 'event-object context set + enum + context:1 query'
$code = Invoke-SystemEsp 'refs_dup' "--worker refs process --pid self --duplicate --context-enum --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_refs_duplicate' '0' $code 'esp' ''
$code = Invoke-SystemEsp 'refs_file' "--worker refs file --path C:\Windows\System32\ntdll.dll --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_refs_file' '0' $code 'esp' ''
$code = Invoke-SystemEsp 'refs_reg' "--worker refs registry --path HKLM\Software --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_refs_registry' '0' $code 'esp' 'normalize registry path'
$code = Invoke-SystemEsp 'refs_thread' "--worker refs thread --tid self --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_refs_thread' '0' $code 'esp' ''
$code = Invoke-SystemEsp 'refs_desktop' "--worker refs desktop --name Default --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_refs_desktop' '0' $code 'esp' ''
$code = Invoke-SystemEsp 'refs_ptok' "--worker refs process-token --pid self --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_refs_process_token' '0' $code 'esp' ''
$code = Invoke-SystemEsp 'refs_ttok' "--worker refs token --tid self --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_refs_thread_token' '1' $code 'esp' 'SYSTEM task thread has no impersonation token (0x8007051D)'
$code = Invoke-SystemEsp 'refs_stream' "--worker refs stream --path C:\Windows\System32\ntdll.dll --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_refs_stream' '0' $code 'esp' ''
$code = Invoke-SystemEsp 'refs_from_notify_norules' "--worker refs event --from-notify --duration 6000 --max 1 --no-provision --dll `"$Dll`"" 30
Add-Case 'sys_refs_from_notify_norules' '0' $code 'esp' '--from-notify synthesizes default FoCreate notify rule'
$fromNotify = New-UniqueRules (Join-Path $RulesDir 'monitor_process_create_query_process.xml')
$code = Invoke-SystemEsp 'refs_from_notify' "--worker refs event --from-notify --rules `"$fromNotify`" --duration 12000 --max 1 --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_refs_from_notify' '0' $code 'esp' 'ProcessCreate spawn then EspCreateEventObjectReferenceById'
$fromNotifyFo = New-UniqueRules (Join-Path $RulesDir 'monitor_fo_create_query_fileobject.xml')
$code = Invoke-SystemEsp 'refs_from_notify_fo' "--worker refs event --from-notify --rules `"$fromNotifyFo`" --duration 12000 --max 1 --no-provision --dll `"$Dll`"" 40 -ExpectText 'ok\s+EspQueryFileObjectProperties'
Add-Case 'sys_refs_from_notify_fo' '0' $code 'esp' 'FoCreate temp file then EspQueryFileObjectProperties'
$volRaw = (mountvol.exe C:\ /L | Out-String).Trim()
$cVolGuid = ''
if ($volRaw -match '(\{[0-9A-Fa-f\-]{36}\})') { $cVolGuid = $Matches[1] }
if (-not $cVolGuid) {
    Add-Case 'admin_refs_volume' '0' 1 'esp' 'mountvol C:\ GUID missing'
} else {
    $code = [int]((Invoke-AdminEsp 'refs_volume_live' "refs volume --volume $cVolGuid --properties 1,2 --no-provision --dll `"$Dll`"") | Select-Object -Last 1)
    $volTxt = Get-Content -LiteralPath (Join-Path $OutDir 'admin_refs_volume_live.out') -Raw -ErrorAction SilentlyContinue
    Add-Case 'admin_refs_volume' '0' ($(if ($code -eq 0 -and $volTxt -match 'ok\s+EspCreateVolumeReference') { 0 } else { 1 })) 'esp' ('live EspCreateVolumeReference ' + $cVolGuid)
}
$code = [int]((Invoke-AdminEsp 'refs_disk_live' "refs disk --path C: --properties 1,2 --no-provision --dll `"$Dll`"") | Select-Object -Last 1)
$diskTxt = Get-Content -LiteralPath (Join-Path $OutDir 'admin_refs_disk_live.out') -Raw -ErrorAction SilentlyContinue
Add-Case 'admin_refs_disk' '0' ($(if ($code -eq 0 -and $diskTxt -match 'ok\s+EspCreateDiskReference') { 0 } else { 1 })) 'esp' 'live EspCreateDiskReference on C:'
$code = [int]((Invoke-AdminEsp 'refs_disk_phys0' "refs disk --path \\.\PhysicalDrive0 --no-provision --dll `"$Dll`"") | Select-Object -Last 1)
$phys0Txt = Get-Content -LiteralPath (Join-Path $OutDir 'admin_refs_disk_phys0.out') -Raw -ErrorAction SilentlyContinue
$phys0Ok = ($code -eq 0 -and $phys0Txt -match 'ok\s+EspCreateDiskReference') -or ($code -eq 1 -and $phys0Txt -match 'EspCreateDiskReference requires a mounted volume path')
Add-Case 'admin_refs_disk_phys0' '0' ($(if ($phys0Ok) { 0 } else { 1 })) 'esp' 'PhysicalDrive0 succeeds or emits mounted volume path hint'
$code = [int]((Invoke-AdminEsp 'refs_disk_phys_hint' "refs disk --path \\.\PhysicalDrive99 --no-provision --dll `"$Dll`"") | Select-Object -Last 1)
$physTxt = Get-Content -LiteralPath (Join-Path $OutDir 'admin_refs_disk_phys_hint.out') -Raw -ErrorAction SilentlyContinue
Add-Case 'admin_refs_disk_phys_hint' '0' ($(if ($code -eq 1 -and $physTxt -match 'EspCreateDiskReference requires a mounted volume path') { 0 } else { 1 })) 'esp' 'PhysicalDrive99 fails closed with mounted volume path hint'
$ipcHoldOut = Join-Path $OutDir 'refs_ipc_hold.out'
Remove-Item -LiteralPath $ipcHoldOut -Force -ErrorAction SilentlyContinue
$ipcHoldProc = Start-Process -FilePath 'powershell.exe' -ArgumentList @(
    '-NoProfile', '-ExecutionPolicy', 'Bypass',
    '-File', (Join-Path $script:Root 'Trigger-IpcObjects.ps1'),
    '-ObjectName', 'esptool_ref_live', '-HoldSeconds', '8'
) -WindowStyle Hidden -PassThru -RedirectStandardOutput $ipcHoldOut
try {
    $ipcReadyDl = (Get-Date).AddSeconds(6)
    do {
        Start-Sleep -Milliseconds 150
        if ((Test-Path -LiteralPath $ipcHoldOut) -and ((Get-Content -LiteralPath $ipcHoldOut -Raw -ErrorAction SilentlyContinue) -match 'ipc-object holding')) { break }
    } while ((Get-Date) -lt $ipcReadyDl)
    $code = [int]((Invoke-AdminEsp 'refs_pipe_live' "refs pipe --path \\.\pipe\esptool_ref_live --properties 1,2 --no-provision --dll `"$Dll`"") | Select-Object -Last 1)
    $pipeTxt = Get-Content -LiteralPath (Join-Path $OutDir 'admin_refs_pipe_live.out') -Raw -ErrorAction SilentlyContinue
    Add-Case 'admin_refs_pipe' '0' ($(if ($code -eq 0 -and $pipeTxt -match 'ok\s+EspCreatePipeReference') { 0 } else { 1 })) 'esp' 'live EspCreatePipeReference'
    $code = [int]((Invoke-AdminEsp 'refs_mailslot_live' "refs mailslot --path \\.\mailslot\esptool_ref_live --properties 1,2 --no-provision --dll `"$Dll`"") | Select-Object -Last 1)
    $msTxt = Get-Content -LiteralPath (Join-Path $OutDir 'admin_refs_mailslot_live.out') -Raw -ErrorAction SilentlyContinue
    Add-Case 'admin_refs_mailslot' '0' ($(if ($code -eq 0 -and $msTxt -match 'ok\s+EspCreateMailslotReference') { 0 } else { 1 })) 'esp' 'live EspCreateMailslotReference'
} finally {
    if ($null -ne $ipcHoldProc -and -not $ipcHoldProc.HasExited) {
        $ipcHoldProc.WaitForExit(9000) | Out-Null
        if (-not $ipcHoldProc.HasExited) { Stop-Process -Id $ipcHoldProc.Id -Force -ErrorAction SilentlyContinue }
    }
}
$refScratch = Join-Path $OutDir 'esptool_ref_byid_scratch.txt'
Set-Content -LiteralPath $refScratch -Value 'byid-seed' -Encoding ASCII
Set-Content -LiteralPath $refScratch -Stream esptool_ads -Value '1' -Encoding ASCII
$fsUtilOut = (& fsutil.exe file queryfileid $refScratch | Out-String).Trim()
$scratchFileIdHex = ''
if ($fsUtilOut -match '0x([0-9A-Fa-f]{32})') {
    $be = $Matches[1]
    $bytes = for ($bi = 30; $bi -ge 0; $bi -= 2) { $be.Substring($bi, 2) }
    $scratchFileIdHex = ($bytes -join '')
}
if (-not $cVolGuid -or -not $scratchFileIdHex) {
    Add-Case 'admin_refs_file_by_id' '0' 1 'esp' 'missing volume GUID or 128-bit file ID'
    Add-Case 'admin_refs_filestream_by_id' '0' 1 'esp' 'missing volume GUID or 128-bit file ID'
} else {
    $code = [int]((Invoke-AdminEsp 'refs_file_by_id' "refs file --volume $cVolGuid --file-id $scratchFileIdHex --properties 1 --no-provision --dll `"$Dll`"") | Select-Object -Last 1)
    $fIdTxt = Get-Content -LiteralPath (Join-Path $OutDir 'admin_refs_file_by_id.out') -Raw -ErrorAction SilentlyContinue
    Add-Case 'admin_refs_file_by_id' '0' ($(if ($code -eq 0 -and $fIdTxt -match 'ok\s+EspCreateFileReferenceById') { 0 } else { 1 })) 'esp' ('live EspCreateFileReferenceById ' + $scratchFileIdHex)
    $code = [int]((Invoke-AdminEsp 'refs_filestream_by_id' "refs filestream --volume $cVolGuid --file-id $scratchFileIdHex --stream esptool_ads --properties 1,2 --no-provision --dll `"$Dll`"") | Select-Object -Last 1)
    $fsIdTxt = Get-Content -LiteralPath (Join-Path $OutDir 'admin_refs_filestream_by_id.out') -Raw -ErrorAction SilentlyContinue
    Add-Case 'admin_refs_filestream_by_id' '0' ($(if ($code -eq 0 -and $fsIdTxt -match 'ok\s+EspCreateFileStreamReferenceById') { 0 } else { 1 })) 'esp' 'live EspCreateFileStreamReferenceById :esptool_ads'
}
$code = [int]((Invoke-AdminEsp 'refs_event_by_id_missing' "refs event --event-id 999999999 --no-provision --dll `"$Dll`"") | Select-Object -Last 1)
$evIdTxt = Get-Content -LiteralPath (Join-Path $OutDir 'admin_refs_event_by_id_missing.out') -Raw -ErrorAction SilentlyContinue
Add-Case 'admin_refs_event_by_id_missing' '1' ($(if ($code -eq 1 -and $evIdTxt -match 'EspCreateEventObjectReferenceById') { 1 } else { 0 })) 'esp' 'unknown --event-id fails closed via EspCreateEventObjectReferenceById'
$code = Invoke-SystemEsp 'query_kind_proc' "--worker query --kind process --pid self --properties 6 --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_query_kind_process' '0' $code 'esp' ''
$code = Invoke-SystemEsp 'query_ctx_key' "--worker query --kind process --pid self --properties 6,context:1 --supported 6 --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_query_context_key' '0' $code 'esp' 'query --properties context:1 --supported 6'
$code = Invoke-SystemEsp 'query_kind_tok' "--worker query --kind token --pid self --supported 6 --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_query_kind_token' '0' $code 'esp' ''
$code = Invoke-SystemEsp 'query_kind_stream' "--worker query --kind stream --path C:\Windows\System32\ntdll.dll --supported 1 --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_query_kind_stream' '0' $code 'esp' ''
$code = Invoke-SystemEsp 'query_kind_event' "--worker query --kind event --supported 1 --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_query_kind_event' '0' $code 'esp' 'check support for event property 1 without a live property query'
$code = Invoke-SystemEsp 'query_kind_event_nosup' "--worker query --kind event --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_query_kind_event_nosup' '2' $code 'esp' 'event without --supported is usage exit 2'
$code = Invoke-SystemEsp 'query_kind_ktm' "--worker query --kind ktm --supported 1 --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_query_kind_ktm' '0' $code 'esp' 'no create export'
$code = Invoke-SystemEsp 'query_kind_client' "--worker query --kind client --supported 1 --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_query_kind_client' '0' $code 'esp' ''
$code = Invoke-SystemEsp 'query_kind_client_noprops' "--worker query --kind client --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_query_kind_client_noprops' '2' $code 'esp' 'client without --properties/--supported is usage exit 2'
$code = Invoke-SystemEsp 'query_kind_rko' "--worker query --kind registry-key-object --supported 1 --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_query_kind_rko' '0' $code 'esp' 'no create export'
$code = Invoke-SystemEsp 'coll_type1' "--worker collections --type 1 --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_collections_type1' '0' $code 'esp' 'integer create'
$code = Invoke-SystemEsp 'coll_type2_enum' "--worker collections --type 2 --enum-ids --lifetime 1 --open --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_collections_type2_enum_open' '0' $code 'esp' 'string create, enum-ids, open same session'
$code = Invoke-SystemEsp 'coll_type3' "--worker collections --type 3 --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_collections_type3' '0' $code 'esp' 'binary create'
$code = Invoke-SystemEsp 'coll_signed_int64' "--worker collections --type 1 --collection-id `{70200081-0000-4000-8000-000000000081`} --collection-lifetime 1 --collection-add -42 --collection-add -1 --collection-add 7 --collection-remove -42 --enum-ids --no-provision --dll `"$Dll`"" 40 -ExpectText 'EspUpdateCollection\s+0x00000000'
Add-Case 'sys_collections_signed_int64_ops' '0' $code 'esp' 'signed INT64 --collection-add/-remove + custom --collection-id'
$code = Invoke-SystemEsp 'coll_literal_str' "--worker collections --type 2 --no-pattern-match --case-sensitive --collection-add `"Foo*Bar`" --collection-add `"Baz`" --collection-remove `"Baz`" --replace-all --no-provision --dll `"$Dll`"" 40 -ExpectText 'EspUpdateCollection\s+0x00000000'
Add-Case 'sys_collections_literal_string_flags' '0' $code 'esp' '--no-pattern-match --case-sensitive --replace-all'
$code = Invoke-SystemEsp 'coll_str_flags_raw' "--worker collections --type 2 --collection-string-flags 1 --collection-add `"CaseOnly`" --no-provision --dll `"$Dll`"" 40 -ExpectText 'EspUpdateCollection\s+0x00000000'
Add-Case 'sys_collections_string_flags_raw' '0' $code 'esp' '--collection-string-flags 1 (CASE_SENSITIVE only)'
$code = Invoke-SystemEsp 'context' "--worker context --no-provision --dll `"$Dll`"" 40
Add-Case 'sys_context' '0' $code 'esp' ''
$code = Invoke-SystemEsp 'hop_context' "context --no-provision --dll `"$Dll`"" 50
Add-Case 'sys_hop_context' '0' $code 'esp' ''
$code = Invoke-SystemEsp 'context_custom_int' "--worker context --context-key 90 --context-value 42 --context-value-type int --context-op create-or-replace --context-lifetime client-session --context-set --context-enum --no-provision --dll `"$Dll`"" 40 -ExpectText 'EspSetClientContextKey\s+0x00000000'
Add-Case 'sys_context_custom_int' '0' $code 'esp' '--context-key/--context-value/--context-value-type int/--context-op/--context-lifetime'
$code = Invoke-SystemEsp 'context_custom_str' "--worker context --context-key 91 --context-value wesp-cli-str --context-value-type string --context-op create --context-set --context-enum --no-provision --dll `"$Dll`"" 40 -ExpectText 'EspSetClientContextKey\s+0x00000000'
Add-Case 'sys_context_custom_string' '0' $code 'esp' '--context-value-type string'
$code = Invoke-SystemEsp 'context_custom_bin' "--worker context --context-key 92 --context-value 01020304 --context-value-type binary --context-op create-or-replace --no-provision --dll `"$Dll`"" 40 -ExpectText 'EspSetClientContextKey\s+0x00000000'
Add-Case 'sys_context_custom_binary' '0' $code 'esp' '--context-value-type binary'
$ctxCliGuid = '{70200084-0000-4000-8000-000000000084}'
$ctxCliRules = New-UniqueRules (Join-Path $RulesDir 'persist_process_create_empty_deny.xml') @{
    '<client ' = ('<client guid="' + $ctxCliGuid + '" ')
}
$script:ActiveRuleLeaf = ''
try {
    $cSeed = [int]((Invoke-SystemEsp 'ctx_cli_seed' "--worker persist-rules --no-provision --rules `"$ctxCliRules`" --dll `"$Dll`"" 40) | Select-Object -Last 1)
    $script:ActiveRuleLeaf = ''
    $cSet = [int]((Invoke-SystemEsp 'ctx_cli_set' "--worker context --guid $ctxCliGuid --context-key 93 --context-value 100 --context-value-type int --context-op create-or-replace --context-lifetime boot-session --no-provision --dll `"$Dll`"" 30 -ExpectText 'EspSetClientContextKey\s+0x00000000') | Select-Object -Last 1)
    $cMod = [int]((Invoke-SystemEsp 'ctx_cli_mod_div' "--worker context --guid $ctxCliGuid --context-key 93 --context-value 4 --context-op modify --context-transform div --context-lifetime boot-session --context-set --context-enum --no-provision --dll `"$Dll`"" 30 -ExpectText 'EspSetClientContextKey\s+0x00000000') | Select-Object -Last 1)
    $cRem = [int]((Invoke-SystemEsp 'ctx_cli_remove' "--worker context --guid $ctxCliGuid --context-key 93 --context-remove --context-lifetime boot-session --no-provision --dll `"$Dll`"" 30 -ExpectText 'EspSetClientContextKey\s+0x00000000') | Select-Object -Last 1)
    Add-Case 'sys_context_custom_modify_and_remove' '0' ($(if ($cSeed -eq 0 -and $cSet -eq 0 -and $cMod -eq 0 -and $cRem -eq 0) { 0 } else { 1 })) 'esp' 'create + --context-op modify --context-transform div + --context-remove'
} finally {
    $cleanupCode = (Invoke-SystemEsp 'ctx_cli_cleanup' "--worker unregister --guid $ctxCliGuid --no-provision --dll `"$Dll`"" 30)
    Add-Case 'ctx_cli_cleanup' '0' $cleanupCode 'cleanup' 'unregister result'
}
$code = Invoke-SystemEsp 'capabilities_all' "--worker capabilities --no-provision --dll `"$Dll`"" 40 -ExpectText 'EspGetEventCapabilities'
Add-Case 'sys_capabilities_all' '0' $code 'esp' '46 active events'
$code = Invoke-SystemEsp 'capabilities_single' "--worker capabilities --event 2000 --no-provision --dll `"$Dll`"" 30 -ExpectText '2000'
Add-Case 'sys_capabilities_single' '0' $code 'esp' '--event 2000'
$code = Invoke-SystemEsp 'queues_enum' "--worker queues --no-provision --dll `"$Dll`"" 30 -ExpectText 'EspEnumerateEventQueueIds'
Add-Case 'sys_queues' '0' $code 'session' 'enumerate event queue IDs'
$code = Invoke-SystemEsp 'queues_clear' "--worker queues --clear-queue --no-provision --dll `"$Dll`"" 30 -ExpectText 'EspClearEventQueue'
Add-Case 'sys_queues_clear' '0' $code 'session' '--clear-queue exercises EspClearEventQueue'
$code = Invoke-SystemEsp 'call_one_ok' "--worker call-one EspIsEventPropertySupported --no-provision --dll `"$Dll`"" 30 -ExpectText '0x00000000'
Add-Case 'sys_call_one_ok' '0' $code 'esp' 'call-one live invocation'
$code = Invoke-SystemEsp 'call_one_unknown' "--worker call-one NotAnEspExport --no-provision --dll `"$Dll`"" 30
Add-Case 'sys_call_one_unknown' '2' $code 'esp' 'unknown export rejected fail-closed'
$eqIdle = New-UniqueRules (Join-Path $RulesDir 'filter_process_create_process_ntpath.xml') @{
    'C:\Windows\System32\cmd.exe' = 'C:\Windows\System32\esptool-idle-no-such.exe'
}
if (-not $eqIdle) {
    Add-Case 'sys_monitor_equals_flags' '0' 1 'monitor' $script:LastRulesError
} else {
    $code = Invoke-SystemEsp 'duration_eq' "--worker monitor --expect-zero --json --duration=1500 --max=2 --rules=`"$eqIdle`" --no-provision --dll `"$Dll`"" 25
    Add-Case 'sys_monitor_equals_flags' '0' $code 'monitor' '--duration= and --max=; armed idle filter'
}

# ---------------------------------------------------------------------------
# rules: every XML
# ---------------------------------------------------------------------------
$sample = Join-Path $RulesDir 'monitor_process_create.xml'
$code = Invoke-AdminEsp 'offline_validate' "validate --json --rules `"$sample`""
$validText = Get-Content -LiteralPath (Join-Path $OutDir 'admin_offline_validate.out') -Raw -ErrorAction SilentlyContinue
$valid = ($code | Select-Object -Last 1) -eq 0 -and (Test-SmokeValidation $validText)
Add-Case 'offline_validate' '0' ([int](!$valid)) 'rules' 'offline validation'
$code = Invoke-AdminEsp 'offline_plan' "plan --json --rules `"$sample`""
$planText = Get-Content -LiteralPath (Join-Path $OutDir 'admin_offline_plan.out') -Raw -ErrorAction SilentlyContinue
$valid = ($code | Select-Object -Last 1) -eq 0 -and (Test-SmokePlan $planText)
Add-Case 'offline_plan' '0' ([int](!$valid)) 'rules' 'offline rule and replacement plan'
$badInput = Join-Path $RulesDir 'fixture_process_create_process_bad_eventtype.xml'
$code = Invoke-AdminEsp 'offline_reject' ('validate --json --rules "' + $badInput + '"')
$badText = Get-Content -LiteralPath (Join-Path $OutDir 'admin_offline_reject.out') -Raw -ErrorAction SilentlyContinue
$rejected = ($code | Select-Object -Last 1) -eq 2 -and (Test-SmokeRejection $badText 'validate')
Add-Case 'offline_reject' '0' ([int](!$rejected)) 'rules' 'exit 2 and invalid argument envelope'
$code = Invoke-SystemEsp 'query_required_pid' "--worker query --kind process --pid self --properties pid --require-all-properties --no-provision --dll `"$Dll`"" 30 -ExpectText 'prop\[Process:6\]'
Add-Case 'sys_query_required_pid' '0' $code 'esp' 'required named process property'
$code = Invoke-SystemEsp 'rules_missing' '--worker rules --no-provision' 20
Add-Case 'sys_rules_missing' '2' $code 'rules' 'missing --rules rejected fail-closed'

$badEvent = New-UniqueRules (Join-Path $RulesDir 'fixture_process_create_process_bad_eventtype.xml')
if (-not $badEvent) {
    Add-Case 'sys_rules_fixture_process_create_process_bad_eventtype' '0' 1 'rules' $script:LastRulesError
} else {
    $code = Invoke-SystemEsp 'rules_bad_eventtype' "--worker rules --no-provision --rules `"$badEvent`" --dll `"$Dll`"" 40
    Add-Case 'sys_rules_fixture_process_create_process_bad_eventtype' '2' $code 'rules' 'non-numeric eventType rejected at parse'
}
$badGuid = New-UniqueRules (Join-Path $RulesDir 'fixture_collection_open_missing_guid.xml')
if (-not $badGuid) {
    Add-Case 'sys_rules_fixture_collection_open_missing_guid' '0' 1 'rules' $script:LastRulesError
} else {
    $code = Invoke-SystemEsp 'rules_bad_guid' "--worker rules --no-provision --rules `"$badGuid`" --dll `"$Dll`"" 40
    Add-Case 'sys_rules_fixture_collection_open_missing_guid' '2' $code 'rules' 'open collection without guid rejected at parse'
}

$hopRules = New-UniqueRules (Join-Path $RulesDir 'monitor_process_create.xml')
$code = Invoke-SystemEsp 'hop_rules' "rules --no-provision --rules `"$hopRules`" --dll `"$Dll`"" 50 -ExpectText 'ok\s+EspUpdateRules\s+0x00000000'
Add-Case 'sys_hop_rules' '0' $code 'rules' 'worker receives --rules'
$eqRules = New-UniqueRules (Join-Path $RulesDir 'monitor_process_create.xml')
$code = Invoke-SystemEsp 'rules_eq' "--worker rules --no-provision --rules=`"$eqRules`" --dll `"$Dll`"" 40 -ExpectText 'ok\s+EspUpdateRules\s+0x00000000'
Add-Case 'sys_rules_equals' '0' $code 'rules' '--rules=value'
$repRules = New-UniqueRules (Join-Path $RulesDir 'monitor_process_create.xml')
$code = Invoke-SystemEsp 'rules_replace_all' "--worker rules --replace-all --no-provision --rules `"$repRules`" --dll `"$Dll`"" 40 -ExpectText 'ok\s+EspUpdateRules\s+0x00000000'
Add-Case 'sys_rules_replace_all' '0' $code 'rules' '--replace-all (REMOVE_ALL_EXISTING 0x1)'
$qOptRules = New-UniqueRules (Join-Path $RulesDir 'monitor_process_create.xml')
$code = Invoke-SystemEsp 'rules_queue_opts' "--worker rules --queue-guid `{70200082-0000-4000-8000-000000000082`} --max-workers 1 --queue-buffers 4 --no-provision --rules `"$qOptRules`" --dll `"$Dll`"" 40 -ExpectText 'ok\s+EspUpdateRules\s+0x00000000'
Add-Case 'sys_rules_queue_opts' '0' $code 'rules' '--queue-guid --max-workers 1 --queue-buffers 4'

$spaceDir = Join-Path $OutDir 'space path test'
New-Item -ItemType Directory -Force -Path $spaceDir | Out-Null
$spaceRuleTmp = New-UniqueRules (Join-Path $RulesDir 'monitor_process_create.xml')
$script:ActiveRuleLeaf = ''
$spaceRules = Join-Path $spaceDir 'space rules test.xml'
$spaceLog = Join-Path $spaceDir 'space log test.log'
Remove-Item -LiteralPath $spaceLog -Force -ErrorAction SilentlyContinue
Copy-Item -LiteralPath $spaceRuleTmp -Destination $spaceRules -Force
$codeSpace = [int]((Invoke-SystemEsp 'rules_space_path' "rules --force-hop --no-provision --dll `"$Dll`" --rules `"$spaceRules`" --log `"$spaceLog`"" 40 -ExpectText 'ok\s+EspUpdateRules\s+0x00000000') | Select-Object -Last 1)
$spaceLogOk = (Test-Path -LiteralPath $spaceLog) -and ((Get-Item -LiteralPath $spaceLog).Length -gt 0)
Add-Case 'sys_rules_space_path' '0' ($(if ($codeSpace -eq 0 -and $spaceLogOk) { 0 } else { 1 })) 'rules' 'spaces in --rules and --log forwarded across worker hop'

$freshRules = New-UniqueRules (Join-Path $RulesDir 'monitor_process_create.xml')
$script:ActiveRuleLeaf = ''
$codeFresh = [int]((Invoke-AdminEsp 'rules_fresh' "rules --fresh --no-provision --dll `"$Dll`" --rules `"$freshRules`"") | Select-Object -Last 1)
$freshTxt = Get-Content -LiteralPath (Join-Path $OutDir 'admin_rules_fresh.out') -Raw -ErrorAction SilentlyContinue
Add-Case 'sys_rules_fresh' '0' ($(if ($codeFresh -eq 0 -and $freshTxt -match 'ok\s+EspUpdateRules\s+0x00000000') { 0 } else { 1 })) 'rules' '--fresh orphan client cleanup before rule install'

$compatRules = New-UniqueRules (Join-Path $RulesDir 'deny_file_create.xml') @{
    '$nt:C:\tools\esptool-deny\file_target.txt' = ('$nt:' + (Join-Path $OutDir 'compat_never_exists.txt'))
}
$script:ActiveRuleLeaf = ''
$compatLog = Join-Path $OutDir 'enforce_compat.log'
Remove-Item -LiteralPath $compatLog -Force -ErrorAction SilentlyContinue
$codeCompat = [int]((Invoke-AdminEsp 'rules_enforce_compat' "rules --enforce-compat --bypass-eventtype --no-provision --dll `"$Dll`" --rules `"$compatRules`" --log `"$compatLog`"") | Select-Object -Last 1)
$compatLogTxt = Get-Content -LiteralPath $compatLog -Raw -ErrorAction SilentlyContinue
Add-Case 'admin_rules_enforce_compat' '0' ($(if ($codeCompat -eq 0 -and $compatLogTxt -match 'deprecated no-op') { 0 } else { 1 })) 'rules' '--enforce-compat and --bypass-eventtype deprecated no-op'

$code = Invoke-AdminEsp 'connect_no_auto_prov' "connect --no-auto-provision --dll `"$Dll`""
Add-Case 'admin_connect_no_auto_prov' '1' $code 'esp' '--no-auto-provision disables test-signing bypass; admin lacks SYSTEM+TCB'
$code = Invoke-SystemEsp 'connect_no_auto_prov' "connect --no-auto-provision --dll `"$Dll`"" 40 -ExpectText 'ok\s+EspConnectClient\s+0x00000000'
Add-Case 'sys_connect_no_auto_prov' '0' $code 'esp' '--no-auto-provision hops and stamps WESP://Permission under SYSTEM'
$code = Invoke-SystemEsp 'connect_force_prov' "connect --force-provision --dll `"$Dll`"" 40 -ExpectText 'ok\s+EspConnectClient\s+0x00000000'
Add-Case 'sys_connect_force_prov' '0' $code 'esp' '--force-provision stamps WESP://Permission under SYSTEM'
$code = [int]((Invoke-AdminEsp 'connect_force_hop' "connect --force-hop --no-provision --dll `"$Dll`"") | Select-Object -Last 1)
$fhopTxt = Get-Content -LiteralPath (Join-Path $OutDir 'admin_connect_force_hop.out') -Raw -ErrorAction SilentlyContinue
Add-Case 'admin_connect_force_hop' '0' ($(if ($code -eq 0 -and $fhopTxt -match 'ok\s+EspConnectClient\s+0x00000000') { 0 } else { 1 })) 'esp' '--force-hop child worker hop'
$code = [int]((Invoke-AdminEsp 'connect_no_hop' "connect --no-hop --no-provision --dll `"$Dll`"") | Select-Object -Last 1)
$nhopTxt = Get-Content -LiteralPath (Join-Path $OutDir 'admin_connect_no_hop.out') -Raw -ErrorAction SilentlyContinue
Add-Case 'admin_connect_no_hop' '0' ($(if ($code -eq 0 -and $nhopTxt -match 'ok\s+EspConnectClient\s+0x00000000') { 0 } else { 1 })) 'esp' '--no-hop in-process connect'
$code = [int]((Invoke-AdminEsp 'connect_no_elevate' "connect --no-elevate --no-provision --dll `"$Dll`"") | Select-Object -Last 1)
$nelevTxt = Get-Content -LiteralPath (Join-Path $OutDir 'admin_connect_no_elevate.out') -Raw -ErrorAction SilentlyContinue
Add-Case 'admin_connect_no_elevate' '0' ($(if ($code -eq 0 -and $nelevTxt -match 'ok\s+EspConnectClient\s+0x00000000') { 0 } else { 1 })) 'esp' '--no-elevate in-process connect'
$code = Invoke-AdminEsp 'connect_clear_attr_denied' "connect --clear-attribute --no-provision --dll `"$Dll`""
Add-Case 'admin_connect_clear_attr_denied' '1' $code 'esp' '--clear-attribute requires SYSTEM+TCB'
$code = [int]((Invoke-SystemEsp 'connect_clear_attr_absent' "--worker connect --clear-attribute --no-provision --dll `"$Dll`"" 25) | Select-Object -Last 1)
$clrAttrTxt = Get-Content -LiteralPath (Join-Path $OutDir 'sys_connect_clear_attr_absent.out') -Raw -ErrorAction SilentlyContinue
Add-Case 'sys_connect_clear_attr_absent' '1' ($(if ($code -eq 1 -and $clrAttrTxt -match '0xC0000225') { 1 } else { 0 })) 'esp' '--clear-attribute returns 0xC0000225 when the claim is absent'
$code = [int]((Invoke-AdminEsp 'connect_client_name_alt' "connect --client-name esptool-custom-smoke --altitude 461230 --no-provision --dll `"$Dll`"") | Select-Object -Last 1)
$cnaTxt = Get-Content -LiteralPath (Join-Path $OutDir 'admin_connect_client_name_alt.out') -Raw -ErrorAction SilentlyContinue
Add-Case 'admin_connect_client_name_altitude' '0' ($(if ($code -eq 0 -and $cnaTxt -match 'ok\s+EspConnectClient\s+0x00000000') { 0 } else { 1 })) 'esp' '--client-name and --altitude overrides'
$code = Invoke-AdminEsp 'call_one_raw_exit' "call-one EspIsEventPropertySupported --raw-exit --no-provision --dll `"$Dll`""
Add-Case 'admin_call_one_raw_exit' '0' $code 'esp' '--raw-exit returns HRESULT S_OK (0)'
$code = Invoke-AdminEsp 'worker_stage_status' "--worker-stage smoke-stage status --dll `"$Dll`""
Add-Case 'admin_worker_stage_status' '0' $code 'cli' '--worker-stage custom stage marker'

try {
    $bootSessRules = New-UniqueRules (Join-Path $RulesDir 'persist_boot_session_notify.xml')
    $codeBs = Invoke-SystemEsp 'boot_session_rules' "--worker rules --no-provision --rules `"$bootSessRules`" --dll `"$Dll`"" 30 -ExpectText 'ok\s+EspUpdateRules\s+0x00000000'
    Add-Case 'sys_rules_boot_session' '0' $codeBs 'rules' 'lifetime=boot-session (2) installed'
} finally {
    $cleanupCode = (Invoke-SystemEsp 'boot_session_cleanup' "--worker unregister --all --no-provision --dll `"$Dll`"" 40)
    Add-Case 'boot_session_cleanup' '0' $cleanupCode 'cleanup' 'unregister result'
}

# ---------------------------------------------------------------------------
# monitor
# ---------------------------------------------------------------------------
$script:Trig = New-TriggerImage
$script:NegTrig = New-TriggerImage
$script:ProcReplace = @{
    '$nt:C:\Windows\System32\cmd.exe' = $script:Trig.NtFilter
    '*cmd.exe'                       = ('*' + $script:Trig.Leaf)
}
$script:TrigCmd = $script:Trig.CmdLine
$script:NegTrigCmd = $script:NegTrig.CmdLine
$regCreate = New-RegProbe
$regQuery = New-RegProbe
$regNt = New-RegProbe
$regNtNeg = New-RegProbe
$regQk = New-RegProbe
$regEk = New-RegProbe
$regDel = New-RegProbe
$regQv = New-RegProbe
$foEqLeaf = 'esptool-sm-fo-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.bin'
$foEqPath = Join-Path $OutDir $foEqLeaf
$foNegLeaf = 'esptool-sm-fo-neg-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.bin'
$foNegPath = Join-Path $OutDir $foNegLeaf

Invoke-MonitorTrigger -Title 'process_create' -RulesPath (Join-Path $RulesDir 'monitor_process_create.xml') -TriggerLines @(
    $script:TrigCmd
) -Want '0' -BindProcessImage -BindValue $script:Trig.NtFilter -ExpectEvent '1000' -ExpectProps 'Process:6,Process:20,Process:1,Process:2'

$idleProcRule = New-UniqueRules (Join-Path $RulesDir 'filter_process_create_process_ntpath.xml') @{
    'C:\Windows\System32\cmd.exe' = 'C:\Windows\System32\esptool-idle-none.exe'
}
$code = Invoke-SystemEsp 'monitor_idle' "--worker monitor --expect-zero --json --duration 1500 --max 2 --rules `"$idleProcRule`" --no-provision --dll `"$Dll`"" 20
Add-Case 'sys_monitor_idle' '0' $code 'monitor' 'armed idle filter through timeout'
$code = Invoke-SystemEsp 'hop_monitor_idle' "monitor --expect-zero --json --duration 1500 --max 2 --rules `"$idleProcRule`" --no-provision --dll `"$Dll`"" 25
Add-Case 'sys_hop_monitor_idle' '0' $code 'monitor' 'hop preserves duration/max/rules'

Invoke-MonitorTrigger -Title 'proc_ntpath' -RulesPath (Join-Path $RulesDir 'filter_process_create_process_ntpath.xml') -NegativeTriggerLines @(
    $script:NegTrigCmd
) -TriggerLines @(
    $script:TrigCmd
) -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000' -ExpectProps 'Process:6,Process:20'

Invoke-MonitorTrigger -Title 'reg_create' -RulesPath (Join-Path $RulesDir 'monitor_reg_create.xml') -TriggerLines @(
    ("reg add " + $regCreate.Hklm + ' /f')
    ("reg delete " + $regCreate.Hklm + ' /f')
) -Want '0' -BindRegistry -BindValue $regCreate.NtMachine -ExpectEvent '7000' -ExpectProps 'RegistryKey:1'

Invoke-MonitorTrigger -Title 'query_registry' -RulesPath (Join-Path $RulesDir 'monitor_reg_create_query_registry.xml') -TriggerLines @(
    ("reg add " + $regQuery.Hklm + ' /f')
    ("reg delete " + $regQuery.Hklm + ' /f')
) -Want '0' -BindRegistry -BindValue $regQuery.NtMachine -ExpectEvent '7000' -ExpectProps 'RegistryKey:1' -ExpectText 'ok\s+EspQueryRegistryKeyProperties'

Invoke-MonitorTrigger -Title 'reg_ntpath' -RulesPath (Join-Path $RulesDir 'filter_reg_create_registry_key_ntpath.xml') -NegativeTriggerLines @(
    ("reg add " + $regNtNeg.Hklm + ' /f')
    ("reg delete " + $regNtNeg.Hklm + ' /f')
) -TriggerLines @(
    ("reg add " + $regNt.Hklm + ' /f')
    ("reg delete " + $regNt.Hklm + ' /f')
) -Want '0' -Replace @{ '\REGISTRY\MACHINE\SOFTWARE\esptool_gap_probe' = $regNt.NtMachine } -ExpectEvent '7000' -ExpectProps 'RegistryKey:1'

Invoke-MonitorTrigger -Title 'reg_querykey' -RulesPath (Join-Path $RulesDir 'monitor_reg_querykey.xml') -TriggerLines @(
    ("reg add " + $regQk.Hklm + ' /f')
    ("reg query " + $regQk.Hklm)
    ("reg delete " + $regQk.Hklm + ' /f')
) -Want '0' -ExpectEvent '7009' -ExpectProps 'RegistryKey:1'

Invoke-MonitorTrigger -Title 'reg_enumkey' -RulesPath (Join-Path $RulesDir 'monitor_reg_enumkey.xml') -TriggerLines @(
    ("reg add " + $regEk.Hklm + ' /f')
    ("reg query " + $regEk.Hklm + ' /k')
    ("reg delete " + $regEk.Hklm + ' /f')
) -Want '0' -ExpectEvent '7013' -ExpectProps 'RegistryKey:1'

Invoke-MonitorTrigger -Title 'thread_start' -RulesPath (Join-Path $RulesDir 'monitor_thread_start.xml') -TriggerLines @(
    "powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-ThreadHandle.ps1`" -SkipDesktop"
) -Want '0' -ExpectEvent '2' -ExpectProps 'Thread:1'

Invoke-MonitorTrigger -Title 'ob_dup' -RulesPath (Join-Path $RulesDir 'monitor_ob_dup.xml') -TriggerLines @(
    "powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-ThreadHandle.ps1`" -SkipDesktop"
) -Want '0' -ExpectEvent '8001'

Invoke-MonitorTrigger -Title 'fs_dir' -RulesPath (Join-Path $RulesDir 'monitor_fs_dir.xml') -TriggerLines @(
    ('dir "' + $script:Trig.Path + '"')
) -Want '0' -ExpectEvent '3004'

Invoke-MonitorTrigger -Title 'iocp_process' -RulesPath (Join-Path $RulesDir 'monitor_process_create.xml') -TriggerLines @(
    $script:TrigCmd
) -Want '0' -Iocp -BindProcessImage -BindValue $script:Trig.NtFilter -ExpectEvent '1000' -ExpectProps 'Process:6,Process:20,Process:1'

Invoke-MonitorTrigger -Title 'state_callback_process' -RulesPath (Join-Path $RulesDir 'monitor_process_create.xml') -TriggerLines @(
    $script:TrigCmd
) -Want '0' -StateCallback '80:50' -BindProcessImage -BindValue $script:Trig.NtFilter -ExpectEvent '1000' -ExpectProps 'Process:6,Process:20'

Invoke-MonitorTrigger -Title 'queue_opts_process' -RulesPath (Join-Path $RulesDir 'monitor_process_create.xml') -TriggerLines @(
    $script:TrigCmd
) -Want '0' -QueueGuid '{70200083-0000-4000-8000-000000000083}' -MaxWorkers 1 -QueueBuffers 4 -BindProcessImage -BindValue $script:Trig.NtFilter -ExpectEvent '1000' -ExpectProps 'Process:6,Process:20'

Invoke-MonitorTrigger -Title 'thread_term' -RulesPath (Join-Path $RulesDir 'monitor_thread_terminate.xml') -TriggerLines @(
    $script:TrigCmd
) -Want '0' -ExpectEvent '3'

Invoke-MonitorTrigger -Title 'reg_delete' -RulesPath (Join-Path $RulesDir 'monitor_reg_delete.xml') -TriggerLines @(
    ("reg add " + $regDel.Hklm + ' /f')
    ("reg delete " + $regDel.Hklm + ' /f')
) -Want '0' -ExpectEvent '7002' -ExpectProps 'RegistryKey:1'

Invoke-MonitorTrigger -Title 'reg_queryvalue' -RulesPath (Join-Path $RulesDir 'monitor_reg_queryvalue.xml') -TriggerLines @(
    ("reg add " + $regQv.Hklm + ' /v Smoke /t REG_SZ /d 1 /f')
    ("reg query " + $regQv.Hklm + ' /v Smoke')
    ("reg delete " + $regQv.Hklm + ' /f')
) -Want '0' -ExpectEvent '7010' -ExpectProps 'RegistryKey:1'

Invoke-MonitorTrigger -Title 'filter_process_create_process_collection' -RulesPath (Join-Path $RulesDir 'filter_process_create_process_collection.xml') -NegativeTriggerLines @(
    $script:NegTrigCmd
) -TriggerLines @(
    $script:TrigCmd
) -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000'

Invoke-MonitorTrigger -Title 'filter_process_create_process_collection_named' -RulesPath (Join-Path $RulesDir 'filter_process_create_process_collection_named.xml') -NegativeTriggerLines @(
    $script:NegTrigCmd
) -TriggerLines @(
    $script:TrigCmd
) -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000'

Invoke-MonitorTrigger -Title 'filter_process_create_process_collection_integer' -RulesPath (Join-Path $RulesDir 'filter_process_create_process_collection_integer.xml') -NegativeTriggerLines @(
    $script:NegTrigCmd
) -TriggerLines @(
    $script:TrigCmd
) -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000'

Invoke-MonitorTrigger -Title 'filter_process_create_process_collection_binary' -RulesPath (Join-Path $RulesDir 'filter_process_create_process_collection_binary.xml') -NegativeTriggerLines @(
    $script:NegTrigCmd
) -TriggerLines @(
    $script:TrigCmd
) -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000'

Invoke-MonitorTrigger -Title 'query_process' -RulesPath (Join-Path $RulesDir 'monitor_process_create_query_process.xml') -TriggerLines @(
    $script:TrigCmd
) -Want '0' -BindProcessImage -BindValue $script:Trig.NtFilter -ExpectEvent '1000' -ExpectProps 'Process:6,Process:13' -ExpectText 'ok\s+EspQueryProcessProperties'

Invoke-MonitorTrigger -Title 'query_event' -RulesPath (Join-Path $RulesDir 'monitor_process_create_query_event.xml') -TriggerLines @(
    $script:TrigCmd
) -Want '0' -BindProcessImage -BindValue $script:Trig.NtFilter -ExpectEvent '1000' -ExpectProps 'Process:6' -ExpectText 'ok\s+EspIsEventPropertySupported'

Invoke-MonitorTrigger -Title 'query_token' -RulesPath (Join-Path $RulesDir 'monitor_process_create_query_token.xml') -TriggerLines @(
    $script:TrigCmd
) -Want '0' -BindProcessImage -BindValue $script:Trig.NtFilter -ExpectEvent '1000' -ExpectProps 'Process:6' -ExpectText 'ok\s+EspQueryTokenProperties'

Invoke-MonitorTrigger -Title 'query_client' -RulesPath (Join-Path $RulesDir 'monitor_process_create_query_client.xml') -TriggerLines @(
    $script:TrigCmd
) -Want '0' -BindProcessImage -BindValue $script:Trig.NtFilter -ExpectEvent '1000' -ExpectProps 'Process:6' -ExpectText 'ok\s+EspQueryClientProperties'

Invoke-MonitorTrigger -Title 'and_process' -RulesPath (Join-Path $RulesDir 'filter_process_create_and_process.xml') -NegativeTriggerLines @(
    $script:NegTrigCmd
) -TriggerLines @(
    $script:TrigCmd
) -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000'

Invoke-MonitorTrigger -Title 'xor_process' -RulesPath (Join-Path $RulesDir 'filter_process_create_xor_process.xml') -NegativeTriggerLines @(
    $script:NegTrigCmd
) -TriggerLines @(
    $script:TrigCmd
) -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000'

Invoke-MonitorTrigger -Title 'process_ntpath_ne' -RulesPath (Join-Path $RulesDir 'filter_process_create_process_ntpath_ne.xml') -NegativeTriggerLines @(
    ('"' + $script:Trig.Path + '" /c echo esptool-ne-neg')
) -TriggerLines @(
    ('"' + $script:Trig.Path + '" /c echo esptool-ne-scope')
) -Want '0' -ExpectEvent '1000'

Invoke-MonitorTrigger -Title 'process_pattern' -RulesPath (Join-Path $RulesDir 'filter_process_create_process_pattern.xml') -NegativeTriggerLines @(
    $script:NegTrigCmd
) -TriggerLines @(
    $script:TrigCmd
) -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000'

Invoke-MonitorTrigger -Title 'process_implicit_and' -RulesPath (Join-Path $RulesDir 'filter_process_create_process_implicit_and.xml') -NegativeTriggerLines @(
    $script:NegTrigCmd
) -TriggerLines @(
    $script:TrigCmd
) -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000'

$trioFo = Join-Path $OutDir ('esptool-sm-trio-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt')
$trioReg = New-RegProbe
Invoke-MonitorTrigger -Title 'create_trio_named' -RulesPath (Join-Path $RulesDir 'monitor_create_trio_named.xml') -TriggerLines @(
    $script:TrigCmd
    ('echo smoke> "' + $trioFo + '"')
    ('reg add ' + $trioReg.Hklm + ' /f')
    ('reg delete ' + $trioReg.Hklm + ' /f')
) -Want '0' -MaxNotifications 15 -DurationMs 4500 -BindProcessImage -BindValue $script:Trig.NtFilter -BindFileObject -BindFileValue ('$nt:' + $trioFo) -BindRegistry -BindRegValue $trioReg.NtMachine -ExpectEvent '1000,2000,7000' -ExpectProps 'Process:6'

Invoke-MonitorTrigger -Title 'query_process_token' -RulesPath (Join-Path $RulesDir 'monitor_process_create_query_process_token.xml') -TriggerLines @(
    $script:TrigCmd
) -Want '0' -BindProcessImage -BindValue $script:Trig.NtFilter -ExpectEvent '1000' -ExpectProps 'Process:6' -ExpectText 'ok\s+EspQueryTokenProperties'

Invoke-MonitorTrigger -Title 'process_type0' -RulesPath (Join-Path $RulesDir 'monitor_process_create_type0.xml') -TriggerLines @(
    ('"' + $script:Trig.Path + '" /c echo esptool-type0-pos')
) -Want '0' -ExpectEvent '1000' -ExpectProps 'Process:6'

Invoke-MonitorTrigger -Title 'fo_equals_win32' -RulesPath (Join-Path $RulesDir 'filter_fo_create_fileobject_equals.xml') -NegativeTriggerLines @(
    "powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-CreateNew.ps1`" -Path `"$foNegPath`""
) -TriggerLines @(
    "powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-CreateNew.ps1`" -Path `"$foEqPath`""
) -Want '0' -Replace @{ '$nt:C:\tools\esptool-gap\fo_equals.txt' = ('$nt:' + $foEqPath) } -ExpectEvent '2000' -ExpectText ([regex]::Escape($foEqLeaf))

Invoke-MonitorTrigger -Title 'fo_equals_neg' -RulesPath (Join-Path $RulesDir 'filter_fo_create_fileobject_equals.xml') -TriggerLines @(
    $script:TrigCmd
) -ExpectZero -DurationMs 2200 -Replace @{ '$nt:C:\tools\esptool-gap\fo_equals.txt' = ('$nt:' + $foNegPath) }

$code = Invoke-SystemEsp 'trust' "--worker trust --no-provision --dll `"$Dll`"" 20
Add-Case 'sys_trust' '0' $code 'session' 'connect-tier'
$code = Invoke-SystemEsp 'trust_mvi' "--worker trust --mvi-guid --ifeo-tag esptool_smoke_probe.exe:1 --no-provision --dll `"$Dll`"" 25
Add-Case 'sys_trust_mvi_guid' '0' $code 'session' '--mvi-guid + --ifeo-tag'
& $Exe ifeo-tag esptool_smoke_probe.exe:clear | Out-Null
$code = Invoke-SystemEsp 'connect_mvi' "--worker connect --mvi-guid=`{4D564900-0000-4000-8000-000000000001`} --no-provision --dll `"$Dll`"" 30 -ExpectText 'ok\s+EspConnectClient\s+0x00000000'
Add-Case 'sys_connect_mvi_guid' '0' $code 'esp' 'explicit --mvi-guid=0x4D564900'
$code = Invoke-SystemEsp 'open_queue' "--worker open-queue --no-provision --dll `"$Dll`"" 20 -ExpectText 'open-queue ok'
Add-Case 'sys_open_queue' '0' $code 'session' ''
$code = Invoke-SystemEsp 'unregister_nopath' '--worker unregister --no-provision' 20
Add-Case 'sys_unregister_missing_guid' '2' $code 'session' 'unregister requires --guid'
$code = Invoke-SystemEsp 'unregister_bad' '--worker unregister --no-provision --guid not-a-guid' 20
Add-Case 'sys_unregister_bad_guid' '2' $code 'session' ''
$code = Invoke-SystemEsp 'unregister_eq' "--worker unregister --no-provision --guid=00000000-0000-0000-0000-000000000000 --dll `"$Dll`"" 20
Add-Case 'sys_unregister_zero_guid_eq' '2' $code 'session' 'reject null GUID'
$code = Invoke-SystemEsp 'unregister_zero' "--worker unregister --no-provision --guid 00000000-0000-0000-0000-000000000000 --dll `"$Dll`"" 20
Add-Case 'sys_unregister_zero_guid' '2' $code 'session' ''
$code = Invoke-SystemEsp 'hop_trust' "trust --no-provision --dll `"$Dll`"" 30
Add-Case 'sys_hop_trust' '0' $code 'session' ''
$code = Invoke-SystemEsp 'hop_enum_rules' "enum-rules --no-provision --dll `"$Dll`"" 30
Add-Case 'sys_hop_enum_rules' '0' $code 'session' ''
$code = Invoke-SystemEsp 'hop_open_queue' "open-queue --no-provision --dll `"$Dll`"" 30
Add-Case 'sys_hop_open_queue' '0' $code 'session' ''
$code = Invoke-SystemEsp 'collections_session' "--worker collections --no-provision --dll `"$Dll`"" 20
Add-Case 'sys_collections_session' '0' $code 'session' 'string collection count 1'
$code = Invoke-SystemEsp 'unregister_before_persist' "--worker unregister --all --no-provision --dll `"$Dll`"" 120
Add-Case 'sys_unregister_before_persist' '0' $code 'session' 'clear leftover clients before persist'
$persistClientGuid = '{70200099-0000-4000-8000-000000000099}'
$persistRules = New-UniqueRules (Join-Path $RulesDir 'persist_process_create_empty_deny.xml') @{
    '<client ' = ('<client guid="' + $persistClientGuid + '" ')
}
$code = Invoke-SystemEsp 'persist_process_create_empty_deny' "--worker persist-rules --no-provision --rules `"$persistRules`" --dll `"$Dll`"" 40 -ExpectText 'persist-rules [1-9][0-9]*'
Add-Case 'sys_persist_rules' '0' $code 'session' 'lifetime FFI 3'
$code = Invoke-SystemEsp 'persist_missing' '--worker persist-rules --no-provision' 20
Add-Case 'sys_persist_rules_missing' '2' $code 'session' 'persist-rules requires --rules (exit 2)'
$code = Invoke-SystemEsp 'hop_persist' "persist-rules --no-provision --add-or-replace --rules `"$persistRules`" --dll `"$Dll`"" 50 -ExpectText 'persist-rules [1-9][0-9]*'
Add-Case 'sys_hop_persist_rules' '0' $code 'session' ''
$code = Invoke-SystemEsp 'rules_add_or_replace' "--worker rules --add-or-replace --no-provision --guid $persistClientGuid --rules `"$persistRules`" --dll `"$Dll`"" 30 -ExpectText 'ok\s+EspUpdateRules\s+0x00000000'
Add-Case 'sys_rules_add_or_replace' '0' $code 'rules' 'rules --add-or-replace UpdateType=2'
$code = Invoke-SystemEsp 'rules_flag_disable' "--worker rules --no-provision --guid $persistClientGuid --disable-rule `{70200001-0000-4000-8000-000000000001`} --dll `"$Dll`"" 30 -ExpectText 'ok\s+EspUpdateRules\s+0x00000000'
Add-Case 'sys_rules_flag_disable_rule' '0' $code 'rules' 'rules --disable-rule UpdateType=5'
$code = Invoke-SystemEsp 'rules_flag_enable' "--worker rules --no-provision --guid $persistClientGuid --enable-rule `{70200001-0000-4000-8000-000000000001`} --dll `"$Dll`"" 30 -ExpectText 'ok\s+EspUpdateRules\s+0x00000000'
Add-Case 'sys_rules_flag_enable_rule' '0' $code 'rules' 'rules --enable-rule UpdateType=4'
$code = Invoke-SystemEsp 'disable_rule_ok' "--worker disable-rule --no-provision --guid $persistClientGuid --rule-id `{70200001-0000-4000-8000-000000000001`} --dll `"$Dll`"" 30 -ExpectText 'ok\s+EspUpdateRules\s+0x00000000'
Add-Case 'sys_disable_rule' '0' $code 'session' 'UpdateType=5 DISABLE'
$code = Invoke-SystemEsp 'enable_rule_ok' "--worker enable-rule --no-provision --guid $persistClientGuid --rule-id `{70200001-0000-4000-8000-000000000001`} --dll `"$Dll`"" 30 -ExpectText 'ok\s+EspUpdateRules\s+0x00000000'
Add-Case 'sys_enable_rule' '0' $code 'session' 'UpdateType=4 ENABLE'
$code = Invoke-SystemEsp 'delete_rule_ok' "--worker delete-rule --no-provision --guid $persistClientGuid --rule-id `{70200001-0000-4000-8000-000000000001`} --dll `"$Dll`"" 30 -ExpectText 'ok\s+EspUpdateRules\s+0x00000000'
Add-Case 'sys_delete_rule' '0' $code 'session' 'UpdateType=3 REMOVE'
$seedCode = (Invoke-AdminEsp 'readd_persist_for_remove_flag' "persist-rules --no-provision --add-or-replace --rules `"$persistRules`" --dll `"$Dll`"")
Add-Case 'readd_persist_for_remove_flag' '0' $seedCode 'rules' 'reinstall before rule removal'
$script:ActiveRuleLeaf = ''
$code = Invoke-SystemEsp 'rules_flag_remove' "--worker rules --no-provision --guid $persistClientGuid --remove-rule `{70200001-0000-4000-8000-000000000001`} --dll `"$Dll`"" 30 -ExpectText 'ok\s+EspUpdateRules\s+0x00000000'
Add-Case 'sys_rules_flag_remove_rule' '0' $code 'rules' 'rules --remove-rule UpdateType=3'
$code = Invoke-SystemEsp 'clients' "--worker clients --no-provision --dll `"$Dll`"" 20 -ExpectText 'registered-clients [1-9][0-9]*'
Add-Case 'sys_clients' '0' $code 'session' 'after persist-rules'
$code = Invoke-SystemEsp 'clients_conn_desc' "--worker clients --connected --descriptor --no-provision --dll `"$Dll`"" 25
Add-Case 'sys_clients_connected_descriptor' '0' $code 'session' '--connected --descriptor'
$code = Invoke-SystemEsp 'hop_clients' "clients --no-provision --dll `"$Dll`"" 30 -ExpectText 'registered-clients [1-9][0-9]*'
Add-Case 'sys_hop_clients' '0' $code 'session' 'after persist-rules'
$code = Invoke-SystemEsp 'unregister_after_persist' "--worker unregister --all --no-provision --dll `"$Dll`"" 120
Add-Case 'sys_unregister_after_persist' '0' $code 'session' ''
$code = Invoke-SystemEsp 'clients_cleared' "--worker clients --no-provision --dll `"$Dll`"" 20 -ExpectText 'registered-clients 0'
Add-Case 'sys_clients_cleared' '0' $code 'session' 'after unregister --all'
$code = Invoke-SystemEsp 'enum_rules' "--worker enum-rules --no-provision --dll `"$Dll`"" 20
Add-Case 'sys_enum_rules' '0' $code 'session' ''
$code = Invoke-SystemEsp 'remove_rules' "--worker remove-rules --no-provision --dll `"$Dll`"" 20
Add-Case 'sys_remove_rules' '0' $code 'session' ''
$code = Invoke-SystemEsp 'hop_remove_rules' "remove-rules --no-provision --dll `"$Dll`"" 30
Add-Case 'sys_hop_remove_rules' '0' $code 'session' ''
$code = [int]((Invoke-AdminEsp 'remove_rules_all_client' "remove-rules --all-client --lifetime 1 --no-provision --dll `"$Dll`"") | Select-Object -Last 1)
$rrAllTxt = Get-Content -LiteralPath (Join-Path $OutDir 'admin_remove_rules_all_client.out') -Raw -ErrorAction SilentlyContinue
Add-Case 'sys_remove_rules_all_client' '0' ($(if ($code -eq 0 -and $rrAllTxt -match 'ok\s+EspRemoveAllRulesForClient\s+0x00000000') { 0 } else { 1 })) 'session' 'remove-rules --all-client removes across all lifetimes'
$collClientGuid = '{70200097-0000-4000-8000-000000000097}'
$collTargetGuid = '{70200077-0000-4000-8000-000000000077}'
$collPersistRules = New-UniqueRules (Join-Path $RulesDir 'filter_process_create_process_collection_named.xml') @{
    '<client ' = ('<client guid="' + $collClientGuid + '" ')
    '<collection name="cmd-images" type="string">' = ('<collection name="cmd-images" guid="' + $collTargetGuid + '" lifetime="persisted" type="string">')
    'action="1"' = 'action="3"'
    'C:\Windows\System32\cmd.exe' = 'C:\Windows\System32\esptool_coll_never_exists.exe'
}
$script:ActiveRuleLeaf = ''
try {
    $codeSeedColl = [int]((Invoke-AdminEsp 'seed_persisted_coll' "persist-rules --no-provision --rules `"$collPersistRules`" --dll `"$Dll`"") | Select-Object -Last 1)
    $script:ActiveRuleLeaf = ''
    $codeCollId = [int]((Invoke-AdminEsp 'collections_by_id' "collections --guid $collClientGuid --collection-id $collTargetGuid --collection-lifetime 3 --no-provision --dll `"$Dll`"") | Select-Object -Last 1)
    $collIdTxt = Get-Content -LiteralPath (Join-Path $OutDir 'admin_collections_by_id.out') -Raw -ErrorAction SilentlyContinue
    Add-Case 'sys_collections_by_id' '0' ($(if ($codeSeedColl -eq 0 -and $codeCollId -eq 0 -and $collIdTxt -match 'ok\s+EspOpenCollection\s+0x00000000') { 0 } else { 1 })) 'session' '--collection-id + --collection-lifetime 3 opens persisted collection'
    $codeCollAll = [int]((Invoke-AdminEsp 'collections_all_client' "collections --guid $collClientGuid --all-client --collection-lifetime 1 --no-provision --dll `"$Dll`"") | Select-Object -Last 1)
    $collAllTxt = Get-Content -LiteralPath (Join-Path $OutDir 'admin_collections_all_client.out') -Raw -ErrorAction SilentlyContinue
    Add-Case 'sys_collections_all_client' '0' ($(if ($codeCollAll -eq 0 -and $collAllTxt -match 'collection-ids lifetime=3 count=1') { 0 } else { 1 })) 'session' '--all-client enumerates collections across lifetimes 1..3'
} finally {
    $cleanupCode = (Invoke-AdminEsp 'cleanup_persisted_coll' "unregister --guid $collClientGuid --no-provision --dll `"$Dll`"")
    Add-Case 'cleanup_persisted_coll' '0' $cleanupCode 'cleanup' 'unregister result'
}

# ---------------------------------------------------------------------------
# gap cases
# ---------------------------------------------------------------------------
$gapScript = Join-Path $script:Root 'Invoke-EsptoolGapCases.ps1'
if (-not (Test-Path -LiteralPath $gapScript)) {
    Write-Error ("gap cases script missing: {0}" -f $gapScript)
    exit 2
}
. $gapScript

$xmlCoverageScript = Join-Path $script:Root 'Invoke-EsptoolXmlCoverage.ps1'
if (-not (Test-Path -LiteralPath $xmlCoverageScript)) {
    Write-Error ("xml coverage script missing: {0}" -f $xmlCoverageScript)
    exit 2
}
. $xmlCoverageScript
}

if (-not $DenyOnly) {
# ---------------------------------------------------------------------------
# exercise
# ---------------------------------------------------------------------------
Get-Process -Name esptool -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
$code = Invoke-SystemEsp 'exercise' "--worker exercise --no-provision --dll `"$Dll`" --log `"$OutDir\exercise.log`"" 600 -ExpectText 'resolved 120, invoked 120,.*faulted 0'
Add-Case 'sys_exercise' '0' $code 'esp' '120 exports, 0 SEH faults'
if (-not $SkipIsolated) {
    Get-Process -Name esptool -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    $code = Invoke-SystemEsp 'exercise_iso' "--worker exercise --isolated --no-provision --dll `"$Dll`" --log `"$OutDir\exercise_iso.log`"" 240 -ExpectText 'resolved 120, invoked 120,.*faulted 0'
    Add-Case 'sys_exercise_isolated' '0' $code 'esp' 'one child per export, 0 SEH faults'
}

# ---------------------------------------------------------------------------
# service + ipc
# ---------------------------------------------------------------------------
Get-Service -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like 'esptool-sm*' -or $_.Name -eq 'esptool-smoke-svc' } |
    ForEach-Object {
        sc.exe stop $_.Name | Out-Null
        sc.exe delete $_.Name | Out-Null
    }
$svc = 'esptool-sm-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
$pipe = $svc
$code = Invoke-AdminEsp 'svc_install' "--service $svc --no-provision service install"
Add-Case 'admin_service_install' '0' $code 'service' 'ImagePath gets --no-provision'
$imgNoprov = ''
try {
    $imgNoprov = [string](Get-CimInstance Win32_Service -Filter "Name='$svc'").PathName
} catch {
    $imgNoprov = ''
}
if ($imgNoprov -match '--no-provision') {
    Add-Case 'admin_service_imagepath_noprov' '0' 0 'service' $imgNoprov
} else {
    Add-Case 'admin_service_imagepath_noprov' '0' 1 'service' $imgNoprov
}
$code = Invoke-SystemEsp 'svc_uninstall_clean' "--service $svc service uninstall" 20
Add-Case 'sys_service_uninstall_clean' '0' $code 'service' 'before protect'
$code = Invoke-AdminEsp 'svc_install2' "--service $svc --no-provision service install"
Add-Case 'admin_service_reinstall' '0' $code 'service' 'reinstall after clean uninstall'
$code = Invoke-AdminEsp 'svc_install_dup' "--service $svc --no-provision service install"
Add-Case 'admin_service_install_dup' '1' $code 'service' 'already exists'
$svcEq = 'esptool-sm-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
$code = Invoke-AdminEsp 'svc_install_eq' ("--service=" + $svcEq + ' --no-provision service install')
Add-Case 'admin_service_equals_name' '0' $code 'service' '--service=value'
sc.exe stop $svcEq | Out-Null
sc.exe delete $svcEq | Out-Null
$svcProv = 'esptool-sm-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
$code = Invoke-AdminEsp 'svc_install_prov' "--service $svcProv service install"
Add-Case 'admin_service_install_provision' '0' $code 'service' 'ImagePath omits --no-provision'
$img = ''
try {
    $img = [string](Get-CimInstance Win32_Service -Filter "Name='$svcProv'").PathName
} catch {
    $img = ''
}
if ($img -match '--no-provision') {
    Add-Case 'admin_service_imagepath_provision' '0' 1 'service' $img
} else {
    Add-Case 'admin_service_imagepath_provision' '0' 0 'service' $img
}
sc.exe stop $svcProv | Out-Null
sc.exe delete $svcProv | Out-Null

$fgOut = Join-Path $OutDir 'svc_foreground.out'
$fgCmd = Join-Path $env:TEMP 'esptool_smoke_fg.cmd'
$fgPipe = $svc + '-custom'
Remove-Item -LiteralPath $fgOut -Force -ErrorAction SilentlyContinue
@(
    '@echo off'
    "cd /d `"$script:Wd`""
    "`"$Exe`" --service $svc --pipe $fgPipe --no-provision service foreground > `"$fgOut`" 2>&1"
    "echo EXIT=%ERRORLEVEL% >> `"$fgOut`""
) -join "`r`n" | Set-Content -LiteralPath $fgCmd -Encoding ASCII
Start-SystemCmd ($script:TaskPrefix + 'fg') $fgCmd
Start-Sleep -Seconds 4
$code = Invoke-AdminEsp 'ipc_ping' "--pipe $fgPipe ipc ping"
Add-Case 'admin_ipc_ping' '0' $code 'ipc' 'foreground honors --pipe override'
$code = Invoke-AdminEsp 'ipc_default_svc_pipe' "--pipe $svc ipc ping"
Add-Case 'admin_ipc_foreground_honors_pipe' '1' $code 'ipc' 'service name pipe absent when --pipe overridden'
$code = Invoke-AdminEsp 'ipc_status' "--pipe $fgPipe ipc status"
Add-Case 'admin_ipc_status' '0' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_exports' "--pipe $fgPipe ipc exports"
Add-Case 'admin_ipc_exports' '0' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_exercise' "--pipe $fgPipe ipc exercise"
Add-Case 'admin_ipc_exercise' '0' $code 'ipc' 'in-process export sweep over IPC'
$ipcRules = New-UniqueRules (Join-Path $RulesDir 'monitor_process_create.xml')
$code = Invoke-AdminEsp 'ipc_rules' "--pipe $fgPipe ipc rules --rules `"$ipcRules`""
Add-Case 'admin_ipc_rules' '0' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_rules_pos' "--pipe $fgPipe ipc rules `"$ipcRules`""
Add-Case 'admin_ipc_rules_positional' '0' $code 'ipc' 'positional ipc rules <path>'
$script:ActiveRuleLeaf = ''
$code = Invoke-AdminEsp 'ipc_connect' "--pipe $fgPipe ipc connect"
Add-Case 'admin_ipc_connect' '0' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_trust' "--pipe $fgPipe ipc trust"
Add-Case 'admin_ipc_trust' '0' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_capabilities' "--pipe $fgPipe ipc capabilities --event 2000"
Add-Case 'admin_ipc_capabilities' '0' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_clients' "--pipe $fgPipe ipc clients --connected --descriptor"
Add-Case 'admin_ipc_clients' '0' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_queues' "--pipe $fgPipe ipc queues --clear-queue"
Add-Case 'admin_ipc_queues' '0' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_open_queue' "--pipe $fgPipe ipc open-queue"
Add-Case 'admin_ipc_open_queue' '0' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_enum_rules' "--pipe $fgPipe ipc enum-rules"
Add-Case 'admin_ipc_enum_rules' '0' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_remove_rules' "--pipe $fgPipe ipc remove-rules"
Add-Case 'admin_ipc_remove_rules' '0' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_query' "--pipe $fgPipe ipc query --kind process --pid self --properties 6"
Add-Case 'admin_ipc_query' '0' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_refs' "--pipe $fgPipe ipc refs process --pid self"
Add-Case 'admin_ipc_refs' '0' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_collections' "--pipe $fgPipe ipc collections --type 1"
Add-Case 'admin_ipc_collections' '0' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_context' "--pipe $fgPipe ipc context"
Add-Case 'admin_ipc_context' '0' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_call_one' "--pipe $fgPipe ipc call-one EspIsEventPropertySupported"
Add-Case 'admin_ipc_call_one' '0' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_match_pattern' "--pipe $fgPipe ipc match-pattern --pattern `"notepad.exe|*cmd.exe`" --input `"C:\Windows\System32\CMD.EXE`" --ignore-case"
Add-Case 'admin_ipc_match_pattern' '0' $code 'ipc' ''
$ipcPersistGuid = '{70200098-0000-4000-8000-000000000098}'
$ipcPersistRules = New-UniqueRules (Join-Path $RulesDir 'persist_process_create_empty_deny.xml') @{
    '<client ' = ('<client guid="' + $ipcPersistGuid + '" ')
}
$code = Invoke-AdminEsp 'ipc_persist_pos' "--pipe $fgPipe ipc persist-rules `"$ipcPersistRules`""
Add-Case 'admin_ipc_persist_rules' '0' $code 'ipc' 'positional ipc persist-rules <path>'
$script:ActiveRuleLeaf = ''
$code = Invoke-AdminEsp 'ipc_disable_rule' "--pipe $fgPipe ipc disable-rule --guid $ipcPersistGuid --rule-id `{70200001-0000-4000-8000-000000000001`}"
Add-Case 'admin_ipc_disable_rule' '0' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_enable_rule' "--pipe $fgPipe ipc enable-rule --guid $ipcPersistGuid --rule-id `{70200001-0000-4000-8000-000000000001`}"
Add-Case 'admin_ipc_enable_rule' '0' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_delete_rule' "--pipe $fgPipe ipc delete-rule --guid $ipcPersistGuid --rule-id `{70200001-0000-4000-8000-000000000001`}"
Add-Case 'admin_ipc_delete_rule' '0' $code 'ipc' ''
$code = Invoke-AdminEsp 'ipc_unregister' "--pipe $fgPipe ipc unregister --guid $ipcPersistGuid"
Add-Case 'admin_ipc_unregister' '0' $code 'ipc' ''
Invoke-SmokeIpcMonitor -Pipe $fgPipe -HostOutput $fgOut
$code = Invoke-AdminEsp 'ipc_rules_missing_file' "--pipe $fgPipe ipc rules --rules C:\this\does\not\exist.xml"
Add-Case 'admin_ipc_rules_missing_file' '2' $code 'ipc' 'missing rule file rejected before pipe exchange'
$code = Invoke-AdminEsp 'ipc_ping_eq' ("--pipe=" + $fgPipe + ' ipc ping')
Add-Case 'admin_ipc_ping_pipe_eq' '0' $code 'ipc' '--pipe=value'
$code = Invoke-AdminEsp 'ipc_rules_bad' "--pipe $fgPipe ipc rules --rules `"$RulesDir\fixture_process_create_process_bad_eventtype.xml`""
Add-Case 'admin_ipc_rules_bad' '2' $code 'ipc' 'parse error rejected with exit 2'
$script:ActiveRuleLeaf = ''
$ipcBadDriver = New-UniqueRules (Join-Path $RulesDir 'fixture_combinator_invalid_eventtype.xml')
$code = Invoke-AdminEsp 'ipc_rules_driver_reject' "--pipe $fgPipe ipc rules --rules `"$ipcBadDriver`""
Add-Case 'admin_ipc_rules_driver_reject' '2' $code 'ipc' 'rule plan rejected before submission'
$script:ActiveRuleLeaf = ''
Stop-Process -Name esptool -Force -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName ($script:TaskPrefix + 'fg') -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $fgCmd -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1

# SCM start BEFORE protect. ImagePath uses default --pipe esptool when --pipe was omitted at install.
$code = Invoke-AdminEsp 'svc_start' "--service $svc service run"
Add-Case 'admin_service_run_not_scm' '1' $code 'service' 'StartServiceCtrlDispatcher fails outside SCM'
Get-Process -Name esptool -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
sc.exe stop esptool | Out-Null
$scmStart = sc.exe start $svc
Write-Output ($scmStart | Out-String)
Start-Sleep -Seconds 4
$scmRunning = $false
try {
    $scmRunning = ((Get-Service -Name $svc -ErrorAction Stop).Status -eq 'Running')
} catch {
    $scmRunning = $false
}
if ($scmRunning) {
    $code = Invoke-AdminEsp 'ipc_scm_ping' 'ipc ping --pipe esptool'
    Add-Case 'admin_ipc_scm_ping' '0' $code 'ipc' 'ImagePath pipe is esptool'
    $code = Invoke-AdminEsp 'ipc_scm_status' 'ipc status --pipe esptool'
    Add-Case 'admin_ipc_scm_status' '0' $code 'ipc' ''
    $code = Invoke-AdminEsp 'ipc_scm_exports' 'ipc exports --pipe esptool'
    Add-Case 'admin_ipc_scm_exports' '0' $code 'ipc' ''
    sc.exe stop $svc | Out-Null
    Start-Sleep -Seconds 1
} else {
    Add-Case 'admin_ipc_scm_ping' '0' -1 'ipc' 'sc start failed'
    Add-Case 'admin_ipc_scm_status' '0' -1 'ipc' 'sc start failed'
    Add-Case 'admin_ipc_scm_exports' '0' -1 'ipc' 'sc start failed'
}

sc.exe stop $svc | Out-Null
sc.exe delete $svc | Out-Null

}

function Invoke-SmokeFinalCleanup {
    Write-Output '===== final smoke cleanup ====='
    Stop-SmokeTasks
    Get-Process -Name esptool -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Get-Service -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like 'esptool-sm*' -or $_.Name -eq 'esptool-smoke-svc' } |
        ForEach-Object {
            sc.exe stop $_.Name | Out-Null
            sc.exe delete $_.Name | Out-Null
        }
    $cleanupCode = (Invoke-SystemEsp 'final_unregister_all' "--worker unregister --all --no-provision --dll `"$Dll`"" 60)
    Add-Case 'final_unregister_all' '0' $cleanupCode 'cleanup' 'unregister result'
    & $Exe ifeo-tag esptool_smoke_probe.exe:clear | Out-Null
    Add-Case 'final_tag_clear' '0' $LASTEXITCODE 'cleanup' 'probe tag clear exit'
    Get-ChildItem -LiteralPath 'HKLM:\' -ErrorAction SilentlyContinue |
        Where-Object { $_.PSChildName -match '^esptool_(pend|ctrl|deny_load)_' } |
        ForEach-Object {
            reg.exe unload ('HKLM\' + $_.PSChildName) | Out-Null
        }
    $pendDir = Join-Path $OutDir 'pending'
    if (Test-Path -LiteralPath $pendDir) {
        Get-ChildItem -LiteralPath $pendDir -Filter '*.vhdx' -ErrorAction SilentlyContinue | ForEach-Object {
            $dpClean = Join-Path $pendDir ('cleanup-' + $_.BaseName + '.txt')
            @("select vdisk file=`"$($_.FullName)`"", 'detach vdisk') -join "`r`n" |
                Set-Content -LiteralPath $dpClean -Encoding ASCII
            diskpart.exe /s $dpClean | Out-Null
            $diskExit = $LASTEXITCODE
            Add-Case ('final_detach_' + $_.BaseName) '0' $diskExit 'cleanup' 'diskpart detach exit'
            Remove-Item -LiteralPath $dpClean -Force -ErrorAction SilentlyContinue
            if ($diskExit -eq 0) {
                Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
            }
        }
    }
    Stop-SmokeTasks
    $inspections = [ordered]@{
        processes = { Get-Process | Where-Object { $_.ProcessName -eq 'esptool' } }
        services  = { Get-Service | Where-Object { $_.Name -like 'esptool-sm*' } }
        tasks     = { Get-ScheduledTask | Where-Object { $_.TaskName -like ($script:TaskPrefix + '*') } }
        hives     = { Get-ChildItem -LiteralPath 'HKLM:\' | Where-Object { $_.PSChildName -match '^esptool_(pend|ctrl|deny_load)_' } }
        disks     = { if (Test-Path -LiteralPath $pendDir) { Get-ChildItem -LiteralPath $pendDir -Filter '*.vhdx' } }
    }
    foreach ($entry in $inspections.GetEnumerator()) {
        $result = Get-SmokeCleanupResult $entry.Value
        Add-Case ('final_' + $entry.Key) '0' $result.Code 'cleanup' $result.Note
    }
}
Invoke-SmokeFinalCleanup

# ---------------------------------------------------------------------------
# coverage map + summary
# ---------------------------------------------------------------------------
$passedNames = New-Object 'System.Collections.Generic.HashSet[string]'
$passedLeaves = New-Object 'System.Collections.Generic.HashSet[string]'
$failedLeaves = New-Object 'System.Collections.Generic.HashSet[string]'
foreach ($row in $script:Cases) {
    if ($row.verdict -eq 'PASS') {
        [void]$passedNames.Add([string]$row.name)
        if ($row.rule_leaf) { [void]$passedLeaves.Add([string]$row.rule_leaf) }
    } else {
        if ($row.rule_leaf) { [void]$failedLeaves.Add([string]$row.rule_leaf) }
    }
}
foreach ($fl in $failedLeaves) { [void]$passedLeaves.Remove($fl) }

function Test-MappedPass {
    param([string[]]$Mapped)
    foreach ($n in $Mapped) {
        if ($passedNames.Contains($n)) { return $true }
    }
    return $false
}

if ($DenyOnly) {
    $coverage = [ordered]@{
        deny_events = [ordered]@{
            '1000' = @('deny_proc_1000_denied', 'enforce_proc_1000_denied')
            '2000' = @('deny_fo_create_2000_denied', 'deny_fo_create_virus_2000_denied', 'enforce_fo_create_2000_denied', 'action_block_with_queue_denied')
            '2001' = @('deny_fo_open_2001_denied')
            '2002' = @('deny_fo_read_2002_denied')
            '2003' = @('deny_fo_write_2003_denied')
            '3000' = @('deny_fs_3000_denied')
            '3001' = @('deny_fs_3001_denied')
            '3002' = @('deny_fs_3002_denied')
            '3003' = @('deny_fs_3003_denied')
            '3004' = @('deny_fs_3004_denied')
            '3005' = @('deny_fs_3005_denied')
            '3006' = @('deny_fs_3006_denied')
            '3008' = @('deny_fs_3008_denied')
            '4000' = @('deny_ipc_vol_regcreate_installs')
            '4002' = @('deny_vol_fsctl_4002_denied')
            '5000' = @('deny_ipc_vol_regcreate_installs')
            '6000' = @('deny_ipc_vol_regcreate_installs')
            '7000' = @('deny_ipc_vol_regcreate_installs')
            '7001' = @('deny_ipc_vol_regcreate_installs')
            '7002' = @('deny_reg_7002_denied')
            '7003' = @('deny_reg_7003_denied')
            '7004' = @('deny_reg_7004_denied')
            '7005' = @('deny_reg_7005_denied')
            '7006' = @('deny_reg_7006_denied')
            '7007' = @('deny_reg_7007_denied')
            '7008' = @('deny_reg_7008_denied')
            '7009' = @('deny_reg_7009_denied')
            '7010' = @('deny_reg_7010_denied')
            '7011' = @('deny_reg_7011_denied')
            '7012' = @('deny_reg_7012_denied')
            '7013' = @('deny_reg_7013_denied')
            '7014' = @('deny_reg_7014_denied')
            '9000' = @('deny_boot_9000_installs')
        }
        modify_types = [ordered]@{
            '1' = @('modify_ob_create_8000_access_stripped')
            '2' = @('modify_ob_dup_8001_access_stripped')
            '3' = @('modify_fo_create_2000_access_rewritten')
            '4' = @('monitor_modify_fs_queryopen_3007')
        }
    }
    $missDeny = @($coverage.deny_events.Keys | Where-Object { -not (Test-MappedPass $coverage.deny_events[$_]) })
    Add-Case 'deny_event_coverage' '0' ($(if ($missDeny.Count -eq 0) { 0 } else { 1 })) 'coverage' ($(if ($missDeny.Count -eq 0) { 'ids=' + $coverage.deny_events.Count } else { 'missing=' + ($missDeny -join ',') }))
    $missMod = @($coverage.modify_types.Keys | Where-Object { -not (Test-MappedPass $coverage.modify_types[$_]) })
    Add-Case 'event_modify_coverage' '0' ($(if ($missMod.Count -eq 0) { 0 } else { 1 })) 'coverage' ($(if ($missMod.Count -eq 0) { 'types=' + $coverage.modify_types.Count } else { 'missing=' + ($missMod -join ',') }))
} else {
$coverage = [ordered]@{
    commands = [ordered]@{
        validate             = @('offline_validate')
        plan                 = @('offline_plan')
        exports              = @('admin_exports', 'sys_exports')
        status               = @('admin_status', 'sys_status', 'admin_worker_stage_status')
        connect              = @('admin_connect_hop', 'sys_connect_noprov', 'sys_connect_restricted', 'sys_connect_full', 'sys_connect_mvi_guid', 'sys_hop_connect_noprov', 'sys_hop_connect_auto', 'sys_hop_connect_permission', 'admin_connect_no_auto_prov', 'sys_connect_no_auto_prov', 'sys_connect_force_prov', 'admin_connect_force_hop', 'admin_connect_no_hop', 'admin_connect_no_elevate', 'admin_connect_clear_attr_denied', 'sys_connect_clear_attr_absent', 'admin_connect_client_name_altitude')
        rules                = @('sys_rules_missing', 'sys_hop_rules', 'sys_rules_equals', 'sys_rules_replace_all', 'sys_rules_space_path', 'sys_rules_fresh', 'admin_rules_enforce_compat', 'sys_rules_add_or_replace', 'sys_rules_flag_disable_rule', 'sys_rules_flag_enable_rule', 'sys_rules_flag_remove_rule', 'sys_rules_boot_session', 'admin_rules_missing_hop', 'sys_rules_fixture_process_create_process_bad_eventtype', 'sys_rules_fixture_collection_open_missing_guid', 'sys_rules_fixture_combinator_invalid_eventtype')
        monitor              = @('admin_monitor_hop', 'monitor_process_create', 'sys_monitor_idle', 'sys_hop_monitor_idle', 'sys_monitor_equals_flags', 'monitor_fo_open_name', 'monitor_fo_create_name', 'monitor_fo_equals_win32', 'monitor_fo_equals_neg', 'monitor_proc_ntpath', 'monitor_reg_create', 'monitor_query_registry', 'monitor_reg_ntpath', 'monitor_reg_querykey', 'monitor_reg_enumkey', 'monitor_thread_start', 'monitor_ob_dup', 'monitor_fs_dir', 'monitor_iocp_process', 'monitor_state_callback_process', 'monitor_thread_term', 'monitor_reg_delete', 'monitor_reg_queryvalue', 'monitor_filter_process_create_process_collection', 'monitor_filter_process_create_process_collection_named', 'monitor_filter_process_create_process_collection_integer', 'monitor_filter_process_create_process_collection_binary', 'monitor_query_process', 'monitor_query_event', 'monitor_query_token', 'monitor_query_client', 'monitor_and_process', 'monitor_xor_process', 'monitor_process_ntpath_ne', 'monitor_process_pattern', 'monitor_process_implicit_and', 'monitor_create_trio_named', 'monitor_query_process_token', 'monitor_process_type0', 'monitor_reg_open', 'monitor_reg_setvalue', 'monitor_ktm_commit', 'monitor_query_ktm', 'monitor_ktm_rollback', 'monitor_reg_rename', 'monitor_reg_setsec', 'monitor_reg_load', 'monitor_reg_enumvalue', 'monitor_reg_deletevalue', 'monitor_filter_pipe_create_pipe', 'monitor_query_pipe', 'monitor_filter_mailslot_create_mailslot', 'monitor_query_mailslot', 'monitor_proc_not', 'monitor_proc_ntpath_neg', 'monitor_boot_9000', 'monitor_context_ops_1_to_5')
        query                = @('admin_query_hop', 'sys_query', 'sys_hop_query', 'sys_query_kind_process', 'sys_query_context_key', 'sys_query_kind_token', 'sys_query_kind_stream', 'sys_query_kind_event', 'sys_query_kind_event_nosup', 'sys_query_kind_ktm', 'sys_query_kind_client', 'sys_query_kind_client_noprops', 'sys_query_kind_rko')
        refs                 = @('admin_refs_hop', 'sys_refs', 'sys_hop_refs', 'sys_refs_missing_kind', 'sys_refs_props', 'sys_refs_context_set_and_query', 'sys_refs_duplicate', 'sys_refs_file', 'sys_refs_registry', 'sys_refs_thread', 'sys_refs_desktop', 'sys_refs_process_token', 'sys_refs_thread_token', 'sys_refs_stream', 'sys_refs_from_notify_norules', 'sys_refs_from_notify', 'sys_refs_from_notify_fo', 'admin_refs_volume', 'admin_refs_disk', 'admin_refs_disk_phys0', 'admin_refs_disk_phys_hint', 'admin_refs_pipe', 'admin_refs_mailslot', 'admin_refs_file_by_id', 'admin_refs_filestream_by_id', 'admin_refs_event_by_id_missing')
        collections          = @('admin_collections_hop', 'sys_collections', 'sys_hop_collections', 'sys_collections_type1', 'sys_collections_type2_enum_open', 'sys_collections_type3', 'sys_collections_session', 'sys_collections_by_id', 'sys_collections_all_client')
        context              = @('admin_context_hop', 'sys_context', 'sys_hop_context', 'monitor_context_ops_1_to_5')
        clients              = @('admin_clients_hop', 'sys_clients', 'sys_clients_connected_descriptor', 'sys_hop_clients', 'sys_clients_cleared')
        queues               = @('sys_queues', 'sys_queues_clear')
        capabilities         = @('sys_capabilities_all', 'sys_capabilities_single', 'cli_missing_event_opt')
        'match-pattern'      = @('admin_match_pattern', 'admin_match_pattern_alternator', 'admin_match_pattern_nomatch')
        'ifeo-tag'           = @('admin_ifeo_tag_set', 'admin_ifeo_tag_clear')
        unregister           = @('admin_unregister_hop', 'sys_unregister_all', 'sys_unregister_before_persist', 'sys_unregister_after_persist', 'sys_unregister_missing_guid', 'sys_unregister_bad_guid', 'sys_unregister_zero_guid', 'sys_unregister_zero_guid_eq')
        'enum-rules'         = @('admin_enum_rules_hop', 'sys_enum_rules', 'sys_hop_enum_rules')
        'remove-rules'       = @('admin_remove_rules_hop', 'sys_remove_rules', 'sys_hop_remove_rules', 'sys_remove_rules_all_client')
        'enable-rule'        = @('sys_enable_rule')
        'disable-rule'       = @('sys_disable_rule')
        'delete-rule'        = @('sys_delete_rule')
        'persist-rules'      = @('admin_persist_rules_hop', 'sys_persist_rules', 'sys_persist_rules_missing', 'sys_hop_persist_rules')
        'open-queue'         = @('admin_open_queue_hop', 'sys_open_queue', 'sys_hop_open_queue')
        trust                = @('admin_trust_hop', 'sys_trust', 'sys_trust_mvi_guid', 'sys_hop_trust', 'sys_trust_abcd')
        exercise             = @('admin_exercise_hop', 'sys_exercise', 'sys_exercise_isolated')
        'call-one'           = @('sys_call_one_ok', 'admin_call_one_raw_exit', 'admin_call_one_missing', 'admin_call_one_missing_worker', 'sys_call_one_missing', 'sys_call_one_unknown')
        'ppl status'         = @('admin_ppl_status')
        'token status'       = @('admin_token_status')
        'token set'          = @('admin_token_set_denied', 'sys_token_set_restricted', 'sys_token_set_full', 'sys_token_set_default', 'sys_token_set_permission_eq', 'sys_token_set_permission_space', 'sys_token_set_permission_full_eq', 'sys_token_bad_perm')
        'token clear'        = @('admin_token_clear_denied', 'sys_token_clear_fresh')
        provision            = @('admin_provision_hop', 'sys_provision_noprov_fresh', 'sys_provision_after_set', 'sys_hop_provision')
        'service install'    = @('admin_service_install', 'admin_service_imagepath_noprov', 'admin_service_reinstall', 'admin_service_install_dup', 'admin_service_equals_name', 'admin_service_install_provision', 'admin_service_imagepath_provision')
        'service uninstall'  = @('sys_service_uninstall_clean')
        'service run'        = @('admin_service_run_not_scm', 'admin_ipc_scm_ping')
        'service foreground' = @('admin_ipc_ping', 'admin_ipc_foreground_honors_pipe')
        'ipc ping'           = @('admin_ipc_ping_noserver', 'admin_ipc_ping', 'admin_ipc_ping_pipe_eq', 'admin_ipc_scm_ping')
        'ipc status'         = @('admin_ipc_status_noserver', 'admin_ipc_status', 'admin_ipc_scm_status')
        'ipc exports'        = @('admin_ipc_exports_noserver', 'admin_ipc_exports', 'admin_ipc_scm_exports')
        'ipc exercise'       = @('admin_ipc_exercise_noserver', 'admin_ipc_exercise')
        'ipc rules'          = @('admin_ipc_rules_nopath', 'admin_ipc_rules', 'admin_ipc_rules_positional', 'admin_ipc_rules_missing_file', 'admin_ipc_rules_bad', 'admin_ipc_rules_driver_reject')
        'ipc connect'        = @('admin_ipc_connect')
        'ipc persist-rules'  = @('admin_ipc_persist_rules')
        'ipc enum-rules'     = @('admin_ipc_enum_rules')
        'ipc remove-rules'   = @('admin_ipc_remove_rules')
        'ipc enable-rule'    = @('admin_ipc_enable_rule')
        'ipc disable-rule'   = @('admin_ipc_disable_rule')
        'ipc delete-rule'    = @('admin_ipc_delete_rule')
        'ipc monitor'        = @('admin_ipc_monitor')
        'ipc clients'        = @('admin_ipc_clients')
        'ipc queues'         = @('admin_ipc_queues')
        'ipc open-queue'     = @('admin_ipc_open_queue')
        'ipc unregister'     = @('admin_ipc_unregister')
        'ipc refs'           = @('admin_ipc_refs')
        'ipc query'          = @('admin_ipc_query')
        'ipc collections'    = @('admin_ipc_collections')
        'ipc context'        = @('admin_ipc_context')
        'ipc capabilities'   = @('admin_ipc_capabilities')
        'ipc trust'          = @('admin_ipc_trust')
        'ipc call-one'       = @('admin_ipc_call_one')
        'ipc match-pattern'  = @('admin_ipc_match_pattern')
    }
    options = [ordered]@{
        '--help'                = @('cli_help')
        '-h'                    = @('cli_help_h')
        '--dll'                 = @('admin_exports', 'sys_exports', 'cli_missing_dll', 'cli_dll_missing_file')
        '--dll=value'           = @('cli_exports_equals_dll')
        '--rules'               = @('sys_hop_rules', 'sys_rules_space_path', 'sys_rules_missing', 'cli_missing_rules')
        '--rules=value'         = @('sys_rules_equals')
        '--log'                 = @('cli_status_level_TRACE', 'sys_rules_space_path', 'cli_missing_log', 'cli_status_log_eq')
        '--log=value'           = @('cli_status_log_eq')
        '--pipe'                = @('admin_ipc_ping', 'cli_missing_pipe', 'admin_ipc_foreground_honors_pipe')
        '--pipe=value'          = @('admin_ipc_ping_pipe_eq')
        '--service'             = @('admin_service_install', 'cli_missing_service')
        '--service=value'       = @('admin_service_equals_name')
        '--level'               = @('cli_status_level_TRACE', 'cli_status_level_unknown', 'cli_missing_level', 'cli_status_level_eq')
        '--level=value'         = @('cli_status_level_eq')
        '--event'               = @('sys_capabilities_single', 'cli_missing_event_opt')
        '--pattern'             = @('admin_match_pattern')
        '--input'               = @('admin_match_pattern')
        '--ignore-case'         = @('admin_match_pattern')
        '--add-or-replace'      = @('sys_rules_add_or_replace', 'sys_hop_persist_rules')
        '--rule-id'             = @('sys_disable_rule', 'sys_enable_rule', 'sys_delete_rule')
        '--remove-rule'         = @('sys_rules_flag_remove_rule')
        '--enable-rule'         = @('sys_rules_flag_enable_rule')
        '--disable-rule'        = @('sys_rules_flag_disable_rule')
        '--duration'            = @('monitor_process_create', 'cli_missing_duration', 'cli_invalid_duration')
        '--duration=ms'         = @('sys_monitor_equals_flags')
        '--max'                 = @('monitor_process_create', 'cli_missing_max', 'cli_invalid_max')
        '--max=count'           = @('sys_monitor_equals_flags')
        '--isolated'            = @('sys_exercise_isolated')
        '--json'                = @('cli_status_level_TRACE', 'cli_json_rfc8259_parse')
        '--permission'          = @('sys_connect_restricted', 'sys_connect_full', 'cli_missing_permission', 'sys_token_set_permission_eq', 'sys_token_set_permission_space')
        '--no-provision'        = @('sys_connect_noprov', 'admin_service_imagepath_provision', 'cli_conflict_prov_force', 'cli_conflict_prov_perm')
        '--no-auto-provision'   = @('admin_connect_no_auto_prov', 'sys_connect_no_auto_prov')
        '--force-provision'     = @('sys_connect_force_prov', 'admin_connect_hop', 'cli_conflict_prov_force')
        '--force-hop'           = @('admin_connect_force_hop', 'sys_rules_space_path', 'cli_conflict_hop')
        '--no-hop'              = @('admin_connect_no_hop', 'cli_conflict_hop')
        '--no-elevate'          = @('admin_connect_no_elevate')
        '--clear-attribute'     = @('admin_connect_clear_attr_denied', 'sys_connect_clear_attr_absent')
        '--worker'              = @('sys_connect_noprov')
        '--worker-stage'        = @('admin_worker_stage_status')
        '--verbose'             = @('cli_status_level_TRACE', 'admin_exports')
        '-v'                    = @('cli_status_level_TRACE', 'admin_exports')
        '--helpfulness'         = @('cli_helpfulness')
        '--iocp'                = @('monitor_iocp_process')
        '--state-callback'      = @('monitor_state_callback_process', 'cli_invalid_state_callback')
        '--mvi-guid'            = @('sys_trust_mvi_guid', 'sys_connect_mvi_guid', 'cli_invalid_mvi_guid')
        '--ifeo-tag'            = @('sys_trust_mvi_guid')
        '--enforce-compat'      = @('admin_rules_enforce_compat')
        '--bypass-eventtype'    = @('admin_rules_enforce_compat')
        '--replace-all'         = @('sys_rules_replace_all')
        '--fresh'               = @('sys_rules_fresh')
        '--raw-exit'            = @('admin_call_one_raw_exit')
        '--connected'           = @('sys_clients_connected_descriptor', 'admin_ipc_clients')
        '--descriptor'          = @('sys_clients_connected_descriptor', 'admin_ipc_clients')
        '--clear-queue'         = @('sys_queues_clear', 'admin_ipc_queues')
        '--context-set'         = @('sys_refs_context_set_and_query')
        '--guid'                = @('sys_disable_rule', 'sys_enable_rule', 'sys_delete_rule', 'cli_missing_guid', 'sys_unregister_missing_guid', 'sys_unregister_bad_guid', 'sys_unregister_zero_guid')
        '--guid=value'          = @('sys_unregister_zero_guid_eq')
        '--collection-id'       = @('sys_collections_by_id')
        '--client-name'         = @('admin_connect_client_name_altitude')
        '--altitude'            = @('admin_connect_client_name_altitude')
        '--all'                 = @('sys_unregister_all', 'sys_unregister_before_persist', 'sys_unregister_after_persist')
        '--all-client'          = @('sys_collections_all_client', 'sys_remove_rules_all_client')
        '--kind'                = @('sys_query_kind_process', 'sys_query_kind_event', 'cli_missing_kind')
        '--pid'                 = @('sys_refs', 'sys_refs_props', 'cli_missing_pid')
        '--tid'                 = @('sys_refs_thread', 'sys_refs_thread_token', 'cli_missing_tid')
        '--path'                = @('sys_refs_file', 'sys_refs_registry', 'admin_refs_disk', 'admin_refs_pipe', 'admin_refs_mailslot', 'cli_missing_path')
        '--file-id'             = @('admin_refs_file_by_id', 'admin_refs_filestream_by_id', 'cli_missing_file_id')
        '--volume'              = @('admin_refs_volume', 'admin_refs_file_by_id', 'admin_refs_filestream_by_id', 'cli_missing_volume')
        '--stream'              = @('admin_refs_filestream_by_id', 'sys_refs_stream', 'cli_missing_stream')
        '--name'                = @('sys_refs_desktop', 'cli_missing_name')
        '--event-id'            = @('admin_refs_event_by_id_missing', 'cli_missing_event_id')
        '--properties'          = @('sys_refs_props', 'sys_query_kind_process', 'cli_missing_properties')
        '--supported'           = @('sys_refs_props', 'sys_query_kind_event', 'cli_missing_supported')
        '--expect-zero'            = @('sys_monitor_idle', 'sys_hop_monitor_idle')
        '--require-all-properties' = @('sys_query_required_pid')
        '--from-notify'         = @('sys_refs_from_notify', 'sys_refs_from_notify_fo', 'sys_refs_from_notify_norules')
        '--duplicate'           = @('sys_refs_duplicate')
        '--context-enum'        = @('sys_refs_duplicate', 'sys_refs_context_set_and_query')
        '--type'                = @('sys_collections_type1', 'sys_collections_type2_enum_open', 'sys_collections_type3', 'cli_missing_type', 'cli_invalid_type')
        '--lifetime'            = @('sys_collections_type2_enum_open', 'cli_missing_lifetime', 'cli_invalid_lifetime')
        '--collection-lifetime'     = @('sys_collections_by_id', 'sys_collections_all_client', 'sys_collections_signed_int64_ops')
        '--collection-add'          = @('sys_collections_signed_int64_ops', 'sys_collections_literal_string_flags', 'sys_collections_string_flags_raw')
        '--collection-remove'       = @('sys_collections_signed_int64_ops', 'sys_collections_literal_string_flags')
        '--collection-string-flags' = @('sys_collections_string_flags_raw')
        '--no-pattern-match'        = @('sys_collections_literal_string_flags')
        '--case-sensitive'          = @('sys_collections_literal_string_flags')
        '--context-key'             = @('sys_context_custom_int', 'sys_context_custom_string', 'sys_context_custom_binary', 'sys_context_custom_modify_and_remove')
        '--context-value'           = @('sys_context_custom_int', 'sys_context_custom_string', 'sys_context_custom_binary', 'sys_context_custom_modify_and_remove')
        '--context-value-type'      = @('sys_context_custom_int', 'sys_context_custom_string', 'sys_context_custom_binary')
        '--context-op'              = @('sys_context_custom_int', 'sys_context_custom_string', 'sys_context_custom_binary', 'sys_context_custom_modify_and_remove')
        '--context-transform'       = @('sys_context_custom_modify_and_remove')
        '--context-lifetime'        = @('sys_context_custom_int', 'sys_context_custom_modify_and_remove')
        '--context-remove'          = @('sys_context_custom_modify_and_remove')
        '--queue-guid'              = @('sys_rules_queue_opts', 'monitor_queue_opts_process')
        '--max-workers'             = @('sys_rules_queue_opts', 'monitor_queue_opts_process')
        '--queue-buffers'           = @('sys_rules_queue_opts', 'monitor_queue_opts_process')
        '--enum-ids'                = @('sys_collections_type2_enum_open', 'sys_collections_signed_int64_ops')
        '--open'                    = @('sys_collections_type2_enum_open')
        '--'                        = @('cli_dashdash')
    }
    ctors = [ordered]@{
        '0'  = @('monitor_process_type0')
        '1'  = @('monitor_filter_process_create_client_bool')
        '2'  = @('monitor_filter_ob_create_desktop', 'monitor_modify_ob_create_8000')
        '3'  = @('monitor_filter_vol_fsctl_disk')
        '4'  = @('monitor_filter_process_create_event', 'monitor_filter_process_create_event_bool', 'monitor_filter_process_event_time')
        '5'  = @('monitor_filter_fo_create_file', 'monitor_filter_fo_create_file_prop17')
        '6'  = @('monitor_fo_equals_win32', 'deny_fo_create_2000_denied')
        '7'  = @('monitor_filter_fo_create_filestream')
        '8'  = @('monitor_reg_ntpath', 'monitor_filter_reg_create_or')
        '9'  = @('monitor_filter_reg_delete_rko')
        '10' = @('monitor_proc_ntpath', 'monitor_filter_process_cmdline')
        '11' = @('monitor_filter_thread_create_thread')
        '12' = @('monitor_filter_process_create_token', 'monitor_comparand_sid')
        '13' = @('monitor_filter_vol_fsctl_volume')
        '14' = @('monitor_filter_pipe_create_pipe')
        '15' = @('monitor_filter_mailslot_create_mailslot')
        '16' = @('monitor_filter_ktm_commit_ktm')
    }
    ref_exports = [ordered]@{
        EspCreateProcessReference          = @('sys_refs', 'sys_refs_props')
        EspCreateProcessTokenReference     = @('sys_refs_process_token')
        EspCreateThreadReference           = @('sys_refs_thread')
        EspCreateThreadTokenReference      = @('sys_refs_thread_token')
        EspCreateDesktopReference          = @('sys_refs_desktop')
        EspCreateVolumeReference           = @('admin_refs_volume')
        EspCreateDiskReference             = @('admin_refs_disk', 'admin_refs_disk_phys0', 'admin_refs_disk_phys_hint')
        EspCreatePipeReference             = @('admin_refs_pipe')
        EspCreateMailslotReference         = @('admin_refs_mailslot')
        EspCreateRegistryKeyReference      = @('sys_refs_registry')
        EspCreateFileReferenceByPath       = @('sys_refs_file')
        EspCreateFileStreamReferenceByPath = @('sys_refs_stream')
        EspCreateFileReferenceById         = @('admin_refs_file_by_id')
        EspCreateFileStreamReferenceById   = @('admin_refs_filestream_by_id')
        EspCreateEventObjectReference      = @('monitor_query_process', 'sys_refs_from_notify')
        EspCreateEventObjectReferenceById  = @('sys_refs_from_notify', 'admin_refs_event_by_id_missing')
        EspDuplicateEventObjectReference   = @('sys_refs_duplicate')
        EspCloseEventObjectReference       = @('sys_refs', 'sys_refs_duplicate', 'admin_refs_volume')
        EspGetEventObjectFromReference     = @('sys_refs_duplicate', 'sys_refs_props', 'admin_refs_volume')
        EspGetEventObjectId                = @('sys_refs_from_notify', 'sys_refs_duplicate', 'admin_refs_volume')
        EspGetEventObjectType              = @('sys_refs_from_notify', 'sys_refs_duplicate', 'admin_refs_volume')
    }
    events = [ordered]@{
        '1'    = @('monitor_filter_thread_create_thread', 'monitor_thread_handle')
        '2'    = @('monitor_thread_start', 'monitor_thread_query')
        '3'    = @('monitor_thread_term', 'monitor_thread_handle')
        '1000' = @('monitor_process_create', 'monitor_proc_ntpath', 'monitor_iocp_process', 'monitor_query_process', 'monitor_query_event', 'monitor_query_token', 'monitor_query_client', 'monitor_and_process', 'monitor_xor_process', 'monitor_process_ntpath_ne', 'monitor_process_pattern', 'monitor_process_implicit_and', 'monitor_create_trio_named', 'monitor_query_process_token', 'monitor_process_type0', 'deny_proc_1000_denied')
        '1001' = @('monitor_process_terminate', 'monitor_process_fo_reg_mixed')
        '1002' = @('monitor_process_loadimage', 'monitor_comparand_path_1002', 'monitor_comparand_memory_basic')
        '2000' = @('monitor_fo_create_name', 'monitor_fo_equals_win32', 'monitor_create_trio_named', 'deny_fo_create_2000_denied')
        '2001' = @('monitor_fo_open_name', 'deny_fo_open_2001_denied', 'deny_dll_load_denied')
        '2002' = @('monitor_fo_read', 'deny_fo_read_2002_denied')
        '2003' = @('monitor_fo_write', 'monitor_comparand_binary_writebuf', 'deny_fo_write_2003_denied')
        '2004' = @('monitor_fo_cleanup', 'monitor_process_fo_reg_mixed')
        '3000' = @('monitor_fs_section', 'deny_fs_3000_denied', 'deny_dll_preopen_sec_image_denied')
        '3001' = @('monitor_fs_queryinfo', 'deny_fs_3001_denied')
        '3002' = @('monitor_fs_setinfo', 'deny_fs_3002_denied')
        '3003' = @('monitor_fs_security', 'deny_fs_3003_denied')
        '3004' = @('monitor_fs_dir', 'deny_fs_3004_denied')
        '3005' = @('monitor_fs_fsctl', 'deny_fs_3005_denied')
        '3006' = @('monitor_fs_setea', 'monitor_comparand_ea_list', 'deny_fs_3006_denied')
        '3007' = @('monitor_fs_queryopen', 'monitor_modify_fs_queryopen_3007')
        '3008' = @('monitor_fs_lock', 'deny_fs_3008_denied')
        '3009' = @('monitor_fs_unlock', 'monitor_fs_ktm')
        '3010' = @('monitor_ktm_commit', 'monitor_query_ktm', 'monitor_filter_ktm_commit_ktm')
        '3011' = @('monitor_ktm_rollback', 'monitor_fs_ktm')
        '4002' = @('monitor_filter_vol_fsctl_disk', 'monitor_filter_vol_fsctl_volume', 'monitor_vol_fsctl_query_disk', 'monitor_vol_fsctl_query_volume', 'deny_vol_fsctl_4002_denied')
        '5000' = @('monitor_filter_pipe_create_pipe', 'monitor_query_pipe', 'monitor_recipe_mprtp')
        '6000' = @('monitor_filter_mailslot_create_mailslot', 'monitor_query_mailslot', 'monitor_pipe_mailslot')
        '7000' = @('monitor_reg_create', 'monitor_query_registry', 'monitor_reg_ntpath')
        '7001' = @('monitor_reg_open', 'monitor_process_fo_reg_mixed')
        '7002' = @('monitor_reg_delete', 'monitor_filter_reg_delete_rko', 'deny_reg_7002_denied')
        '7003' = @('monitor_reg_setvalue', 'monitor_comparand_reg_data', 'deny_reg_7003_denied')
        '7004' = @('monitor_reg_deletevalue', 'deny_reg_7004_denied')
        '7005' = @('monitor_reg_rename', 'deny_reg_7005_denied')
        '7006' = @('monitor_reg_replace', 'deny_reg_7006_denied')
        '7007' = @('monitor_reg_restore', 'deny_reg_7007_denied')
        '7008' = @('monitor_reg_setsec', 'deny_reg_7008_denied')
        '7009' = @('monitor_reg_querykey', 'deny_reg_7009_denied')
        '7010' = @('monitor_reg_queryvalue', 'deny_reg_7010_denied')
        '7011' = @('monitor_reg_save', 'deny_reg_7011_denied')
        '7012' = @('monitor_reg_load', 'deny_reg_7012_denied')
        '7013' = @('monitor_reg_enumkey', 'deny_reg_7013_denied')
        '7014' = @('monitor_reg_enumvalue', 'deny_reg_7014_denied')
        '8000' = @('monitor_filter_ob_create_desktop', 'monitor_ob_query_desktop', 'monitor_modify_ob_create_8000')
        '8001' = @('monitor_ob_dup', 'monitor_modify_ob_dup_8001')
        '9000' = @('monitor_boot_9000', 'deny_boot_9000_installs')
    }
}
if (-not $SkipHeavy) {
    $coverage.events['4000'] = @('monitor_vol_mount', 'monitor_volume_set')
    $coverage.events['4001'] = @('monitor_vol_dismount', 'monitor_volume_set')
}
if ($SkipIsolated) {
    [void]$coverage.options.Remove('--isolated')
}

$missingCmds = @($coverage.commands.Keys | Where-Object { -not (Test-MappedPass $coverage.commands[$_]) })
Add-Case 'command_coverage' '0' ($(if ($missingCmds.Count -eq 0) { 0 } else { 1 })) 'coverage' ($(if ($missingCmds.Count -eq 0) { 'cmds=' + $coverage.commands.Count } else { 'missing=' + ($missingCmds -join ',') }))

$missingOpts = @($coverage.options.Keys | Where-Object { -not (Test-MappedPass $coverage.options[$_]) })
Add-Case 'option_coverage' '0' ($(if ($missingOpts.Count -eq 0) { 0 } else { 1 })) 'coverage' ($(if ($missingOpts.Count -eq 0) { 'opts=' + $coverage.options.Count } else { 'missing=' + ($missingOpts -join ',') }))

$missingCtors = @($coverage.ctors.Keys | Where-Object { -not (Test-MappedPass $coverage.ctors[$_]) })
Add-Case 'ctor_coverage' '0' ($(if ($missingCtors.Count -eq 0) { 0 } else { 1 })) 'coverage' ($(if ($missingCtors.Count -eq 0) { 'ctors=' + $coverage.ctors.Count } else { 'missing=' + ($missingCtors -join ',') }))

$missingRefs = @($coverage.ref_exports.Keys | Where-Object { -not (Test-MappedPass $coverage.ref_exports[$_]) })
Add-Case 'ref_export_coverage' '0' ($(if ($missingRefs.Count -eq 0) { 0 } else { 1 })) 'coverage' ($(if ($missingRefs.Count -eq 0) { 'exports=' + $coverage.ref_exports.Count } else { 'missing=' + ($missingRefs -join ',') }))

$missingEvents = @($coverage.events.Keys | Where-Object { -not (Test-MappedPass $coverage.events[$_]) })
if ($missingEvents.Count -gt 0) {
    Add-Case 'event_id_coverage' '0' 1 'coverage' ('missing=' + ($missingEvents -join ','))
} else {
    Add-Case 'event_id_coverage' '0' 0 'coverage' ('ids=' + $coverage.events.Count)
}

$heavyLeaves = @(
    'filter_vol_fsctl_disk.xml',
    'filter_vol_fsctl_volume.xml',
    'monitor_vol_dismount.xml',
    'monitor_vol_fsctl_query_disk.xml',
    'monitor_vol_fsctl_query_volume.xml',
    'monitor_vol_mount.xml',
    'monitor_volume_set.xml'
)
$missingLeaves = @()
Get-ChildItem -LiteralPath $RulesDir -Filter '*.xml' | ForEach-Object {
    if ($script:SkipHeavy -and ($heavyLeaves -contains $_.Name)) { return }
    if (-not $passedLeaves.Contains($_.Name)) { $missingLeaves += $_.Name }
}
if ($missingLeaves.Count -gt 0) {
    Add-Case 'xml_leaf_coverage' '0' 1 'coverage' ('missing=' + ($missingLeaves -join ','))
} else {
    Add-Case 'xml_leaf_coverage' '0' 0 'coverage' ('leaves=' + $passedLeaves.Count)
}
}

# Materialize the case list before it is wrapped. A generic List[object] cannot
# be converted with @(...) on PowerShell 7.6.x: the array-subexpression path
# throws ArgumentException "Argument types do not match", which terminates the
# statement, leaves the summary unassigned, and makes ConvertTo-Json write the
# literal null. ToArray() takes the working conversion path.
$caseArray = $script:Cases.ToArray()
$pass = @($caseArray | Where-Object { $_.verdict -eq 'PASS' }).Count
$fail = @($caseArray | Where-Object { $_.verdict -eq 'FAIL' }).Count
try {
    $summary = [ordered]@{
        exe        = $Exe
        dll        = $Dll
        rules_dir  = $RulesDir
        out_dir    = $OutDir
        case_count = $caseArray.Length
        pass       = $pass
        fail       = $fail
        cases      = $caseArray
    }
    $json = $summary | ConvertTo-Json -Depth 6
    if ([string]::IsNullOrWhiteSpace($json) -or $json -eq 'null') {
        throw 'summary serialized to null'
    }
    Set-Content -LiteralPath $script:SummaryJson -Value $json -Encoding UTF8
} catch {
    $compact = [ordered]@{
        exe        = $Exe
        dll        = $Dll
        rules_dir  = $RulesDir
        out_dir    = $OutDir
        case_count = $caseArray.Length
        pass       = $pass
        fail       = $fail
        json_error = [string]$_.Exception.Message
    }
    $compact | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $script:SummaryJson -Encoding UTF8
    Write-Output ('summary json fallback: ' + $_.Exception.Message)
}
try {
    $coverage | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $script:CoverageJson -Encoding UTF8
} catch {
    Write-Output ('coverage json failed: ' + $_.Exception.Message)
}

Write-Output '===== SUMMARY ====='
Get-Content -LiteralPath $script:SummaryTsv
Write-Output ("PASS={0} FAIL={1} TOTAL={2}" -f $pass, $fail, $script:Cases.Count)
Write-Output ("summary={0}" -f $script:SummaryTsv)
Write-Output ("json={0}" -f $script:SummaryJson)
if ($fail -gt 0) { exit 1 }
exit 0
