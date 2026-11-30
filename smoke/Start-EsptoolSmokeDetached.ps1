# Guest-side detached smoke launcher synced with guest and in-repo binary/rule layouts.
param(
    [string]$OutName = 'results',
    [switch]$DenyOnly,
    [switch]$SkipIsolated,
    [switch]$SkipHeavy
)

$ErrorActionPreference = 'Continue'
$root = $PSScriptRoot
if (-not $root) { $root = (Get-Location).Path }
$runner = Join-Path $root 'Run-EsptoolSmoke.ps1'
$toolCandidates = @(
    (Join-Path $root 'esptool.exe')
    (Join-Path (Split-Path -Parent $root) 'esptool.exe')
    (Join-Path (Split-Path -Parent $root) 'bin\esptool.exe')
    (Join-Path (Split-Path -Parent $root) 'esptool\build\bin\Release\esptool.exe')
    'C:\tools\esptool.exe'
)
$tool = $null
foreach ($cand in $toolCandidates) {
    if ($cand -and (Test-Path -LiteralPath $cand)) {
        $tool = (Resolve-Path -LiteralPath $cand).Path
        break
    }
}
$out = Join-Path $root $OutName
$rules = Join-Path $root 'rules'
$localXml = @(Get-ChildItem -LiteralPath $rules -Filter '*.xml' -ErrorAction SilentlyContinue)
if ($localXml.Count -lt 1) {
    $rules = Join-Path (Split-Path -Parent $root) 'rules'
}

if (-not (Test-Path -LiteralPath $runner)) { Write-Output 'runner-missing'; exit 2 }
if (-not $tool -or -not (Test-Path -LiteralPath $tool)) { Write-Output 'exe-missing'; exit 2 }
$xml = @(Get-ChildItem -LiteralPath $rules -Filter '*.xml' -ErrorAction SilentlyContinue)
if ($xml.Count -lt 1) { Write-Output 'rules-missing'; exit 2 }

Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like '*Run-EsptoolSmoke.ps1*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

if (Test-Path -LiteralPath $out) {
    Remove-Item -LiteralPath $out -Recurse -Force -ErrorAction SilentlyContinue
}
New-Item -ItemType Directory -Force -Path $out | Out-Null

$logFile = Join-Path $out 'smoke_run.log'
$flags = ''
if ($DenyOnly) { $flags += ' -DenyOnly' }
if ($SkipIsolated) { $flags += ' -SkipIsolated' }
if ($SkipHeavy) { $flags += ' -SkipHeavy' }

$pwsh = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
$psCall = '"{0}" -NoProfile -ExecutionPolicy Bypass -File "{1}" -Exe "{2}" -RulesDir "{3}" -OutDir "{4}"{5} > "{6}" 2>&1' -f $pwsh, $runner, $tool, $rules, $out, $flags, $logFile
$line = 'cmd.exe /s /c "{0}"' -f $psCall
$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
    CommandLine      = $line
    CurrentDirectory = $root
}
$code = [int]$r.ReturnValue
$procId = [int]$r.ProcessId
Start-Sleep -Seconds 3
$alive = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like '*Run-EsptoolSmoke.ps1*' }).Count
Write-Output ("wmi_return={0} pid={1} smoke_alive={2} out={3}" -f $code, $procId, $alive, $out)
if ($code -ne 0 -or $procId -le 0) { exit 1 }
exit 0
