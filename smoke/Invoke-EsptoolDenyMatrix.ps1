# Native Action=5 (BLOCK) 33-event deny matrix and ESP_EVENT_MODIFY 1..4 suite.
# Invoked by both -DenyOnly and full Run-EsptoolSmoke.ps1 runs.
$ErrorActionPreference = 'Continue'

function Invoke-HeldDeny {
    param(
        [string]$Title,
        [string]$RulesPath,
        [hashtable]$Replace = @{},
        [string[]]$DeniedCmdLines,
        [string[]]$ControlCmdLines,
        [string]$ExpectedDeniedHresult = '0x80070005',
        [string]$ExpectNotifyEvent = '',
        [string]$ExpectFileLeaf = '',
        [int]$DurationMs = 20000
    )
    Write-Output ""
    Write-Output ("===== held-deny:" + $Title + " =====")
    $unique = New-UniqueRules -Src $RulesPath -Replace $Replace
    if (-not $unique) {
        Add-Case ($Title + '_installed') '0' 1 'deny' $script:LastRulesError
        return
    }
    $holdOut = Join-Path $OutDir ("hold_{0}.out" -f $Title)
    $holdLog = Join-Path $OutDir ("hold_{0}.log" -f $Title)
    $denyOut = Join-Path $OutDir ("deny_{0}.out" -f $Title)
    $ctrlOut = Join-Path $OutDir ("ctrl_{0}.out" -f $Title)
    $holdCmd = Join-Path $env:TEMP ("esptool_smoke_hold_{0}.cmd" -f $Title)
    $denyCmd = Join-Path $env:TEMP ("esptool_smoke_deny_{0}.cmd" -f $Title)
    $ctrlCmd = Join-Path $env:TEMP ("esptool_smoke_ctrl_{0}.cmd" -f $Title)
    Remove-Item -LiteralPath $holdOut, $holdLog, $denyOut, $ctrlOut -Force -ErrorAction SilentlyContinue

    @(
        '@echo off'
        "cd /d `"$script:Wd`""
        "`"$Exe`" --worker rules --duration $DurationMs --no-provision --dll `"$Dll`" --rules `"$unique`" --log `"$holdLog`" > `"$holdOut`" 2>&1"
        "echo EXIT=%ERRORLEVEL% >> `"$holdOut`""
    ) -join "`r`n" | Set-Content -LiteralPath $holdCmd -Encoding ASCII

    Start-SystemCmd ($script:TaskPrefix + 'H-' + $Title) $holdCmd -NoPsExec
    $installed = $false
    $dl = (Get-Date).AddSeconds(15)
    do {
        Start-Sleep -Milliseconds 150
        if (Test-Path -LiteralPath $holdLog) {
            $lt = Get-Content -LiteralPath $holdLog -Raw -ErrorAction SilentlyContinue
            if ($lt -and ($lt -match 'rules: holding session|rules: rules installed, pumping') -and
                (!$ExpectNotifyEvent -or $lt -match '(?m)^\[INFO \] monitor: receive armed\r*$')) {
                $installed = $true
                break
            }
        }
        if (Test-Path -LiteralPath $holdOut) {
            $ot = Get-Content -LiteralPath $holdOut -Raw -ErrorAction SilentlyContinue
            if ($ot -and ($ot -match 'EXIT=')) { break }
        }
    } while ((Get-Date) -lt $dl)

    if (-not $installed) {
        Add-Case ($Title + '_installed') '0' 1 'deny' 'holder-not-ready'
        Unregister-ScheduledTask -TaskName ($script:TaskPrefix + 'H-' + $Title) -Confirm:$false -ErrorAction SilentlyContinue
        Get-Process -Name esptool -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $holdCmd -Force -ErrorAction SilentlyContinue
        return
    }
    Add-Case ($Title + '_installed') '0' 0 'deny' 'native-block-active'
    try {
        $denyDone = Invoke-TriggerBatch -TaskTag ('D-' + $Title) -CmdFile $denyCmd -OutFile $denyOut -Lines $DeniedCmdLines -DoneMarker 'DENY_DONE' -ExpectedDeniedHresult $ExpectedDeniedHresult
        $denyText = ''
        if (Test-Path -LiteralPath $denyOut) { $denyText = Get-Content -LiteralPath $denyOut -Raw }
        $denyOk = $denyDone
        $denyNote = $(if ($denyText -imatch 'operation=DENIED\s+0x[0-9A-Fa-f]{8}') { $Matches[0] } else { 'deny-miss' })
        Add-Case ($Title + '_denied') '0' ($(if ($denyOk) { 0 } else { 1 })) 'deny' $denyNote

        if ($ExpectNotifyEvent) {
            $evOk = $false
            $until = (Get-Date).AddMilliseconds($DurationMs)
            while ($denyOk -and (Get-Date) -lt $until) {
                $current = Get-Content -LiteralPath $holdLog -Raw -ErrorAction SilentlyContinue
                if (!$current -or !$current.StartsWith($lt, [StringComparison]::Ordinal)) { break }
                $delivery = $current.Substring($lt.Length)
                if (Test-SmokeDelivery $delivery $ExpectNotifyEvent '' '' $ExpectFileLeaf) {
                    $evOk = $true
                    break
                }
                if ($delivery -match 'notification pump received') { break }
                Start-Sleep -Milliseconds 100
            }
            Add-Case ($Title + '_notify_queue') '0' ($(if ($evOk) { 0 } else { 1 })) 'deny' ('expect-event=' + $ExpectNotifyEvent)
        }
        $ctrlDone = Invoke-TriggerBatch -TaskTag ('C-' + $Title) -CmdFile $ctrlCmd -OutFile $ctrlOut -Lines $ControlCmdLines -DoneMarker 'CTRL_DONE' -RequireOperation
        $ctrlText = ''
        if (Test-Path -LiteralPath $ctrlOut) { $ctrlText = Get-Content -LiteralPath $ctrlOut -Raw }
        $ctrlOk = $ctrlDone -and [bool]($ctrlText -imatch 'operation=OK')
        $ctrlNote = $(if ($ctrlText -imatch 'operation=\S+') { $Matches[0] } else { 'ctrl-miss' })
        Add-Case ($Title + '_negative') '0' ($(if ($ctrlOk) { 0 } else { 1 })) 'deny' $ctrlNote

    } finally {
        $script:ActiveRuleLeaf = ''
        Get-Process -Name esptool -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName ($script:TaskPrefix + 'H-' + $Title) -Confirm:$false -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $holdCmd -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 150
    }
}

function Invoke-DenyCoverageSuite {
    Write-Output '===== deny & modify suite ====='
    $denyDir = Join-Path $OutDir 'deny-work'
    New-Item -ItemType Directory -Force -Path $denyDir | Out-Null

    # 1. ProcessCreate (1000): deny_process_create.xml & enforce_process_create_process_deny.xml
    $procDenied = New-TriggerImage
    $procCtrl = New-TriggerImage
    Invoke-HeldDeny -Title 'deny_proc_1000' `
        -RulesPath (Join-Path $RulesDir 'deny_process_create.xml') `
        -Replace @{ '$nt:C:\tools\esptool-deny\proc_target.exe' = $procDenied.NtFilter } `
        -DeniedCmdLines @("powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-Spawn.ps1`" -Path `"$($procDenied.Path)`"") `
        -ControlCmdLines @("powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-Spawn.ps1`" -Path `"$($procCtrl.Path)`"") `
        -ExpectedDeniedHresult '0x80070005'

    $procDenied2 = New-TriggerImage
    Invoke-HeldDeny -Title 'enforce_proc_1000' `
        -RulesPath (Join-Path $RulesDir 'enforce_process_create_process_deny.xml') `
        -Replace @{ '$nt:C:\tools\esptool_deny_probe.exe' = $procDenied2.NtFilter } `
        -DeniedCmdLines @("powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-Spawn.ps1`" -Path `"$($procDenied2.Path)`"") `
        -ControlCmdLines @("powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-Spawn.ps1`" -Path `"$($procCtrl.Path)`"") `
        -ExpectedDeniedHresult '0x80070005'

    # 2. FoCreate (2000): deny_file_create.xml, enforce_fo_create_fileobject_deny.xml, action_block_with_notify_queue.xml
    $fcDenied = Join-Path $denyDir 'deny_file_2000.txt'
    $fcCtrl = Join-Path $denyDir 'ctrl_file_2000.txt'
    Remove-Item -LiteralPath $fcDenied, $fcCtrl -Force -ErrorAction SilentlyContinue
    Invoke-HeldDeny -Title 'deny_fo_create_2000' `
        -RulesPath (Join-Path $RulesDir 'deny_file_create.xml') `
        -Replace @{ '$nt:C:\tools\esptool-deny\file_target.txt' = ('$nt:' + $fcDenied) } `
        -DeniedCmdLines @("powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-CreateNew.ps1`" -Path `"$fcDenied`"") `
        -ControlCmdLines @("powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-CreateNew.ps1`" -Path `"$fcCtrl`"") `
        -ExpectedDeniedHresult '0x80070005'
    Add-Case 'deny_file_create_file_absent' '0' ([int](Test-Path -LiteralPath $fcDenied)) 'deny' 'blocked target file not created'

    $virusDenied = Join-Path $denyDir 'deny_virus_2000.txt'
    $virusCtrl = Join-Path $denyDir 'ctrl_virus_2000.txt'
    Remove-Item -LiteralPath $virusDenied, $virusCtrl -Force -ErrorAction SilentlyContinue
    Invoke-HeldDeny -Title 'deny_fo_create_virus_2000' `
        -RulesPath (Join-Path $RulesDir 'deny_file_create_virus.xml') `
        -Replace @{ '$nt:C:\tools\esptool-deny\virus_target.txt' = ('$nt:' + $virusDenied) } `
        -DeniedCmdLines @("powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-CreateNew.ps1`" -Path `"$virusDenied`"") `
        -ControlCmdLines @("powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-CreateNew.ps1`" -Path `"$virusCtrl`"") `
        -ExpectedDeniedHresult '0x800700E1'
    Add-Case 'deny_file_create_virus_file_absent' '0' ([int](Test-Path -LiteralPath $virusDenied)) 'deny' 'virus-blocked target file not created (ERROR_VIRUS_INFECTED)'

    $fcDenied2 = Join-Path $denyDir 'enforce_fo_2000.txt'
    $fcCtrl2 = Join-Path $denyDir 'ctrl_fo2_2000.txt'
    Remove-Item -LiteralPath $fcDenied2, $fcCtrl2 -Force -ErrorAction SilentlyContinue
    Invoke-HeldDeny -Title 'enforce_fo_create_2000' `
        -RulesPath (Join-Path $RulesDir 'enforce_fo_create_fileobject_deny.xml') `
        -Replace @{ '$nt:C:\tools\esptool-gap\deny_create.txt' = ('$nt:' + $fcDenied2) } `
        -DeniedCmdLines @("powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-CreateNew.ps1`" -Path `"$fcDenied2`"") `
        -ControlCmdLines @("powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-CreateNew.ps1`" -Path `"$fcCtrl2`"") `
        -ExpectedDeniedHresult '0x80070005'

    $bqDenied = Join-Path $denyDir 'block_notify_2000.txt'
    $bqCtrl = Join-Path $denyDir 'block_notify_ctrl.txt'
    Remove-Item -LiteralPath $bqDenied, $bqCtrl -Force -ErrorAction SilentlyContinue
    Invoke-HeldDeny -Title 'action_block_with_queue' `
        -RulesPath (Join-Path $RulesDir 'action_block_with_notify_queue.xml') `
        -Replace @{ '$nt:C:\tools\esptool-deny\block_notify_target.txt' = ('$nt:' + $bqDenied) } `
        -DeniedCmdLines @("powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-CreateNew.ps1`" -Path `"$bqDenied`"") `
        -ControlCmdLines @("powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-CreateNew.ps1`" -Path `"$bqCtrl`"") `
        -ExpectedDeniedHresult '0x80070005' `
        -ExpectNotifyEvent '2000' -ExpectFileLeaf ([IO.Path]::GetFileName($bqDenied))

    # Action=6 (ALLOW) overriding Action=5 (BLOCK) with notify="true"
    $allowFile = Join-Path $denyDir 'allow_override_2000.txt'
    Remove-Item -LiteralPath $allowFile -Force -ErrorAction SilentlyContinue
    Invoke-MonitorTrigger -Title 'action_allow_override_block' `
        -RulesPath (Join-Path $RulesDir 'action_allow_with_notify_queue.xml') `
        -TriggerLines @("powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-CreateNew.ps1`" -Path `"$allowFile`"") `
        -Want '0' -Replace @{ '$nt:C:\tools\esptool-deny\allow_override.txt' = ('$nt:' + $allowFile) } `
        -ExpectEvent '2000'
    Add-Case 'action_allow_file_created' '0' ($(if (Test-Path -LiteralPath $allowFile) { 0 } else { 1 })) 'deny' 'Action=6 ALLOW overrode lower-priority BLOCK'

    # 3. FoOpen (2001): disposition="not_found" -> 0x80070002 / 0x80070490
    $openDenied = Join-Path $denyDir 'fo_open_denied.txt'
    $openCtrl = Join-Path $denyDir 'fo_open_ctrl.txt'
    Set-Content -LiteralPath $openDenied -Value 'target' -Encoding ASCII
    Set-Content -LiteralPath $openCtrl -Value 'ctrl' -Encoding ASCII
    Invoke-HeldDeny -Title 'deny_fo_open_2001' `
        -RulesPath (Join-Path $RulesDir 'deny_fo_open_fileobject_deny.xml') `
        -Replace @{ '$nt:C:\tools\esptool-deny\fo_open_target.txt' = ('$nt:' + $openDenied) } `
        -DeniedCmdLines @("powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-OpenExisting.ps1`" -Path `"$openDenied`"") `
        -ControlCmdLines @("powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-OpenExisting.ps1`" -Path `"$openCtrl`"") `
        -ExpectedDeniedHresult '0x80070002,0x80070490'

    # 4. FoRead (2002) & FoWrite (2003): deny_fo_io_matrix.xml
    $foIoDenied = Join-Path $denyDir 'fo_io_target.txt'
    $foIoCtrl = Join-Path $denyDir 'fo_io_ctrl.txt'
    Set-Content -LiteralPath $foIoDenied -Value '0123456789abcdef' -Encoding ASCII
    Set-Content -LiteralPath $foIoCtrl -Value '0123456789abcdef' -Encoding ASCII
    Invoke-HeldDeny -Title 'deny_fo_read_2002' `
        -RulesPath (Join-Path $RulesDir 'deny_fo_io_matrix.xml') `
        -Replace @{ '$nt:C:\tools\esptool-deny\fo_io_target.txt' = ('$nt:' + $foIoDenied) } `
        -DeniedCmdLines @(((New-PendingTrigger 'foread') + " -FilePath `"$foIoDenied`"")) `
        -ControlCmdLines @(((New-PendingTrigger 'foread') + " -FilePath `"$foIoCtrl`"")) `
        -ExpectedDeniedHresult '0x80070005'
    Invoke-HeldDeny -Title 'deny_fo_write_2003' `
        -RulesPath (Join-Path $RulesDir 'deny_fo_io_matrix.xml') `
        -Replace @{ '$nt:C:\tools\esptool-deny\fo_io_target.txt' = ('$nt:' + $foIoDenied) } `
        -DeniedCmdLines @(((New-PendingTrigger 'fowrite') + " -FilePath `"$foIoDenied`" -WriteAscii deny")) `
        -ControlCmdLines @(((New-PendingTrigger 'fowrite') + " -FilePath `"$foIoCtrl`" -WriteAscii ctrl")) `
        -ExpectedDeniedHresult '0x80070005'

    # 5. FS I/O matrix (3000..3006, 3008): deny_fs_io_matrix.xml
    $fsDenied = Join-Path $denyDir 'fs_io_target.txt'
    $fsCtrl = Join-Path $denyDir 'fs_io_ctrl.txt'
    $fsDirDenied = Join-Path $denyDir 'fs_dir_target'
    $fsDirCtrl = Join-Path $denyDir 'fs_dir_ctrl'
    Set-Content -LiteralPath $fsDenied -Value 'fs-target-bytes' -Encoding ASCII
    Set-Content -LiteralPath $fsCtrl -Value 'fs-ctrl-bytes' -Encoding ASCII
    New-Item -ItemType Directory -Force -Path $fsDirDenied, $fsDirCtrl | Out-Null
    Set-Content -LiteralPath (Join-Path $fsDirDenied 'a.txt') -Value '1' -Encoding ASCII
    Set-Content -LiteralPath (Join-Path $fsDirCtrl 'a.txt') -Value '1' -Encoding ASCII
    $fsReplace = @{
        '$nt:C:\tools\esptool-deny\fs_io_target.txt' = ('$nt:' + $fsDenied)
        '$nt:C:\tools\esptool-deny\fs_dir_target'    = ('$nt:' + $fsDirDenied)
    }
    foreach ($fsSpec in @(
        @{ Ev = '3000'; Op = 'section';   Hr = '0x80070005,0x800705AA' }
        @{ Ev = '3001'; Op = 'queryinfo'; Hr = '0x80070005' }
        @{ Ev = '3002'; Op = 'setinfo';   Hr = '0x80070005' }
        @{ Ev = '3003'; Op = 'security';  Hr = '0x80070005' }
        @{ Ev = '3005'; Op = 'fsctl';     Hr = '0x80070005' }
        @{ Ev = '3008'; Op = 'lock';      Hr = '0x80070005' }
    )) {
        Invoke-HeldDeny -Title ('deny_fs_' + $fsSpec.Ev) `
            -RulesPath (Join-Path $RulesDir 'deny_fs_io_matrix.xml') `
            -Replace $fsReplace `
            -DeniedCmdLines @(((New-PendingTrigger 'fsop') + " -FilePath `"$fsDenied`" -WriteAscii $($fsSpec.Op)")) `
            -ControlCmdLines @(((New-PendingTrigger 'fsop') + " -FilePath `"$fsCtrl`" -WriteAscii $($fsSpec.Op)")) `
            -ExpectedDeniedHresult $fsSpec.Hr
    }
    Invoke-HeldDeny -Title 'deny_fs_3004' `
        -RulesPath (Join-Path $RulesDir 'deny_fs_io_matrix.xml') `
        -Replace $fsReplace `
        -DeniedCmdLines @(((New-PendingTrigger 'fsop') + " -FilePath `"$fsDirDenied`" -WriteAscii querydir")) `
        -ControlCmdLines @(((New-PendingTrigger 'fsop') + " -FilePath `"$fsDirCtrl`" -WriteAscii querydir")) `
        -ExpectedDeniedHresult '0x80070005'
    Invoke-HeldDeny -Title 'deny_fs_3006' `
        -RulesPath (Join-Path $RulesDir 'deny_fs_io_matrix.xml') `
        -Replace $fsReplace `
        -DeniedCmdLines @(((New-PendingTrigger 'setea') + " -FilePath `"$fsDenied`"")) `
        -ControlCmdLines @(((New-PendingTrigger 'setea') + " -FilePath `"$fsCtrl`"")) `
        -ExpectedDeniedHresult '0x80070005'

    # 5b. Combined DLL load block (2000 + 2001 + 3000): deny_multi_dll_load.xml
    $dllDenied = Join-Path $denyDir 'dll_target.dll'
    $dllCtrl = Join-Path $denyDir 'dll_ctrl.dll'
    Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\version.dll') -Destination $dllDenied -Force
    Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\version.dll') -Destination $dllCtrl -Force
    $dllSyncPrefix = Join-Path $denyDir 'dll_preopen_sync'
    $dllReadyFile = $dllSyncPrefix + '_ready.txt'
    $dllGoFile = $dllSyncPrefix + '_go.txt'
    $dllPreOut = Join-Path $OutDir 'dll_preopen_sec.out'
    $dllPreErr = Join-Path $OutDir 'dll_preopen_sec.err'
    Remove-Item -LiteralPath $dllReadyFile, $dllGoFile, $dllPreOut, $dllPreErr -Force -ErrorAction SilentlyContinue
    $preProc = Start-Process -FilePath 'powershell.exe' `
        -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "$script:Root\Trigger-Pending.ps1", '-Mode', 'dllpreopen', '-FilePath', ($dllDenied + '|' + $dllCtrl), '-ObjectName', $dllSyncPrefix) `
        -RedirectStandardOutput $dllPreOut -RedirectStandardError $dllPreErr -WindowStyle Hidden -PassThru
    $preReadyDeadline = (Get-Date).AddSeconds(12)
    while (-not (Test-Path -LiteralPath $dllReadyFile) -and -not $preProc.HasExited -and (Get-Date) -lt $preReadyDeadline) {
        Start-Sleep -Milliseconds 100
    }
    try {
        Invoke-HeldDeny -Title 'deny_dll_load' `
            -RulesPath (Join-Path $RulesDir 'deny_multi_dll_load.xml') `
            -Replace @{ '$nt:C:\tools\esptool-deny\dll_target.dll' = ('$nt:' + $dllDenied) } `
            -DeniedCmdLines @(
                "echo go> `"$dllGoFile`""
                ((New-PendingTrigger 'fsop') + " -FilePath `"$dllDenied`" -WriteAscii dllload")
            ) `
            -ControlCmdLines @(((New-PendingTrigger 'fsop') + " -FilePath `"$dllCtrl`" -WriteAscii dllload")) `
            -ExpectedDeniedHresult '0x80070005'
    } finally {
        if (-not (Test-Path -LiteralPath $dllGoFile)) {
            Set-Content -LiteralPath $dllGoFile -Value 'go' -Encoding ASCII
        }
        [void]$preProc.WaitForExit(10000)
        if (-not $preProc.HasExited) {
            Stop-Process -Id $preProc.Id -Force -ErrorAction SilentlyContinue
        }
    }
    $preTxt = ''
    if (Test-Path -LiteralPath $dllPreOut) {
        $preTxt = (Get-Content -LiteralPath $dllPreOut -Raw) -replace '\s+', ' '
    }
    $preDenyOk = ($preTxt -imatch 'deny_sec_image=0x800705AA') -and ($preTxt -imatch 'deny_sec_noexec=0x800705AA')
    $preCtrlOk = ($preTxt -imatch 'ctrl_sec_image=0x00000000') -and ($preTxt -imatch 'ctrl_sec_noexec=0x00000000')
    Add-Case 'deny_dll_preopen_sec_image_denied' '0' ($(if ($preDenyOk) { 0 } else { 1 })) 'deny' ('pre-opened SEC_IMAGE & SEC_IMAGE_NO_EXECUTE blocked: ' + $preTxt.Trim())
    Add-Case 'deny_dll_preopen_sec_image_negative' '0' ($(if ($preCtrlOk) { 0 } else { 1 })) 'deny' ('pre-opened control SEC_IMAGE & SEC_IMAGE_NO_EXECUTE ok: ' + $preTxt.Trim())

    # 6. Registry handle matrix (7002..7014): deny_reg_handle_matrix.xml
    reg.exe add HKLM\SOFTWARE\esptool_deny_reghandle /v SmokeVal /t REG_SZ /d 1 /f | Out-Null
    reg.exe add HKLM\SOFTWARE\esptool_ctrl_reghandle /v SmokeVal /t REG_SZ /d 1 /f | Out-Null
    try {
        foreach ($regSpec in @(
            @{ Ev = '7003'; Mode = 'regop'; Sub = 'setval';    Denied = 'esptool_deny_reghandle'; Ctrl = 'esptool_ctrl_reghandle' }
            @{ Ev = '7004'; Mode = 'regop'; Sub = 'delval';    Denied = 'esptool_deny_reghandle'; Ctrl = 'esptool_ctrl_reghandle' }
            @{ Ev = '7009'; Mode = 'regop'; Sub = 'querykey';  Denied = 'esptool_deny_reghandle'; Ctrl = 'esptool_ctrl_reghandle' }
            @{ Ev = '7010'; Mode = 'regop'; Sub = 'queryval';  Denied = 'esptool_deny_reghandle'; Ctrl = 'esptool_ctrl_reghandle' }
            @{ Ev = '7013'; Mode = 'regop'; Sub = 'enumkey';   Denied = 'esptool_deny_reghandle'; Ctrl = 'esptool_ctrl_reghandle' }
            @{ Ev = '7014'; Mode = 'regop'; Sub = 'enumval';   Denied = 'esptool_deny_reghandle'; Ctrl = 'esptool_ctrl_reghandle' }
        )) {
            reg.exe add HKLM\SOFTWARE\esptool_ctrl_reghandle /v SmokeVal /t REG_SZ /d 1 /f | Out-Null
            Invoke-HeldDeny -Title ('deny_reg_' + $regSpec.Ev) `
                -RulesPath (Join-Path $RulesDir 'deny_reg_handle_matrix.xml') `
                -DeniedCmdLines @(((New-PendingTrigger 'regop' $regSpec.Denied) + " -WriteAscii $($regSpec.Sub)")) `
                -ControlCmdLines @(((New-PendingTrigger 'regop' $regSpec.Ctrl) + " -WriteAscii $($regSpec.Sub)")) `
                -ExpectedDeniedHresult '0x80070005'
        }
        Invoke-HeldDeny -Title 'deny_reg_7005' `
            -RulesPath (Join-Path $RulesDir 'deny_reg_handle_matrix.xml') `
            -DeniedCmdLines @((New-PendingTrigger 'regrename' 'esptool_deny_reghandle_ren')) `
            -ControlCmdLines @((New-PendingTrigger 'regrename' 'esptool_ctrl_reghandle_ren')) `
            -ExpectedDeniedHresult '0x80070005'
        Invoke-HeldDeny -Title 'deny_reg_7006' `
            -RulesPath (Join-Path $RulesDir 'deny_reg_handle_matrix.xml') `
            -DeniedCmdLines @((New-PendingTrigger 'regreplace' ('esptool_pend_tmp_d' + $PID))) `
            -ControlCmdLines @((New-PendingTrigger 'regreplace' ('esptool_ctrl_tmp_c' + $PID))) `
            -ExpectedDeniedHresult '0x80070005'
        Invoke-HeldDeny -Title 'deny_reg_7007' `
            -RulesPath (Join-Path $RulesDir 'deny_reg_handle_matrix.xml') `
            -DeniedCmdLines @((New-PendingTrigger 'regrestore' ('esptool_pend_tmp_r' + $PID))) `
            -ControlCmdLines @((New-PendingTrigger 'regrestore' ('esptool_ctrl_tmp_r' + $PID))) `
            -ExpectedDeniedHresult '0x80070005'
        Invoke-HeldDeny -Title 'deny_reg_7008' `
            -RulesPath (Join-Path $RulesDir 'deny_reg_handle_matrix.xml') `
            -DeniedCmdLines @((New-PendingTrigger 'regsetsec' 'esptool_deny_reghandle_sec')) `
            -ControlCmdLines @((New-PendingTrigger 'regsetsec' 'esptool_ctrl_reghandle_sec')) `
            -ExpectedDeniedHresult '0x80070005'
        Invoke-HeldDeny -Title 'deny_reg_7011' `
            -RulesPath (Join-Path $RulesDir 'deny_reg_handle_matrix.xml') `
            -DeniedCmdLines @((New-PendingTrigger 'regsave' 'esptool_deny_reghandle')) `
            -ControlCmdLines @((New-PendingTrigger 'regsave' 'esptool_ctrl_reghandle')) `
            -ExpectedDeniedHresult '0x80070005'
        Invoke-HeldDeny -Title 'deny_reg_7012' `
            -RulesPath (Join-Path $RulesDir 'deny_reg_handle_matrix.xml') `
            -DeniedCmdLines @((New-PendingTrigger 'regload' ('esptool_deny_load_' + $PID))) `
            -ControlCmdLines @((New-PendingTrigger 'regload' ('esptool_ctrl_load_' + $PID))) `
            -ExpectedDeniedHresult '0x80070005'
        reg.exe add HKLM\SOFTWARE\esptool_ctrl_reghandle_del /f | Out-Null
        Invoke-HeldDeny -Title 'deny_reg_7002' `
            -RulesPath (Join-Path $RulesDir 'deny_reg_handle_matrix.xml') `
            -DeniedCmdLines @(((New-PendingTrigger 'regop' 'esptool_deny_reghandle') + ' -WriteAscii deletekey')) `
            -ControlCmdLines @(((New-PendingTrigger 'regop' 'esptool_ctrl_reghandle_del') + ' -WriteAscii deletekey')) `
            -ExpectedDeniedHresult '0x80070005'
    } finally {
        reg.exe delete HKLM\SOFTWARE\esptool_deny_reghandle /f | Out-Null
        reg.exe delete HKLM\SOFTWARE\esptool_ctrl_reghandle /f | Out-Null
    }

    # 7. VolumeFsctl (4002) active pre-op BLOCK + remaining 0x02 events (4000, 5000, 6000, 7000, 7001) + 9000 BootLoadDriver
    Invoke-HeldDeny -Title 'deny_vol_fsctl_4002' `
        -RulesPath (Join-Path $RulesDir 'deny_ipc_vol_regcreate_accept.xml') `
        -DeniedCmdLines @((New-PendingTrigger 'volfsctl' 'esptool_deny_volfsctl')) `
        -ControlCmdLines @((New-PendingTrigger 'volfsctl' 'esptool_ctrl_volfsctl')) `
        -ExpectedDeniedHresult '0x80070005'
    Invoke-SerializeRules 'deny_ipc_vol_regcreate_installs' 'deny_ipc_vol_regcreate_accept.xml' '0x00000000'
    try {
        Invoke-SerializeRules 'deny_boot_9000_installs' 'deny_boot_load_driver_9000.xml' '0x00000000'
    } finally {
        $cleanupCode = (Invoke-SystemEsp 'deny_boot_9000_cleanup' "--worker unregister --all --no-provision --dll `"$Dll`"" 40)
        Add-Case 'deny_boot_9000_cleanup' '0' $cleanupCode 'cleanup' 'unregister result'
    }

    # 8. Intentional negative refusal on 8000 (ObCreateHandle lacks 0x02) & 7000 suppress
    $regObDeny = New-UniqueRules (Join-Path $RulesDir 'deny_registry_object.xml')
    $code8000 = Invoke-SystemEsp 'deny_registry_object_refused' "--worker rules --no-provision --dll `"$Dll`" --rules `"$regObDeny`"" 30
    $out8000 = ''
    $outPath8000 = Join-Path $OutDir 'sys_deny_registry_object_refused.out'
    if (Test-Path -LiteralPath $outPath8000) { $out8000 = Get-Content -LiteralPath $outPath8000 -Raw }
    $refusedOk = (($code8000 | Select-Object -Last 1) -eq 2) -and ($out8000 -match 'incompatible block action or reason')
    Add-Case 'deny_deny_registry_object_refused' '0' ($(if ($refusedOk) { 0 } else { 1 })) 'deny' '8000 BLOCK refused fail-closed'

    $regSuppress = New-UniqueRules (Join-Path $RulesDir 'deny_registry_create.xml')
    $codeSup = Invoke-SystemEsp 'deny_registry_create_suppress' "--worker rules --no-provision --dll `"$Dll`" --rules `"$regSuppress`"" 30 -ExpectText 'ok\s+EspUpdateRules\s+0x00000000'
    Add-Case 'deny_registry_create_suppress_installs' '0' $codeSup 'deny' 'Action=4 suppress installs cleanly'

    # 9. ESP_EVENT_MODIFY 1..4 live kernel verification (8000, 8001, 2000, 3007)
    Invoke-MonitorTrigger -Title 'modify_ob_create_8000' `
        -RulesPath (Join-Path $RulesDir 'modify_ob_create_handle_strip_access.xml') `
        -TriggerLines @("powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-ThreadHandle.ps1`" -DesktopName esptool_mod_obcreate") `
        -Want '0' -ExpectEvent '8000'
    $trig8000Text = ''
    if (Test-Path -LiteralPath (Join-Path $OutDir 'trig_modify_ob_create_8000.out')) {
        $trig8000Text = Get-Content -LiteralPath (Join-Path $OutDir 'trig_modify_ob_create_8000.out') -Raw
    }
    $strip8000Ok = $false
    if ($trig8000Text -match 'create_granted=0x([0-9A-Fa-f]{8})') {
        $mask = [uint32]::Parse($Matches[1], 'HexNumber')
        $strip8000Ok = (($mask -band 0x0100) -eq 0) -and (($mask -band 0x0003) -ne 0)
    }
    Add-Case 'modify_ob_create_8000_access_stripped' '0' ($(if ($strip8000Ok) { 0 } else { 1 })) 'deny' ('8000 cleared 0x0100: ' + ($trig8000Text -replace '\s+', ' '))

    Invoke-MonitorTrigger -Title 'modify_ob_dup_8001' `
        -RulesPath (Join-Path $RulesDir 'modify_ob_duplicate_handle_strip_access.xml') `
        -TriggerLines @("powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-ThreadHandle.ps1`" -DesktopName esptool_mod_obdup") `
        -Want '0' -ExpectEvent '8001'
    $trig8001Text = ''
    if (Test-Path -LiteralPath (Join-Path $OutDir 'trig_modify_ob_dup_8001.out')) {
        $trig8001Text = Get-Content -LiteralPath (Join-Path $OutDir 'trig_modify_ob_dup_8001.out') -Raw
    }
    $strip8001Ok = $false
    if ($trig8001Text -match 'dup_granted=0x([0-9A-Fa-f]{8})') {
        $mask2 = [uint32]::Parse($Matches[1], 'HexNumber')
        $strip8001Ok = (($mask2 -band 0x0100) -eq 0) -and (($mask2 -band 0x0003) -ne 0)
    }
    Add-Case 'modify_ob_dup_8001_access_stripped' '0' ($(if ($strip8001Ok) { 0 } else { 1 })) 'deny' ('8001 cleared 0x0100: ' + ($trig8001Text -replace '\s+', ' '))

    $rewriteTarget = Join-Path $denyDir 'rewrite_create.txt'
    Remove-Item -LiteralPath $rewriteTarget -Force -ErrorAction SilentlyContinue
    Invoke-MonitorTrigger -Title 'modify_fo_create_2000' `
        -RulesPath (Join-Path $RulesDir 'enforce_fo_create_empty_rewrite.xml') `
        -TriggerLines @("powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-CreateNew.ps1`" -Path `"$rewriteTarget`" -DesiredAccess 3") `
        -Want '0' -Replace @{ '$nt:C:\tools\esptool-gap\rewrite_create.txt' = ('$nt:' + $rewriteTarget) } `
        -ExpectEvent '2000'
    $trig2000Text = ''
    if (Test-Path -LiteralPath (Join-Path $OutDir 'trig_modify_fo_create_2000.out')) {
        $trig2000Text = Get-Content -LiteralPath (Join-Path $OutDir 'trig_modify_fo_create_2000.out') -Raw
    }
    $rw2000Ok = $false
    if ($trig2000Text -match 'granted=0x([0-9A-Fa-f]{8})') {
        $mask3 = [uint32]::Parse($Matches[1], 'HexNumber')
        $rw2000Ok = (($mask3 -band 0x0080) -ne 0) -and (($mask3 -band 0x0002) -eq 0)
    }
    Add-Case 'modify_fo_create_2000_access_rewritten' '0' ($(if ($rw2000Ok) { 0 } else { 1 })) 'deny' ('2000 set 0x80 cleared 0x2: ' + ($trig2000Text -replace '\s+', ' '))

    $vetoTarget = Join-Path $denyDir 'veto_queryopen.txt'
    Set-Content -LiteralPath $vetoTarget -Value 'veto' -Encoding ASCII
    Invoke-MonitorTrigger -Title 'modify_fs_queryopen_3007' `
        -RulesPath (Join-Path $RulesDir 'modify_fs_query_open_veto_binding.xml') `
        -TriggerLines @(((New-PendingTrigger 'fsop') + " -FilePath `"$vetoTarget`" -WriteAscii queryopen")) `
        -Want '0' -Replace @{ '$nt:C:\tools\esptool-gap\veto_queryopen.txt' = ('$nt:' + $vetoTarget) } `
        -ExpectEvent '3007'
}
