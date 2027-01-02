# Comprehensive XML rule corpus pumps covering every filter, query, combinator,
# action (1..9), comparand (1..18), and multi-event document in github/rules.
$ErrorActionPreference = 'Continue'
Write-Output '===== xml coverage ====='

if (-not $script:Trig) { $script:Trig = New-TriggerImage }
if (-not $script:TrigCmd) { $script:TrigCmd = $script:Trig.CmdLine }
if (-not $script:NegTrig) { $script:NegTrig = New-TriggerImage }
if (-not $script:NegTrigCmd) { $script:NegTrigCmd = $script:NegTrig.CmdLine }
if (-not $script:ProcReplace) {
    $script:ProcReplace = @{
        '$nt:C:\Windows\System32\cmd.exe' = $script:Trig.NtFilter
        '*cmd.exe'                       = ('*' + $script:Trig.Leaf)
    }
}

$badXor = New-UniqueRules (Join-Path $RulesDir 'fixture_combinator_invalid_eventtype.xml')
if (-not $badXor) {
    Add-Case 'sys_rules_fixture_combinator_invalid_eventtype' '0' 1 'rules' $script:LastRulesError
} else {
    $code = Invoke-SystemEsp 'fixture_combinator_invalid_eventtype' (
        "--worker rules --no-provision --dll `"$Dll`" --rules `"$badXor`""
    ) 30
    Add-Case 'sys_rules_fixture_combinator_invalid_eventtype' '2' $code 'rules' 'invalid eventType fixture rejected fail-closed'
}

Invoke-SerializeRules 'rules_cancel_serialize' 'enforce_fo_create_empty_cancel.xml' '0x00000000'

Invoke-MonitorTrigger -Title 'enforce_queue_subrules' -RulesPath (Join-Path $RulesDir 'enforce_process_create_empty_queue_subrules.xml') -NegativeTriggerLines @(
    $script:NegTrigCmd
) -TriggerLines @(
    $script:TrigCmd
) -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000'

$foLeaf = 'esptool-sm-xfo-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt'
$foPath = Join-Path $OutDir $foLeaf
$foNt = '$nt:' + $foPath
$foNegPath = Join-Path $OutDir ('neg-' + $foLeaf)
Set-Content -LiteralPath $foPath -Value 'seed-file' -Encoding ASCII
Set-Content -LiteralPath $foNegPath -Value 'seed-neg' -Encoding ASCII

$prop17 = Join-Path $OutDir 'esptool_prop17.txt'
$prop17Neg = Join-Path $OutDir 'esptool_prop17_neg.txt'
Set-Content -LiteralPath $prop17 -Value 'base17' -Encoding ASCII
Set-Content -LiteralPath ($prop17 + ':esptool_prop17_ads') -Value 'ads17' -Encoding ASCII
Set-Content -LiteralPath $prop17Neg -Value 'base17neg' -Encoding ASCII

$regX = New-RegProbe
$regNeg = New-RegProbe
$adsPosPath = $foPath + ':esptool_ads_pos'
$adsNegPath = $foPath + ':esptool_ads_neg'

Invoke-MonitorTrigger -Title 'filter_fo_create_file' -RulesPath (Join-Path $RulesDir 'filter_fo_create_file.xml') -NegativeTriggerLines @(
    "type `"$foNegPath`""
) -TriggerLines @(
    "type `"$foPath`""
) -Want '0' -Replace @{ '$nt:C:\tools\esptool_filt_file.txt' = $foNt } -ExpectEvent '2001'

Invoke-MonitorTrigger -Title 'filter_fo_create_file_prop17' -RulesPath (Join-Path $RulesDir 'filter_fo_create_file_prop17.xml') -NegativeTriggerLines @(
    "type `"$prop17Neg`""
) -TriggerLines @(
    "type `"$prop17`""
) -Want '0' -Replace @{ '$nt:C:\tools\esptool_prop17.txt' = ('$nt:' + $prop17) } -ExpectEvent '2001'

Invoke-MonitorTrigger -Title 'filter_fo_create_filestream' -RulesPath (Join-Path $RulesDir 'filter_fo_create_filestream.xml') -NegativeTriggerLines @(
    "echo neg> `"$adsNegPath`""
) -TriggerLines @(
    "echo ads> `"$adsPosPath`""
) -Want '0' -ExpectEvent '2000'

Invoke-MonitorTrigger -Title 'filter_ktm_commit_ktm' -RulesPath (Join-Path $RulesDir 'filter_ktm_commit_ktm.xml') -NegativeTriggerLines @(
    (New-PendingTrigger 'ktmrollback' 'esptool_ktm_neg')
) -TriggerLines @(
    (New-PendingTrigger 'ktm' 'esptool_ktm_pos')
) -Want '0' -DurationMs 10000 -ExpectEvent '3010'

Invoke-MonitorTrigger -Title 'filter_multi_or_not' -RulesPath (Join-Path $RulesDir 'filter_multi_process_or_registry_key_not_process.xml') -NegativeTriggerLines @(
    ('"' + $script:NegTrig.Path + '" /c echo esptool-multi-neg')
) -TriggerLines @(
    ('"' + $script:Trig.Path + '" /c echo esptool-multi-not-scope')
    ("reg add HKLM\Software\esptool_filter_probe /f")
    ("reg delete HKLM\Software\esptool_filter_probe /f")
) -Want '0' -MaxNotifications 10 -DurationMs 5000 -Replace (@{ 'value="cmd.exe"' = ('value="' + $script:Trig.Leaf + '"') } + $script:ProcReplace) -ExpectEvent '1000,7000'

Invoke-MonitorTrigger -Title 'filter_ob_create_desktop' -RulesPath (Join-Path $RulesDir 'filter_ob_create_desktop.xml') -NegativeTriggerLines @(
    "powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-ThreadHandle.ps1`" -DesktopName esptool_desk_neg"
) -TriggerLines @(
    "powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-ThreadHandle.ps1`" -DesktopName esptool_desk_pos"
) -Want '0' -ExpectEvent '8000'

Invoke-MonitorTrigger -Title 'filter_process_create_client_bool' -RulesPath (Join-Path $RulesDir 'filter_process_create_client_bool.xml') -NegativeTriggerLines @(
    $script:NegTrigCmd
) -TriggerLines @(
    $script:TrigCmd
) -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000'

$evStatusFile = Join-Path $OutDir 'esptool_ev_ntstatus.txt'
Remove-Item -LiteralPath $evStatusFile -Force -ErrorAction SilentlyContinue
Invoke-MonitorTrigger -Title 'filter_process_create_event' -RulesPath (Join-Path $RulesDir 'filter_process_create_event.xml') -NegativeHresult '0x80070002' -NegativeTriggerLines @(
    "powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-OpenExisting.ps1`" -Path `"$evStatusFile`""
) -TriggerLines @(
    "powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-CreateNew.ps1`" -Path `"$evStatusFile`""
) -Want '0' -Replace @{ '$nt:C:\tools\esptool_ev_ntstatus.txt' = ('$nt:' + $evStatusFile) } -ExpectEvent '2000'

Invoke-MonitorTrigger -Title 'filter_process_create_event_bool' -RulesPath (Join-Path $RulesDir 'filter_process_create_event_bool.xml') -NegativeTriggerLines @(
    $script:NegTrigCmd
) -TriggerLines @(
    $script:TrigCmd
) -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000'

Invoke-MonitorTrigger -Title 'filter_process_ntpath_labeled' -RulesPath (Join-Path $RulesDir 'filter_process_create_process_ntpath_labeled.xml') -NegativeTriggerLines @(
    $script:NegTrigCmd
) -TriggerLines @(
    $script:TrigCmd
) -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000'

Invoke-MonitorTrigger -Title 'filter_process_create_token' -RulesPath (Join-Path $RulesDir 'filter_process_create_token.xml') -NegativeTriggerLines @(
    $script:NegTrigCmd
) -TriggerLines @(
    $script:TrigCmd
) -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000'

Invoke-MonitorTrigger -Title 'filter_reg_create_or' -RulesPath (Join-Path $RulesDir 'filter_reg_create_or_registry_key.xml') -NegativeTriggerLines @(
    ("reg add " + $regNeg.Hklm + ' /f')
    ("reg delete " + $regNeg.Hklm + ' /f')
) -TriggerLines @(
    ("reg add HKLM\Software\esptool_filter_probe /f")
    ("reg delete HKLM\Software\esptool_filter_probe /f")
) -Want '0' -ExpectEvent '7000'

Invoke-MonitorTrigger -Title 'filter_reg_delete_rko' -RulesPath (Join-Path $RulesDir 'filter_reg_delete_registry_key_object.xml') -NegativeTriggerLines @(
    ("reg add HKLM\Software\esptool_rko_ktm /f")
    ("reg delete HKLM\Software\esptool_rko_ktm /f")
) -TriggerLines @(
    (New-PendingTrigger 'ktmreg' 'esptool_rko_ktm')
) -Want '0' -ExpectEvent '7002'

Invoke-MonitorTrigger -Title 'filter_thread_create_thread' -RulesPath (Join-Path $RulesDir 'filter_thread_create_thread.xml') -NegativeTriggerLines @(
    $script:NegTrigCmd
) -TriggerLines @(
    $script:TrigCmd
) -Want '0' -Replace $script:ProcReplace -ExpectEvent '1'

Invoke-MonitorTrigger -Title 'filter_vol_fsctl_disk' -RulesPath (Join-Path $RulesDir 'filter_vol_fsctl_disk.xml') -NegativeTriggerLines @(
    (New-PendingTrigger 'volfsctl' 'esptool_volfsctl_neg')
) -TriggerLines @(
    (New-PendingTrigger 'volfsctl' 'esptool_volfsctl_pos')
) -Want '0' -ExpectEvent '4002'

Invoke-MonitorTrigger -Title 'filter_vol_fsctl_volume' -RulesPath (Join-Path $RulesDir 'filter_vol_fsctl_volume.xml') -NegativeTriggerLines @(
    (New-PendingTrigger 'volfsctl' 'esptool_volfsctl_neg')
) -TriggerLines @(
    (New-PendingTrigger 'volfsctl' 'esptool_volfsctl_pos')
) -Want '0' -ExpectEvent '4002'

# New combinator, property, action, and comparand rules (all with negative controls)
Invoke-MonitorTrigger -Title 'filter_process_cmdline' -RulesPath (Join-Path $RulesDir 'filter_process_create_command_line.xml') -NegativeTriggerLines @(
    ('"' + $script:Trig.Path + '" /c echo esptool-cmdline-neg')
) -TriggerLines @(
    ('"' + $script:Trig.Path + '" /c echo esptool-cmdline-pos')
) -Want '0' -ExpectEvent '1000'

Invoke-MonitorTrigger -Title 'filter_process_event_time' -RulesPath (Join-Path $RulesDir 'filter_process_create_event_time.xml') -NegativeTriggerLines @(
    $script:NegTrigCmd
) -TriggerLines @(
    $script:TrigCmd
) -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000'

Invoke-MonitorTrigger -Title 'filter_process_and3' -RulesPath (Join-Path $RulesDir 'filter_process_create_and3_process.xml') -NegativeTriggerLines @(
    ('"' + $script:Trig.Path + '" /c echo esptool-and3-neg')
) -TriggerLines @(
    ('"' + $script:Trig.Path + '" /c echo esptool-and3-pos')
) -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000'

Invoke-MonitorTrigger -Title 'filter_reg_or3' -RulesPath (Join-Path $RulesDir 'filter_reg_create_or3_registry_key.xml') -NegativeTriggerLines @(
    ("reg add " + $regNeg.Hklm + ' /f')
    ("reg delete " + $regNeg.Hklm + ' /f')
) -TriggerLines @(
    ("reg add HKLM\Software\esptool_or3_c /f")
    ("reg delete HKLM\Software\esptool_or3_c /f")
) -Want '0' -ExpectEvent '7000'

$ctxSeed = Join-Path $OutDir 'esptool_ctx_seed.txt'
$ctxCheck = Join-Path $OutDir 'esptool_ctx_check.txt'
Invoke-MonitorTrigger -Title 'action_no_notify_ctx' -RulesPath (Join-Path $RulesDir 'action_no_notify_context_write.xml') -NegativeTriggerLines @(
    "echo before-seed> `"$ctxCheck`""
) -TriggerLines @(
    "echo seed> `"$ctxSeed`""
    "echo check> `"$ctxCheck`""
) -Want '0' -Replace @{
    '$nt:C:\tools\esptool_ctx_seed.txt'  = ('$nt:' + $ctxSeed)
    '$nt:C:\tools\esptool_ctx_check.txt' = ('$nt:' + $ctxCheck)
} -ExpectEvent '2000'

Invoke-MonitorTrigger -Title 'action_ignore_proc' -RulesPath (Join-Path $RulesDir 'action_ignore_process_create.xml') -NegativeTriggerLines @(
    ('"' + $script:Trig.Path + '" /c echo esptool-ignore-scope esptool-ignore-skip')
) -TriggerLines @(
    ('"' + $script:Trig.Path + '" /c echo esptool-ignore-scope esptool-ignore-hit')
) -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000'

Invoke-MonitorTrigger -Title 'action_continue_89' -RulesPath (Join-Path $RulesDir 'action_continue_rule_and_subrule.xml') -NegativeTriggerLines @(
    ('"' + $script:Trig.Path + '" /c echo esptool-cont89-neg')
) -TriggerLines @(
    ('"' + $script:Trig.Path + '" /c echo esptool-cont89-pos')
) -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000'

Invoke-MonitorTrigger -Title 'comparand_int_transforms' -RulesPath (Join-Path $RulesDir 'filter_comparand_integer_transforms.xml') -NegativeTriggerLines @(
    ('"' + $script:Trig.Path + '" /c echo esptool-int-tf-neg')
) -TriggerLines @(
    ('"' + $script:Trig.Path + '" /c echo esptool-int-tf-pos')
) -Want '0' -ExpectEvent '1000'

$binWriteFile = Join-Path $OutDir 'esptool_bin_write.txt'
Set-Content -LiteralPath $binWriteFile -Value 'init0000' -Encoding ASCII
Invoke-MonitorTrigger -Title 'comparand_binary_writebuf' -RulesPath (Join-Path $RulesDir 'filter_comparand_binary_writebuffer.xml') -NegativeTriggerLines @(
    ((New-PendingTrigger 'fowrite') + " -FilePath `"$binWriteFile`" -WriteAscii xyz-neg")
) -TriggerLines @(
    ((New-PendingTrigger 'fowrite') + " -FilePath `"$binWriteFile`" -WriteAscii esp-pos")
) -Want '0' -Replace @{ '$nt:C:\tools\esptool_bin_write.txt' = ('$nt:' + $binWriteFile) } -ExpectEvent '2003'

$eaFile = Join-Path $OutDir 'esptool_ea_target.txt'
Set-Content -LiteralPath $eaFile -Value 'ea-init' -Encoding ASCII
Invoke-MonitorTrigger -Title 'comparand_ea_list' -RulesPath (Join-Path $RulesDir 'filter_comparand_ea_list.xml') -NegativeTriggerLines @(
    ((New-PendingTrigger 'setea') + " -FilePath `"$eaFile`" -EaName OtherEa -EaValue 0")
) -TriggerLines @(
    ((New-PendingTrigger 'setea') + " -FilePath `"$eaFile`" -EaName WespSmokeEa -EaValue 1")
) -Want '0' -Replace @{ '$nt:C:\tools\esptool_ea_target.txt' = ('$nt:' + $eaFile) } -ExpectEvent '3006'

$ecpFile = Join-Path $OutDir 'esptool_ecp_target.txt'
$ecpUnc = '\\127.0.0.1\' + $ecpFile.Substring(0, 1) + '$' + $ecpFile.Substring(2)
Invoke-MonitorTrigger -Title 'comparand_ecp_list' -RulesPath (Join-Path $RulesDir 'filter_comparand_ecp_list.xml') -DirectAdminTrigger -NegativeTriggerLines @(
    "echo local> `"$ecpFile`""
) -TriggerLines @(
    "echo smb> `"$ecpUnc`""
) -Want '0' -Replace @{ '$nt:C:\tools\esptool_ecp_target.txt' = ('$nt:' + $ecpFile) } -ExpectEvent '2000'

$rangeFile = Join-Path $OutDir 'esptool_range_target.txt'
Set-Content -LiteralPath $rangeFile -Value ('0' * 128) -Encoding ASCII
Invoke-MonitorTrigger -Title 'comparand_byte_range' -RulesPath (Join-Path $RulesDir 'filter_comparand_byte_range.xml') -NegativeTriggerLines @(
    ((New-PendingTrigger 'fowrite') + " -FilePath `"$rangeFile`" -WriteOffset 64 -WriteAscii tail")
) -TriggerLines @(
    ((New-PendingTrigger 'fowrite') + " -FilePath `"$rangeFile`" -WriteOffset 4 -WriteAscii head")
) -Want '0' -Replace @{ '$nt:C:\tools\esptool_range_target.txt' = ('$nt:' + $rangeFile) } -ExpectEvent '2003'

Invoke-MonitorTrigger -Title 'comparand_reg_data' -RulesPath (Join-Path $RulesDir 'filter_comparand_reg_data.xml') -NegativeTriggerLines @(
    'reg add HKLM\Software\esptool_regdata_probe /v Val /t REG_SZ /d esptool_regdata_neg /f'
) -TriggerLines @(
    'reg add HKLM\Software\esptool_regdata_probe /v Val /t REG_SZ /d esptool_regdata_pos /f'
    'reg delete HKLM\Software\esptool_regdata_probe /f'
) -Want '0' -ExpectEvent '7003'

Invoke-MonitorTrigger -Title 'comparand_sid' -RulesPath (Join-Path $RulesDir 'filter_comparand_sid.xml') -NegativeTriggerLines @(
    ('"' + $script:Trig.Path + '" /c echo esptool-sid-neg')
) -TriggerLines @(
    ('"' + $script:Trig.Path + '" /c echo esptool-sid-pos')
) -Want '0' -ExpectEvent '1000'

Invoke-MonitorTrigger -Title 'comparand_token_groups' -RulesPath (Join-Path $RulesDir 'filter_comparand_token_groups.xml') -NegativeTriggerLines @(
    ('"' + $script:Trig.Path + '" /c echo esptool-tgrp-neg')
) -TriggerLines @(
    ('"' + $script:Trig.Path + '" /c echo esptool-tgrp-pos')
) -Want '0' -ExpectEvent '1000'

Invoke-MonitorTrigger -Title 'comparand_token_privileges' -RulesPath (Join-Path $RulesDir 'filter_comparand_token_privileges.xml') -NegativeTriggerLines @(
    ('"' + $script:Trig.Path + '" /c echo esptool-tpriv-neg')
) -TriggerLines @(
    ('"' + $script:Trig.Path + '" /c echo esptool-tpriv-pos')
) -Want '0' -ExpectEvent '1000'

Invoke-MonitorTrigger -Title 'comparand_path_1002' -RulesPath (Join-Path $RulesDir 'filter_comparand_path_loadimage_1002.xml') -NegativeTriggerLines @(
    $script:NegTrigCmd
) -TriggerLines @(
    $script:TrigCmd
) -Want '0' -Replace $script:ProcReplace -ExpectEvent '1002'

Invoke-MonitorTrigger -Title 'comparand_memory_basic' -RulesPath (Join-Path $RulesDir 'filter_comparand_memory_basic.xml') -NegativeTriggerLines @(
    $script:NegTrigCmd
) -TriggerLines @(
    $script:TrigCmd
) -Want '0' -Replace $script:ProcReplace -ExpectEvent '1002'

$netIpLocal = Join-Path $OutDir 'esptool_netip_pos.txt'
$netIpUnc = '\\127.0.0.1\C$' + $netIpLocal.Substring(2)
Invoke-MonitorTrigger -Title 'comparand_network_ip' -RulesPath (Join-Path $RulesDir 'filter_comparand_network_ip.xml') -DirectAdminTrigger -NegativeTriggerLines @(
    "echo local> `"$netIpLocal`""
) -TriggerLines @(
    "echo smb> `"$netIpUnc`""
) -Want '0' -ExpectEvent '2000'

$netPortLocal = Join-Path $OutDir 'esptool_netport_pos.txt'
$netPortUnc = '\\127.0.0.1\C$' + $netPortLocal.Substring(2)
Invoke-MonitorTrigger -Title 'comparand_network_port' -RulesPath (Join-Path $RulesDir 'filter_comparand_network_port.xml') -DirectAdminTrigger -NegativeTriggerLines @(
    "echo local> `"$netPortLocal`""
) -TriggerLines @(
    "echo smb> `"$netPortUnc`""
) -Want '0' -ExpectEvent '2000'

$sdFile = Join-Path $OutDir 'esptool_sd_target.txt'
$sdNeg = Join-Path $OutDir 'esptool_sd_neg.txt'
Set-Content -LiteralPath $sdFile -Value 'sd-pos' -Encoding ASCII
Set-Content -LiteralPath $sdNeg -Value 'sd-neg' -Encoding ASCII
icacls.exe $sdFile /setowner '*S-1-5-32-544' | Out-Null
icacls.exe $sdNeg /setowner '*S-1-5-18' | Out-Null
Invoke-MonitorTrigger -Title 'comparand_security_descriptor' -RulesPath (Join-Path $RulesDir 'filter_comparand_security_descriptor.xml') -NegativeTriggerLines @(
    "type `"$sdNeg`""
) -TriggerLines @(
    "type `"$sdFile`""
) -Want '0' -Replace @{ '$nt:C:\tools\esptool_sd_target.txt' = ('$nt:' + $sdFile) } -ExpectEvent '2001'

# Multi-event & telemetry monitor documents (exact per-event assertions)
$trio1File = Join-Path $OutDir ('esptool-sm-trio1-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt')
$trio1Reg = New-RegProbe
Invoke-MonitorTrigger -Title 'create_trio' -RulesPath (Join-Path $RulesDir 'monitor_create_trio.xml') -TriggerLines @(
    $script:TrigCmd
    "echo smoke> `"$trio1File`""
    ("reg add " + $trio1Reg.Hklm + ' /f')
    ("reg delete " + $trio1Reg.Hklm + ' /f')
) -Want '0' -MaxNotifications 15 -DurationMs 4500 -BindProcessImage -BindValue $script:Trig.NtFilter -BindFileObject -BindFileValue ('$nt:' + $trio1File) -BindRegistry -BindRegValue $trio1Reg.NtMachine -ExpectEvent '1000,2000,7000'

$trio0File = Join-Path $OutDir ('esptool-sm-trio0-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt')
$trio0Reg = New-RegProbe
Invoke-MonitorTrigger -Title 'create_trio_action0' -RulesPath (Join-Path $RulesDir 'monitor_create_trio_action0.xml') -TriggerLines @(
    $script:TrigCmd
    "echo smoke> `"$trio0File`""
    ("reg add " + $trio0Reg.Hklm + ' /f')
    ("reg delete " + $trio0Reg.Hklm + ' /f')
) -Want '0' -MaxNotifications 15 -DurationMs 4500 -BindProcessImage -BindValue $script:Trig.NtFilter -BindFileObject -BindFileValue ('$nt:' + $trio0File) -BindRegistry -BindRegValue $trio0Reg.NtMachine -ExpectEvent '1000,2000,7000'

Invoke-MonitorTrigger -Title 'file_create_notify' -RulesPath (Join-Path $RulesDir 'monitor_file_create_notify.xml') -TriggerLines @(
    "echo smoke> `"$foPath`""
) -Want '0' -BindFileObject -BindValue $foNt -ExpectEvent '2000'

Invoke-MonitorTrigger -Title 'leftover_families' -RulesPath (Join-Path $RulesDir 'monitor_leftover_families.xml') -TriggerLines @(
    (New-PendingTrigger 'pipe' 'esptool_leftover_pipe')
    "type `"$foPath`""
) -Want '0' -MaxNotifications 500 -DurationMs 7000 -BindFileObject -BindFileValue $foNt -ExpectEvent '2001,5000' -ExpectText 'ok\s+EspQueryPipeProperties'

Invoke-MonitorTrigger -Title 'fo_cleanup' -RulesPath (Join-Path $RulesDir 'monitor_fo_cleanup.xml') -TriggerLines @(
    "echo smoke> `"$foPath`""
    "type `"$foPath`""
) -Want '0' -BindFileObject -BindValue $foNt -ExpectEvent '2004'

Set-Content -LiteralPath $foPath -Value 'pre-existing' -Encoding ASCII
Invoke-MonitorTrigger -Title 'fo_query_file' -RulesPath (Join-Path $RulesDir 'monitor_fo_create_query_file.xml') -TriggerLines @(
    "type `"$foPath`""
) -Want '0' -BindFileObject -BindValue $foNt -ExpectEvent '2001' -ExpectText 'ok\s+EspQueryFileProperties'

Invoke-MonitorTrigger -Title 'fo_query_filestream' -RulesPath (Join-Path $RulesDir 'monitor_fo_create_query_filestream.xml') -TriggerLines @(
    "type `"$foPath`""
) -Want '0' -BindFileObject -BindValue $foNt -ExpectEvent '2001' -ExpectText 'ok\s+EspQueryFileStreamProperties'

Invoke-MonitorTrigger -Title 'fo_query_stream' -RulesPath (Join-Path $RulesDir 'monitor_fo_create_query_stream.xml') -TriggerLines @(
    "type `"$foPath`""
) -Want '0' -BindFileObject -BindValue $foNt -ExpectEvent '2001' -ExpectText 'ok\s+EspQueryFileStreamProperties'

Invoke-MonitorTrigger -Title 'fo_read' -RulesPath (Join-Path $RulesDir 'monitor_fo_read.xml') -TriggerLines @(
    "type `"$foPath`""
) -Want '0' -BindFileObject -BindValue $foNt -ExpectEvent '2002'

Invoke-MonitorTrigger -Title 'fo_write' -RulesPath (Join-Path $RulesDir 'monitor_fo_write.xml') -TriggerLines @(
    "echo smoke> `"$foPath`""
) -Want '0' -BindFileObject -BindValue $foNt -ExpectEvent '2003'

Invoke-MonitorTrigger -Title 'fs_fsctl' -RulesPath (Join-Path $RulesDir 'monitor_fs_fsctl.xml') -TriggerLines @(
    ((New-PendingTrigger 'fsop') + " -FilePath `"$foPath`" -WriteAscii fsctl")
) -Want '0' -ExpectEvent '3005'

$fsktmDir = Join-Path $OutDir 'esptool-sm-fsktmdir'
New-Item -ItemType Directory -Force -Path $fsktmDir | Out-Null
Set-Content -LiteralPath (Join-Path $fsktmDir 'seed.txt') -Value 'dir-seed' -Encoding ASCII
Invoke-MonitorTrigger -Title 'fs_ktm' -RulesPath (Join-Path $RulesDir 'monitor_fs_ktm.xml') -TriggerLines @(
    "echo smoke> `"$foPath`""
    ((New-PendingTrigger 'fsop') + " -FilePath `"$foPath`" -WriteAscii setinfo")
    "dir `"$foPath`""
    ((New-PendingTrigger 'fsop') + " -FilePath `"$fsktmDir`" -WriteAscii querydir")
    (New-PendingTrigger 'ktm' 'esptool_fsktm_c')
    (New-PendingTrigger 'ktmrollback' 'esptool_fsktm_rb')
    "powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-FileLock.ps1`""
    ((New-PendingTrigger 'setea') + " -FilePath `"$foPath`"")
    ((New-PendingTrigger 'fsop') + " -FilePath `"$foPath`" -WriteAscii queryopen")
    ((New-PendingTrigger 'fsop') + " -FilePath `"$foPath`" -WriteAscii security")
    ((New-PendingTrigger 'fsop') + " -FilePath `"$foPath`" -WriteAscii fsctl")
    "powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-Section.ps1`" `"$foPath`""
) -Want '0' -MaxNotifications 500 -DurationMs 30000 -ExpectEvent '3000,3001,3002,3003,3004,3005,3006,3007,3008,3009,3010,3011'
Remove-Item -LiteralPath $fsktmDir -Recurse -Force -ErrorAction SilentlyContinue

Invoke-MonitorTrigger -Title 'fs_lock' -RulesPath (Join-Path $RulesDir 'monitor_fs_lock.xml') -TriggerLines @(
    "powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-FileLock.ps1`""
) -Want '0' -ExpectEvent '3008'

Invoke-MonitorTrigger -Title 'fs_queryinfo' -RulesPath (Join-Path $RulesDir 'monitor_fs_queryinfo.xml') -TriggerLines @(
    "dir `"$foPath`""
) -Want '0' -ExpectEvent '3001'

Invoke-MonitorTrigger -Title 'fs_queryopen' -RulesPath (Join-Path $RulesDir 'monitor_fs_queryopen.xml') -TriggerLines @(
    ((New-PendingTrigger 'fsop') + " -FilePath `"$foPath`" -WriteAscii queryopen")
) -Want '0' -ExpectEvent '3007'

Invoke-MonitorTrigger -Title 'fs_section' -RulesPath (Join-Path $RulesDir 'monitor_fs_section.xml') -TriggerLines @(
    "powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-Section.ps1`" `"$foPath`""
) -Want '0' -ExpectEvent '3000'

Invoke-MonitorTrigger -Title 'fs_security' -RulesPath (Join-Path $RulesDir 'monitor_fs_security.xml') -TriggerLines @(
    ((New-PendingTrigger 'fsop') + " -FilePath `"$foPath`" -WriteAscii security")
) -Want '0' -ExpectEvent '3003'

Invoke-MonitorTrigger -Title 'fs_setea' -RulesPath (Join-Path $RulesDir 'monitor_fs_setea.xml') -TriggerLines @(
    ((New-PendingTrigger 'setea') + " -FilePath `"$foPath`"")
) -Want '0' -ExpectEvent '3006'

Invoke-MonitorTrigger -Title 'fs_setinfo' -RulesPath (Join-Path $RulesDir 'monitor_fs_setinfo.xml') -TriggerLines @(
    "echo smoke> `"$foPath`""
) -Want '0' -ExpectEvent '3002'

Invoke-MonitorTrigger -Title 'fs_unlock' -RulesPath (Join-Path $RulesDir 'monitor_fs_unlock.xml') -TriggerLines @(
    "powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-FileLock.ps1`""
) -Want '0' -ExpectEvent '3009'

Invoke-MonitorTrigger -Title 'ob_query_desktop' -RulesPath (Join-Path $RulesDir 'monitor_ob_create_query_desktop.xml') -TriggerLines @(
    "powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-ThreadHandle.ps1`" -DesktopName esptool_qdesk"
) -Want '0' -ExpectEvent '8000' -ExpectText 'ok\s+EspQueryDesktopProperties'

Invoke-MonitorTrigger -Title 'pipe_mailslot' -RulesPath (Join-Path $RulesDir 'monitor_pipe_mailslot.xml') -TriggerLines @(
    (New-PendingTrigger 'pipemail' 'esptool_pm_pair')
) -Want '0' -MaxNotifications 15 -DurationMs 5000 -ExpectEvent '5000,6000'

Invoke-MonitorTrigger -Title 'process_fo_reg_mixed' -RulesPath (Join-Path $RulesDir 'monitor_process_fo_reg_mixed.xml') -TriggerLines @(
    ("reg add " + $regX.Hklm + ' /v Smoke /t REG_SZ /d 1 /f')
    ("reg query " + $regX.Hklm + ' /v Smoke')
    ("reg delete " + $regX.Hklm + ' /f')
    "echo smoke> `"$foPath`""
    "type `"$foPath`""
    $script:TrigCmd
) -Want '0' -MaxNotifications 4000 -DurationMs 8000 -ExpectEvent '1001,1002,2001,2003,2004,7001,7003,7010'

Invoke-MonitorTrigger -Title 'process_loadimage' -RulesPath (Join-Path $RulesDir 'monitor_process_loadimage.xml') -TriggerLines @(
    $script:TrigCmd
) -Want '0' -ExpectEvent '1002'

Invoke-MonitorTrigger -Title 'process_terminate' -RulesPath (Join-Path $RulesDir 'monitor_process_terminate.xml') -TriggerLines @(
    $script:TrigCmd
) -Want '0' -ExpectEvent '1001'

Invoke-MonitorTrigger -Title 'reg_delete_query_rko' -RulesPath (Join-Path $RulesDir 'monitor_reg_delete_query_registry_key_object.xml') -TriggerLines @(
    ("reg add " + $regX.Hklm + ' /f')
    ("reg delete " + $regX.Hklm + ' /f')
) -Want '0' -ExpectEvent '7002' -ExpectText 'ok\s+EspQueryRegistryKeyObjectProperties'

Invoke-MonitorTrigger -Title 'reg_remainder' -RulesPath (Join-Path $RulesDir 'monitor_reg_remainder.xml') -TriggerLines @(
    (New-PendingTrigger 'regrename')
    (New-PendingTrigger 'regreplace')
    (New-PendingTrigger 'regrestore')
    (New-PendingTrigger 'regsetsec')
    (New-PendingTrigger 'regload')
    ("reg add " + $regX.Hklm + ' /v Smoke /t REG_SZ /d 1 /f')
    ("reg add " + $regX.Hklm + '\SubKey /f')
    ("reg save " + $regX.Hklm + " `"$OutDir\esptool-sm-rem.hiv`" /y")
    ("reg query " + $regX.Hklm)
    ("reg query " + $regX.Hklm + ' /v Smoke')
    ("reg delete " + $regX.Hklm + '\SubKey /f')
    ("reg delete " + $regX.Hklm + ' /v Smoke /f')
    ("reg delete " + $regX.Hklm + ' /f')
) -Want '0' -MaxNotifications 800 -DurationMs 22000 -ExpectEvent '7002,7004,7005,7006,7007,7008,7009,7010,7011,7012,7013,7014'
Remove-Item -LiteralPath "$OutDir\esptool-sm-rem.hiv" -Force -ErrorAction SilentlyContinue

Invoke-MonitorTrigger -Title 'reg_replace' -RulesPath (Join-Path $RulesDir 'monitor_reg_replace.xml') -TriggerLines @(
    (New-PendingTrigger 'regreplace')
) -Want '0' -ExpectEvent '7006'

Invoke-MonitorTrigger -Title 'reg_restore' -RulesPath (Join-Path $RulesDir 'monitor_reg_restore.xml') -TriggerLines @(
    (New-PendingTrigger 'regrestore')
) -Want '0' -ExpectEvent '7007'

Invoke-MonitorTrigger -Title 'reg_save' -RulesPath (Join-Path $RulesDir 'monitor_reg_save.xml') -TriggerLines @(
    ("reg add " + $regX.Hklm + ' /f')
    ("reg save " + $regX.Hklm + " `"$OutDir\esptool-sm-save.hiv`" /y")
    ("reg delete " + $regX.Hklm + ' /f')
) -Want '0' -ExpectEvent '7011'
Remove-Item -LiteralPath "$OutDir\esptool-sm-save.hiv" -Force -ErrorAction SilentlyContinue

Invoke-MonitorTrigger -Title 'thread_handle' -RulesPath (Join-Path $RulesDir 'monitor_thread_handle.xml') -TriggerLines @(
    "powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-ThreadHandle.ps1`" -DesktopName esptool_th_desk"
    $script:TrigCmd
) -Want '0' -MaxNotifications 3000 -DurationMs 7000 -ExpectEvent '1,2,3,8000,8001'

Invoke-MonitorTrigger -Title 'thread_query' -RulesPath (Join-Path $RulesDir 'monitor_thread_start_query_thread.xml') -TriggerLines @(
    "powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-ThreadHandle.ps1`" -SkipDesktop"
) -Want '0' -ExpectEvent '2' -ExpectText 'ok\s+EspQueryThreadProperties'

Invoke-MonitorTrigger -Title 'vol_fsctl_query_disk' -RulesPath (Join-Path $RulesDir 'monitor_vol_fsctl_query_disk.xml') -TriggerLines @(
    (New-PendingTrigger 'volfsctl')
) -Want '0' -ExpectEvent '4002' -ExpectText 'ok\s+EspQueryDiskProperties'

Invoke-MonitorTrigger -Title 'vol_fsctl_query_volume' -RulesPath (Join-Path $RulesDir 'monitor_vol_fsctl_query_volume.xml') -TriggerLines @(
    (New-PendingTrigger 'volfsctl')
) -Want '0' -ExpectEvent '4002' -ExpectText 'ok\s+EspQueryVolumeProperties'

if (-not $script:SkipHeavy) {
    Invoke-MonitorTrigger -Title 'volume_set' -RulesPath (Join-Path $RulesDir 'monitor_volume_set.xml') -TriggerLines @(
        (New-PendingTrigger 'voldismount')
        (New-PendingTrigger 'volfsctl')
    ) -Want '0' -MaxNotifications 500 -DurationMs 26000 -ExpectEvent '4000,4001,4002'
}

Invoke-MonitorTrigger -Title 'recipe_mprtp' -RulesPath (Join-Path $RulesDir 'recipe_mprtp_pipe_create_empty_fo_open_fileobject_pipe.xml') -TriggerLines @(
    "powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-IpcObjects.ps1`" -ObjectName esptool_gap"
) -Want '0' -ExpectEvent '5000'

$ctxOp1 = Join-Path $OutDir 'esptool_ctx_op1.txt'
$ctxOp2 = Join-Path $OutDir 'esptool_ctx_op2.txt'
$ctxOp3 = Join-Path $OutDir 'esptool_ctx_op3.txt'
$ctxOpNeg = Join-Path $OutDir 'esptool_ctx_op_neg.txt'
Invoke-MonitorTrigger -Title 'context_ops_1_to_5' -RulesPath (Join-Path $RulesDir 'monitor_context_ops_1_to_5.xml') -NegativeTriggerLines @(
    "echo neg> `"$ctxOpNeg`""
) -TriggerLines @(
    "echo op1> `"$ctxOp1`""
    "echo op2> `"$ctxOp2`""
    "echo op3> `"$ctxOp3`""
) -Want '0' -Replace @{
    '$nt:C:\tools\esptool_ctx_op1.txt' = ('$nt:' + $ctxOp1)
    '$nt:C:\tools\esptool_ctx_op2.txt' = ('$nt:' + $ctxOp2)
    '$nt:C:\tools\esptool_ctx_op3.txt' = ('$nt:' + $ctxOp3)
} -ExpectEvent '2000' -ExpectText 'ok\s+EspQueryClientProperties'

# ---------------------------------------------------------------------------
# Check parent chains, bindings, included values and optional objects.
# Other cases cover common I/O fields, access state, subject tokens,
# signed integers, literal string collections, context updates and filters,
# bitwise and list operations, and nested comparisons.
# ---------------------------------------------------------------------------
$badSkipPipe = New-UniqueRules (Join-Path $RulesDir 'fixture_skip_if_absent_pipe_rejected.xml')
if (-not $badSkipPipe) {
    Add-Case 'sys_rules_fixture_skip_if_absent_pipe_rejected' '0' 1 'rules' $script:LastRulesError
} else {
    $code = Invoke-SystemEsp 'fixture_skip_if_absent_pipe_rejected' (
        "--worker rules --no-provision --dll `"$Dll`" --rules `"$badSkipPipe`""
    ) 30
    Add-Case 'sys_rules_fixture_skip_if_absent_pipe_rejected' '2' $code 'rules' 'skipIfAbsent on Flags==0 Pipe rejected fail-closed'
}

$psParentTrig = "powershell -NoProfile -Command `"Start-Process -FilePath '$($script:Trig.Path)' -ArgumentList '/c','echo','esptool-parent-pos' -Wait -NoNewWindow`""
$psGrandTrig = "powershell -NoProfile -Command `"Start-Process -FilePath 'cmd.exe' -ArgumentList '/c','$($script:Trig.Path) /c echo esptool-anc-pos' -Wait -NoNewWindow`""
$cmdGrandNeg = "cmd.exe /c $($script:Trig.Path) /c echo esptool-anc-neg"

Invoke-MonitorTrigger -Title 'filter_parent_chain_1000' `
    -RulesPath (Join-Path $RulesDir 'filter_process_create_parent_chain.xml') `
    -NegativeTriggerLines @($script:TrigCmd) `
    -TriggerLines @($psParentTrig) `
    -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000' -ExpectText 'ok\s+EspQueryProcessProperties'

Invoke-MonitorTrigger -Title 'filter_ancestors_1000' `
    -RulesPath (Join-Path $RulesDir 'filter_process_create_ancestors.xml') `
    -NegativeTriggerLines @($cmdGrandNeg) `
    -TriggerLines @($psGrandTrig) `
    -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000'

Invoke-MonitorTrigger -Title 'filter_parent_depth2_1000' `
    -RulesPath (Join-Path $RulesDir 'filter_process_create_parent_depth2.xml') `
    -NegativeTriggerLines @($psParentTrig) `
    -TriggerLines @($psGrandTrig) `
    -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000'

reg.exe add HKLM\SOFTWARE\esptool_parent_reg_probe /f | Out-Null
try {
    Invoke-MonitorTrigger -Title 'filter_reg_open_actor_parent' `
        -RulesPath (Join-Path $RulesDir 'filter_reg_open_actor_parent.xml') `
        -NegativeTriggerLines @('reg.exe query HKLM\SOFTWARE\esptool_parent_reg_probe') `
        -TriggerLines @("powershell -NoProfile -Command `"Start-Process -FilePath 'reg.exe' -ArgumentList 'query','HKLM\SOFTWARE\esptool_parent_reg_probe' -Wait -NoNewWindow`"") `
        -Want '0' -ExpectEvent '7001'
} finally {
    reg.exe delete HKLM\SOFTWARE\esptool_parent_reg_probe /f | Out-Null
}

Invoke-MonitorTrigger -Title 'filter_ob_create_proc_parent' `
    -RulesPath (Join-Path $RulesDir 'filter_ob_create_process_parent.xml') `
    -NegativeTriggerLines @(
        "powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-ThreadHandle.ps1`" -SkipDesktop"
    ) `
    -TriggerLines @(
        ('"' + $script:Trig.Path + '" /c powershell -NoProfile -ExecutionPolicy Bypass -File "' + $script:Root + '\Trigger-ThreadHandle.ps1" -SkipDesktop')
    ) `
    -Want '0' -Replace $script:ProcReplace -ExpectEvent '8000' -ExpectText 'ok\s+EspQueryProcessProperties'

Invoke-MonitorTrigger -Title 'filter_ob_dup_proc_parent' `
    -RulesPath (Join-Path $RulesDir 'filter_ob_dup_process_parent.xml') `
    -NegativeTriggerLines @(
        "powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-ThreadHandle.ps1`" -SkipDesktop"
    ) `
    -TriggerLines @(
        ('"' + $script:Trig.Path + '" /c powershell -NoProfile -ExecutionPolicy Bypass -File "' + $script:Root + '\Trigger-ThreadHandle.ps1" -SkipDesktop')
    ) `
    -Want '0' -Replace $script:ProcReplace -ExpectEvent '8001'

Invoke-MonitorTrigger -Title 'filter_bind_property_self' `
    -RulesPath (Join-Path $RulesDir 'filter_bind_property_process_self.xml') `
    -NegativeTriggerLines @($script:TrigCmd) `
    -TriggerLines @(
        ('"' + $script:Trig.Path + '" /c ' + $script:Trig.Path + ' /c echo esptool-bind-self-pos')
    ) `
    -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000'

$brBindFile = Join-Path $OutDir 'esptool_br_bind_target.txt'
Set-Content -LiteralPath $brBindFile -Value ('0' * 128) -Encoding ASCII
Invoke-MonitorTrigger -Title 'filter_fowrite_br_bind_ops' `
    -RulesPath (Join-Path $RulesDir 'filter_fo_write_byterange_bind_ops.xml') `
    -NegativeTriggerLines @(
        ((New-PendingTrigger 'fowrite') + " -FilePath `"$brBindFile`" -WriteOffset 64 -WriteAscii tail")
    ) `
    -TriggerLines @(
        ((New-PendingTrigger 'fowrite') + " -FilePath `"$brBindFile`" -WriteOffset 4 -WriteAscii brpos")
    ) `
    -Want '0' -Replace @{ '$nt:C:\tools\esptool_br_bind_target.txt' = ('$nt:' + $brBindFile) } -ExpectEvent '2003'

$incEcpLocal = Join-Path $OutDir 'esptool_inc_ecp_rc.txt'
$incEcpUnc = '\\127.0.0.1\' + $incEcpLocal.Substring(0, 1) + '$' + $incEcpLocal.Substring(2)
Remove-Item -LiteralPath $incEcpLocal -Force -ErrorAction SilentlyContinue
Invoke-MonitorTrigger -Title 'include_value_ecp_remoteclient' `
    -RulesPath (Join-Path $RulesDir 'monitor_include_value_ecp_remoteclient.xml') `
    -DirectAdminTrigger `
    -TriggerLines @("echo smb-inc> `"$incEcpUnc`"") `
    -Want '0' -Replace @{ '$nt:C:\tools\esptool_inc_ecp_rc.txt' = ('$nt:' + $incEcpLocal) } -ExpectEvent '2000'

reg.exe add HKLM\SOFTWARE\esptool_inc_regval /v Val /t REG_SZ /d oldval /f | Out-Null
try {
    Invoke-MonitorTrigger -Title 'include_value_reg_olddata' `
        -RulesPath (Join-Path $RulesDir 'monitor_include_value_reg_olddata.xml') `
        -TriggerLines @('reg.exe add HKLM\SOFTWARE\esptool_inc_regval /v Val /t REG_SZ /d newval /f') `
        -Want '0' -ExpectEvent '7003'
} finally {
    reg.exe delete HKLM\SOFTWARE\esptool_inc_regval /f | Out-Null
}

$skipPos = Join-Path $OutDir 'esptool_skip_absent.txt'
$skipNeg = Join-Path $OutDir 'esptool_skip_absent_neg.txt'
Set-Content -LiteralPath $skipPos -Value 'skip-pos' -Encoding ASCII
Set-Content -LiteralPath $skipNeg -Value 'skip-neg' -Encoding ASCII
Invoke-MonitorTrigger -Title 'filter_foopen_skip_if_absent' `
    -RulesPath (Join-Path $RulesDir 'filter_fo_open_skip_if_absent.xml') `
    -NegativeTriggerLines @("type `"$skipNeg`"") `
    -TriggerLines @("type `"$skipPos`"") `
    -Want '0' -Replace @{ '$nt:C:\tools\esptool_skip_absent.txt' = ('$nt:' + $skipPos) } -ExpectEvent '2001'

Invoke-MonitorTrigger -Title 'filter_foopen_io_base_slots' `
    -RulesPath (Join-Path $RulesDir 'filter_fo_open_io_base_slots.xml') `
    -NegativeTriggerLines @("type `"$foNegPath`"") `
    -TriggerLines @("type `"$foPath`"") `
    -Want '0' -Replace @{ '$nt:C:\tools\esptool_io_base_open.txt' = $foNt } -ExpectEvent '2001'

$ioWrPos = Join-Path $OutDir 'esptool_io_base_write.txt'
$ioWrNeg = Join-Path $OutDir 'esptool_io_base_write_neg.txt'
Set-Content -LiteralPath $ioWrPos -Value 'iowr-pos' -Encoding ASCII
Set-Content -LiteralPath $ioWrNeg -Value 'iowr-neg' -Encoding ASCII
Invoke-MonitorTrigger -Title 'filter_fowrite_io_base_slots' `
    -RulesPath (Join-Path $RulesDir 'filter_fo_write_io_base_slots.xml') `
    -NegativeTriggerLines @(((New-PendingTrigger 'fowrite') + " -FilePath `"$ioWrNeg`" -WriteAscii neg")) `
    -TriggerLines @(((New-PendingTrigger 'fowrite') + " -FilePath `"$ioWrPos`" -WriteAscii pos")) `
    -Want '0' -Replace @{ '$nt:C:\tools\esptool_io_base_write.txt' = ('$nt:' + $ioWrPos) } -ExpectEvent '2003'

$asFoPos = Join-Path $OutDir 'esptool_access_state_fo.txt'
Remove-Item -LiteralPath $asFoPos -Force -ErrorAction SilentlyContinue
Invoke-MonitorTrigger -Title 'filter_focreate_access_state_subject' `
    -RulesPath (Join-Path $RulesDir 'filter_fo_create_access_state_subject_token.xml') `
    -NegativeTriggerLines @(
        "powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-CreateNew.ps1`" -Path `"$asFoPos`" -DesiredAccess 128"
        "del /q `"$asFoPos`""
    ) `
    -TriggerLines @(
        "powershell -NoProfile -ExecutionPolicy Bypass -File `"$script:Root\Trigger-CreateNew.ps1`" -Path `"$asFoPos`" -DesiredAccess 1073741824"
    ) `
    -Want '0' -Replace @{ '$nt:C:\tools\esptool_access_state_fo.txt' = ('$nt:' + $asFoPos) } -ExpectEvent '2000' -ExpectText 'ok\s+EspQueryTokenProperties'

Invoke-MonitorTrigger -Title 'filter_pipecreate_access_state_subject' `
    -RulesPath (Join-Path $RulesDir 'filter_pipe_create_access_state_subject_token.xml') `
    -NegativeTriggerLines @((New-PendingTrigger 'pipe' 'esptool_pipe_as_neg')) `
    -TriggerLines @((New-PendingTrigger 'pipe' 'esptool_pipe_as_pos')) `
    -Want '0' -ExpectEvent '5000'

Invoke-MonitorTrigger -Title 'filter_coll_signed_int64_literal_str' `
    -RulesPath (Join-Path $RulesDir 'filter_collection_signed_int64_and_literal_string.xml') `
    -NegativeTriggerLines @($script:NegTrigCmd) `
    -TriggerLines @($script:TrigCmd) `
    -Want '0' -Replace $script:ProcReplace -ExpectEvent '1000'

$ctxTf1 = Join-Path $OutDir 'esptool_ctx_tf1.txt'
$ctxTf2 = Join-Path $OutDir 'esptool_ctx_tf2.txt'
$ctxTf3 = Join-Path $OutDir 'esptool_ctx_tf3.txt'
$ctxTfNeg = Join-Path $OutDir 'esptool_ctx_tf_neg.txt'
Invoke-MonitorTrigger -Title 'context_transforms_and_types' `
    -RulesPath (Join-Path $RulesDir 'monitor_context_transforms_and_types.xml') `
    -NegativeTriggerLines @("echo neg> `"$ctxTfNeg`"") `
    -TriggerLines @(
        "echo tf1> `"$ctxTf1`""
        "echo tf2> `"$ctxTf2`""
        "echo tf3> `"$ctxTf3`""
    ) `
    -Want '0' -Replace @{
        '$nt:C:\tools\esptool_ctx_tf1.txt' = ('$nt:' + $ctxTf1)
        '$nt:C:\tools\esptool_ctx_tf2.txt' = ('$nt:' + $ctxTf2)
        '$nt:C:\tools\esptool_ctx_tf3.txt' = ('$nt:' + $ctxTf3)
    } -ExpectEvent '2000' -ExpectText 'ok\s+EspQueryClientProperties'

$bwPos = Join-Path $OutDir 'esptool_attr_bw_pos.txt'
$bwNeg = Join-Path $OutDir 'esptool_attr_bw_neg.txt'
Set-Content -LiteralPath $bwPos -Value 'bw-pos' -Encoding ASCII
Set-Content -LiteralPath $bwNeg -Value 'bw-neg' -Encoding ASCII
attrib.exe +a -h -s $bwPos | Out-Null
attrib.exe +a +h -s $bwNeg | Out-Null
try {
    Invoke-MonitorTrigger -Title 'filter_file_attr_bitwise_ops' `
        -RulesPath (Join-Path $RulesDir 'filter_file_attributes_bitwise_ops.xml') `
        -NegativeTriggerLines @("type `"$bwNeg`"") `
        -TriggerLines @("type `"$bwPos`"") `
        -Want '0' -ExpectEvent '2001'
} finally {
    attrib.exe -h $bwNeg | Out-Null
}

$eaSubFile = Join-Path $OutDir 'esptool_ea_subop.txt'
Set-Content -LiteralPath $eaSubFile -Value 'ea-sub' -Encoding ASCII
Invoke-MonitorTrigger -Title 'comparand_ea_list_subop' `
    -RulesPath (Join-Path $RulesDir 'filter_comparand_ea_list_subop.xml') `
    -NegativeTriggerLines @(((New-PendingTrigger 'setea') + " -FilePath `"$eaSubFile`" -EaName WespSubEa -EaValue 1")) `
    -TriggerLines @(((New-PendingTrigger 'setea') + " -FilePath `"$eaSubFile`" -EaName WespSubEa -EaValue 2")) `
    -Want '0' -Replace @{ '$nt:C:\tools\esptool_ea_subop.txt' = ('$nt:' + $eaSubFile) } -ExpectEvent '3006'

$ecpSubFile = Join-Path $OutDir 'esptool_ecp_subop.txt'
$ecpSubNeg = Join-Path $OutDir 'esptool_ecp_subop_neg.txt'
$ecpSubUnc = '\\127.0.0.1\' + $ecpSubFile.Substring(0, 1) + '$' + $ecpSubFile.Substring(2)
Invoke-MonitorTrigger -Title 'comparand_ecp_list_subop' `
    -RulesPath (Join-Path $RulesDir 'filter_comparand_ecp_list_subop.xml') `
    -DirectAdminTrigger `
    -NegativeTriggerLines @("echo neg> `"$ecpSubNeg`"") `
    -TriggerLines @("echo smb> `"$ecpSubUnc`"") `
    -Want '0' -Replace @{ '$nt:C:\tools\esptool_ecp_subop.txt' = ('$nt:' + $ecpSubFile) } -ExpectEvent '2000'

Invoke-MonitorTrigger -Title 'comparand_token_subops' `
    -RulesPath (Join-Path $RulesDir 'filter_comparand_token_subops.xml') `
    -NegativeTriggerLines @('"' + $script:Trig.Path + '" /c echo esptool-tsub-neg') `
    -TriggerLines @('"' + $script:Trig.Path + '" /c echo esptool-tsub-pos') `
    -Want '0' -ExpectEvent '1000'

Invoke-MonitorTrigger -Title 'comparand_mbi_subops' `
    -RulesPath (Join-Path $RulesDir 'filter_comparand_mbi_subops.xml') `
    -NegativeTriggerLines @($script:NegTrigCmd) `
    -TriggerLines @($script:TrigCmd) `
    -Want '0' -Replace $script:ProcReplace -ExpectEvent '1002'

$sdSubPos = Join-Path $OutDir 'esptool_sdsub_pos.txt'
$sdSubNeg = Join-Path $OutDir 'esptool_sdsub_neg.txt'
Set-Content -LiteralPath $sdSubPos -Value 'sd-sub-pos' -Encoding ASCII
Set-Content -LiteralPath $sdSubNeg -Value 'sd-sub-neg' -Encoding ASCII
icacls.exe $sdSubPos /setowner '*S-1-5-32-544' | Out-Null
icacls.exe $sdSubNeg /setowner '*S-1-5-18' | Out-Null
Invoke-MonitorTrigger -Title 'comparand_sd_subops' `
    -RulesPath (Join-Path $RulesDir 'filter_comparand_sd_subops.xml') `
    -NegativeTriggerLines @("type `"$sdSubNeg`"") `
    -TriggerLines @("type `"$sdSubPos`"") `
    -Want '0' -ExpectEvent '2001'

Invoke-DenyCoverageSuite

Write-Output '===== xml coverage done ====='
