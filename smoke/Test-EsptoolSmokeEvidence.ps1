# Offline parser checks. No worker, scheduled task, service, driver or trigger.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'EsptoolSmokeEvidence.ps1')
$script:checks = 0
function Assert-Evidence([bool]$Value, [string]$Title) {
    if (!$Value) { throw "Evidence check failed for $Title" }
    $script:checks++
}

$mixed = @{
    Title = 'mixed'
    RulesPath = 'fixture.xml'
    TriggerLines = @('match')
    NegativeTriggerLines = @('skip')
    ExpectText = 'matched'
    ExpectProps = 'Process:1'
    Iocp = $true
}
$control = New-SmokeNegativeControl $mixed
Assert-Evidence ($control.ExpectZero -and $control.Title -eq 'mixed_negative') 'separate zero window'
Assert-Evidence ($control.Iocp -and $control.RulesPath -eq $mixed.RulesPath) 'preserve queue and rules'
Assert-Evidence ($control.TriggerLines[0] -eq 'skip' -and $mixed.TriggerLines[0] -eq 'match') 'split trigger batches'
Assert-Evidence (!$control.ContainsKey('NegativeTriggerLines') -and !$control.ContainsKey('ExpectText') -and !$control.ContainsKey('ExpectProps')) 'no recursive control or positive assertions'
Assert-Evidence (Test-SmokeExit 'nz' 2) 'expected nonzero'
Assert-Evidence (!(Test-SmokeExit 'nz' -1)) 'runner timeout'
Assert-Evidence (!(Test-SmokeExit 'nz' 0)) 'unexpected success'
Assert-Evidence ((Get-SmokeExitCode 'prefix EXIT=1') -eq -1) 'no exit marker'
$batch = @"
DONE_STEP_1=0
DONE_STEP_2=0
DONE=0
"@
Assert-Evidence (Test-SmokeTrigger $batch 'DONE' 2) 'complete trigger'
Assert-Evidence (!(Test-SmokeTrigger $batch.Replace('DONE=0','DONE=1') 'DONE' 2)) 'failed trigger'
Assert-Evidence (!(Test-SmokeTrigger 'some text' 'DONE' 2)) 'missing trigger marker'
Assert-Evidence (!(Test-SmokeTrigger $batch.Replace('STEP_1=0','STEP_1=2') 'DONE' 2)) 'earlier command failed'
Assert-Evidence (!(Test-SmokeTrigger $batch.Replace('STEP_1=0','STEP_1=-1') 'DONE' 2)) 'earlier negative exit'
Assert-Evidence (!(Test-SmokeTrigger $batch 'DONE' 3)) 'step missing'
Assert-Evidence (!(Test-SmokeTrigger $batch.Replace('STEP_2','STEP_1') 'DONE' 2)) 'repeated step'
$denial = "operation=DENIED 0x80070002" + [environment]::NewLine + $batch
Assert-Evidence (!(Test-SmokeTrigger $denial 'DONE' 2)) 'operation failed despite process success'
Assert-Evidence (Test-SmokeTrigger $denial 'DONE' 2 '0x80070002,0x80070490') 'expected rejection'
Assert-Evidence (!(Test-SmokeTrigger $denial 'DONE' 2 '0x80070005')) 'wrong operation result'
Assert-Evidence (!(Test-SmokeTrigger $batch 'DONE' 2 -RequireOperation)) 'missing operation'
$steps = @(New-SmokeTriggerSteps @('first','second') 'DONE')
Assert-Evidence ($steps[1] -eq 'set "smoke_rc=%ERRORLEVEL%"' -and $steps[3] -eq 'echo DONE_STEP_1=%smoke_rc%' -and $steps[4] -eq 'second') 'record before next command'

$zero = @"
[INFO ] monitor: receive armed
{"command":"monitor","ok":true,"hresult":"0x00000000","data":{"armed":2,"received":0,"completed":0,"rearm_failures":0,"stop_reason":"timeout","first_failure":"0x00000000"}}
EXIT=0
"@
Assert-Evidence (Test-SmokeZeroObservation $zero) 'full observation'
Assert-Evidence (!(Test-SmokeZeroObservation $zero.Replace('"armed":2','"armed":0'))) 'never armed'
Assert-Evidence (!(Test-SmokeZeroObservation $zero.Replace('timeout','cancelled'))) 'cancelled'
Assert-Evidence (!(Test-SmokeZeroObservation $zero.Replace('EXIT=0','EXIT=1'))) 'setup failure'
Assert-Evidence (!(Test-SmokeZeroObservation $zero.Replace('"received":0','"received":1'))) 'unexpected delivery'
Assert-Evidence (!(Test-SmokeZeroObservation $zero.Replace('0x00000000','0x80070005'))) 'failed status'
foreach ($bad in '"none"', '"2"', 'true', '2.5', '-1', 'null', '[2]', '4294967296') {
    Assert-Evidence (!(Test-SmokeZeroObservation $zero.Replace('"armed":2','"armed":' + $bad))) "invalid armed $bad"
}
Assert-Evidence (!(Test-SmokeZeroObservation $zero.Replace('"received":0','"received":false'))) 'boolean count'
Assert-Evidence (!(Test-SmokeZeroObservation $zero.Replace('"completed":0,',''))) 'missing completed'
Assert-Evidence ((Test-SmokeCount ([uint32]1)) -and (Test-SmokeCount ([long]1))) 'integer widths'
$reject = '{"ok":false,"command":"validate","hresult":"0x80070057","data":{"error":"invalid"}}' + [environment]::NewLine + 'EXIT=2'
Assert-Evidence (Test-SmokeRejection $reject 'validate') 'explicit rejection'
Assert-Evidence (!(Test-SmokeRejection 'EXIT=2' 'validate')) 'missing rejection envelope'
Assert-Evidence (!(Test-SmokeRejection $reject.Replace('false','"false"') 'validate')) 'string false'

$deliveries = @"
[INFO ] notification 1 id=2 ver=1 action=1 flags=0x0 event=1000(ProcessCreate) pid=5 tid=6 name=a
  prop[Process:10] test
  prop[Process:6] test
[INFO ] notification 2 id=3 ver=1 action=1 flags=0x0 event=2000(FoCreate) pid=5 tid=6 name=b
  prop[Process:1] test
rule-hits x name=a event=7000 hits=0
"@
Assert-Evidence (Test-SmokeDelivery $deliveries '1000' 'a' 'Process:10,Process:6') 'one delivery'
Assert-Evidence (Test-SmokeDelivery $deliveries '1000,2000' '' '') 'all events'
Assert-Evidence (!(Test-SmokeDelivery $deliveries '1000' '' 'Process:1')) 'property token boundary'
Assert-Evidence (!(Test-SmokeDelivery $deliveries '1000,2000' '' 'Process:6,Process:1')) 'split properties'
Assert-Evidence (!(Test-SmokeDelivery $deliveries '7000' '' '')) 'summary only'

$plan = @"
{"command":"plan","ok":true,"hresult":"0x00000000","data":{"offline":true,"valid":true,"rules":[{"name":"child","subrule":true,"event_type":1000,"lifetime":1,"id":"generated"},{"name":"a","event_type":1000,"lifetime":1,"id":"{00000001-0000-0000-0000-000000000000}","subrule":false},{"name":"b","event_type":2000,"lifetime":1,"id":"generated","subrule":false}]}}
EXIT=0
"@
$reply = @"
{"command":"rules","ok":true,"hresult":"0x00000000","data":{"rule_ids":["{00000001-0000-0000-0000-000000000000}","{00000002-0000-0000-0000-000000000000}"],"rule_results":[{"name":"a","id":"{00000001-0000-0000-0000-000000000000}","event_type":1000,"lifetime":1,"submitted":true,"committed":true,"hresult":"0x00000000"},{"name":"b","id":"{00000002-0000-0000-0000-000000000000}","event_type":2000,"lifetime":1,"submitted":true,"committed":true,"hresult":"0x00000000"}]}}
EXIT=0
"@
Assert-Evidence (Test-SmokeRuleSubmission $plan $reply '0x00000000') 'matched IDs including generated'
Assert-Evidence (!(Test-SmokeRuleSubmission $plan $reply.Replace('00000002-', '00000001-') '0x00000000')) 'duplicate ID'
Assert-Evidence (!(Test-SmokeRuleSubmission $plan $reply.Replace('00000001-', '00000003-') '0x00000000')) 'wrong ID'
Assert-Evidence (!(Test-SmokeRuleSubmission $plan $reply.Replace('EXIT=0','EXIT=1') '0x00000000')) 'unexpected final exit'
$partial = $reply.Replace('0x00000000"}]', '0x80070005"}]')
Assert-Evidence (!(Test-SmokeRuleSubmission $plan $partial '0x00000000')) 'later update failed'
foreach ($key in 'submitted', 'committed') {
    Assert-Evidence (!(Test-SmokeRuleSubmission $plan $reply.Replace('"' + $key + '":true','"' + $key + '":"false"') '0x00000000')) "string $key"
}
Assert-Evidence (!(Test-SmokeRuleSubmission $plan.Replace('"valid":true','"valid":"false"') $reply '0x00000000')) 'string valid'
Assert-Evidence (!(Test-SmokeRuleSubmission $plan.Replace('"subrule":false','"subrule":0') $reply '0x00000000')) 'integer subrule'
Assert-Evidence (!(Test-SmokeRuleSubmission $plan $reply.Replace('"lifetime":1','"lifetime":"1"') '0x00000000')) 'string lifetime'
Assert-Evidence (!(Test-SmokeRuleSubmission $plan $reply.Replace('"rule_results"','"missing"') '0x00000000')) 'missing rows'
$valid = '{"ok":true,"command":"validate","hresult":"0x00000000","data":{"valid":true,"offline":true}}' + [environment]::NewLine + 'EXIT=0'
Assert-Evidence (Test-SmokeValidation $valid) 'offline validation'
Assert-Evidence (!(Test-SmokeValidation $valid.Replace('"offline":true','"offline":1'))) 'offline mode type'
$ipc = @"
{"command":"monitor","ok":true,"hresult":"0x00000000","data":{"armed":1,"received":1,"completed":1,"rearm_failures":0,"stop_reason":"limit","first_failure":"0x00000000","queue_id":"{00000001-0000-0000-0000-000000000000}","rule_results":[{"id":"{00000002-0000-0000-0000-000000000000}","submitted":true,"committed":true,"event_type":2000,"hresult":"0x00000000"}],"by_rule":[{"id":"{00000002-0000-0000-0000-000000000000}","event_type":2000,"hits":1}]}}
EXIT=0
"@
$line = '[INFO ] notification 1 id=3 ver=1 action=1 flags=0x0 event=2000(FoCreate) pid=5 tid=6 name=\Device\Volume\one.txt'
$prop = '  prop[FileObject:1] (Name, role=target, type=UNICODE_STRING): \Device\Volume\one.txt'
Assert-Evidence (Test-SmokeIpcMonitor $ipc $line 'one.txt') 'IPC positional single matching hit'
Assert-Evidence (Test-SmokeDelivery ($line.Replace('one.txt','other.txt') + [environment]::NewLine + $prop) '2000' '' '' 'one.txt') 'matched object property'
Assert-Evidence (!(Test-SmokeIpcMonitor $ipc $line 'two.txt')) 'unrelated delivery'
Assert-Evidence (!(Test-SmokeIpcMonitor $ipc $line 'ne.txt')) 'partial target name'
Assert-Evidence (!(Test-SmokeIpcMonitor $ipc 'rule-hits name=one.txt event=2000 hits=1' 'one.txt')) 'held rule summary'
Assert-Evidence (!(Test-SmokeIpcMonitor $ipc.Replace('"hits":1','"hits":"1"') $line 'one.txt')) 'malformed hit'
Assert-Evidence (!(Test-SmokeIpcMonitor $ipc.Replace('"completed":1','"completed":0') $line 'one.txt')) 'missing completion'
Assert-Evidence (!(Test-SmokeIpcMonitor $ipc.Replace('"by_rule":[{"id":"{00000002','"by_rule":[{"id":"{00000003') $line 'one.txt')) 'wrong rule ID'
Assert-Evidence (!(Test-SmokeIpcMonitor $ipc.Replace('00000001-', '00000000-') $line 'one.txt')) 'null queue GUID'
Assert-Evidence (!(Test-SmokeIpcMonitor $ipc.Replace('"by_rule":[{','"by_rule":{').Replace('"hits":1}]','"hits":1}') $line 'one.txt')) 'object in place of array'
Assert-Evidence ((Get-SmokeCleanupResult { }).Code -eq 0) 'empty cleanup readback'
Assert-Evidence ((Get-SmokeCleanupResult { 'remaining' }).Code -eq 1) 'residual resource'
Assert-Evidence ((Get-SmokeCleanupResult { throw 'cannot inspect' }).Code -eq -1) 'failed cleanup readback'
Write-Output "Passed $script:checks smoke evidence checks."
