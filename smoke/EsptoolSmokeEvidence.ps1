# Pure evidence checks shared by the runner and the offline fixtures.
function New-SmokeNegativeControl {
    param([System.Collections.IDictionary]$Parameters)
    # Preserve the rule substitutions, queue settings and trigger identity.
    # A fresh client observes the negative stimulus until its own timeout.
    $control = @{}
    foreach ($key in $Parameters.Keys) { $control[$key] = $Parameters[$key] }
    $control.Title = $Parameters.Title + '_negative'
    $control.TriggerLines = $Parameters.NegativeTriggerLines
    $control.ExpectZero = $true
    $control.Want = '0'
    foreach ($key in 'NegativeTriggerLines', 'ExpectEvent', 'ExpectName', 'ExpectProps', 'ExpectText') {
        $control.Remove($key)
    }
    return $control
}
function Get-SmokeExitCode {
    param([string]$Text)
    if ($Text -match '(?m)^EXIT=(-?\d+)[ \t]*\r?\n?\z') {
        $value = 0
        if ([int]::TryParse($Matches[1], [ref]$value)) { return $value }
    }
    return -1
}

function Test-SmokeExit {
    param([string]$Want, [int]$Got)
    if ($Want -eq 'nz') { return $Got -gt 0 }
    return $Want -in @('0', '1', '2') -and $Got -eq [int]$Want
}

function Test-SmokeCount {
    param($Value)
    # ConvertFrom-Json uses signed integer types. Never convert a string,
    # Boolean, array, decimal or null to an integer when checking the wire data.
    return ($Value -is [int] -or $Value -is [long] -or
            $Value -is [uint32] -or $Value -is [uint64]) -and
        $Value -ge 0 -and $Value -le [uint32]::MaxValue
}

function Test-SmokeGuid {
    param($Value)
    $guid = [guid]::Empty
    return $Value -is [string] -and [guid]::TryParse($Value, [ref]$guid) -and $guid -ne [guid]::Empty
}

function Get-SmokeReply {
    param([string]$Text, [string]$Command)
    # The runner captures stderr and stdout together. Only a complete JSON
    # envelope on its own line is a candidate, never a quoted log fragment.
    $lines = @($Text -split '\r?\n' | Where-Object { $_ -match '^\s*\{.+\}\s*$' })
    if ($lines.Count -ne 1) { return $null }
    try {
        $reply = ConvertFrom-Json -InputObject $lines[0] -ErrorAction Stop
        if ($reply.command -is [string] -and $reply.command -ceq $Command -and
            $reply.ok -is [bool] -and $reply.data -is [pscustomobject] -and
            $reply.hresult -is [string] -and $reply.hresult -match '^0x[0-9a-f]{8}$') {
            return $reply
        }
    } catch { return $null }
}

function Test-SmokePump {
    param($Reply, [uint32]$Count, [string]$Reason)
    $data = $Reply.data
    return $Reply.ok -and $Reply.hresult -eq '0x00000000' -and
        (Test-SmokeCount $data.armed) -and $data.armed -gt 0 -and
        (Test-SmokeCount $data.received) -and $data.received -eq $Count -and
        (Test-SmokeCount $data.completed) -and $data.completed -eq $Count -and
        (Test-SmokeCount $data.rearm_failures) -and $data.rearm_failures -eq 0 -and
        $data.first_failure -is [string] -and $data.first_failure -eq '0x00000000' -and
        $data.stop_reason -is [string] -and $data.stop_reason -ceq $Reason
}

function Test-SmokeZeroObservation {
    param([string]$Text)
    return (Get-SmokeExitCode $Text) -eq 0 -and
        (Test-SmokePump (Get-SmokeReply $Text 'monitor') 0 'timeout')
}

function Test-SmokeRejection {
    param([string]$Text, [string]$Command)
    $reply = Get-SmokeReply $Text $Command
    return (Get-SmokeExitCode $Text) -eq 2 -and $null -ne $reply -and
        !$reply.ok -and $reply.hresult -eq '0x80070057'
}

function Test-SmokeValidation {
    param([string]$Text)
    $reply = Get-SmokeReply $Text 'validate'
    return (Get-SmokeExitCode $Text) -eq 0 -and $reply.ok -and
        $reply.hresult -eq '0x00000000' -and
        $reply.data.offline -is [bool] -and $reply.data.offline -and
        $reply.data.valid -is [bool] -and $reply.data.valid
}

function Get-SmokeCleanupResult {
    param([scriptblock]$Inspect)
    # An enumeration error is different from a successful empty enumeration.
    $ErrorActionPreference = 'Stop'
    try {
        $items = @(& $Inspect)
        return [pscustomobject]@{ Code = [int]($items.Count -ne 0); Note = 'remaining=' + $items.Count }
    } catch {
        return [pscustomobject]@{ Code = -1; Note = $_.Exception.Message }
    }
}

function Test-SmokePlan {
    param([string]$Text)
    $plan = Get-SmokeReply $Text 'plan'
    if ((Get-SmokeExitCode $Text) -ne 0 -or !$plan.ok -or
        $plan.hresult -ne '0x00000000' -or $plan.data.offline -isnot [bool] -or !$plan.data.offline -or
        $plan.data.valid -isnot [bool] -or
        !$plan.data.valid -or $plan.data.rules -isnot [array]) { return $false }
    $roots = 0
    foreach ($rule in $plan.data.rules) {
        if ($rule.subrule -isnot [bool] -or $rule.name -isnot [string] -or
            !(Test-SmokeCount $rule.event_type) -or !(Test-SmokeCount $rule.lifetime) -or
            $rule.id -isnot [string] -or
            ($rule.id -cne 'generated' -and !(Test-SmokeGuid $rule.id))) { return $false }
        if (!$rule.subrule) { $roots++ }
    }
    return $roots -gt 0
}

function Test-SmokeRuleSubmission {
    param([string]$PlanText, [string]$ResultText, [string]$ExpectUpdate)
    $plan = Get-SmokeReply $PlanText 'plan'
    $result = Get-SmokeReply $ResultText 'rules'
    $success = $ExpectUpdate -eq '0x00000000'
    $want = if ($success) { 0 } else { 1 }
    if (!(Test-SmokePlan $PlanText) -or $result.data.rule_results -isnot [array] -or
        $result.data.rule_ids -isnot [array] -or
        (Get-SmokeExitCode $ResultText) -ne $want -or $result.ok -ne $success -or
        $result.hresult -ne $ExpectUpdate) { return $false }

    $roots = @($plan.data.rules | Where-Object { $_.subrule -eq $false })
    $rows = @($result.data.rule_results)
    $ids = @($result.data.rule_ids)
    if (!$roots.Count -or $roots.Count -ne $rows.Count) { return $false }
    if ($success -and $ids.Count -ne $roots.Count) { return $false }
    if (!$success -and $ids.Count) { return $false }
    foreach ($value in $ids) {
        if (!(Test-SmokeGuid $value)) { return $false }
    }
    $seen = @{}
    for ($i = 0; $i -lt $roots.Count; $i++) {
        $expected = $roots[$i]
        $row = $rows[$i]
        if (!(Test-SmokeGuid $row.id) -or $row.name -isnot [string] -or
            !(Test-SmokeCount $row.event_type) -or !(Test-SmokeCount $row.lifetime) -or
            $row.submitted -isnot [bool] -or $row.committed -isnot [bool] -or
            $row.hresult -isnot [string]) { return $false }
        $id = [guid]$row.id
        if ($seen.ContainsKey($id)) { return $false }
        $seen[$id] = $true
        if ($expected.id -ne 'generated' -and $expected.id -ne $row.id) { return $false }
        if ($expected.name -cne $row.name -or $expected.event_type -ne $row.event_type -or
            $expected.lifetime -ne $row.lifetime -or !$row.submitted -or
            $row.committed -ne $success -or $row.hresult -ne $ExpectUpdate) { return $false }
        if ($success -and $ids -notcontains $row.id) { return $false }
    }
    return $true
}

function Test-SmokeDelivery {
    param([string]$Text, [string]$Events, [string]$Name, [string]$Properties, [string]$FileLeaf)
    # Each delivery log entry starts with a header followed by its fields.
    # The later rule-hits summary also has event= and is never a delivery.
    $remaining = @{}
    foreach ($eventId in $Events.Split(',')) {
        if ($eventId.Trim()) { $remaining[$eventId.Trim()] = $true }
    }
    $props = @($Properties.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $matched = $false
    $blocks = [regex]::Split($Text, '(?m)^(?=\[INFO \] notification \d+ id=)')
    foreach ($block in $blocks) {
        if ($block -notmatch '^\[INFO \] notification \d+ id=\d+ [^\r\n]*? event=(\d+)\(') { continue }
        $eventId = $Matches[1]
        if ($Events -and $Events.Split(',').Trim() -notcontains $eventId) { continue }
        $remaining.Remove($eventId)
        if ($Name -and $block -notmatch ('^.* name=.*' + [regex]::Escape($Name))) { continue }
        if ($FileLeaf -and $block -notmatch ('(?m)^(?:\[INFO \] notification [^\r\n]+ name=|[ \t]+prop\[FileObject:1\] [^\r\n]*?: )(?:[^\r\n]*[\\/])?' +
                    [regex]::Escape($FileLeaf) + '\r*$')) { continue }
        $complete = $true
        foreach ($prop in $props) {
            if ($block -notmatch ('(?m)^[ \t]+prop\[' + [regex]::Escape($prop) + '\]')) {
                $complete = $false
                break
            }
        }
        if ($complete) { $matched = $true }
    }
    return $matched -and !$remaining.Count
}

function Test-SmokeIpcMonitor {
    param([string]$Text, [string]$Log, [string]$FileLeaf)
    $reply = Get-SmokeReply $Text 'monitor'
    $data = $reply.data
    if (!$FileLeaf -or (Get-SmokeExitCode $Text) -ne 0 -or !(Test-SmokePump $reply 1 'limit') -or
        !(Test-SmokeGuid $data.queue_id) -or $data.rule_results -isnot [array] -or
        $data.rule_results.Count -ne 1 -or $data.by_rule -isnot [array] -or $data.by_rule.Count -ne 1) {
        return $false
    }
    $rule = $data.rule_results[0]
    $hit = $data.by_rule[0]
    return (Test-SmokeGuid $rule.id) -and (Test-SmokeGuid $hit.id) -and $hit.id -eq $rule.id -and
        $rule.submitted -is [bool] -and $rule.submitted -and $rule.committed -is [bool] -and
        $rule.committed -and $rule.hresult -is [string] -and $rule.hresult -eq '0x00000000' -and
        (Test-SmokeCount $rule.event_type) -and $rule.event_type -eq 2000 -and
        (Test-SmokeCount $hit.event_type) -and $hit.event_type -eq $rule.event_type -and
        (Test-SmokeCount $hit.hits) -and $hit.hits -eq 1 -and
        (Test-SmokeDelivery $Log '2000' '' '' $FileLeaf)
}

function New-SmokeTriggerSteps {
    param([string[]]$Lines, [string]$Marker)
    # Record every step even when another command must run to clean up.
    # Some commands print no final newline. Separate output from evidence.
    $index = 0
    foreach ($line in $Lines) {
        $index++
        $line
        'set "smoke_rc=%ERRORLEVEL%"'
        'echo('
        'echo {0}_STEP_{1}=%smoke_rc%' -f $Marker, $index
    }
    'exit /b %smoke_rc%'
}

function Test-SmokeTrigger {
    param([string]$Text, [string]$Marker, [int]$StepCount,
          [string]$ExpectedDeniedHresult, [switch]$RequireOperation)
    if ($StepCount -le 0 -or $Text -notmatch ('(?m)^' + [regex]::Escape($Marker) + '=0[ \t]*\r?\n?\z')) {
        return $false
    }
    $steps = [regex]::Matches($Text, '(?m)^' + [regex]::Escape($Marker) + '_STEP_(\d+)=(-?\d+)[ \t]*\r?$')
    if ($steps.Count -ne $StepCount) { return $false }
    for ($i = 0; $i -lt $StepCount; $i++) {
        if ($steps[$i].Groups[1].Value -ne [string]($i + 1) -or
            $steps[$i].Groups[2].Value -ne '0') { return $false }
    }
    $ops = [regex]::Matches($Text, '(?m)^operation=([^\r\n]*)')
    if ($ExpectedDeniedHresult) {
        if ($ops.Count -ne 1 -or $ops[0].Groups[1].Value -notmatch '^DENIED (0x[0-9a-f]{8})\s*$') {
            return $false
        }
        return $ExpectedDeniedHresult.Split(',').Trim() -contains $Matches[1]
    }
    if ($RequireOperation -and !$ops.Count) { return $false }
    foreach ($op in $ops) {
        if ($op.Groups[1].Value -notmatch '^OK(?:\s|$)') { return $false }
    }
    return $true
}
