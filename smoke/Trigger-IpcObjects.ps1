# Creates a named pipe and a mailslot so PipeCreate (5000) and MailslotCreate
# (6000) fire cleanly under Windows PowerShell 5.1+.
param(
    [string]$ObjectName = 'esptool_gap',
    [int]$HoldSeconds = 0
)
$ErrorActionPreference = 'Continue'
$pipe = New-Object System.IO.Pipes.NamedPipeServerStream(
    $ObjectName,
    [System.IO.Pipes.PipeDirection]::InOut,
    2)

if (-not ('SmokeMailslot' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SmokeMailslot {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr CreateMailslot(string name, uint maxMessageSize,
        uint readTimeout, IntPtr securityAttributes);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr handle);
}
'@
}
$handle = [SmokeMailslot]::CreateMailslot(
    ('\\.\mailslot\' + $ObjectName), 0, [uint32]::MaxValue, [IntPtr]::Zero)
try {
    if ($HoldSeconds -gt 0) {
        Write-Output ('ipc-object holding name=' + $ObjectName + ' sec=' + $HoldSeconds)
        Start-Sleep -Seconds $HoldSeconds
    }
} finally {
    if ($handle -ne [IntPtr]::Zero -and $handle.ToInt64() -ne -1) {
        [void][SmokeMailslot]::CloseHandle($handle)
    }
    $pipe.Dispose()
}
Write-Output ('ipc-object trigger done name=' + $ObjectName)
exit 0
