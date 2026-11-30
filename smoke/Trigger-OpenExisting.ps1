# Open an existing file via Win32 CreateFileW (OPEN_EXISTING) and emit the
# exact Win32 HRESULT without pre-probing via Test-Path.
param(
    [Parameter(Mandatory = $true)][string]$Path,
    [uint32]$DesiredAccess = ([uint32]::Parse('80000000', 'HexNumber'))
)
$ErrorActionPreference = 'Continue'
if (-not ('EspWin32OpenExisting' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class EspWin32OpenExisting {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CreateFileW(
        string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition,
        uint dwFlagsAndAttributes, IntPtr hTemplateFile);
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr hObject);
    public static int Run(string path, uint access, out uint granted) {
        granted = 0;
        IntPtr h = CreateFileW(path, access, 7u, IntPtr.Zero, 3u, 0x80u, IntPtr.Zero);
        if (h == new IntPtr(-1) || h == IntPtr.Zero) {
            int err = Marshal.GetLastWin32Error();
            return (err <= 0) ? err : unchecked((int)(0x80070000u | (uint)(err & 0xFFFF)));
        }
        granted = access;
        CloseHandle(h);
        return 0;
    }
}
'@
}
[uint32]$grantedMask = 0
$hr = [EspWin32OpenExisting]::Run($Path, $DesiredAccess, [ref]$grantedMask)
if ($hr -eq 0) {
    Write-Output ('operation=OK access=0x{0:X8}' -f $grantedMask)
} else {
    Write-Output ('operation=DENIED 0x{0:X8}' -f $hr)
}
exit 0
