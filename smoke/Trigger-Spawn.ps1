# Spawn a process image via Win32 CreateProcessW and write a structured
# operation line with the exact Win32 HRESULT (e.g. 0x80070005).
param(
    [Parameter(Mandatory = $true)][string]$Path,
    [string]$Arguments = '/c exit 0'
)
$ErrorActionPreference = 'Continue'
if (-not ('EspWin32Spawn' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class EspWin32Spawn {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct STARTUPINFO {
        public int cb;
        public string lpReserved;
        public string lpDesktop;
        public string lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_INFORMATION {
        public IntPtr hProcess, hThread;
        public uint dwProcessId, dwThreadId;
    }
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool CreateProcessW(
        string lpApplicationName,
        StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string lpCurrentDirectory,
        ref STARTUPINFO lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);
    [DllImport("kernel32.dll")] public static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr hObject);
    public static int Run(string exePath, string args, out uint pid) {
        pid = 0;
        STARTUPINFO si = new STARTUPINFO();
        si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
        PROCESS_INFORMATION pi;
        StringBuilder cmd = new StringBuilder("\"" + exePath + "\" " + (args ?? ""));
        const uint CREATE_NO_WINDOW = 0x08000000;
        if (!CreateProcessW(exePath, cmd, IntPtr.Zero, IntPtr.Zero, false, CREATE_NO_WINDOW, IntPtr.Zero, null, ref si, out pi)) {
            int err = Marshal.GetLastWin32Error();
            return (err <= 0) ? err : unchecked((int)(0x80070000u | (uint)(err & 0xFFFF)));
        }
        pid = pi.dwProcessId;
        WaitForSingleObject(pi.hProcess, 3000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return 0;
    }
}
'@
}
[uint32]$spawnPid = 0
$hr = [EspWin32Spawn]::Run($Path, $Arguments, [ref]$spawnPid)
if ($hr -eq 0) {
    Write-Output ('operation=OK pid={0}' -f $spawnPid)
} else {
    Write-Output ('operation=DENIED 0x{0:X8}' -f $hr)
}
exit 0
