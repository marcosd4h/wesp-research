# CreateFileW CREATE_NEW so FoCreate property-1 equals sees a fresh create,
# reporting both Win32 error code and structured HRESULT.
param(
    [Parameter(Mandatory = $true)][string]$Path,
    [uint32]$DesiredAccess = 0x40000000
)
$ErrorActionPreference = 'Continue'
$parent = Split-Path -Parent $Path
if ($parent) {
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
}
Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
if (-not ('EspCreateNew' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class EspCreateNew {
    [StructLayout(LayoutKind.Sequential)]
    public struct PUBLIC_OBJECT_BASIC_INFORMATION {
        public uint Attributes;
        public uint GrantedAccess;
        public uint HandleCount;
        public uint PointerCount;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 10)]
        public uint[] Reserved;
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr CreateFileW(
        string p, uint a, uint s, IntPtr sec, uint d, uint f, IntPtr t);
    [DllImport("ntdll.dll")]
    public static extern int NtQueryObject(
        IntPtr Handle, int ObjectInformationClass,
        out PUBLIC_OBJECT_BASIC_INFORMATION ObjectInformation,
        uint ObjectInformationLength, out uint ReturnLength);
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
    public static int Run(string path, uint access, out uint grantedAccess) {
        grantedAccess = 0;
        IntPtr h = CreateFileW(path, access, 7u, IntPtr.Zero, 1u, 0x80u, IntPtr.Zero);
        if (h == new IntPtr(-1) || h == IntPtr.Zero) {
            return Marshal.GetLastWin32Error();
        }
        PUBLIC_OBJECT_BASIC_INFORMATION info;
        uint retLen;
        if (NtQueryObject(h, 0, out info, (uint)Marshal.SizeOf(typeof(PUBLIC_OBJECT_BASIC_INFORMATION)), out retLen) == 0) {
            grantedAccess = info.GrantedAccess;
        }
        CloseHandle(h);
        return 0;
    }
}
'@
}
[uint32]$granted = 0
$code = [EspCreateNew]::Run($Path, $DesiredAccess, [ref]$granted)
$exists = Test-Path -LiteralPath $Path
Write-Output ("create={0} exists={1} granted=0x{2:X8}" -f $code, $exists, $granted)
if ($code -eq 0) {
    Write-Output ('operation=OK granted=0x{0:X8}' -f $granted)
} else {
    $hr = [int](0x80070000 -bor ($code -band 0xFFFF))
    Write-Output ('operation=DENIED 0x{0:X8}' -f $hr)
}
exit 0
