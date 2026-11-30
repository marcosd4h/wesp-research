# Starts/joins a thread and exercises Desktop + Process ObCreateHandle (8000)
# and ObDuplicateHandle (8001), reporting post-callback GrantedAccess masks.
param(
    [string]$DesktopName = 'esptool_desk_pos',
    [switch]$SkipDesktop
)
$ErrorActionPreference = 'Continue'
if (-not ('EspThreadDesktopTrigger' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Threading;
public static class EspThreadDesktopTrigger {
    [StructLayout(LayoutKind.Sequential)]
    public struct PUBLIC_OBJECT_BASIC_INFORMATION {
        public uint Attributes;
        public uint GrantedAccess;
        public uint HandleCount;
        public uint PointerCount;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 10)]
        public uint[] Reserved;
    }
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr CreateDesktopW(
        string lpszDesktop, IntPtr lpszDevice, IntPtr pDevmode,
        uint dwFlags, uint dwDesiredAccess, IntPtr lpsa);
    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool CloseDesktop(IntPtr hDesktop);
    [DllImport("kernel32.dll")] public static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] public static extern uint GetCurrentProcessId();
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool DuplicateHandle(
        IntPtr hSourceProcessHandle, IntPtr hSourceHandle,
        IntPtr hTargetProcessHandle, out IntPtr lpTargetHandle,
        uint dwDesiredAccess, bool bInheritHandle, uint dwOptions);
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
    [DllImport("ntdll.dll")]
    public static extern int NtQueryObject(
        IntPtr Handle, int ObjectInformationClass,
        out PUBLIC_OBJECT_BASIC_INFORMATION ObjectInformation,
        uint ObjectInformationLength, out uint ReturnLength);
    public static uint QueryGrantedAccess(IntPtr h) {
        PUBLIC_OBJECT_BASIC_INFORMATION info;
        uint retLen;
        if (NtQueryObject(h, 0, out info, (uint)Marshal.SizeOf(typeof(PUBLIC_OBJECT_BASIC_INFORMATION)), out retLen) == 0) {
            return info.GrantedAccess;
        }
        return 0;
    }
    public static string Run(string deskName, bool doDesktop) {
        Thread worker = new Thread(() => Thread.Sleep(40));
        worker.Start();
        worker.Join();
        IntPtr self = GetCurrentProcess();
        IntPtr p = OpenProcess(0x1000u, false, GetCurrentProcessId());
        if (p != IntPtr.Zero) {
            IntPtr pDup;
            if (DuplicateHandle(self, p, self, out pDup, 0x1000u, false, 0)) {
                CloseHandle(pDup);
            }
            CloseHandle(p);
        }
        if (!doDesktop || string.IsNullOrEmpty(deskName)) {
            return "desktop=skipped";
        }
        // DESKTOP_CREATEWINDOW(0x0002) | DESKTOP_READOBJECTS(0x0001) | DESKTOP_SWITCHDESKTOP(0x0100)
        const uint reqAccess = 0x0103u;
        IntPtr desk = CreateDesktopW(deskName, IntPtr.Zero, IntPtr.Zero, 0, reqAccess, IntPtr.Zero);
        if (desk == IntPtr.Zero) {
            return string.Format("desktop=err:{0}", Marshal.GetLastWin32Error());
        }
        uint createGranted = QueryGrantedAccess(desk);
        uint dupGranted = 0;
        IntPtr deskDup;
        if (DuplicateHandle(self, desk, self, out deskDup, reqAccess, false, 0)) {
            dupGranted = QueryGrantedAccess(deskDup);
            CloseHandle(deskDup);
        }
        CloseDesktop(desk);
        return string.Format("desktop=ok create_granted=0x{0:X8} dup_granted=0x{1:X8}", createGranted, dupGranted);
    }
}
'@
}
$deskStatus = [EspThreadDesktopTrigger]::Run($DesktopName, (-not $SkipDesktop))
Write-Output ("thread-handle trigger done " + $deskStatus)
exit 0
