# Guest kernel-event triggers for WESP smoke, filter, comparand, and deny suites.
# Windows PowerShell 5.1 compatible. NEVER touches HKCU; 7006/7007 mount and
# unload scratch hives strictly at HKLM\esptool_pend_tmp_$PID inside finally.
param(
    [Parameter(Mandatory = $true)][string]$Mode,
    [string]$WorkDir,
    [string]$ObjectName = 'esptool_gap',
    [string]$FilePath = '',
    [uint64]$WriteOffset = 0,
    [string]$WriteAscii = 'esp-smoke',
    [string]$EaName = 'WespSmokeEa',
    [string]$EaValue = '1'
)
$ErrorActionPreference = 'Continue'
if (-not $WorkDir) {
    $WorkDir = Join-Path $PSScriptRoot 'pending-work'
}
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null

if (-not ('EspPendingNative' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

public static class EspPendingNative {
    public static readonly UIntPtr HKEY_LOCAL_MACHINE = new UIntPtr(0x80000002u);

    [StructLayout(LayoutKind.Sequential)]
    public struct LUID { public uint LowPart; public int HighPart; }

    [StructLayout(LayoutKind.Sequential)]
    public struct TOKEN_PRIVILEGES {
        public uint PrivilegeCount;
        public LUID Luid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct IO_STATUS_BLOCK {
        public IntPtr Status;
        public IntPtr Information;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct UNICODE_STRING {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct OBJECT_ATTRIBUTES {
        public uint Length;
        public IntPtr RootDirectory;
        public IntPtr ObjectName;
        public uint Attributes;
        public IntPtr SecurityDescriptor;
        public IntPtr SecurityQualityOfService;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct OVERLAPPED {
        public IntPtr Internal;
        public IntPtr InternalHigh;
        public uint Offset;
        public uint OffsetHigh;
        public IntPtr hEvent;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FILE_BASIC_INFO {
        public long CreationTime;
        public long LastAccessTime;
        public long LastWriteTime;
        public long ChangeTime;
        public uint FileAttributes;
        public uint Reserved;
    }

    [DllImport("kernel32.dll")] public static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);

    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool OpenProcessToken(IntPtr proc, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool LookupPrivilegeValueW(string sys, string name, out LUID luid);

    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TOKEN_PRIVILEGES newState, uint bufLen, IntPtr prev, IntPtr retLen);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegCreateKeyExW(UIntPtr hKey, string subKey, uint res, string cls, uint opt, uint sam, IntPtr sec, out IntPtr phkResult, out uint disp);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegOpenKeyExW(UIntPtr hKey, string subKey, uint opt, uint sam, out IntPtr phkResult);

    [DllImport("advapi32.dll")]
    public static extern int RegCloseKey(IntPtr hKey);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegDeleteKeyW(UIntPtr hKey, string subKey);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegSaveKeyW(IntPtr hKey, string lpFile, IntPtr sec);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegLoadKeyW(UIntPtr hKey, string lpSubKey, string lpFile);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegUnLoadKeyW(UIntPtr hKey, string lpSubKey);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegReplaceKeyW(UIntPtr hKey, string lpSubKey, string lpNewFile, string lpOldFile);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegRestoreKeyW(IntPtr hKey, string lpFile, uint dwFlags);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegSetValueExW(IntPtr hKey, string valName, uint res, uint type, byte[] data, uint cbData);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegQueryValueExW(IntPtr hKey, string valName, IntPtr res, out uint type, byte[] data, ref uint cbData);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegDeleteValueW(IntPtr hKey, string valName);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegQueryInfoKeyW(IntPtr hKey, StringBuilder cls, ref uint cchCls, IntPtr res, out uint subKeys, out uint maxSubKey, out uint maxCls, out uint values, out uint maxValName, out uint maxValData, out uint secDesc, IntPtr ft);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegEnumKeyExW(IntPtr hKey, uint idx, StringBuilder name, ref uint cchName, IntPtr res, IntPtr cls, IntPtr cchCls, IntPtr ft);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegEnumValueW(IntPtr hKey, uint idx, StringBuilder valName, ref uint cchValName, IntPtr res, IntPtr type, IntPtr data, IntPtr cbData);

    [DllImport("advapi32.dll")]
    public static extern int RegGetKeySecurity(IntPtr hKey, uint secInfo, byte[] sd, ref uint cbSd);

    [DllImport("advapi32.dll")]
    public static extern int RegSetKeySecurity(IntPtr hKey, uint secInfo, byte[] sd);

    [DllImport("ntdll.dll")]
    public static extern int NtRenameKey(IntPtr key, ref UNICODE_STRING newName);

    [DllImport("ntdll.dll")]
    public static extern int NtSetEaFile(IntPtr fileHandle, out IO_STATUS_BLOCK ioStatusBlock, byte[] buffer, uint length);

    [DllImport("ntdll.dll")]
    public static extern int NtQueryInformationByName(
        ref OBJECT_ATTRIBUTES ObjectAttributes,
        out IO_STATUS_BLOCK IoStatusBlock,
        byte[] FileInformation,
        uint Length,
        int FileInformationClass);

    public static int QueryStatByName(string dosPath) {
        string ntPath = dosPath.StartsWith(@"\??\") ? dosPath : (@"\??\" + dosPath);
        IntPtr strPtr = Marshal.StringToHGlobalUni(ntPath);
        IntPtr usPtr = IntPtr.Zero;
        try {
            UNICODE_STRING us = new UNICODE_STRING();
            us.Length = (ushort)(ntPath.Length * 2);
            us.MaximumLength = (ushort)((ntPath.Length + 1) * 2);
            us.Buffer = strPtr;
            usPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE_STRING)));
            Marshal.StructureToPtr(us, usPtr, false);
            OBJECT_ATTRIBUTES oa = new OBJECT_ATTRIBUTES();
            oa.Length = (uint)Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES));
            oa.ObjectName = usPtr;
            oa.Attributes = 0x40u; // OBJ_CASE_INSENSITIVE
            IO_STATUS_BLOCK iosb;
            byte[] statBuf = new byte[128];
            return NtStatusToHr(NtQueryInformationByName(ref oa, out iosb, statBuf, (uint)statBuf.Length, 68));
        } finally {
            if (usPtr != IntPtr.Zero) Marshal.FreeHGlobal(usPtr);
            Marshal.FreeHGlobal(strPtr);
        }
    }

    [DllImport("ntdll.dll")]
    public static extern uint RtlNtStatusToDosError(int status);

    [DllImport("ktmw32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CreateTransaction(IntPtr sec, IntPtr uow, uint opt, uint isoLvl, uint isoFlags, uint timeout, string desc);

    [DllImport("ktmw32.dll", SetLastError = true)]
    public static extern bool CommitTransaction(IntPtr tx);

    [DllImport("ktmw32.dll", SetLastError = true)]
    public static extern bool RollbackTransaction(IntPtr tx);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CreateFileTransactedW(string path, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl, IntPtr tx, IntPtr miniVer, IntPtr ext);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegCreateKeyTransactedW(UIntPtr hKey, string subKey, uint res, string cls, uint opt, uint sam, IntPtr sec, out IntPtr phkResult, out uint disp, IntPtr hTx, IntPtr ext);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegDeleteKeyTransactedW(UIntPtr hKey, string subKey, uint sam, uint res, IntPtr hTx, IntPtr ext);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CreateFileW(string path, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool ReadFile(IntPtr h, byte[] buf, uint toRead, out uint read, ref OVERLAPPED ov);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool WriteFile(IntPtr h, byte[] buf, uint toWrite, out uint written, ref OVERLAPPED ov);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool LockFileEx(IntPtr h, uint flags, uint res, uint low, uint high, ref OVERLAPPED ov);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool UnlockFileEx(IntPtr h, uint res, uint low, uint high, ref OVERLAPPED ov);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CreateFileMappingW(IntPtr hFile, IntPtr sec, uint protect, uint maxHigh, uint maxLow, string name);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr LoadLibraryExW(string lpLibFileName, IntPtr hFile, uint dwFlags);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool FreeLibrary(IntPtr hLibModule);

    [DllImport("ntdll.dll")]
    public static extern int NtCreateSection(
        out IntPtr SectionHandle,
        uint DesiredAccess,
        IntPtr ObjectAttributes,
        IntPtr MaximumSize,
        uint SectionPageProtection,
        uint AllocationAttributes,
        IntPtr FileHandle);

    public static int CreateImageSectionOnHandle(IntPtr fileHandle, bool noExecute) {
        IntPtr hSec = IntPtr.Zero;
        uint access = noExecute ? 0x0004u : 0x000F001Fu;
        uint prot = noExecute ? 0x02u : 0x10u;
        uint attrs = noExecute ? 0x11000000u : 0x01000000u;
        int st = NtCreateSection(out hSec, access, IntPtr.Zero, IntPtr.Zero, prot, attrs, fileHandle);
        if (st >= 0 && hSec != IntPtr.Zero) {
            CloseHandle(hSec);
        }
        return NtStatusToHr(st);
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetFileInformationByHandleEx(IntPtr hFile, int infoClass, out FILE_BASIC_INFO info, uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool SetFileInformationByHandle(IntPtr hFile, int infoClass, ref FILE_BASIC_INFO info, uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool DeviceIoControl(IntPtr hDevice, uint ioctl, IntPtr inBuf, uint inSize, IntPtr outBuf, uint outSize, out uint retBytes, IntPtr ov);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr FindFirstFileW(string pattern, out WIN32_FIND_DATAW data);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern uint GetFileAttributesW(string lpFileName);

    [DllImport("kernel32.dll")] public static extern bool FindClose(IntPtr h);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct WIN32_FIND_DATAW {
        public uint dwFileAttributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftCreationTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftLastAccessTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftLastWriteTime;
        public uint nFileSizeHigh;
        public uint nFileSizeLow;
        public uint dwReserved0;
        public uint dwReserved1;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string cFileName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)]
        public string cAlternateFileName;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CreateNamedPipeW(string name, uint openMode, uint pipeMode, uint maxInst, uint outBuf, uint inBuf, uint timeout, IntPtr sec);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CreateMailslotW(string name, uint maxMsg, uint readTimeout, IntPtr sec);

    public static int Win32ToHr(int err) {
        if (err == 0) return 0;
        return (err < 0) ? err : unchecked((int)(0x80070000u | (uint)(err & 0xFFFF)));
    }

    public static int NtStatusToHr(int status) {
        if (status >= 0) return 0;
        uint dos = RtlNtStatusToDosError(status);
        if (dos != 0 && dos != 317) {
            return unchecked((int)(0x80070000u | (dos & 0xFFFFu)));
        }
        return status;
    }

    public static void EnableHivePrivileges() {
        IntPtr tok;
        if (!OpenProcessToken(GetCurrentProcess(), 0x28u, out tok)) return;
        try {
            foreach (string priv in new[] { "SeBackupPrivilege", "SeRestorePrivilege", "SeSecurityPrivilege" }) {
                LUID luid;
                if (LookupPrivilegeValueW(null, priv, out luid)) {
                    TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES { PrivilegeCount = 1, Luid = luid, Attributes = 2u };
                    AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
                }
            }
        } finally {
            CloseHandle(tok);
        }
    }

    public static int SaveSeedHiveFromHklm(string seedSubKey, string hiveFile, string markerVal) {
        EnableHivePrivileges();
        if (File.Exists(hiveFile)) File.Delete(hiveFile);
        IntPtr hSeed = IntPtr.Zero;
        uint disp;
        int st = RegCreateKeyExW(HKEY_LOCAL_MACHINE, seedSubKey, 0, null, 0, 0xF003Fu, IntPtr.Zero, out hSeed, out disp);
        if (st != 0) return Win32ToHr(st);
        try {
            byte[] bytes = Encoding.Unicode.GetBytes((markerVal ?? "1") + "\0");
            RegSetValueExW(hSeed, "Seed", 0, 1u, bytes, (uint)bytes.Length);
            st = RegSaveKeyW(hSeed, hiveFile, IntPtr.Zero);
            return Win32ToHr(st);
        } finally {
            RegCloseKey(hSeed);
            RegDeleteKeyW(HKEY_LOCAL_MACHINE, seedSubKey);
        }
    }

    public static int SetFileEa(string path, string eaName, string eaVal) {
        byte[] nameBytes = Encoding.ASCII.GetBytes(eaName);
        byte[] valBytes = Encoding.ASCII.GetBytes(eaVal ?? "");
        int rawLen = 4 + 1 + 1 + 2 + nameBytes.Length + 1 + valBytes.Length;
        int alignedLen = (rawLen + 3) & ~3;
        byte[] eaBuf = new byte[alignedLen];
        eaBuf[4] = 0;
        eaBuf[5] = (byte)nameBytes.Length;
        eaBuf[6] = (byte)(valBytes.Length & 0xFF);
        eaBuf[7] = (byte)((valBytes.Length >> 8) & 0xFF);
        Buffer.BlockCopy(nameBytes, 0, eaBuf, 8, nameBytes.Length);
        eaBuf[8 + nameBytes.Length] = 0;
        Buffer.BlockCopy(valBytes, 0, eaBuf, 9 + nameBytes.Length, valBytes.Length);

        IntPtr h = CreateFileW(path, 0x00000010u | 0x00100000u, 7u, IntPtr.Zero, 4u, 0x80u, IntPtr.Zero);
        if (h == new IntPtr(-1) || h == IntPtr.Zero) {
            return Win32ToHr(Marshal.GetLastWin32Error());
        }
        try {
            IO_STATUS_BLOCK iosb;
            int st = NtSetEaFile(h, out iosb, eaBuf, (uint)eaBuf.Length);
            return NtStatusToHr(st);
        } finally {
            CloseHandle(h);
        }
    }

    public static int RunKtmRegDelete(string subKey) {
        IntPtr tx = CreateTransaction(IntPtr.Zero, IntPtr.Zero, 0, 0, 0, 0, "esptool-ktm-reg");
        if (tx == IntPtr.Zero || tx == new IntPtr(-1)) {
            return Win32ToHr(Marshal.GetLastWin32Error());
        }
        try {
            IntPtr hKey;
            uint disp;
            int st = RegCreateKeyTransactedW(HKEY_LOCAL_MACHINE, subKey, 0, null, 0, 0xF003Fu, IntPtr.Zero, out hKey, out disp, tx, IntPtr.Zero);
            if (st != 0) return Win32ToHr(st);
            RegCloseKey(hKey);
            st = RegDeleteKeyTransactedW(HKEY_LOCAL_MACHINE, subKey, 0, 0, tx, IntPtr.Zero);
            if (st != 0) return Win32ToHr(st);
            if (!CommitTransaction(tx)) return Win32ToHr(Marshal.GetLastWin32Error());
            return 0;
        } finally {
            CloseHandle(tx);
            RegDeleteKeyW(HKEY_LOCAL_MACHINE, subKey);
        }
    }
}
'@
}

function Emit-TriggerResult([int]$Hr) {
    if ($Hr -eq 0) {
        Write-Output 'operation=OK'
    } else {
        Write-Output ('operation=DENIED 0x{0:X8}' -f $Hr)
    }
}

switch ($Mode) {
    'ktm' {
        $target = $(if ($FilePath) { $FilePath } else { Join-Path $WorkDir ("txf_{0}.txt" -f $ObjectName) })
        $tx = [EspPendingNative]::CreateTransaction([IntPtr]::Zero, [IntPtr]::Zero, 0, 0, 0, 0, ('esptool-txf-' + $ObjectName))
        if ($tx -eq [IntPtr]::Zero -or $tx -eq [IntPtr]::new(-1)) { Emit-TriggerResult ([EspPendingNative]::Win32ToHr([Runtime.InteropServices.Marshal]::GetLastWin32Error())); exit 0 }
        try {
            $h = [EspPendingNative]::CreateFileTransactedW($target, [uint32]0x40000000, 7, [IntPtr]::Zero, 2, 0x80, [IntPtr]::Zero, $tx, [IntPtr]::Zero, [IntPtr]::Zero)
            if ($h -eq [IntPtr]::new(-1)) { Emit-TriggerResult ([EspPendingNative]::Win32ToHr([Runtime.InteropServices.Marshal]::GetLastWin32Error())); exit 0 }
            $ov = New-Object EspPendingNative+OVERLAPPED
            $bytes = [Text.Encoding]::ASCII.GetBytes('txf')
            [uint32]$wrote = 0
            [void][EspPendingNative]::WriteFile($h, $bytes, [uint32]$bytes.Length, [ref]$wrote, [ref]$ov)
            [void][EspPendingNative]::CloseHandle($h)
            $ok = [EspPendingNative]::CommitTransaction($tx)
            Emit-TriggerResult ($(if ($ok) { 0 } else { [EspPendingNative]::Win32ToHr([Runtime.InteropServices.Marshal]::GetLastWin32Error()) }))
        } finally {
            [void][EspPendingNative]::CloseHandle($tx)
            Remove-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue
        }
    }
    'ktmrollback' {
        $target = $(if ($FilePath) { $FilePath } else { Join-Path $WorkDir ("txf_rb_{0}.txt" -f $ObjectName) })
        $tx = [EspPendingNative]::CreateTransaction([IntPtr]::Zero, [IntPtr]::Zero, 0, 0, 0, 0, ('esptool-txf-rb-' + $ObjectName))
        if ($tx -eq [IntPtr]::Zero -or $tx -eq [IntPtr]::new(-1)) { Emit-TriggerResult ([EspPendingNative]::Win32ToHr([Runtime.InteropServices.Marshal]::GetLastWin32Error())); exit 0 }
        try {
            $h = [EspPendingNative]::CreateFileTransactedW($target, [uint32]0x40000000, 7, [IntPtr]::Zero, 2, 0x80, [IntPtr]::Zero, $tx, [IntPtr]::Zero, [IntPtr]::Zero)
            if ($h -ne [IntPtr]::new(-1)) { [void][EspPendingNative]::CloseHandle($h) }
            $ok = [EspPendingNative]::RollbackTransaction($tx)
            Emit-TriggerResult ($(if ($ok) { 0 } else { [EspPendingNative]::Win32ToHr([Runtime.InteropServices.Marshal]::GetLastWin32Error()) }))
        } finally {
            [void][EspPendingNative]::CloseHandle($tx)
            Remove-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue
        }
    }
    'ktmreg' {
        $hr = [EspPendingNative]::RunKtmRegDelete(('SOFTWARE\' + $ObjectName))
        Emit-TriggerResult $hr
    }
    'setea' {
        $target = $(if ($FilePath) { $FilePath } else { Join-Path $WorkDir 'esptool_ea.txt' })
        if (-not (Test-Path -LiteralPath $target)) {
            Set-Content -LiteralPath $target -Value 'ea-seed' -Encoding ASCII
        }
        $hr = [EspPendingNative]::SetFileEa($target, $EaName, $EaValue)
        Emit-TriggerResult $hr
    }
    'volfsctl' {
        $genRead = [uint32]::Parse('80000000', 'HexNumber')
        $hVol = [EspPendingNative]::CreateFileW('\\.\C:', $genRead, 3, [IntPtr]::Zero, 3, 0, [IntPtr]::Zero)
        if ($hVol -eq [IntPtr]::new(-1) -or $hVol -eq [IntPtr]::Zero) {
            Emit-TriggerResult ([EspPendingNative]::Win32ToHr([Runtime.InteropServices.Marshal]::GetLastWin32Error()))
        } else {
            $outBuf = [Runtime.InteropServices.Marshal]::AllocHGlobal(128)
            try {
                [uint32]$ret = 0
                $ok = [EspPendingNative]::DeviceIoControl($hVol, [uint32]0x00090064, [IntPtr]::Zero, 0, $outBuf, 128, [ref]$ret, [IntPtr]::Zero)
                Emit-TriggerResult ($(if ($ok) { 0 } else { [EspPendingNative]::Win32ToHr([Runtime.InteropServices.Marshal]::GetLastWin32Error()) }))
            } finally {
                [Runtime.InteropServices.Marshal]::FreeHGlobal($outBuf)
                [void][EspPendingNative]::CloseHandle($hVol)
            }
        }
    }
    'volmount' {
        $vhd = Join-Path $WorkDir ("pend_{0}.vhdx" -f $PID)
        $scriptAttach = Join-Path $WorkDir ("pend_attach_{0}.txt" -f $PID)
        $scriptDetach = Join-Path $WorkDir ("pend_detach_{0}.txt" -f $PID)
        try {
            $body = @(
                "create vdisk file=`"$vhd`" maximum=16 type=expandable"
                "select vdisk file=`"$vhd`""
                'attach vdisk'
                'create partition primary'
                'format fs=ntfs quick label=ESPEND'
                'assign'
            ) -join "`r`n"
            Set-Content -LiteralPath $scriptAttach -Value $body -Encoding ASCII
            diskpart /s $scriptAttach
            Emit-TriggerResult 0
        } finally {
            if (Test-Path -LiteralPath $vhd) {
                $detach = @("select vdisk file=`"$vhd`"", 'detach vdisk') -join "`r`n"
                Set-Content -LiteralPath $scriptDetach -Value $detach -Encoding ASCII
                diskpart /s $scriptDetach | Out-Null
            }
            Remove-Item -LiteralPath $vhd, $scriptAttach, $scriptDetach -Force -ErrorAction SilentlyContinue
        }
    }
    'voldismount' {
        $vhd = Join-Path $WorkDir ("pend_dismount_{0}.vhdx" -f $PID)
        $scriptAttach = Join-Path $WorkDir ("pend_dismount_in_{0}.txt" -f $PID)
        $scriptDetach = Join-Path $WorkDir ("pend_dismount_out_{0}.txt" -f $PID)
        try {
            $body = @(
                "create vdisk file=`"$vhd`" maximum=16 type=expandable"
                "select vdisk file=`"$vhd`""
                'attach vdisk'
                'create partition primary'
                'format fs=ntfs quick label=ESPDIS'
                'assign'
                'detach vdisk'
            ) -join "`r`n"
            Set-Content -LiteralPath $scriptAttach -Value $body -Encoding ASCII
            diskpart /s $scriptAttach
            Emit-TriggerResult 0
        } finally {
            if (Test-Path -LiteralPath $vhd) {
                $detach = @("select vdisk file=`"$vhd`"", 'detach vdisk') -join "`r`n"
                Set-Content -LiteralPath $scriptDetach -Value $detach -Encoding ASCII
                diskpart /s $scriptDetach | Out-Null
            }
            Remove-Item -LiteralPath $vhd, $scriptAttach, $scriptDetach -Force -ErrorAction SilentlyContinue
        }
    }
    'regreplace' {
        # Strictly mount scratch hive at HKLM\esptool_pend_tmp_$PID — NEVER touch HKCU!
        [EspPendingNative]::EnableHivePrivileges()
        $uid = ('{0}_{1}' -f $PID, [guid]::NewGuid().ToString('N').Substring(0, 8))
        $hiveDir = Join-Path $env:TEMP ("esptool_hive_{0}" -f $uid)
        New-Item -ItemType Directory -Force -Path $hiveDir | Out-Null
        $baseHiv = Join-Path $hiveDir 'base.hiv'
        $newHiv = Join-Path $hiveDir 'new.hiv'
        $oldHiv = Join-Path $hiveDir 'old.hiv'
        $mountSub = $(if ($ObjectName -and $ObjectName -ne 'esptool_gap') { $ObjectName } else { ('esptool_pend_tmp_{0}' -f $uid) })
        $loaded = $false
        try {
            $hrSeed1 = [EspPendingNative]::SaveSeedHiveFromHklm(('SOFTWARE\esptool_seed_a_' + $uid), $baseHiv, 'base')
            $hrSeed2 = [EspPendingNative]::SaveSeedHiveFromHklm(('SOFTWARE\esptool_seed_b_' + $uid), $newHiv, 'replacement')
            if ($hrSeed1 -ne 0) { Emit-TriggerResult $hrSeed1; exit 0 }
            if ($hrSeed2 -ne 0) { Emit-TriggerResult $hrSeed2; exit 0 }
            $stLoad = [EspPendingNative]::RegLoadKeyW([EspPendingNative]::HKEY_LOCAL_MACHINE, $mountSub, $baseHiv)
            if ($stLoad -ne 0) { Emit-TriggerResult ([EspPendingNative]::Win32ToHr($stLoad)); exit 0 }
            $loaded = $true
            $stRep = [EspPendingNative]::RegReplaceKeyW([EspPendingNative]::HKEY_LOCAL_MACHINE, $mountSub, $newHiv, $oldHiv)
            Emit-TriggerResult ([EspPendingNative]::Win32ToHr($stRep))
        } finally {
            if ($loaded) {
                [void][EspPendingNative]::RegUnLoadKeyW([EspPendingNative]::HKEY_LOCAL_MACHINE, $mountSub)
            }
            Remove-Item -LiteralPath $hiveDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    'regrestore' {
        # Strictly mount scratch hive at HKLM\esptool_pend_tmp_$PID — NEVER touch HKCU!
        [EspPendingNative]::EnableHivePrivileges()
        $uid = ('{0}_{1}' -f $PID, [guid]::NewGuid().ToString('N').Substring(0, 8))
        $hiveDir = Join-Path $env:TEMP ("esptool_hive_{0}" -f $uid)
        New-Item -ItemType Directory -Force -Path $hiveDir | Out-Null
        $baseHiv = Join-Path $hiveDir 'base.hiv'
        $rstHiv = Join-Path $hiveDir 'restore.hiv'
        $mountSub = $(if ($ObjectName -and $ObjectName -ne 'esptool_gap') { $ObjectName } else { ('esptool_pend_tmp_{0}' -f $uid) })
        $loaded = $false
        $hMounted = [IntPtr]::Zero
        try {
            $hrSeed1 = [EspPendingNative]::SaveSeedHiveFromHklm(('SOFTWARE\esptool_seed_ra_' + $uid), $baseHiv, 'base')
            $hrSeed2 = [EspPendingNative]::SaveSeedHiveFromHklm(('SOFTWARE\esptool_seed_rb_' + $uid), $rstHiv, 'restored')
            if ($hrSeed1 -ne 0) { Emit-TriggerResult $hrSeed1; exit 0 }
            if ($hrSeed2 -ne 0) { Emit-TriggerResult $hrSeed2; exit 0 }
            $stLoad = [EspPendingNative]::RegLoadKeyW([EspPendingNative]::HKEY_LOCAL_MACHINE, $mountSub, $baseHiv)
            if ($stLoad -ne 0) { Emit-TriggerResult ([EspPendingNative]::Win32ToHr($stLoad)); exit 0 }
            $loaded = $true
            $stOpen = [EspPendingNative]::RegOpenKeyExW([EspPendingNative]::HKEY_LOCAL_MACHINE, $mountSub, 0, [uint32]0xF003F, [ref]$hMounted)
            if ($stOpen -ne 0) { Emit-TriggerResult ([EspPendingNative]::Win32ToHr($stOpen)); exit 0 }
            $stRst = [EspPendingNative]::RegRestoreKeyW($hMounted, $rstHiv, 8)
            [void][EspPendingNative]::RegCloseKey($hMounted)
            $hMounted = [IntPtr]::Zero
            Emit-TriggerResult ([EspPendingNative]::Win32ToHr($stRst))
        } finally {
            if ($hMounted -ne [IntPtr]::Zero) {
                [void][EspPendingNative]::RegCloseKey($hMounted)
            }
            if ($loaded) {
                [void][EspPendingNative]::RegUnLoadKeyW([EspPendingNative]::HKEY_LOCAL_MACHINE, $mountSub)
            }
            Remove-Item -LiteralPath $hiveDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    'regload' {
        [EspPendingNative]::EnableHivePrivileges()
        $uid = ('{0}_{1}' -f $PID, [guid]::NewGuid().ToString('N').Substring(0, 8))
        $hiveDir = Join-Path $env:TEMP ("esptool_hive_{0}" -f $uid)
        New-Item -ItemType Directory -Force -Path $hiveDir | Out-Null
        $loadHiv = Join-Path $hiveDir 'load.hiv'
        $mountSub = $(if ($ObjectName -and $ObjectName -ne 'esptool_gap') { $ObjectName } else { ('esptool_pend_load_{0}' -f $uid) })
        $loaded = $false
        try {
            $hrSeed = [EspPendingNative]::SaveSeedHiveFromHklm(('SOFTWARE\esptool_seed_ld_' + $uid), $loadHiv, 'load')
            if ($hrSeed -ne 0) { Emit-TriggerResult $hrSeed; exit 0 }
            $stLoad = [EspPendingNative]::RegLoadKeyW([EspPendingNative]::HKEY_LOCAL_MACHINE, $mountSub, $loadHiv)
            if ($stLoad -eq 0) { $loaded = $true }
            Emit-TriggerResult ([EspPendingNative]::Win32ToHr($stLoad))
        } finally {
            if ($loaded) {
                [void][EspPendingNative]::RegUnLoadKeyW([EspPendingNative]::HKEY_LOCAL_MACHINE, $mountSub)
            }
            Remove-Item -LiteralPath $hiveDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    'regrename' {
        $baseName = $(if ($ObjectName -and $ObjectName -ne 'esptool_gap') { $ObjectName } else { ('esptool_pend_ren_{0}' -f $PID) })
        $sub1 = 'SOFTWARE\' + $baseName
        $leaf2 = $baseName + '_renamed'
        $sub2 = 'SOFTWARE\' + $leaf2
        [IntPtr]$hKey = [IntPtr]::Zero
        [uint32]$disp = 0
        $usBuf = [IntPtr]::Zero
        try {
            $st = [EspPendingNative]::RegCreateKeyExW([EspPendingNative]::HKEY_LOCAL_MACHINE, $sub1, 0, $null, 0, [uint32]0xF003F, [IntPtr]::Zero, [ref]$hKey, [ref]$disp)
            if ($st -ne 0) { Emit-TriggerResult ([EspPendingNative]::Win32ToHr($st)); exit 0 }
            $us = New-Object EspPendingNative+UNICODE_STRING
            $usBuf = [Runtime.InteropServices.Marshal]::StringToHGlobalUni($leaf2)
            $us.Buffer = $usBuf
            $us.Length = [uint16]($leaf2.Length * 2)
            $us.MaximumLength = [uint16]($us.Length + 2)
            $ntSt = [EspPendingNative]::NtRenameKey($hKey, [ref]$us)
            Emit-TriggerResult ([EspPendingNative]::NtStatusToHr($ntSt))
        } finally {
            if ($usBuf -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::FreeHGlobal($usBuf) }
            if ($hKey -ne [IntPtr]::Zero) { [void][EspPendingNative]::RegCloseKey($hKey) }
            [void][EspPendingNative]::RegDeleteKeyW([EspPendingNative]::HKEY_LOCAL_MACHINE, $sub2)
            [void][EspPendingNative]::RegDeleteKeyW([EspPendingNative]::HKEY_LOCAL_MACHINE, $sub1)
        }
    }
    'regsetsec' {
        $baseName = $(if ($ObjectName -and $ObjectName -ne 'esptool_gap') { $ObjectName } else { ('esptool_pend_sec_{0}' -f $PID) })
        $sub = 'SOFTWARE\' + $baseName
        [IntPtr]$hKey = [IntPtr]::Zero
        [uint32]$disp = 0
        try {
            $st = [EspPendingNative]::RegCreateKeyExW([EspPendingNative]::HKEY_LOCAL_MACHINE, $sub, 0, $null, 0, [uint32]0xF003F, [IntPtr]::Zero, [ref]$hKey, [ref]$disp)
            if ($st -ne 0) { Emit-TriggerResult ([EspPendingNative]::Win32ToHr($st)); exit 0 }
            [uint32]$cbSd = 0
            [void][EspPendingNative]::RegGetKeySecurity($hKey, 4, $null, [ref]$cbSd)
            $sd = New-Object byte[] $cbSd
            $st = [EspPendingNative]::RegGetKeySecurity($hKey, 4, $sd, [ref]$cbSd)
            if ($st -ne 0) { Emit-TriggerResult ([EspPendingNative]::Win32ToHr($st)); exit 0 }
            $st = [EspPendingNative]::RegSetKeySecurity($hKey, 4, $sd)
            Emit-TriggerResult ([EspPendingNative]::Win32ToHr($st))
        } finally {
            if ($hKey -ne [IntPtr]::Zero) { [void][EspPendingNative]::RegCloseKey($hKey) }
            [void][EspPendingNative]::RegDeleteKeyW([EspPendingNative]::HKEY_LOCAL_MACHINE, $sub)
        }
    }
    'regsave' {
        [EspPendingNative]::EnableHivePrivileges()
        $sub = 'SOFTWARE\' + $ObjectName
        $saveFile = $(if ($FilePath) { $FilePath } else { Join-Path $WorkDir ("save_{0}.hiv" -f $PID) })
        if (Test-Path -LiteralPath $saveFile) { Remove-Item -LiteralPath $saveFile -Force -ErrorAction SilentlyContinue }
        [IntPtr]$hKey = [IntPtr]::Zero
        try {
            $st = [EspPendingNative]::RegOpenKeyExW([EspPendingNative]::HKEY_LOCAL_MACHINE, $sub, 0, [uint32]0x20019, [ref]$hKey)
            if ($st -ne 0) { Emit-TriggerResult ([EspPendingNative]::Win32ToHr($st)); exit 0 }
            $st = [EspPendingNative]::RegSaveKeyW($hKey, $saveFile, [IntPtr]::Zero)
            Emit-TriggerResult ([EspPendingNative]::Win32ToHr($st))
        } finally {
            if ($hKey -ne [IntPtr]::Zero) { [void][EspPendingNative]::RegCloseKey($hKey) }
            Remove-Item -LiteralPath $saveFile -Force -ErrorAction SilentlyContinue
        }
    }
    'regop' {
        $op = $WriteAscii.ToLowerInvariant()
        $sub = 'SOFTWARE\' + $ObjectName
        [IntPtr]$hKey = [IntPtr]::Zero
        [uint32]$disp = 0
        try {
            if ($op -eq 'createkey') {
                $st = [EspPendingNative]::RegCreateKeyExW([EspPendingNative]::HKEY_LOCAL_MACHINE, $sub, 0, $null, 0, [uint32]0xF003F, [IntPtr]::Zero, [ref]$hKey, [ref]$disp)
                Emit-TriggerResult ([EspPendingNative]::Win32ToHr($st))
            } elseif ($op -eq 'openkey') {
                $st = [EspPendingNative]::RegOpenKeyExW([EspPendingNative]::HKEY_LOCAL_MACHINE, $sub, 0, [uint32]0x20019, [ref]$hKey)
                Emit-TriggerResult ([EspPendingNative]::Win32ToHr($st))
            } elseif ($op -eq 'deletekey') {
                $st = [EspPendingNative]::RegDeleteKeyW([EspPendingNative]::HKEY_LOCAL_MACHINE, $sub)
                Emit-TriggerResult ([EspPendingNative]::Win32ToHr($st))
            } else {
                $st = [EspPendingNative]::RegOpenKeyExW([EspPendingNative]::HKEY_LOCAL_MACHINE, $sub, 0, [uint32]0xF003F, [ref]$hKey)
                if ($st -ne 0) { Emit-TriggerResult ([EspPendingNative]::Win32ToHr($st)); exit 0 }
                if ($op -eq 'setval') {
                    $b = [Text.Encoding]::Unicode.GetBytes("1`0")
                    $st = [EspPendingNative]::RegSetValueExW($hKey, 'SmokeVal', 0, 1, $b, [uint32]$b.Length)
                } elseif ($op -eq 'delval') {
                    $st = [EspPendingNative]::RegDeleteValueW($hKey, 'SmokeVal')
                } elseif ($op -eq 'querykey') {
                    $cls = New-Object Text.StringBuilder 64
                    [uint32]$cch = 64; [uint32]$sk = 0; [uint32]$msk = 0; [uint32]$mc = 0; [uint32]$vals = 0; [uint32]$mvn = 0; [uint32]$mvd = 0; [uint32]$sd = 0
                    $st = [EspPendingNative]::RegQueryInfoKeyW($hKey, $cls, [ref]$cch, [IntPtr]::Zero, [ref]$sk, [ref]$msk, [ref]$mc, [ref]$vals, [ref]$mvn, [ref]$mvd, [ref]$sd, [IntPtr]::Zero)
                } elseif ($op -eq 'queryval') {
                    [uint32]$vt = 0; [uint32]$cb = 64; $buf = New-Object byte[] 64
                    $st = [EspPendingNative]::RegQueryValueExW($hKey, 'SmokeVal', [IntPtr]::Zero, [ref]$vt, $buf, [ref]$cb)
                } elseif ($op -eq 'enumkey') {
                    $nb = New-Object Text.StringBuilder 64; [uint32]$cch = 64
                    $st = [EspPendingNative]::RegEnumKeyExW($hKey, 0, $nb, [ref]$cch, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero)
                    if ($st -eq 259) { $st = 0 }
                } elseif ($op -eq 'enumval') {
                    $nb = New-Object Text.StringBuilder 64; [uint32]$cch = 64
                    $st = [EspPendingNative]::RegEnumValueW($hKey, 0, $nb, [ref]$cch, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero)
                    if ($st -eq 259) { $st = 0 }
                }
                Emit-TriggerResult ([EspPendingNative]::Win32ToHr($st))
            }
        } finally {
            if ($hKey -ne [IntPtr]::Zero) { [void][EspPendingNative]::RegCloseKey($hKey) }
        }
    }
    'foread' {
        $genRead = [uint32]::Parse('80000000', 'HexNumber')
        $h = [EspPendingNative]::CreateFileW($FilePath, $genRead, 7, [IntPtr]::Zero, 3, 0x80, [IntPtr]::Zero)
        if ($h -eq [IntPtr]::new(-1) -or $h -eq [IntPtr]::Zero) { Emit-TriggerResult ([EspPendingNative]::Win32ToHr([Runtime.InteropServices.Marshal]::GetLastWin32Error())); exit 0 }
        try {
            $buf = New-Object byte[] 16
            [uint32]$read = 0
            $ov = New-Object EspPendingNative+OVERLAPPED
            $ok = [EspPendingNative]::ReadFile($h, $buf, 16, [ref]$read, [ref]$ov)
            Emit-TriggerResult ($(if ($ok) { 0 } else { [EspPendingNative]::Win32ToHr([Runtime.InteropServices.Marshal]::GetLastWin32Error()) }))
        } finally {
            [void][EspPendingNative]::CloseHandle($h)
        }
    }
    'fowrite' {
        $h = [EspPendingNative]::CreateFileW($FilePath, [uint32]0x40000000, 7, [IntPtr]::Zero, 4, 0x80, [IntPtr]::Zero)
        if ($h -eq [IntPtr]::new(-1) -or $h -eq [IntPtr]::Zero) { Emit-TriggerResult ([EspPendingNative]::Win32ToHr([Runtime.InteropServices.Marshal]::GetLastWin32Error())); exit 0 }
        try {
            $bytes = [Text.Encoding]::ASCII.GetBytes($WriteAscii)
            [uint32]$wrote = 0
            $ov = New-Object EspPendingNative+OVERLAPPED
            $wOff64 = [int64]$WriteOffset
            $ov.Offset = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]($wOff64 -band 0xFFFFFFFFL)), 0)
            $ov.OffsetHigh = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int32](($wOff64 -shr 32) -band 0xFFFFFFFFL)), 0)
            $ok = [EspPendingNative]::WriteFile($h, $bytes, [uint32]$bytes.Length, [ref]$wrote, [ref]$ov)
            Emit-TriggerResult ($(if ($ok) { 0 } else { [EspPendingNative]::Win32ToHr([Runtime.InteropServices.Marshal]::GetLastWin32Error()) }))
        } finally {
            [void][EspPendingNative]::CloseHandle($h)
        }
    }
    'fsop' {
        $op = $WriteAscii.ToLowerInvariant()
        if ($op -eq 'queryopen') {
            $hrStat = [EspPendingNative]::QueryStatByName($FilePath)
            Emit-TriggerResult $hrStat
            exit 0
        }
        if ($op -eq 'dllload') {
            $hMod = [EspPendingNative]::LoadLibraryExW($FilePath, [IntPtr]::Zero, 0)
            if ($hMod -eq [IntPtr]::Zero) {
                Emit-TriggerResult ([EspPendingNative]::Win32ToHr([Runtime.InteropServices.Marshal]::GetLastWin32Error()))
            } else {
                [void][EspPendingNative]::FreeLibrary($hMod)
                Emit-TriggerResult 0
            }
            exit 0
        }
        if ($op -eq 'querydir') {
            [EspPendingNative+WIN32_FIND_DATAW]$fd = New-Object EspPendingNative+WIN32_FIND_DATAW
            $fh = [EspPendingNative]::FindFirstFileW((Join-Path $FilePath '*'), [ref]$fd)
            if ($fh -eq [IntPtr]::new(-1) -or $fh -eq [IntPtr]::Zero) {
                Emit-TriggerResult ([EspPendingNative]::Win32ToHr([Runtime.InteropServices.Marshal]::GetLastWin32Error()))
            } else {
                [void][EspPendingNative]::FindClose($fh)
                Emit-TriggerResult 0
            }
            exit 0
        }
        if ($op -eq 'security') {
            $aclOut = icacls.exe $FilePath /grant "*S-1-5-32-544:(R)" 2>&1
            if ($LASTEXITCODE -eq 0) {
                Emit-TriggerResult 0
            } else {
                $aclHr = [uint32]::Parse('80070005', 'HexNumber')
                Emit-TriggerResult ([BitConverter]::ToInt32([BitConverter]::GetBytes($aclHr), 0))
            }
            exit 0
        }
        $access = [uint32]::Parse('C0000000', 'HexNumber')
        if ($op -eq 'section' -or $op -eq 'queryinfo') { $access = [uint32]::Parse('80000000', 'HexNumber') }
        $h = [EspPendingNative]::CreateFileW($FilePath, $access, 7, [IntPtr]::Zero, 3, 0x80, [IntPtr]::Zero)
        if ($h -eq [IntPtr]::new(-1) -or $h -eq [IntPtr]::Zero) {
            Emit-TriggerResult ([EspPendingNative]::Win32ToHr([Runtime.InteropServices.Marshal]::GetLastWin32Error()))
            exit 0
        }
        try {
            if ($op -eq 'section') {
                $map = [EspPendingNative]::CreateFileMappingW($h, [IntPtr]::Zero, 2, 0, 0, $null)
                if ($map -eq [IntPtr]::Zero) {
                    Emit-TriggerResult ([EspPendingNative]::Win32ToHr([Runtime.InteropServices.Marshal]::GetLastWin32Error()))
                } else {
                    [void][EspPendingNative]::CloseHandle($map)
                    Emit-TriggerResult 0
                }
            } elseif ($op -eq 'queryinfo') {
                $bi = New-Object EspPendingNative+FILE_BASIC_INFO
                $ok = [EspPendingNative]::GetFileInformationByHandleEx($h, 0, [ref]$bi, [uint32][Runtime.InteropServices.Marshal]::SizeOf([type][EspPendingNative+FILE_BASIC_INFO]))
                Emit-TriggerResult ($(if ($ok) { 0 } else { [EspPendingNative]::Win32ToHr([Runtime.InteropServices.Marshal]::GetLastWin32Error()) }))
            } elseif ($op -eq 'setinfo') {
                $bi = New-Object EspPendingNative+FILE_BASIC_INFO
                $bi.FileAttributes = 0x80
                $ok = [EspPendingNative]::SetFileInformationByHandle($h, 0, [ref]$bi, [uint32][Runtime.InteropServices.Marshal]::SizeOf([type][EspPendingNative+FILE_BASIC_INFO]))
                Emit-TriggerResult ($(if ($ok) { 0 } else { [EspPendingNative]::Win32ToHr([Runtime.InteropServices.Marshal]::GetLastWin32Error()) }))
            } elseif ($op -eq 'fsctl') {
                $outBuf = [Runtime.InteropServices.Marshal]::AllocHGlobal(64)
                try {
                    [uint32]$ret = 0
                    $ok = [EspPendingNative]::DeviceIoControl($h, [uint32]0x000900C0, [IntPtr]::Zero, 0, $outBuf, 64, [ref]$ret, [IntPtr]::Zero)
                    Emit-TriggerResult ($(if ($ok) { 0 } else { [EspPendingNative]::Win32ToHr([Runtime.InteropServices.Marshal]::GetLastWin32Error()) }))
                } finally {
                    [Runtime.InteropServices.Marshal]::FreeHGlobal($outBuf)
                }
            } elseif ($op -eq 'lock') {
                $ov = New-Object EspPendingNative+OVERLAPPED
                $ok = [EspPendingNative]::LockFileEx($h, 3, 0, 1, 0, [ref]$ov)
                if ($ok) {
                    [void][EspPendingNative]::UnlockFileEx($h, 0, 1, 0, [ref]$ov)
                    Emit-TriggerResult 0
                } else {
                    Emit-TriggerResult ([EspPendingNative]::Win32ToHr([Runtime.InteropServices.Marshal]::GetLastWin32Error()) )
                }
            }
        } finally {
            [void][EspPendingNative]::CloseHandle($h)
        }
    }
    'pipe' {
        $h = [EspPendingNative]::CreateNamedPipeW(('\\.\pipe\' + $ObjectName), 3, 0, 1, 256, 256, 0, [IntPtr]::Zero)
        if ($h -eq [IntPtr]::new(-1) -or $h -eq [IntPtr]::Zero) {
            Emit-TriggerResult ([EspPendingNative]::Win32ToHr([Runtime.InteropServices.Marshal]::GetLastWin32Error()))
        } else {
            [void][EspPendingNative]::CloseHandle($h)
            Emit-TriggerResult 0
        }
    }
    'mailslot' {
        $h = [EspPendingNative]::CreateMailslotW(('\\.\mailslot\' + $ObjectName), 0, [uint32]::MaxValue, [IntPtr]::Zero)
        if ($h -eq [IntPtr]::new(-1) -or $h -eq [IntPtr]::Zero) {
            Emit-TriggerResult ([EspPendingNative]::Win32ToHr([Runtime.InteropServices.Marshal]::GetLastWin32Error()))
        } else {
            [void][EspPendingNative]::CloseHandle($h)
            Emit-TriggerResult 0
        }
    }
    'pipemail' {
        $hp = [EspPendingNative]::CreateNamedPipeW(('\\.\pipe\' + $ObjectName), 3, 0, 1, 256, 256, 0, [IntPtr]::Zero)
        if ($hp -ne [IntPtr]::new(-1) -and $hp -ne [IntPtr]::Zero) { [void][EspPendingNative]::CloseHandle($hp) }
        $hm = [EspPendingNative]::CreateMailslotW(('\\.\mailslot\' + $ObjectName), 0, [uint32]::MaxValue, [IntPtr]::Zero)
        if ($hm -ne [IntPtr]::new(-1) -and $hm -ne [IntPtr]::Zero) { [void][EspPendingNative]::CloseHandle($hm) }
        Emit-TriggerResult 0
    }
    'dllpreopen' {
        $parts = $FilePath -split '\|', 2
        if ($parts.Count -lt 2) { Write-Output 'bad-dllpreopen-paths'; exit 2 }
        $deniedDll = $parts[0]
        $ctrlDll = $parts[1]
        $readyFile = $ObjectName + '_ready.txt'
        $goFile = $ObjectName + '_go.txt'
        $execRead = [uint32]::Parse('80000020', 'HexNumber')
        $hDenied = [EspPendingNative]::CreateFileW($deniedDll, $execRead, 7, [IntPtr]::Zero, 3, 0x80, [IntPtr]::Zero)
        $hCtrl = [EspPendingNative]::CreateFileW($ctrlDll, $execRead, 7, [IntPtr]::Zero, 3, 0x80, [IntPtr]::Zero)
        try {
            if ($hDenied -eq [IntPtr]::new(-1) -or $hDenied -eq [IntPtr]::Zero -or
                $hCtrl -eq [IntPtr]::new(-1) -or $hCtrl -eq [IntPtr]::Zero) {
                Write-Output 'preopen_failed'
                exit 1
            }
            Set-Content -LiteralPath $readyFile -Value 'READY' -Encoding ASCII
            $deadline = (Get-Date).AddSeconds(20)
            while (-not (Test-Path -LiteralPath $goFile) -and (Get-Date) -lt $deadline) {
                Start-Sleep -Milliseconds 100
            }
            $hrDenImg = [EspPendingNative]::CreateImageSectionOnHandle($hDenied, $false)
            $hrDenNoEx = [EspPendingNative]::CreateImageSectionOnHandle($hDenied, $true)
            $hrCtlImg = [EspPendingNative]::CreateImageSectionOnHandle($hCtrl, $false)
            $hrCtlNoEx = [EspPendingNative]::CreateImageSectionOnHandle($hCtrl, $true)
            Write-Output ('deny_sec_image=0x{0:X8} deny_sec_noexec=0x{1:X8} ctrl_sec_image=0x{2:X8} ctrl_sec_noexec=0x{3:X8}' -f $hrDenImg, $hrDenNoEx, $hrCtlImg, $hrCtlNoEx)
        } finally {
            if ($hDenied -ne [IntPtr]::new(-1) -and $hDenied -ne [IntPtr]::Zero) { [void][EspPendingNative]::CloseHandle($hDenied) }
            if ($hCtrl -ne [IntPtr]::new(-1) -and $hCtrl -ne [IntPtr]::Zero) { [void][EspPendingNative]::CloseHandle($hCtrl) }
        }
    }
    default {
        Write-Output ("unknown mode {0}" -f $Mode)
        exit 2
    }
}
exit 0
