@echo off
setlocal EnableExtensions

:: Auto-elevate to Administrator if not already elevated
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    if "%~1"=="" (
        powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    ) else (
        powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
    )
    exit /b
)

set "MODE=%~1"
if /i "%MODE%"=="lav" goto :run
if /i "%MODE%"=="microsoft" goto :run
if /i "%MODE%"=="revert" (
    set "MODE=microsoft"
    goto :run
)

echo ====================================================================
echo  DDR WORLD - 64-bit DirectShow H.264/AVC1 Preferred Decoder Switcher
echo ====================================================================
echo.
echo   [1] Set 64-bit H.264 / AVC1 to LAV Video Decoder  (fixes GF videos)
echo   [2] Revert 64-bit H.264 / AVC1 to Microsoft DTV-DVD Decoder
echo   [Q] Quit
echo.
choice /c 12Q /n /m "Select an option [1/2/Q]: "
if errorlevel 3 exit /b 0
if errorlevel 2 (
    set "MODE=microsoft"
    goto :run
)
set "MODE=lav"

:run
echo.
powershell -NoProfile -ExecutionPolicy Bypass -Command "$src = Get-Content -Raw -Encoding UTF8 '%~f0'; $code = $src.Substring($src.LastIndexOf('#__PS_START__')); & ([ScriptBlock]::Create($code)) '%MODE%'"

echo.
pause
exit /b %errorlevel%

#__PS_START__
param([string]$Mode)
$ErrorActionPreference = 'Stop'

$LAV_CLSID = '{EE30215D-164F-4A92-A4EB-9D4C13390F9F}'
$MS_CLSID  = '{212690FB-83E5-4526-8FD7-74478B7939CD}'
$SUBKEY    = 'SOFTWARE\Microsoft\DirectShow\Preferred'

# All 4 H.264 / AVC1 subtype GUIDs (VC-1 / WMV entries are left untouched)
$GUIDS = @(
    '{31435641-0000-0010-8000-00AA00389B71}', # AVC1
    '{31637661-0000-0010-8000-00AA00389B71}', # avc1
    '{34363248-0000-0010-8000-00AA00389B71}', # H264
    '{34363268-0000-0010-8000-00AA00389B71}'  # h264
)

if ($Mode -eq 'lav') {
    $lavReg = "Registry::HKEY_CLASSES_ROOT\CLSID\$LAV_CLSID\InprocServer32"
    if (-not (Test-Path $lavReg)) {
        Write-Host "[ERROR] 64-bit LAV Video Decoder ($LAV_CLSID) is not registered on this PC." -ForegroundColor Red
        Write-Host "Install K-Lite Codec Pack or 64-bit LAV Filters first."
        exit 1
    }
    $targetClsid = $LAV_CLSID
    Write-Host "Target: LAV Video Decoder ($LAV_CLSID)" -ForegroundColor Cyan
} else {
    $targetClsid = $MS_CLSID
    Write-Host "Target: Microsoft DTV-DVD Video Decoder ($MS_CLSID)" -ForegroundColor Yellow
}

# Enable SeTakeOwnershipPrivilege & SeRestorePrivilege so we can take ownership from TrustedInstaller
$privCs = @'
using System;
using System.Runtime.InteropServices;

public static class RegPriv {
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    struct TokPriv1Luid { public int Count; public long Luid; public int Attr; }

    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr h, int acc, ref IntPtr phtok);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool LookupPrivilegeValue(string host, string name, ref long pluid);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr htok, bool disall, ref TokPriv1Luid newst, int len, IntPtr prev, IntPtr relen);

    public static void Enable(string privilege) {
        IntPtr htok = IntPtr.Zero;
        if (!OpenProcessToken(GetCurrentProcess(), 0x28, ref htok)) return;
        TokPriv1Luid tp = new TokPriv1Luid { Count = 1, Attr = 2 };
        if (LookupPrivilegeValue(null, privilege, ref tp.Luid)) {
            AdjustTokenPrivileges(htok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
        }
    }
}
'@
Add-Type -TypeDefinition $privCs
[RegPriv]::Enable('SeTakeOwnershipPrivilege')
[RegPriv]::Enable('SeRestorePrivilege')

$adminSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544') # BUILTIN\Administrators
$hklm64 = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::LocalMachine,
    [Microsoft.Win32.RegistryView]::Registry64
)

# Take ownership & grant Administrators FullControl on HKLM\SOFTWARE\Microsoft\DirectShow\Preferred
$keyOwn = $hklm64.OpenSubKey($SUBKEY, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]::TakeOwnership)
$acl = $keyOwn.GetAccessControl([System.Security.AccessControl.AccessControlSections]::None)
$acl.SetOwner($adminSid)
$keyOwn.SetAccessControl($acl)
$keyOwn.Close()

$keyAcl = $hklm64.OpenSubKey($SUBKEY, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]::ChangePermissions)
$acl = $keyAcl.GetAccessControl()
$rule = New-Object System.Security.AccessControl.RegistryAccessRule(
    $adminSid,
    [System.Security.AccessControl.RegistryRights]::FullControl,
    [System.Security.AccessControl.AccessControlType]::Allow
)
$acl.AddAccessRule($rule)
$keyAcl.SetAccessControl($acl)
$keyAcl.Close()

# Write the 4 H.264 / AVC1 preferred decoder values
$keyWrite = $hklm64.OpenSubKey($SUBKEY, $true)
foreach ($g in $GUIDS) {
    $keyWrite.SetValue($g, $targetClsid, [Microsoft.Win32.RegistryValueKind]::String)
}
$keyWrite.Close()
$hklm64.Close()

Write-Host "`nUpdated HKLM\$SUBKEY :" -ForegroundColor Green
$reg = Get-ItemProperty "HKLM:\$SUBKEY"
foreach ($g in $GUIDS) {
    Write-Host ("  {0} = {1}" -f $g, $reg.$g)
}
Write-Host "`nDone! Keep 'Force .mp4 movies instead of .wmv' OFF in Spice2x." -ForegroundColor Green
