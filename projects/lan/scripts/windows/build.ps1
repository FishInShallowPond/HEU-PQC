param([string]$Python = 'python', [string]$OutputDirectory = '')
$ErrorActionPreference = 'Stop'
$project = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$source = Join-Path $project 'src'
$demo = Resolve-Path (Join-Path $project '..\demo\src')
$entry = Join-Path $source 'lc01_lan\__main__.py'
$icon = Join-Path $demo 'lc01_demo\assets\lc01.ico'
$distribution = if ($OutputDirectory) { $OutputDirectory } else { Join-Path $project 'bin' }
$work = Join-Path $project 'build\pyinstaller'
# Use the OpenSSL libraries loaded by this interpreter, even when another
# toolchain's DLLs with the same name appear earlier in PATH.
$runtimeProbe = @'
import ctypes
import sys
import ssl
from ctypes import wintypes

if not ssl.HAS_PSK:
    raise SystemExit("Python must support TLS PSK")
kernel = ctypes.WinDLL("kernel32", use_last_error=True)
kernel.GetModuleHandleW.restype = wintypes.HMODULE
print(sys.base_prefix)
for suffix in ("-3-x64.dll", "-3-arm64.dll", "-3.dll"):
    for stem in ("libssl", "libcrypto"):
        module = kernel.GetModuleHandleW(stem + suffix)
        if module:
            path = ctypes.create_unicode_buffer(32768)
            if kernel.GetModuleFileNameW(wintypes.HMODULE(module), path, len(path)):
                print(path.value)
'@
$runtime = @(& $Python -c $runtimeProbe)
if ($LASTEXITCODE -or $runtime.Count -ne 3) { throw 'Cannot identify the Python OpenSSL runtime' }
$binaryArguments = @()
foreach ($dll in $runtime[1..2]) {
    $binaryArguments += @('--add-binary', "${dll};.")
}
# The ctypes provider lives next to its loader. Keep the approved DLL byte-for-byte
# unchanged (no UPX) and ship its provenance, checksum and legal notices with it.
$nativeRelative = 'lc01_lan/device/pqmagic_native'
$native = Join-Path $source $nativeRelative
$provider = Join-Path $native 'libpqmagic_std.dll'
$manifest = Join-Path $native 'SHA256SUMS'
if (-not (Test-Path -LiteralPath $provider -PathType Leaf) -or
    -not (Test-Path -LiteralPath $manifest -PathType Leaf)) {
    throw 'PQMagic provider missing. Run scripts/windows/build-pqmagic.ps1 first.'
}
$checksum = (Get-Content -LiteralPath $manifest -Raw).Trim()
$actual = (Get-FileHash -LiteralPath $provider -Algorithm SHA256).Hash
if ($checksum -ne "$actual  libpqmagic_std.dll") {
    throw 'PQMagic checksum mismatch. Refusing to package an inconsistent provider.'
}
$binaryArguments += @('--add-binary', "$provider;$nativeRelative")
foreach ($notice in 'SHA256SUMS','LICENSE','NOTICE','PROVIDER.md') {
    $path = Join-Path $native $notice
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing PQMagic metadata: $notice" }
    $binaryArguments += @('--add-data', "$path;$nativeRelative")
}
$oldPath = $env:PATH
$runtimeFolders = @($runtime[0], (Split-Path -Parent $runtime[1]), (Split-Path -Parent $runtime[2]))
$env:PATH = (($runtimeFolders | Select-Object -Unique) -join ';') + ';' + $oldPath
try {
    # Pillow's optional NumPy paths are not used by the LAN image codec. Avoid
    # bundling the conda NumPy runtime or invoking its environment-specific hook.
    & $Python -m PyInstaller --noconfirm --clean --noupx --onefile --windowed --name LC01_LAN_Demo --exclude-module numpy `
        --paths $source --paths $demo --icon $icon --collect-data lc01_demo `
        --distpath $distribution --workpath $work --specpath $work @binaryArguments $entry
    if ($LASTEXITCODE) { throw 'LC01 LAN executable build failed' }
} finally {
    $env:PATH = $oldPath
}
Write-Output (Join-Path $distribution 'LC01_LAN_Demo.exe')
