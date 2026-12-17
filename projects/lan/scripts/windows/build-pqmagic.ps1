# Rebuild only the software provider from the pinned upstream archive. No global install.
param([string]$Archive = '')
$ErrorActionPreference = 'Stop'
$project = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$revision = '05c03afbd226521d9e459e3c43689d4675c056a0'
$digest = '6C8947EB3776EE4A92EF922456F4E73A231963E707C2899DB6AD538537FDC8BF'
$work = Join-Path ([IO.Path]::GetTempPath()) ('lan-pq-' + [guid]::NewGuid().ToString('N').Substring(0,10))
[IO.Directory]::CreateDirectory($work) | Out-Null
if (-not $Archive) {
    $Archive = Join-Path $work 'PQMagic.zip'
    Invoke-WebRequest -Uri "https://codeload.github.com/pqcrypto-cn/PQMagic/zip/$revision" -OutFile $Archive
}
if ((Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash -ne $digest) {
    throw 'Unexpected PQMagic source digest; refusing to build.'
}
$source = Join-Path $work "PQMagic-$revision"
$build = Join-Path $work 'build'
Expand-Archive -LiteralPath $Archive -DestinationPath $work
# Upstream defaults to -march=native. Keep the Windows binary portable across x64 PCs.
$cmakelists = Join-Path $source 'CMakeLists.txt'
$text = [IO.File]::ReadAllText($cmakelists).Replace('-march=native','-march=x86-64').Replace('-mtune=native','-mtune=generic')
[IO.File]::WriteAllText($cmakelists, "# LAN build: target generic x86-64 instead of native ISA.$([Environment]::NewLine)" + $text)
$disabled = 'ML_KEM','ML_DSA','AIGIS_ENC_PLUS','AIGIS_SIG_PLUS','NEV','NEV_AKE','SPHINCS_A','QIMEN_PIKE','RESOLVED_ALPHA','SLH_DSA','TEST','KAT','BENCH'
$flags = @($disabled | ForEach-Object { "-DENABLE_$_=OFF" })
$oldPath = $env:PATH
try {
$env:PATH = (Split-Path -Parent (Get-Command gcc.exe).Source) + ';' + $oldPath
& cmake -S $source -B $build -G Ninja -DCMAKE_C_COMPILER=gcc '-DAIGIS_ENC_MODES=1;2;3' -DUSE_SHAKE=ON -DUSE_SM3=OFF @flags
if ($LASTEXITCODE) { throw 'PQMagic configuration failed.' }
& cmake --build $build --target pqmagic_target --parallel 4
if ($LASTEXITCODE) { throw 'PQMagic compilation failed.' }
} finally { $env:PATH = $oldPath }
$target = Join-Path $project 'src\lc01_lan\device\pqmagic_native'
[IO.Directory]::CreateDirectory($target) | Out-Null
Copy-Item -LiteralPath (Join-Path $source 'NOTICE'),(Join-Path $source 'LICENSE') -Destination $target
$dll = Join-Path $build 'libpqmagic_std.dll'
$dest = Join-Path $target 'libpqmagic_std.dll'
Copy-Item -LiteralPath $dll -Destination $dest
$sha = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash
[IO.File]::WriteAllText((Join-Path $target 'SHA256SUMS'), "$sha  libpqmagic_std.dll$([Environment]::NewLine)")
Write-Output "PQMagic $revision SHAKE 64-bit Windows; SHA256 $sha"
