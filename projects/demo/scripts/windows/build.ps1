param(
    [string]$PythonExecutable='python',
    [string]$OutputDirectory='bin'
)
$ErrorActionPreference='Stop'
$projectRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$iconPath=Join-Path $projectRoot 'src\lc01_demo\assets\lc01.ico'
Push-Location $projectRoot
try {
    $pythonPrefix=& $PythonExecutable -c 'import sys; print(sys.prefix)'
    if($LASTEXITCODE){throw 'Cannot locate Python environment'}
    $pythonDllDirectory=Join-Path $pythonPrefix 'Library\bin'
    $buildArguments=@('--clean','--noconfirm','--onefile','--windowed','--noupx',
        '--exclude-module','numpy','--paths','src',
        '--additional-hooks-dir','packaging/pyinstaller/hooks',
        '--icon',$iconPath,
        '--add-data',($iconPath+';lc01_demo/assets'),
        '--name','LC01_DualChip_Demo_v4.0','--distpath',$OutputDirectory,
        '--workpath','build/pyinstaller','--specpath','build')
    # Conda cryptography uses dynamic OpenSSL. Do not pick same-named DLLs
    # from unrelated applications on PATH (for example Poppler or Git).
    $previousPath=$env:PATH
    try {
        if(Test-Path -LiteralPath $pythonDllDirectory){
            $env:PATH=$pythonDllDirectory+';'+$env:PATH
            foreach($dllName in @('libcrypto-3-x64.dll','libssl-3-x64.dll')){
                $dllPath=Join-Path $pythonDllDirectory $dllName
                if(Test-Path -LiteralPath $dllPath){$buildArguments+=@('--add-binary',($dllPath+';.'))}
            }
        }
        & $PythonExecutable -m PyInstaller @buildArguments 'src/lc01_demo/__main__.py'
        if($LASTEXITCODE){throw 'PyInstaller build failed'}
    } finally { $env:PATH=$previousPath }
} finally { Pop-Location }
