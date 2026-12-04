#Requires -Version 5.1
<#
.SYNOPSIS
Builds a runnable 64-bit Windows copy of Sigil in build\windows-x64.
.DESCRIPTION
Requires Rust with the x86_64-pc-windows-msvc target, Visual Studio C++
Build Tools with a Windows SDK, and the Qt 6 MSVC x64 development kit.
Run from an x64 Developer PowerShell. The output also requires the x64
Visual C++ Redistributable and Sequoia sq 1.5 or later to run.
.PARAMETER QtDir
The Qt kit directory containing bin\qmake.exe. Defaults to QTDIR, or uses
qmake.exe on PATH if QTDIR is unset.
.PARAMETER SqExe
Optional path to a native Sequoia sq.exe to copy next to sigil.exe.
Defaults to PGP_TOOL_BUILD_SQ. If omitted, Sigil looks for sq.exe at runtime.
.EXAMPLE
.\install-scripts\build-windows.ps1 -QtDir 'C:\Qt\6.11.2\msvc2022_64' -SqExe 'C:\Tools\sq.exe'
#>
param(
    [string] $QtDir = $env:QTDIR,
    [string] $SqExe = $env:PGP_TOOL_BUILD_SQ
)

$ErrorActionPreference = 'Stop'

if ($env:OS -ne 'Windows_NT'){
    throw 'Run this script in PowerShell on Windows.'
}

if ($QtDir){
    $qmake = Join-Path (Get-Item -LiteralPath $QtDir).FullName 'bin\qmake.exe'
}else{
    $qmake = (Get-Command qmake.exe -CommandType Application -ErrorAction SilentlyContinue).Source
}
if (!$qmake -or !(Test-Path -LiteralPath $qmake -PathType Leaf)){
    throw 'Set -QtDir to the Qt 6 MSVC x64 kit, or add its bin directory to PATH.'
}

$qtSpec = & $qmake -query QMAKE_XSPEC
if ($LASTEXITCODE -ne 0 -or $qtSpec -ne 'win32-msvc'){
    throw 'Use a Qt 6 kit built for MSVC x64.'
}
$deploy = Join-Path (Split-Path -Parent $qmake) 'windeployqt.exe'
if (!(Test-Path -LiteralPath $deploy -PathType Leaf)){
    throw 'windeployqt.exe is missing from the selected Qt kit.'
}

$sqPath = $null
if ($SqExe){
    $sqFile = Get-Item -LiteralPath $SqExe
    if ($sqFile.PSIsContainer -or $sqFile.Extension -ne '.exe'){
        throw 'Set -SqExe to the native Sequoia sq.exe.'
    }
    $sqPath = $sqFile.FullName
}

$project = Split-Path -Parent $PSScriptRoot
$target = 'x86_64-pc-windows-msvc'
$targetDir = Join-Path $project 'target'
$buildDir = Join-Path $project 'build'
$output = Join-Path $buildDir 'windows-x64'
$work = Join-Path $buildDir ('.windows-x64-' + [Guid]::NewGuid().ToString('N'))
$package = Join-Path $work 'package'
$previous = Join-Path $work 'previous'
$oldQmake = $env:QMAKE
$published = $false

Push-Location -LiteralPath $project
try{
    $env:QMAKE = $qmake
    & cargo build --release --locked --target $target --target-dir $targetDir
    if ($LASTEXITCODE -ne 0){
        throw "Cargo build failed with exit code $LASTEXITCODE."
    }

    New-Item -ItemType Directory -Path $package | Out-Null
    $app = Join-Path $package 'sigil.exe'
    Copy-Item -LiteralPath (Join-Path $targetDir "$target\release\sigil.exe") -Destination $app
    & $deploy --release --no-compiler-runtime $app
    if ($LASTEXITCODE -ne 0){
        throw "windeployqt failed with exit code $LASTEXITCODE."
    }

    if ($sqPath){
        $bundledSq = Join-Path $package 'sq.exe'
        Copy-Item -LiteralPath $sqPath -Destination $bundledSq
        & $bundledSq --cli-version 1.5.0 version
        if ($LASTEXITCODE -ne 0){
            throw 'The bundled sq.exe could not run the required 1.5.0 CLI.'
        }
    }

    # Keep the previous build until its replacement is ready.
    if (Test-Path -LiteralPath $output){
        [IO.Directory]::Move($output, $previous)
    }
    [IO.Directory]::Move($package, $output)
    $published = $true
}finally{
    $env:QMAKE = $oldQmake
    Pop-Location

    if (!$published -and (Test-Path -LiteralPath $previous)){
        [IO.Directory]::Move($previous, $output)
    }
    if (Test-Path -LiteralPath $work){
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}

Write-Host "Windows build ready at $(Join-Path $output 'sigil.exe')"
