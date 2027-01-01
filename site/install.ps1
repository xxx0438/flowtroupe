# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only
#
# FlowTroupe Windows installer. Detects uv, pipx, or Python, installs the
# package, then runs `flowtroupe quickstart`. Extra arguments are passed
# through to quickstart.
#
# This script does not request elevation. When neither uv nor pipx is present
# it installs into a user virtualenv with the local Python. It does not
# download or execute any other remote installer.

$ErrorActionPreference = "Stop"
$Package = if ($env:FLOWTROUPE_PACKAGE) { $env:FLOWTROUPE_PACKAGE } else { "flowtroupe" }
$VenvDir = if ($env:FLOWTROUPE_INSTALL_VENV) { $env:FLOWTROUPE_INSTALL_VENV } else { Join-Path $env:USERPROFILE ".local\share\flowtroupe\venv" }

function Test-Have([string]$Name) {
    return [bool](Get-Command $Name -ErrorAction SilentlyContinue)
}

function Add-FlowTroupePath {
    $extra = @(
        (Join-Path $env:USERPROFILE ".local\bin"),
        (Join-Path $env:USERPROFILE ".cargo\bin"),
        (Join-Path $VenvDir "Scripts")
    )
    foreach ($dir in $extra) {
        if ($dir -and ($env:Path -notlike "*$dir*")) {
            $env:Path = "$dir;$env:Path"
        }
    }
}

function Get-PythonLauncher {
    foreach ($name in @("py", "python", "python3")) {
        if (Test-Have $name) {
            return $name
        }
    }
    return $null
}

function Install-WithVenv([string]$Python) {
    Write-Host "No uv or pipx found. Installing $Package into $VenvDir"
    & $Python -m venv $VenvDir
    if ($LASTEXITCODE -ne 0) {
        throw "Could not create a virtualenv with $Python. Install Python venv support, uv, or pipx and re-run."
    }
    $venvPython = Join-Path $VenvDir "Scripts\python.exe"
    & $venvPython -m pip install --upgrade pip
    if ($LASTEXITCODE -ne 0) {
        throw "pip upgrade failed in $VenvDir"
    }
    & $venvPython -m pip install -- $Package
    if ($LASTEXITCODE -ne 0) {
        throw "pip install failed for $Package"
    }
    $bin = Join-Path $env:USERPROFILE ".local\bin"
    New-Item -ItemType Directory -Force -Path $bin | Out-Null
    $src = Join-Path $VenvDir "Scripts\flowtroupe.exe"
    $dst = Join-Path $bin "flowtroupe.exe"
    Copy-Item -Force $src $dst
}

Write-Host "FlowTroupe installer"
Add-FlowTroupePath

if (Test-Have "uv") {
    Write-Host "Installing $Package with uv tool"
    uv tool install --force -- $Package
}
elseif (Test-Have "pipx") {
    Write-Host "Installing $Package with pipx"
    pipx install --force -- $Package
}
else {
    $python = Get-PythonLauncher
    if (-not $python) {
        throw "Need uv, pipx, or Python to install FlowTroupe."
    }
    Install-WithVenv $python
}

Add-FlowTroupePath
if (-not (Test-Have "flowtroupe")) {
    throw "flowtroupe is not on PATH after install. Add %USERPROFILE%\.local\bin to PATH and re-run: flowtroupe quickstart"
}

Write-Host "Starting flowtroupe quickstart"
& flowtroupe quickstart @args
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
