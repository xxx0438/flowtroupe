# Copyright (C) 2027 Yizhi Liu.
# SPDX-License-Identifier: AGPL-3.0-only
#
# FlowTroupe Windows installer. Detects uv, pipx, or Python, installs the
# package, then runs `flowtroupe quickstart`. Extra arguments are passed
# through to quickstart.

$ErrorActionPreference = "Stop"
$Package = if ($env:FLOWTROUPE_PACKAGE) { $env:FLOWTROUPE_PACKAGE } else { "flowtroupe" }
$UvInstallUrl = "https://astral.sh/uv/install.ps1"

function Test-Have([string]$Name) {
    return [bool](Get-Command $Name -ErrorAction SilentlyContinue)
}

function Add-FlowTroupePath {
    $extra = @(
        (Join-Path $env:USERPROFILE ".local\bin"),
        (Join-Path $env:USERPROFILE ".cargo\bin")
    )
    foreach ($dir in $extra) {
        if ($dir -and ($env:Path -notlike "*$dir*")) {
            $env:Path = "$dir;$env:Path"
        }
    }
}

Write-Host "FlowTroupe installer"
Add-FlowTroupePath

if (Test-Have "uv") {
    Write-Host "Installing $Package with uv tool"
    uv tool install --force $Package
}
elseif (Test-Have "pipx") {
    Write-Host "Installing $Package with pipx"
    pipx install --force $Package
}
elseif ((Test-Have "python") -or (Test-Have "python3") -or (Test-Have "py")) {
    Write-Host "No uv or pipx found. Installing uv with the official installer:"
    Write-Host "  $UvInstallUrl"
    Invoke-WebRequest -UseBasicParsing -TimeoutSec 120 $UvInstallUrl | Invoke-Expression
    Add-FlowTroupePath
    if (-not (Test-Have "uv")) {
        throw "uv was installed but is not on PATH. Add %USERPROFILE%\.local\bin to PATH and re-run."
    }
    Write-Host "Installing $Package with uv tool"
    uv tool install --force $Package
}
else {
    throw "Need uv, pipx, or Python to install FlowTroupe."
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
