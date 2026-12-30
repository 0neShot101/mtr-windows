# SPDX-License-Identifier: GPL-2.0-only

<#
.SYNOPSIS
Builds mtr.exe. Without parameters it only builds the release version.

.PARAMETER Install
Builds mtr and installs it for the current user.

.PARAMETER Uninstall
Removes the installed mtr and its PATH entry.

.PARAMETER Package
Builds mtr and creates the release zip and its checksum in the dist folder.
#>

[CmdletBinding(DefaultParameterSetName = 'Build')]
param(
    [Parameter(ParameterSetName = 'Install', Mandatory = $true)]
    [switch] $Install,

    [Parameter(ParameterSetName = 'Uninstall', Mandatory = $true)]
    [switch] $Uninstall,

    [Parameter(ParameterSetName = 'Package', Mandatory = $true)]
    [switch] $Package
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$projectFolder = Split-Path -Parent $PSScriptRoot

function Get-ProjectInfo {
    $json = cargo metadata --no-deps --locked --format-version 1

    if ($LASTEXITCODE -ne 0) {
        throw "cargo metadata failed with exit code $LASTEXITCODE."
    }

    $metadata = $json | ConvertFrom-Json
    $project = $metadata.packages | Where-Object { $_.name -eq 'mtr-windows' }

    [pscustomobject]@{
        Version = $project.version
        ReleaseFolder = Join-Path $metadata.target_directory 'release'
    }
}

function Test-FileInUse {
    param([string] $Path)

    if (-not (Test-Path -LiteralPath $Path)) {
        return $false
    }

    try {
        [IO.File]::Open($Path, 'Open', 'Write', 'Read').Dispose()
        return $false
    }
    catch [IO.IOException] {
        return $true
    }
}

function Invoke-ReleaseBuild {
    param([string] $Executable)

    cargo build --release --locked
    $exitCode = $LASTEXITCODE

    if ($exitCode -eq 0) {
        return
    }

    if (Test-FileInUse $Executable) {
        throw "$Executable is in use. Close mtr and try again."
    }

    throw "cargo build failed with exit code $exitCode."
}

function New-ReleasePackage {
    param(
        [string] $Executable,
        [string] $Version
    )

    $distFolder = Join-Path $projectFolder 'dist'
    $zipName = "mtr-windows-$Version-x64.zip"
    $zipPath = Join-Path $distFolder $zipName

    $files = @(
        $Executable
        Join-Path $projectFolder 'LICENSE'
        Join-Path $projectFolder 'README.md'
        Join-Path $PSScriptRoot 'install.ps1'
    )

    $null = New-Item -ItemType Directory -Path $distFolder -Force
    Compress-Archive -LiteralPath $files -DestinationPath $zipPath -Force

    $hash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText("$zipPath.sha256", "$hash  $zipName`n")

    Write-Host "Created $zipPath"
    Write-Host "Created $zipPath.sha256"
}

$installer = Join-Path $PSScriptRoot 'install.ps1'

if ($Uninstall) {
    & $installer -Uninstall
    return
}

if ($null -eq (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw 'cargo was not found. Install Rust from https://rustup.rs and try again.'
}

# Cargo reads .cargo/config.toml from the current folder, not from the script's folder.
Push-Location -LiteralPath $projectFolder

try {
    $project = Get-ProjectInfo
    $executable = Join-Path $project.ReleaseFolder 'mtr.exe'
    Invoke-ReleaseBuild $executable
}
finally {
    Pop-Location
}

if ($Install) {
    & $installer -Executable $executable
    return
}

if ($Package) {
    New-ReleasePackage $executable $project.Version
    return
}

Write-Host "Built $executable"
