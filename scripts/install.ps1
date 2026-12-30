# SPDX-License-Identifier: GPL-2.0-only

<#
.SYNOPSIS
Installs, updates or removes mtr for the current user. Administrator rights are not needed.

.DESCRIPTION
Installs the mtr.exe next to this script. If there is none, it downloads the latest release
from GitHub and compares it with the published checksum.

.PARAMETER Executable
The mtr.exe to install instead.

.PARAMETER Uninstall
Removes mtr.exe and its PATH entry.
#>

[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [Parameter(ParameterSetName = 'Install')]
    [string] $Executable,

    [Parameter(ParameterSetName = 'Uninstall', Mandatory = $true)]
    [switch] $Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repository = '0neShot101/mtr-windows'

# Empty entries are kept so that joining the list restores the exact value.
function ConvertTo-PathEntryList {
    param([string] $Value)

    if ($Value -eq '') {
        return
    }

    $Value.Split(';')
}

function Test-SameFolder {
    param(
        [string] $Left,
        [string] $Right
    )

    $leftFolder = [Environment]::ExpandEnvironmentVariables($Left).TrimEnd('\')
    $rightFolder = [Environment]::ExpandEnvironmentVariables($Right).TrimEnd('\')

    $leftFolder -eq $rightFolder
}

function Add-PathEntry {
    param(
        [string[]] $Entries = @(),
        [string] $Folder
    )

    foreach ($entry in $Entries) {
        if (Test-SameFolder $entry $Folder) {
            return $Entries
        }
    }

    # An empty last entry is a trailing semicolon. It stays last, so that
    # Remove-PathEntry can restore the original value.
    if ($Entries.Count -gt 0 -and $Entries[-1] -eq '') {
        return @($Entries | Select-Object -SkipLast 1) + $Folder + ''
    }

    $Entries + $Folder
}

function Remove-PathEntry {
    param(
        [string[]] $Entries = @(),
        [string] $Folder
    )

    $Entries | Where-Object { -not (Test-SameFolder $_ $Folder) }
}

function Get-UserPath {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment')

    try {
        $value = $key.GetValue('Path', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString

        if ($null -ne $value) {
            $kind = $key.GetValueKind('Path')
        }

        [pscustomobject]@{
            Value = [string] $value
            Kind = $kind
        }
    }
    finally {
        $key.Dispose()
    }
}

function Set-UserPath {
    param(
        [string] $Value,
        [Microsoft.Win32.RegistryValueKind] $Kind
    )

    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)

    try {
        if ($Value -eq '') {
            $key.DeleteValue('Path', $false)
            return
        }

        $key.SetValue('Path', $Value, $Kind)
    }
    finally {
        $key.Dispose()
    }
}

# Tells Explorer to reload the environment, so that new terminals see the change.
function Send-EnvironmentChange {
    $signature = @'
[DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern IntPtr SendMessageTimeout(
    IntPtr window, uint message, UIntPtr wParam, string lParam,
    uint flags, uint timeout, out UIntPtr result);
'@

    $user32 = Add-Type -Namespace MtrWindows -Name User32 -MemberDefinition $signature -PassThru
    $broadcast = [IntPtr] 0xffff
    $settingChange = 0x001A
    $abortIfHung = 0x0002
    $timeoutMs = 1000
    $result = [UIntPtr]::Zero

    $null = $user32::SendMessageTimeout(
        $broadcast, $settingChange, [UIntPtr]::Zero, 'Environment',
        $abortIfHung, $timeoutMs, [ref] $result)
}

function Update-UserPath {
    param(
        [string] $CommandName,
        [string] $Folder
    )

    $sessionEntries = @(ConvertTo-PathEntryList $env:Path)
    $env:Path = @(& $CommandName $sessionEntries $Folder) -join ';'

    $current = Get-UserPath
    $entries = @(ConvertTo-PathEntryList $current.Value)
    $newValue = @(& $CommandName $entries $Folder) -join ';'

    if ($newValue -ceq $current.Value) {
        return
    }

    Set-UserPath $newValue $current.Kind
    Send-EnvironmentChange
}

function Assert-FileNotInUse {
    param([string] $Path)

    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }

    try {
        [IO.File]::Open($Path, 'Open', 'Write', 'Read').Dispose()
    }
    catch [IO.IOException] {
        throw "$Path is in use. Close mtr, or stop it with mtr --stop if it writes logs, and try again."
    }
}

function Write-EarlierCommandWarning {
    param([string] $InstalledExe)

    $first = Get-Command mtr -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1

    if ($null -eq $first -or (Test-SameFolder $first.Source $InstalledExe)) {
        return
    }

    Write-Warning "Another mtr command comes earlier on PATH and will run instead: $($first.Source)"
}

function Install-Mtr {
    param(
        [string] $Source,
        [string] $Folder
    )

    if (-not (Test-Path -LiteralPath $Source -PathType Leaf)) {
        throw "$Source was not found."
    }

    $installedExe = Join-Path $Folder 'mtr.exe'
    Assert-FileNotInUse $installedExe

    $null = New-Item -ItemType Directory -Path $Folder -Force
    Copy-Item -LiteralPath $Source -Destination $installedExe -Force
    Update-UserPath 'Add-PathEntry' $Folder

    Write-EarlierCommandWarning $installedExe
    Write-Host "mtr is installed in $Folder"
    Write-Host 'Open a NEW PowerShell or Command Prompt window before typing mtr.'
}

function Save-ReleaseAsset {
    param(
        [object] $Release,
        [string] $Pattern,
        [string] $Folder
    )

    $asset = $Release.assets | Where-Object { $_.name -like $Pattern } | Select-Object -First 1

    if ($null -eq $asset) {
        throw "Release $($Release.tag_name) has no file $Pattern."
    }

    $path = Join-Path $Folder $asset.name
    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $path -UseBasicParsing
    $path
}

function Assert-Checksum {
    param(
        [string] $Path,
        [string] $ChecksumPath
    )

    $expected = ((Get-Content -LiteralPath $ChecksumPath -Raw).Trim() -split '\s+')[0]
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash

    if ($actual -ne $expected) {
        throw 'The downloaded file does not match its checksum. Nothing was installed.'
    }
}

# Downloads the latest release into a folder and returns the path of its mtr.exe.
function Save-LatestRelease {
    param([string] $Folder)

    # The progress bar slows downloads down a lot in Windows PowerShell 5.1.
    $ProgressPreference = 'SilentlyContinue'

    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$repository/releases/latest" -UseBasicParsing
    Write-Host "Downloading mtr $($release.tag_name)"

    $zip = Save-ReleaseAsset $release 'mtr-windows-*-x64.zip' $Folder
    $checksum = Save-ReleaseAsset $release 'mtr-windows-*-x64.zip.sha256' $Folder
    Assert-Checksum $zip $checksum

    $content = Join-Path $Folder 'content'
    Expand-Archive -LiteralPath $zip -DestinationPath $content
    Join-Path $content 'mtr.exe'
}

function Install-LatestRelease {
    param([string] $Folder)

    $download = Join-Path ([IO.Path]::GetTempPath()) "mtr-windows-$([Guid]::NewGuid())"
    $null = New-Item -ItemType Directory -Path $download

    try {
        Install-Mtr (Save-LatestRelease $download) $Folder
    }
    finally {
        Remove-Item -LiteralPath $download -Recurse -Force
    }
}

function Uninstall-Mtr {
    param([string] $Folder)

    $installedExe = Join-Path $Folder 'mtr.exe'
    Assert-FileNotInUse $installedExe

    if (Test-Path -LiteralPath $installedExe) {
        Remove-Item -LiteralPath $installedExe -Force
    }

    $folderExists = Test-Path -LiteralPath $Folder

    if ($folderExists -and @(Get-ChildItem -LiteralPath $Folder -Force).Count -eq 0) {
        Remove-Item -LiteralPath $Folder
    }

    Update-UserPath 'Remove-PathEntry' $Folder

    Write-Host 'mtr and its PATH entry are removed.'
}

$installFolder = Join-Path $env:LOCALAPPDATA 'Programs\mtr-windows'

if ($Uninstall) {
    Uninstall-Mtr $installFolder
    return
}

# $PSScriptRoot is empty when the script was piped from the web instead of run from a file.
if ($Executable -eq '' -and $PSScriptRoot -ne '') {
    $neighbour = Join-Path $PSScriptRoot 'mtr.exe'

    if (Test-Path -LiteralPath $neighbour -PathType Leaf) {
        $Executable = $neighbour
    }
}

if ($Executable -eq '') {
    Install-LatestRelease $installFolder
    return
}

Install-Mtr $Executable $installFolder
