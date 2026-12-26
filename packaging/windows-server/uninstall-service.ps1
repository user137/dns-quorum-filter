#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
Removes the DNS Quorum Filter server edition's Windows service and binary
(T-305 batch 7b). Keeps the data directory unless -Purge is given.

.PARAMETER Purge
Also deletes "%ProgramData%\dns-quorum-filter": settings, lists, the TLS key
and certificate, logs. Links inside it are removed, never followed.
#>
[CmdletBinding()]
param(
    [switch] $Purge
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ServiceName = 'dnsqb-service'
$InstallDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'DNS Quorum Filter Server'
$DataDir = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'dns-quorum-filter'
$Sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$SystemSid = New-Object Security.Principal.SecurityIdentifier 'S-1-5-18'
$AdminsSid = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'

function Test-ReparsePoint {
    param([string] $Path)
    $item = Get-Item -LiteralPath $Path -Force
    return [bool]($item.Attributes -band [IO.FileAttributes]::ReparsePoint)
}

function Assert-TrustedDirectory {
    param([string] $Path)
    if (Test-ReparsePoint $Path) {
        throw "$Path is a link (reparse point); not touching it."
    }
    $owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier])
    if ($owner -ne $SystemSid -and $owner -ne $AdminsSid) {
        throw "$Path is owned by $owner, not by SYSTEM or Administrators; not touching it."
    }
}

# Deletes a tree without following links: a link is removed itself. Iterative
# (a stack), so the depth of the tree costs no call stack.
function Remove-TreeNoFollow {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string] $Root)
    if (-not $PSCmdlet.ShouldProcess($Root, 'Delete the tree, links removed not followed')) {
        return
    }
    $pending = New-Object 'System.Collections.Generic.Stack[string]'
    $emptied = New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push($Root)
    while ($pending.Count -gt 0) {
        $dir = $pending.Pop()
        $emptied.Push($dir)
        foreach ($child in Get-ChildItem -LiteralPath $dir -Force) {
            $isLink = [bool]($child.Attributes -band [IO.FileAttributes]::ReparsePoint)
            if ($child.PSIsContainer -and -not $isLink) {
                $pending.Push($child.FullName)
            } elseif ($child.PSIsContainer) {
                # A directory link: removing it never touches its target.
                [IO.Directory]::Delete($child.FullName, $false)
            } else {
                [IO.File]::Delete($child.FullName)
            }
        }
    }
    while ($emptied.Count -gt 0) {
        [IO.Directory]::Delete($emptied.Pop(), $false)
    }
}

$service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -ne $service) {
    if ($service.Status -ne 'Stopped') {
        Write-Output "Stopping $ServiceName..."
        # `Stopped` is reported before the process has exited, and its files
        # stay locked until it has.
        $processId = (Get-CimInstance Win32_Service -Filter "Name='$ServiceName'").ProcessId
        Stop-Service -Name $ServiceName
        $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
        if ($processId -gt 0) {
            $process = Get-Process -Id $processId -ErrorAction SilentlyContinue
            if ($null -ne $process -and -not $process.WaitForExit(30000)) {
                throw "$ServiceName stopped but its process $processId did not exit within 30 s."
            }
        }
    }
    $output = & $Sc delete $ServiceName 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe delete $ServiceName failed ($LASTEXITCODE): $output"
    }
    Write-Output "Removed the service $ServiceName."
} else {
    Write-Output "No service $ServiceName."
}

if (Test-Path -LiteralPath $InstallDir) {
    Assert-TrustedDirectory $InstallDir
    Remove-TreeNoFollow $InstallDir
    Write-Output "Removed $InstallDir."
}

if (Test-Path -LiteralPath $DataDir) {
    if ($Purge) {
        Assert-TrustedDirectory $DataDir
        Remove-TreeNoFollow $DataDir
        Write-Output "Removed $DataDir."
    } else {
        Write-Output "Kept $DataDir (settings, lists, key, logs); -Purge removes it."
    }
}
