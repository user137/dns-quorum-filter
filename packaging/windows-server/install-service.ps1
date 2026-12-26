#Requires -Version 5.1
#Requires -PSEdition Desktop
#Requires -RunAsAdministrator
<#
.SYNOPSIS
Installs the DNS Quorum Filter server edition as the Windows service
`dnsqb-service` (T-305 batch 7b). Starts nothing.

.DESCRIPTION
- Creates the data directory "%ProgramData%\dns-quorum-filter" first, with
  its access list set in the same call: SYSTEM and Administrators full
  control, the service Modify on what is inside (on the directory itself it
  can create and read but not delete or rename it), nothing inherited,
  nobody else.
- Copies the binary to "%ProgramFiles%\DNS Quorum Filter Server\".
- Creates the service: virtual account "NT SERVICE\dnsqb-service", manual
  start, restart on failure (5 times, then it stays stopped until 10 minutes
  pass without a failure).

Re-running it on an installed service stops the service and replaces the
binary; the data directory and its settings stay. Windows PowerShell 5.1
only (it creates the directory through a .NET Framework call).

Never changes DNS settings, the firewall, or what starts with Windows.

.PARAMETER BinaryPath
The server edition's dnsqb-service.exe (built with the `server` feature).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $BinaryPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ServiceName = 'dnsqb-service'
$DisplayName = 'DNS Quorum Filter Server'
$Description = 'Filtering DNS resolver: asks several filtering DNS providers and blocks a domain if any one of them does.'
$InstallDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'DNS Quorum Filter Server'
$DataDir = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'dns-quorum-filter'
$InstalledBinary = Join-Path $InstallDir 'dnsqb-service.exe'
# System tools by absolute path, never a PATH lookup.
$Sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$SystemSid = New-Object Security.Principal.SecurityIdentifier 'S-1-5-18'
$AdminsSid = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'

function Invoke-Sc {
    param([string[]] $Arguments)
    $output = & $Sc @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe $($Arguments -join ' ') failed ($LASTEXITCODE): $output"
    }
    $output
}

# Test-Path says $false for a link whose target is gone; these read the
# path's own attributes and never follow a link.
function Test-Present {
    param([string] $Path)
    [IO.Directory]::Exists($Path) -or [IO.File]::Exists($Path)
}

function Test-ReparsePoint {
    param([string] $Path)
    [bool]([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint)
}

function Assert-TrustedDirectory {
    param([string] $Path)
    if (Test-ReparsePoint $Path) {
        throw "$Path is a link (reparse point); move it aside and run this again."
    }
    $owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier])
    if ($owner -ne $SystemSid -and $owner -ne $AdminsSid) {
        throw "$Path is owned by $owner, not by SYSTEM or Administrators; move it aside and run this again."
    }
}

function Get-DataDirectorySecurity {
    param([Security.Principal.SecurityIdentifier] $ServiceSid)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $none = [Security.AccessControl.InheritanceFlags]::None
    $propagate = [Security.AccessControl.PropagationFlags]::None
    $inheritOnly = [Security.AccessControl.PropagationFlags]::InheritOnly
    $allow = [Security.AccessControl.AccessControlType]::Allow
    $security = New-Object Security.AccessControl.DirectorySecurity
    $security.SetOwner($AdminsSid)
    # Protected: nothing inherited from %ProgramData%, where every user may
    # create folders.
    $security.SetAccessRuleProtection($true, $false)
    foreach ($rule in @(
            (New-Object Security.AccessControl.FileSystemAccessRule $SystemSid, 'FullControl', $inherit, $propagate, $allow),
            (New-Object Security.AccessControl.FileSystemAccessRule $AdminsSid, 'FullControl', $inherit, $propagate, $allow),
            # The directory itself: no Delete, so the service cannot rename it
            # and put a link in its place for the next install or purge.
            (New-Object Security.AccessControl.FileSystemAccessRule $ServiceSid, 'ReadAndExecute, Write', $none, $propagate, $allow),
            (New-Object Security.AccessControl.FileSystemAccessRule $ServiceSid, 'Modify', $inherit, $inheritOnly, $allow)
        )) {
        $security.AddAccessRule($rule)
    }
    $security
}

function Get-RuleSet {
    param([Security.AccessControl.DirectorySecurity] $Security)
    @($Security.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object {
            "$($_.IdentityReference.Value)|$($_.AccessControlType)|$([int]$_.FileSystemRights)|$($_.InheritanceFlags)|$($_.PropagationFlags)|$($_.IsInherited)"
        } | Sort-Object)
}

# The data directory is trusted only as this script creates it. A standard
# user can create a directory here but cannot make Administrators its owner,
# so the owner check is what tells ours from a planted one. Never repaired:
# Set-Acl on a planted directory would leave its files in the planter's hands.
function Assert-DataDirectory {
    param([Security.AccessControl.DirectorySecurity] $Expected)
    Assert-TrustedDirectory $DataDir
    $actual = Get-Acl -LiteralPath $DataDir
    if (-not $actual.AreAccessRulesProtected -or
        (Compare-Object (Get-RuleSet $actual) (Get-RuleSet $Expected))) {
        throw "$DataDir does not have the access list this script sets (not created by it, or by an older version); move it aside and run this again."
    }
}

function Stop-ServiceProcess {
    # `Stopped` is reported before the process has exited; the binary stays
    # locked until it has.
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    if (-not $PSCmdlet.ShouldProcess($ServiceName, 'Stop the service and wait for its process to exit')) {
        return
    }
    $processId = (Get-CimInstance Win32_Service -Filter "Name='$ServiceName'").ProcessId
    if ((Get-Service -Name $ServiceName).Status -ne 'Stopped') {
        Stop-Service -Name $ServiceName
    }
    (Get-Service -Name $ServiceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
    if ($processId -gt 0) {
        $process = Get-Process -Id $processId -ErrorAction SilentlyContinue
        if ($null -ne $process -and -not $process.WaitForExit(30000)) {
            throw "$ServiceName stopped but its process $processId did not exit within 30 s."
        }
    }
}

$source = (Resolve-Path -LiteralPath $BinaryPath).ProviderPath
if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
    throw "$BinaryPath is not a file."
}

# The service SID follows from the name alone, so the access list can be
# built before the service exists.
$sidText = (Invoke-Sc @('showsid', $ServiceName)) -join "`n"
if ($sidText -notmatch '(S-1-5-80(-\d+){5})') {
    throw "sc.exe showsid printed no service SID: $sidText"
}
$serviceSid = New-Object Security.Principal.SecurityIdentifier $Matches[1]
$security = Get-DataDirectorySecurity $serviceSid

# Every refusal comes before anything is changed.
if (Test-Present $DataDir) {
    Assert-DataDirectory $security
}
if (Test-Present $InstallDir) {
    Assert-TrustedDirectory $InstallDir
}

# The start type as sc.exe spells it; delayed-auto is a separate value.
function Get-ScStartType {
    $key = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
    $delayed = $null -ne $key.PSObject.Properties['DelayedAutostart'] -and $key.DelayedAutostart -eq 1
    switch ($key.Start) {
        2 { if ($delayed) { 'delayed-auto' } else { 'auto' } }
        4 { 'disabled' }
        default { 'demand' }
    }
}

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
$startType = 'demand'
$previousStartType = $null
if ($null -ne $existing) {
    $previousStartType = Get-ScStartType
    if ($previousStartType -eq 'disabled') {
        Write-Output "$ServiceName was disabled; it gets a manual start."
    } else {
        $startType = $previousStartType
    }
    # Disabled first: in a restart-on-failure loop the service shows
    # `Stopped` between attempts, and the service manager would start it
    # again while the binary is being replaced.
    Invoke-Sc @('config', $ServiceName, 'start=', 'disabled') | Out-Null
}

$created = $false
try {
    if ($null -ne $existing) {
        Write-Output "Stopping $ServiceName to replace its binary..."
        Stop-ServiceProcess
    }

    if (-not (Test-Present $DataDir)) {
        # The access list is set in the same call that creates the directory.
        # If someone else created it after the check above, the call keeps their
        # directory as it is, and the check below refuses it.
        [IO.Directory]::CreateDirectory($DataDir, $security) | Out-Null
    }
    Assert-DataDirectory $security

    if (-not (Test-Present $InstallDir)) {
        # Inherits %ProgramFiles%' access list: only administrators can write.
        New-Item -ItemType Directory -Path $InstallDir | Out-Null
    }
    Copy-Item -LiteralPath $source -Destination $InstalledBinary -Force

    $binPath = "`"$InstalledBinary`" --supervised --data-dir `"$DataDir`" --windows-service"
    if ($null -eq $existing) {
        # Disabled until it runs as its own account: New-Service registers
        # LocalSystem.
        New-Service -Name $ServiceName -BinaryPathName $binPath -DisplayName $DisplayName `
            -Description $Description -StartupType Disabled | Out-Null
        $created = $true
    } else {
        Write-Output "$ServiceName is already installed: binary replaced, data kept."
    }
    # Set on every run, so a run that stopped half-way is completed by the
    # next. The path goes to the registry as it is, quotes included (sc.exe
    # would need PowerShell 5.1's quoting of inner quotes).
    Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" `
        -Name ImagePath -Value $binPath -Type ExpandString
    Invoke-Sc @('config', $ServiceName, 'obj=', "NT SERVICE\$ServiceName") | Out-Null
    Invoke-Sc @('sidtype', $ServiceName, 'unrestricted') | Out-Null
    # Five restarts 2 s apart, then an empty action: the service manager
    # repeats the last action, so a sixth failure leaves the service stopped.
    # The count resets after 600 s without a failure.
    Invoke-Sc @('failure', $ServiceName, 'reset=', '600',
        'actions=', 'restart/2000/restart/2000/restart/2000/restart/2000/restart/2000//0') | Out-Null
    # The actions also follow a stop reported with an error code. A process
    # that exits without reporting a stop (every start-up failure does) is a
    # crash, which they follow anyway.
    Invoke-Sc @('failureflag', $ServiceName, '1') | Out-Null
    # Last: only now may the service start.
    Invoke-Sc @('config', $ServiceName, 'start=', $startType) | Out-Null
} catch {
    # Not left behind half-configured, nor disabled.
    if ($created) {
        $undo = & $Sc delete $ServiceName 2>&1
    } elseif ($null -ne $previousStartType) {
        $undo = & $Sc config $ServiceName start= $previousStartType 2>&1
    }
    if (($created -or $null -ne $previousStartType) -and $LASTEXITCODE -ne 0) {
        Write-Warning "Could not undo the change to ${ServiceName}: $undo"
    }
    throw
}

Write-Output "Installed $ServiceName."
Write-Output "  binary: $InstalledBinary"
Write-Output "  data:   $DataDir (settings: resolver_config.toml, log: logs\dnsqb-service.log)"
Write-Output 'Next, from an administrator prompt:'
Write-Output "  sc.exe start $ServiceName"
Write-Output "  & '$InstalledBinary' status --data-dir '$DataDir'"
Write-Output "  & '$InstalledBinary' consent grant --data-dir '$DataDir'"
Write-Output "  & '$InstalledBinary' selftest --data-dir '$DataDir'"
