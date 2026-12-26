#Requires -Version 5.1
#Requires -PSEdition Desktop
#Requires -RunAsAdministrator
<#
.SYNOPSIS
Installs the DNS Quorum Filter server edition as the Windows service
`dnsqb-service` (T-305 batch 7b). Starts nothing.

.DESCRIPTION
- Copies the binary to "%ProgramFiles%\DNS Quorum Filter Server\".
- Creates the service: virtual account "NT SERVICE\dnsqb-service", manual
  start, restart on failure (5 times, then it stays stopped until 10 minutes
  pass without a failure).
- Creates the data directory "%ProgramData%\dns-quorum-filter" with its
  access list set in the same call: SYSTEM and Administrators full control,
  the service Modify, nothing inherited, nobody else.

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

function Test-ReparsePoint {
    param([string] $Path)
    $item = Get-Item -LiteralPath $Path -Force
    return [bool]($item.Attributes -band [IO.FileAttributes]::ReparsePoint)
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
    $propagate = [Security.AccessControl.PropagationFlags]::None
    $allow = [Security.AccessControl.AccessControlType]::Allow
    $security = New-Object Security.AccessControl.DirectorySecurity
    $security.SetOwner($AdminsSid)
    # Protected: nothing inherited from %ProgramData%, where every user may
    # create folders.
    $security.SetAccessRuleProtection($true, $false)
    foreach ($rule in @(
            (New-Object Security.AccessControl.FileSystemAccessRule $SystemSid, 'FullControl', $inherit, $propagate, $allow),
            (New-Object Security.AccessControl.FileSystemAccessRule $AdminsSid, 'FullControl', $inherit, $propagate, $allow),
            (New-Object Security.AccessControl.FileSystemAccessRule $ServiceSid, 'Modify', $inherit, $propagate, $allow)
        )) {
        $security.AddAccessRule($rule)
    }
    $security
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
    Stop-Service -Name $ServiceName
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

# Every refusal comes before anything is changed.
if (Test-Path -LiteralPath $DataDir) {
    Assert-TrustedDirectory $DataDir
    if (-not (Get-Acl -LiteralPath $DataDir).AreAccessRulesProtected) {
        throw "$DataDir inherits its access list (not created by this script); move it aside and run this again."
    }
}
if (Test-Path -LiteralPath $InstallDir) {
    Assert-TrustedDirectory $InstallDir
}

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -ne $existing -and $existing.Status -ne 'Stopped') {
    Write-Output "Stopping $ServiceName to replace its binary..."
    Stop-ServiceProcess
}

if (-not (Test-Path -LiteralPath $InstallDir)) {
    # Inherits %ProgramFiles%' access list: only administrators can write.
    New-Item -ItemType Directory -Path $InstallDir | Out-Null
}
Copy-Item -LiteralPath $source -Destination $InstalledBinary -Force

$binPath = "`"$InstalledBinary`" --supervised --data-dir `"$DataDir`" --windows-service"
if ($null -eq $existing) {
    New-Service -Name $ServiceName -BinaryPathName $binPath -DisplayName $DisplayName `
        -Description $Description -StartupType Manual | Out-Null
} else {
    Write-Output "$ServiceName is already installed: binary replaced, data kept."
}
# Set on every run, so a run that stopped half-way is completed by the next.
# The path goes to the registry as it is, quotes included (sc.exe would need
# PowerShell 5.1's quoting of inner quotes).
Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" `
    -Name ImagePath -Value $binPath -Type ExpandString
Invoke-Sc @('config', $ServiceName, 'obj=', "NT SERVICE\$ServiceName") | Out-Null
Invoke-Sc @('sidtype', $ServiceName, 'unrestricted') | Out-Null
# Five restarts 2 s apart, then an empty action: the service manager repeats
# the last action, so a sixth failure leaves the service stopped. The count
# resets after 600 s without a failure.
Invoke-Sc @('failure', $ServiceName, 'reset=', '600',
    'actions=', 'restart/2000/restart/2000/restart/2000/restart/2000/restart/2000//0') | Out-Null
# Also a start that fails with an error exit, not only a crash.
Invoke-Sc @('failureflag', $ServiceName, '1') | Out-Null

$serviceSid = (New-Object Security.Principal.NTAccount "NT SERVICE\$ServiceName").Translate(
    [Security.Principal.SecurityIdentifier])
$security = Get-DataDirectorySecurity $serviceSid
if (Test-Path -LiteralPath $DataDir) {
    Set-Acl -LiteralPath $DataDir -AclObject $security
} else {
    # The access list is set in the same call that creates the directory, so
    # no other account can put anything in it first.
    [IO.Directory]::CreateDirectory($DataDir, $security) | Out-Null
}
# CreateDirectory succeeds without touching the access list when the
# directory appeared after the check above (any user may create folders in
# %ProgramData%), and Set-Acl acts on whatever is at the path now: check again.
Assert-TrustedDirectory $DataDir
$final = Get-Acl -LiteralPath $DataDir
$granted = @($final.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
        ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
$expected = @($SystemSid.Value, $AdminsSid.Value, $serviceSid.Value | Sort-Object -Unique)
if (-not $final.AreAccessRulesProtected -or (Compare-Object $granted $expected)) {
    throw "$DataDir did not get the expected access list (it may have been replaced while this ran); move it aside and run this again."
}

Write-Output "Installed $ServiceName."
Write-Output "  binary: $InstalledBinary"
Write-Output "  data:   $DataDir (settings: resolver_config.toml, log: logs\dnsqb-service.log)"
Write-Output 'Next, from an administrator prompt:'
Write-Output "  sc.exe start $ServiceName"
Write-Output "  & '$InstalledBinary' status --data-dir '$DataDir'"
Write-Output "  & '$InstalledBinary' consent grant --data-dir '$DataDir'"
