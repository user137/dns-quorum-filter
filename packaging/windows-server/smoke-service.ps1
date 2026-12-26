#Requires -Version 5.1
#Requires -PSEdition Desktop
#Requires -RunAsAdministrator
<#
.SYNOPSIS
CI smoke of the Windows Server service (T-305 batch 7b): install, start,
stop, restart with the same key, uninstall, purge. Changes this machine's
services and %ProgramData%: run it only on a CI runner or a throwaway VM.

.PARAMETER BinaryPath
The server edition's dnsqb-service.exe.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $BinaryPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$ServiceName = 'dnsqb-service'
$InstallDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'DNS Quorum Filter Server'
$DataDir = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'dns-quorum-filter'
$Sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$Curl = Join-Path ([Environment]::SystemDirectory) 'curl.exe'

function Step([string] $Name) { Write-Output "--- $Name" }
function Fail([string] $Message) { throw "smoke: $Message" }

function Wait-ServiceStatus([string] $Status) {
    (Get-Service -Name $ServiceName).WaitForStatus($Status, [TimeSpan]::FromSeconds(60))
}

function Get-ScText([string[]] $Arguments) {
    # Joined, not Out-String: that wraps long lines at the host width.
    $output = (& $Sc @Arguments 2>&1) -join "`n"
    if ($LASTEXITCODE -ne 0) { Fail "sc.exe $($Arguments -join ' ') failed: $output" }
    $output
}

function Get-Health {
    $code = & $Curl --silent --insecure --max-time 10 --output NUL --write-out '%{http_code}' `
        'https://127.0.0.1:8443/health'
    "$code"
}

Step 'install'
& (Join-Path $here 'install-service.ps1') -BinaryPath $BinaryPath
if ((Get-Service -Name $ServiceName).Status -ne 'Stopped') { Fail 'install started the service' }

Step 'service configuration'
$qc = Get-ScText @('qc', $ServiceName)
Write-Output $qc
$expectedPath = "`"$InstallDir\dnsqb-service.exe`" --supervised --data-dir `"$DataDir`" --windows-service"
if ($qc -notmatch [regex]::Escape($expectedPath)) { Fail 'binary path is not the quoted install path' }
if ($qc -notmatch 'SERVICE_START_NAME\s*:\s*NT SERVICE\\dnsqb-service') { Fail 'not the virtual account' }
if ($qc -notmatch 'START_TYPE\s*:\s*3\s+DEMAND_START') { Fail 'not a manual start' }
$qfailure = Get-ScText @('qfailure', $ServiceName)
Write-Output $qfailure
if (([regex]::Matches($qfailure, 'RESTART -- Delay = 2000')).Count -ne 5) { Fail 'not five restarts' }
if ($qfailure -notmatch 'RESET_PERIOD \(in seconds\)\s*:\s*600') { Fail 'reset period is not 600 s' }

Step 'data directory access list'
$acl = Get-Acl -LiteralPath $DataDir
if (-not $acl.AreAccessRulesProtected) { Fail 'data directory inherits its access list' }
$identities = @($acl.Access | ForEach-Object {
        $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
    } | Sort-Object -Unique)
$serviceSid = (New-Object Security.Principal.NTAccount "NT SERVICE\$ServiceName").Translate(
    [Security.Principal.SecurityIdentifier]).Value
$expected = @('S-1-5-18', 'S-1-5-32-544', $serviceSid) | Sort-Object
if (Compare-Object $identities $expected) { Fail "unexpected access list: $($identities -join ', ')" }

Step 'start'
Start-Service -Name $ServiceName
Wait-ServiceStatus 'Running'
$health = Get-Health
if ($health -ne '200') { Fail "GET /health answered $health" }
foreach ($file in @('cert.pem', 'tls-key.pem', 'logs\dnsqb-service.log')) {
    if (-not (Test-Path -LiteralPath (Join-Path $DataDir $file))) { Fail "$file missing" }
}
$keyHash = (Get-FileHash -LiteralPath (Join-Path $DataDir 'tls-key.pem')).Hash

Step 'admin pipe: status and consent from an administrator'
$exe = Join-Path $InstallDir 'dnsqb-service.exe'
& $exe status --data-dir $DataDir
if ($LASTEXITCODE -ne 1) { Fail "status before consent exited $LASTEXITCODE, not 1 (not protected)" }
& $exe consent grant --yes --data-dir $DataDir
if ($LASTEXITCODE -ne 0) { Fail "consent grant exited $LASTEXITCODE" }
& $exe status --data-dir $DataDir
if ($LASTEXITCODE -ne 0) { Fail "status after consent exited $LASTEXITCODE, not 0 (protected)" }
$log = Get-Content -LiteralPath (Join-Path $DataDir 'logs\dnsqb-service.log') -Raw
if ($log -notmatch 'admin pipe POST /admin/consent -> 200 \(pipe\)') { Fail 'no audit line for the consent' }

Step 'admin pipe: no write access for ordinary accounts'
$pipeName = (Get-Content -LiteralPath (Join-Path $DataDir 'admin-pipe') -Raw).Trim()
$pipeAcl = Get-Acl -LiteralPath $pipeName
$pipeAcl.Access | Format-Table IdentityReference, AccessControlType, FileSystemRights -AutoSize | Out-String | Write-Output
# FILE_WRITE_DATA (2) or FILE_CREATE_PIPE_INSTANCE (4).
$writeBits = 2 -bor 4
$broad = @('S-1-1-0', 'S-1-5-32-545', 'S-1-5-11', 'S-1-5-7')
foreach ($rule in $pipeAcl.Access) {
    $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
    if ($rule.AccessControlType -eq 'Allow' -and $broad -contains $sid -and
        ([int]$rule.FileSystemRights -band $writeBits)) {
        Fail "the pipe gives $sid write access"
    }
}

Step 'admin pipe: a standard user is refused'
$user = 'dqfsmoke'
$password = New-Object Security.SecureString
foreach ($char in ('Aa1!' + [Guid]::NewGuid().ToString('N')).ToCharArray()) { $password.AppendChar($char) }
New-LocalUser -Name $user -Password $password -AccountNeverExpires | Out-Null
try {
    $credential = New-Object Management.Automation.PSCredential $user, $password
    $outFile = Join-Path $env:TEMP 'dqf-user.out'
    $errFile = Join-Path $env:TEMP 'dqf-user.err'
    $cli = Start-Process -FilePath $exe -ArgumentList @('status', '--data-dir', "`"$DataDir`"") `
        -Credential $credential -WorkingDirectory $env:SystemRoot -Wait -PassThru `
        -RedirectStandardOutput $outFile -RedirectStandardError $errFile
    $said = Get-Content -LiteralPath $errFile -Raw
    Write-Output "standard user's status: exit $($cli.ExitCode): $said"
    if ($cli.ExitCode -ne 2 -or $said -notmatch 'administrator prompt') { Fail 'a standard user reached the service' }
    # The pipe itself, by name, without the data directory.
    $probe = "try { `$c = New-Object IO.Pipes.NamedPipeClientStream('.', '$($pipeName.Substring(9))', 'InOut'); " +
        "`$c.Connect(3000); exit 1 } catch [UnauthorizedAccessException] { exit 0 } catch { exit 3 }"
    $direct = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') `
        -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', $probe) `
        -Credential $credential -WorkingDirectory $env:SystemRoot -Wait -PassThru
    Write-Output "standard user's pipe open: exit $($direct.ExitCode)"
    if ($direct.ExitCode -ne 0) { Fail 'a standard user could open the admin pipe (or the probe failed)' }
} finally {
    Remove-LocalUser -Name $user
}

Step 'stop'
Stop-Service -Name $ServiceName
Wait-ServiceStatus 'Stopped'
$query = Get-ScText @('query', $ServiceName)
if ($query -notmatch 'WIN32_EXIT_CODE\s*:\s*0\s') { Fail "stopped with an error: $query" }
$log = Get-Content -LiteralPath (Join-Path $DataDir 'logs\dnsqb-service.log') -Raw
if ($log -notmatch 'the service manager asked to stop') { Fail 'log does not show the stop' }

Step 'reinstall over the running service keeps the account and the key'
Start-Service -Name $ServiceName
Wait-ServiceStatus 'Running'
& (Join-Path $here 'install-service.ps1') -BinaryPath $BinaryPath
if ((Get-Service -Name $ServiceName).Status -ne 'Stopped') { Fail 'reinstall left the service running' }
$qc = Get-ScText @('qc', $ServiceName)
if ($qc -notmatch [regex]::Escape($expectedPath)) { Fail 'reinstall changed the binary path' }
if ($qc -notmatch 'SERVICE_START_NAME\s*:\s*NT SERVICE\\dnsqb-service') { Fail 'reinstall changed the account' }
Start-Service -Name $ServiceName
Wait-ServiceStatus 'Running'
if ((Get-Health) -ne '200') { Fail 'no /health after reinstall' }
if ((Get-FileHash -LiteralPath (Join-Path $DataDir 'tls-key.pem')).Hash -ne $keyHash) { Fail 'TLS key replaced' }
Stop-Service -Name $ServiceName
Wait-ServiceStatus 'Stopped'

Step 'uninstall keeps the data'
& (Join-Path $here 'uninstall-service.ps1')
if ($null -ne (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) { Fail 'service still there' }
if (Test-Path -LiteralPath $InstallDir) { Fail 'install directory still there' }
if (-not (Test-Path -LiteralPath (Join-Path $DataDir 'tls-key.pem'))) { Fail 'data removed without -Purge' }

Step 'purge'
& (Join-Path $here 'uninstall-service.ps1') -Purge
if (Test-Path -LiteralPath $DataDir) { Fail 'data directory still there after -Purge' }

Write-Output 'smoke: all passed'
