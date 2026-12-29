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

$Utf8 = New-Object Text.UTF8Encoding $false
$Blocked = 'blocked-by-smoke.test'

function Wait-Ready {
    for ($i = 0; $i -lt 60; $i++) {
        if ((Get-Health) -eq '200') { return }
        Start-Sleep -Milliseconds 500
    }
    Fail 'no /health within 30 s'
}

function Get-ServicePid {
    [int](Get-CimInstance Win32_Service -Filter "Name='$ServiceName'").ProcessId
}

function Resolve-A([string] $Server, [string] $Name, [switch] $Tcp) {
    $query = @{ Name = $Name; Type = 'A'; Server = $Server; DnsOnly = $true; NoHostsFile = $true }
    if ($Tcp) { $query['TcpOnly'] = $true }
    $answer = Resolve-DnsName @query -ErrorAction Stop | Where-Object { $_.Type -eq 'A' } | Select-Object -First 1
    if ($null -eq $answer) { return '' }
    $answer.IPAddress
}

function Get-Health {
    $code = & $Curl --silent --insecure --max-time 10 --output NUL --write-out '%{http_code}' `
        'https://127.0.0.1:8443/health'
    "$code"
}

function Assert-InstallRefused([string] $What) {
    $refused = $false
    try { & (Join-Path $here 'install-service.ps1') -BinaryPath $BinaryPath } catch {
        $refused = $true
        Write-Output "refused as expected: $($_.Exception.Message)"
    }
    if (-not $refused) { Fail "install accepted $What" }
    if ($null -ne (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) { Fail "service created despite $What" }
    if (Test-Path -LiteralPath (Join-Path $InstallDir 'dnsqb-service.exe')) { Fail "binary copied despite $What" }
}

Step 'install refuses a data directory it did not create'
# Inherits %ProgramData%'s list, where every user may create files.
New-Item -ItemType Directory -Path $DataDir | Out-Null
Assert-InstallRefused 'an inheriting data directory'
[IO.Directory]::Delete($DataDir, $false)
$linkTarget = Join-Path $env:TEMP ('dqf-link-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $linkTarget | Out-Null
New-Item -ItemType Junction -Path $DataDir -Target $linkTarget | Out-Null
Assert-InstallRefused 'a junction as the data directory'
[IO.Directory]::Delete($DataDir, $false)
if (-not (Test-Path -LiteralPath $linkTarget)) { Fail 'the junction target went away' }
# Test-Path says $false for a junction whose target is gone.
$goneTarget = Join-Path $env:TEMP ('dqf-gone-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $goneTarget | Out-Null
New-Item -ItemType Junction -Path $DataDir -Target $goneTarget | Out-Null
[IO.Directory]::Delete($goneTarget, $false)
Assert-InstallRefused 'a junction to a missing directory'
[IO.Directory]::Delete($DataDir, $false)
# Protected and owned by Administrators, but with another access list.
$other = New-Object Security.AccessControl.DirectorySecurity
$other.SetAccessRuleProtection($true, $false)
foreach ($sid in @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-32-545')) {
    $other.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule (
                (New-Object Security.Principal.SecurityIdentifier $sid), 'FullControl',
                [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit',
                [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)))
}
[IO.Directory]::CreateDirectory($DataDir, $other) | Out-Null
Assert-InstallRefused 'a data directory with another access list'
[IO.Directory]::Delete($DataDir, $false)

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
# The service may not delete or rename the directory itself.
$rootRights = 0
foreach ($rule in $acl.Access) {
    $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
    if ($sid -eq $serviceSid -and -not ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) {
        $rootRights = $rootRights -bor [int]$rule.FileSystemRights
    }
}
if ($rootRights -band [int][Security.AccessControl.FileSystemRights]::Delete) { Fail 'the service may delete the data directory' }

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
$said = & $exe selftest --data-dir $DataDir | Out-String
Write-Output $said
if ($LASTEXITCODE -ne 1) { Fail "selftest before consent exited $LASTEXITCODE, not 1" }
if ($said -notmatch '(?m)^\[FAIL\] consent ') { Fail 'selftest does not name the missing consent' }
& $exe consent grant --yes --data-dir $DataDir
if ($LASTEXITCODE -ne 0) { Fail "consent grant exited $LASTEXITCODE" }
& $exe status --data-dir $DataDir
if ($LASTEXITCODE -ne 0) { Fail "status after consent exited $LASTEXITCODE, not 0 (protected)" }
$log = Get-Content -LiteralPath (Join-Path $DataDir 'logs\dnsqb-service.log') -Raw
if ($log -notmatch 'admin pipe POST /admin/consent -> 200 \(pipe\)') { Fail 'no audit line for the consent' }

Step 'admin pipe: no write access for ordinary accounts'
$pipeName = (Get-Content -LiteralPath (Join-Path $DataDir 'admin-pipe') -Raw).Trim()
# Get-Acl takes no \\.\pipe\ path on 5.1: read the access list over a
# connection that asks only for read access (the service drops
# it after its TLS timeout).
$pipeShort = $pipeName.Substring(9)
$reader = New-Object IO.Pipes.NamedPipeClientStream '.', $pipeShort,
    ([IO.Pipes.PipeAccessRights]'ReadData, ReadPermissions, ReadAttributes'),
    ([IO.Pipes.PipeOptions]::None), ([Security.Principal.TokenImpersonationLevel]::None),
    ([IO.HandleInheritability]::None)
$reader.Connect(5000)
$rules = $reader.GetAccessControl().GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
$reader.Dispose()
$rules | Format-Table IdentityReference, AccessControlType, PipeAccessRights -AutoSize | Out-String | Write-Output
# WriteData (2) or CreateNewInstance (4).
$writeBits = 2 -bor 4
$broad = @('S-1-1-0', 'S-1-5-32-545', 'S-1-5-11', 'S-1-5-7')
foreach ($rule in $rules) {
    if ($rule.AccessControlType -eq 'Allow' -and $broad -contains $rule.IdentityReference.Value -and
        ([int]$rule.PipeAccessRights -band $writeBits)) {
        Fail "the pipe gives $($rule.IdentityReference.Value) write access"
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
    $cli = Start-Process -FilePath $exe -ArgumentList @('selftest', '--data-dir', "`"$DataDir`"") `
        -Credential $credential -WorkingDirectory $env:SystemRoot -Wait -PassThru `
        -RedirectStandardOutput $outFile -RedirectStandardError $errFile
    $said = Get-Content -LiteralPath $outFile -Raw
    Write-Output "standard user's selftest: exit $($cli.ExitCode)`n$said"
    if ($cli.ExitCode -ne 2) { Fail "a standard user's selftest exited $($cli.ExitCode), not 2" }
    if ($said -notmatch 'administrator prompt' -or $said -match 'start it') { Fail "a standard user's selftest gave the wrong advice" }
    if (([regex]::Matches($said, '(?m)^\[FAIL\]')).Count -ne 1) { Fail "a standard user's selftest has more than one failure" }
    # The pipe itself, by name, without the data directory.
    $probe = "try { `$c = New-Object IO.Pipes.NamedPipeClientStream('.', '$pipeShort', 'InOut'); " +
        "`$c.Connect(3000); exit 1 } catch [UnauthorizedAccessException] { exit 0 } catch { exit 3 }"
    $direct = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') `
        -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', $probe) `
        -Credential $credential -WorkingDirectory $env:SystemRoot -Wait -PassThru
    Write-Output "standard user's pipe open: exit $($direct.ExitCode)"
    if ($direct.ExitCode -ne 0) { Fail 'a standard user could open the admin pipe (or the probe failed)' }
} finally {
    Remove-LocalUser -Name $user
}

Step 'port 53: settings edited while the service is stopped'
Stop-Service -Name $ServiceName
Wait-ServiceStatus 'Stopped'
$config = Join-Path $DataDir 'resolver_config.toml'
if ((Get-Content -LiteralPath $config -Raw) -notmatch 'domain_sharing_consent = "given"') { Fail 'consent not saved' }
# The adapter with the default gateway: a Hyper-V or WSL virtual adapter
# often has Windows' own DNS proxy on port 53 already.
$lanIp = Get-NetIPConfiguration |
    Where-Object { $null -ne $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } |
    ForEach-Object { $_.IPv4Address.IPAddress } |
    Where-Object { $_ -match '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)' } |
    Select-Object -First 1
if ($lanIp -and (Get-NetUDPEndpoint -LocalAddress $lanIp -LocalPort 53 -ErrorAction SilentlyContinue)) {
    Write-Output "port 53 on $lanIp is already taken here: the LAN part is skipped"
    $lanIp = $null
}
$extra = "`n[plain_dns]`nenabled = true`n"
if ($lanIp) {
    # Not 443: HTTP.sys may hold it on a Windows Server.
    $extra += "`n[lan]`nlisten = [`"$lanIp`"]`nallow_from = [`"$lanIp/32`"]`ndoh_port = 8453`ndot_port = 8853`n"
} else {
    Write-Output 'no private IPv4 address here: the LAN part is skipped'
}
[IO.File]::AppendAllText($config, $extra, $Utf8)
[IO.File]::WriteAllText((Join-Path $DataDir 'overrides.toml'), "blocklist = [`"$Blocked`"]`n", $Utf8)
Start-Service -Name $ServiceName
Wait-ServiceStatus 'Running'
Wait-Ready

Step 'port 53 is ours, UDP and TCP'
$servicePid = Get-ServicePid
# Our addresses only: elsewhere (a virtual adapter) Windows may run its own.
$ours = @('127.0.0.1', '::1') + @($lanIp | Where-Object { $_ })
$holders = @(Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue) +
    @(Get-NetTCPConnection -LocalPort 53 -State Listen -ErrorAction SilentlyContinue) |
    Where-Object { $ours -contains $_.LocalAddress }
if (@($holders).Count -eq 0) { Fail 'nothing listens on port 53 at our addresses' }
$holders | Format-Table LocalAddress, LocalPort, OwningProcess -AutoSize | Out-String | Write-Output
foreach ($holder in $holders) {
    if ($holder.OwningProcess -ne $servicePid) {
        Fail "port 53 is also held by process $($holder.OwningProcess) ($((Get-Process -Id $holder.OwningProcess).ProcessName))"
    }
}
if ((Resolve-A '127.0.0.1' $Blocked) -ne '0.0.0.0') { Fail 'UDP: the blocklisted name is not 0.0.0.0' }
if ((Resolve-A '127.0.0.1' $Blocked -Tcp) -ne '0.0.0.0') { Fail 'TCP: the blocklisted name is not 0.0.0.0' }
if ((Resolve-A '127.0.0.1' 'localhost') -ne '127.0.0.1') { Fail 'localhost is not 127.0.0.1' }
# The one live upstream query: outbound access and TLS roots as the virtual account.
if ((Resolve-A '127.0.0.1' 'example.com') -notmatch '^\d+\.\d+\.\d+\.\d+$') { Fail 'example.com got no address' }
if ($lanIp) {
    if ((Resolve-A $lanIp $Blocked) -ne '0.0.0.0') { Fail "LAN: no answer on $lanIp" }
    $said = & $exe status --data-dir $DataDir | Out-String
    if ($said -notmatch [regex]::Escape("LAN: ${lanIp}:53")) { Fail 'status does not show the LAN listener' }
    # T-312: the TLS answers themselves are checked by the Linux package smoke
    # (dig +tls/+https against lan-cert.pem); here, the ports and the certificate.
    if (-not (Test-Path -LiteralPath (Join-Path $DataDir 'lan-cert.pem'))) { Fail 'no lan-cert.pem' }
    foreach ($port in 8453, 8853) {
        $listening = Get-NetTCPConnection -LocalAddress $lanIp -LocalPort $port -State Listen -ErrorAction SilentlyContinue
        if (-not $listening -or $listening.OwningProcess -ne $servicePid) { Fail "nothing of ours listens on ${lanIp}:$port" }
    }
    if ($said -notmatch 'LAN DoH port 8453, DoT port 8853') { Fail 'status does not show the encrypted LAN listeners' }
}

Step 'selftest: port 53 and the blocklist answer'
$said = & $exe selftest --data-dir $DataDir | Out-String
Write-Output $said
if ($LASTEXITCODE -ne 0) { Fail "selftest exited $LASTEXITCODE, not 0" }
foreach ($check in @('port_53', 'port_53_answers', 'block', 'doh_listener')) {
    if ($said -notmatch "(?m)^\[ ok \] $check ") { Fail "selftest: $check is not ok" }
}
if ($said -match '(?m)^\[FAIL\] filtering ') { Fail 'selftest: filtering failed' }
if ($said -match [regex]::Escape($Blocked)) { Fail 'selftest printed the blocklist entry' }
$report = & $exe selftest --json --data-dir $DataDir | Out-String | ConvertFrom-Json
if ($report.exit -ne 0) { Fail "selftest --json: exit $($report.exit)" }

Step 'no queried name in the service log'
$log = Get-Content -LiteralPath (Join-Path $DataDir 'logs\dnsqb-service.log') -Raw
if ($log -match [regex]::Escape($Blocked) -or $log -match 'example\.com') { Fail 'a queried name is in the log' }

Step 'a killed service is restarted by the service manager'
Stop-Process -Id $servicePid -Force
$restarted = $false
for ($i = 0; $i -lt 60; $i++) {
    Start-Sleep -Milliseconds 500
    $now = Get-ServicePid
    if ($now -gt 0 -and $now -ne $servicePid -and (Get-Service -Name $ServiceName).Status -eq 'Running') {
        $restarted = $true
        break
    }
}
if (-not $restarted) { Fail 'not restarted within 30 s of the kill' }
Wait-Ready

Step 'stop'
Stop-Service -Name $ServiceName
Wait-ServiceStatus 'Stopped'
$query = Get-ScText @('query', $ServiceName)
if ($query -notmatch 'WIN32_EXIT_CODE\s*:\s*0\s') { Fail "stopped with an error: $query" }
$log = Get-Content -LiteralPath (Join-Path $DataDir 'logs\dnsqb-service.log') -Raw
if ($log -notmatch 'the service manager asked to stop') { Fail 'log does not show the stop' }
if (Test-Path -LiteralPath (Join-Path $DataDir 'admin-pipe')) { Fail 'admin-pipe left after a clean stop' }

Step 'reinstall over the running service keeps the account and the key'
Start-Service -Name $ServiceName
Wait-ServiceStatus 'Running'
& (Join-Path $here 'install-service.ps1') -BinaryPath $BinaryPath
if ((Get-Service -Name $ServiceName).Status -ne 'Stopped') { Fail 'reinstall left the service running' }
$qc = Get-ScText @('qc', $ServiceName)
if ($qc -notmatch [regex]::Escape($expectedPath)) { Fail 'reinstall changed the binary path' }
if ($qc -notmatch 'SERVICE_START_NAME\s*:\s*NT SERVICE\\dnsqb-service') { Fail 'reinstall changed the account' }
if ($qc -notmatch 'START_TYPE\s*:\s*3\s+DEMAND_START') { Fail 'reinstall did not restore the manual start' }
Start-Service -Name $ServiceName
Wait-ServiceStatus 'Running'
if ((Get-Health) -ne '200') { Fail 'no /health after reinstall' }
if ((Get-FileHash -LiteralPath (Join-Path $DataDir 'tls-key.pem')).Hash -ne $keyHash) { Fail 'TLS key replaced' }
Stop-Service -Name $ServiceName
Wait-ServiceStatus 'Stopped'

Step 'a failed reinstall keeps the start type'
Get-ScText @('config', $ServiceName, 'start=', 'auto') | Out-Null
$lockedCopy = Join-Path $env:TEMP ('dqf-locked-' + [Guid]::NewGuid().ToString('N') + '.exe')
Copy-Item -LiteralPath $BinaryPath -Destination $lockedCopy
# Nobody else may read it, so the install's copy step fails.
$lock = [IO.File]::Open($lockedCopy, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
$failed = $false
try { & (Join-Path $here 'install-service.ps1') -BinaryPath $lockedCopy } catch {
    $failed = $true
    Write-Output "failed as expected: $($_.Exception.Message)"
} finally { $lock.Dispose() }
Remove-Item -LiteralPath $lockedCopy
if (-not $failed) { Fail 'reinstall from an unreadable binary succeeded' }
if ((Get-ScText @('qc', $ServiceName)) -notmatch 'START_TYPE\s*:\s*2\s+AUTO_START') { Fail 'a failed reinstall lost the automatic start' }
& (Join-Path $here 'install-service.ps1') -BinaryPath $BinaryPath
if ((Get-ScText @('qc', $ServiceName)) -notmatch 'START_TYPE\s*:\s*2\s+AUTO_START') { Fail 'a reinstall lost the automatic start' }
Get-ScText @('config', $ServiceName, 'start=', 'demand') | Out-Null

Step 'a broken setting: restarted, then it stays stopped'
$good = Get-Content -LiteralPath $config -Raw
$attemptsBefore = ([regex]::Matches((Get-Content -LiteralPath (Join-Path $DataDir 'logs\dnsqb-service.log') -Raw),
        'failed to load resolver_config\.toml')).Count
[IO.File]::AppendAllText($config, "`nport = `"not a number`"`n", $Utf8)
try { Start-Service -Name $ServiceName } catch { Write-Output "start refused as expected: $($_.Exception.Message)" }
# Five restarts 2 s apart, then the empty sixth action: stopped for good.
$stableSince = $null
for ($i = 0; $i -lt 120; $i++) {
    Start-Sleep -Milliseconds 500
    if ((Get-Service -Name $ServiceName).Status -eq 'Stopped') {
        if ($null -eq $stableSince) { $stableSince = $i }
        if ($i - $stableSince -ge 30) { break }
    } else {
        $stableSince = $null
    }
}
if ($null -eq $stableSince -or (Get-Service -Name $ServiceName).Status -ne 'Stopped') {
    Fail 'still restarting after the recovery actions ran out'
}
$attempts = ([regex]::Matches((Get-Content -LiteralPath (Join-Path $DataDir 'logs\dnsqb-service.log') -Raw),
        'failed to load resolver_config\.toml')).Count - $attemptsBefore
Write-Output "start attempts with the broken setting: $attempts"
if ($attempts -lt 2) { Fail 'the service manager never restarted the failed start' }
[IO.File]::WriteAllText($config, $good, $Utf8)
Start-Service -Name $ServiceName
Wait-ServiceStatus 'Running'
Wait-Ready
Stop-Service -Name $ServiceName
Wait-ServiceStatus 'Stopped'

Step 'a missing data directory is not recreated by the service'
$aside = "$DataDir-aside"
Rename-Item -LiteralPath $DataDir -NewName (Split-Path -Leaf $aside)
try { Start-Service -Name $ServiceName } catch { Write-Output "start refused as expected: $($_.Exception.Message)" }
$stableSince = $null
for ($i = 0; $i -lt 120; $i++) {
    Start-Sleep -Milliseconds 500
    if ((Get-Service -Name $ServiceName).Status -eq 'Stopped') {
        if ($null -eq $stableSince) { $stableSince = $i }
        if ($i - $stableSince -ge 30) { break }
    } else {
        $stableSince = $null
    }
}
if ((Get-Service -Name $ServiceName).Status -ne 'Stopped') { Fail 'running without its data directory' }
if ([IO.Directory]::Exists($DataDir)) { Fail 'the service created the missing data directory' }
Rename-Item -LiteralPath $aside -NewName (Split-Path -Leaf $DataDir)

Step 'uninstall keeps the data'
& (Join-Path $here 'uninstall-service.ps1')
if ($null -ne (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) { Fail 'service still there' }
if (Test-Path -LiteralPath $InstallDir) { Fail 'install directory still there' }
if (-not (Test-Path -LiteralPath (Join-Path $DataDir 'tls-key.pem'))) { Fail 'data removed without -Purge' }

Step 'a data directory with another owner is refused'
# The access list stays exact: only the owner tells a planted directory apart.
$Icacls = Join-Path ([Environment]::SystemDirectory) 'icacls.exe'
$out = & $Icacls $DataDir /setowner '*S-1-5-32-545' 2>&1
if ($LASTEXITCODE -ne 0) { Fail "icacls /setowner failed: $out" }
Assert-InstallRefused 'a data directory owned by Users'
$refused = $false
try { & (Join-Path $here 'uninstall-service.ps1') -Purge } catch {
    $refused = $true
    Write-Output "purge refused as expected: $($_.Exception.Message)"
}
if (-not $refused) { Fail 'purge accepted a data directory owned by Users' }
if (-not (Test-Path -LiteralPath (Join-Path $DataDir 'tls-key.pem'))) { Fail 'purge deleted from a directory it refused' }
$out = & $Icacls $DataDir /setowner '*S-1-5-32-544' 2>&1
if ($LASTEXITCODE -ne 0) { Fail "icacls /setowner failed: $out" }

Step 'purge removes links without following them'
# The service account may modify the data directory, so it could leave a link.
$canary = Join-Path $linkTarget 'canary.txt'
[IO.File]::WriteAllText($canary, 'keep', $Utf8)
New-Item -ItemType Junction -Path (Join-Path $DataDir 'planted') -Target $linkTarget | Out-Null
& (Join-Path $here 'uninstall-service.ps1') -Purge
if (Test-Path -LiteralPath $DataDir) { Fail 'data directory still there after -Purge' }
if (-not (Test-Path -LiteralPath $canary)) { Fail 'purge followed a link and deleted outside the data directory' }
Remove-Item -LiteralPath $linkTarget -Recurse -Force

Write-Output 'smoke: all passed'
