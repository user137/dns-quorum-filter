# DNS Quorum Filter Server: Windows Server

These scripts install the server edition of `dnsqb-service` as a Windows service. Releases built after T-313
carry `dns-quorum-filter-server-windows-x64.zip` (the signed
server binary, these scripts and this file; signed the same way as the desktop binaries (test-signed unless the release says otherwise), the release's `.cer` belongs
to the MSIX only). Check it against the release's `SHA256SUMS` (`Get-FileHash <file> -Algorithm SHA256`), unzip
it, and run `Get-ChildItem | Unblock-File` in that folder: the download is marked as from the internet and the
scripts would not run. Then `.\install-service.ps1 -BinaryPath .\dnsqb-service.exe`. The script does not check
that the binary is the server edition (the desktop `dnsqb-service.exe` in the same release has no service mode):
use the one from the zip. The CI job `windows-server` builds the binary and runs `smoke-service.ps1`.

To build the binary yourself, with the `server` feature:

```
cargo build --release --locked -p dnsqb-service --features server
```

Run everything from a Windows PowerShell 5.1 window opened as administrator. PowerShell 7 is not supported.

## Install and first start

```powershell
.\install-service.ps1 -BinaryPath .\dnsqb-service.exe   # from the zip; from a build: ..\..\target\release\dnsqb-service.exe
Start-Service dnsqb-service
$exe = "$env:ProgramFiles\DNS Quorum Filter Server\dnsqb-service.exe"
$data = "$env:ProgramData\dns-quorum-filter"
& $exe status --data-dir $data            # 1: running, consent not given yet
& $exe consent grant --data-dir $data     # shows the text, asks for "yes"
& $exe status --data-dir $data            # 0: protected
& $exe selftest --data-dir $data          # each check, and what to do if one fails
```

What the install does, in this order:
- Creates `%ProgramData%\dns-quorum-filter`, readable by administrators and the service only. The service may
  change what is inside but cannot delete or rename the directory itself.
- Copies the binary to `%ProgramFiles%\DNS Quorum Filter Server\`.
- Creates the service `dnsqb-service`:
  - it runs under the virtual account `NT SERVICE\dnsqb-service`;
  - it starts manually;
  - after a failure it restarts up to 5 times, 2 s apart, then stays stopped. The count resets after 600 s
    without a failure.

The install starts nothing. It does not touch the network adapter's DNS, the firewall, or what starts with
Windows. A data directory that already exists is accepted only with the owner and access list the script sets,
and is never repaired: anything else is refused before anything changes. That covers a link (also one whose
target is gone), a directory with another owner, one with another access list, and one that inherits. If a
step fails after the service was created, the service is removed again.

The service never creates the data directory itself. If you delete it, run the install script again before
starting the service: the service checks only that the directory exists and is not a link, so one another
account created in the meantime would be used. The script refuses such a directory.

Running the script again disables the service, stops it, replaces the binary and keeps the data. The service
gets its start type back (also when the run fails; a disabled service gets a manual start) and stays stopped
afterwards.

## Settings

1. Stop the service.
2. Edit `resolver_config.toml` in the data directory. See `packaging/linux/resolver_config.example.toml`.
3. Check the file: `& $exe config check --data-dir $data`.
4. Start the service.

The log is `<data directory>\logs\dnsqb-service.log`. A failed start shows in the SCM events as an unexpected
termination; the log names the cause, unless the data directory is missing or a link (the log lives there). The browser
settings page: `& $exe admin setup-link --data-dir $data` (SERVICES.md).

`[lan]` with `doh_port`/`dot_port` (CONFIGURATION.md) serves DoH and DoT to the network with its own certificate,
`<data directory>\lan-cert.pem`; `& $exe status --data-dir $data` prints its SHA-256 and expiry. Port 443 may
already be held by HTTP.sys (IIS, WinRM over HTTPS, a reserved URL): `netsh http show servicestate` lists who
holds it; a taken port stops the start and the log names it. Choose another port or free that one. Windows
Firewall needs inbound rules for the chosen TCP ports (and UDP+TCP 53) from `allow_from`.

## Remove

```powershell
.\uninstall-service.ps1          # removes the service and the binary, keeps the data
.\uninstall-service.ps1 -Purge   # also deletes the data directory (links in it are removed, not followed)
```

Both disable the service before stopping it, so a restart after a failure cannot start it half-way. Neither
deletes anything while a process still runs as the service.
