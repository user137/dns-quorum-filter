# DNS Quorum Filter Server: Windows Server

These scripts install the server edition of `dnsqb-service` as a Windows service. Nothing is released yet. The
CI job `windows-server` builds the binary and runs `smoke-service.ps1`.

Build the binary with the `server` feature:

```
cargo build --release --locked -p dnsqb-service --features server
```

Run everything from a Windows PowerShell 5.1 window opened as administrator. PowerShell 7 is not supported.

## Install and first start

```powershell
.\install-service.ps1 -BinaryPath ..\..\target\release\dnsqb-service.exe
Start-Service dnsqb-service
$exe = "$env:ProgramFiles\DNS Quorum Filter Server\dnsqb-service.exe"
$data = "$env:ProgramData\dns-quorum-filter"
& $exe status --data-dir $data            # 1: running, consent not given yet
& $exe consent grant --data-dir $data     # shows the text, asks for "yes"
& $exe status --data-dir $data            # 0: protected
```

What the install does:
- Copies the binary to `%ProgramFiles%\DNS Quorum Filter Server\`.
- Creates the service `dnsqb-service`:
  - it runs under the virtual account `NT SERVICE\dnsqb-service`;
  - it starts manually;
  - after a failure it restarts up to 5 times, 2 s apart, then stays stopped. The count resets after 600 s
    without a failure.
- Creates `%ProgramData%\dns-quorum-filter`, readable by administrators and the service only.

The install starts nothing. It does not touch the network adapter's DNS, the firewall, or what starts with
Windows. A data directory that already exists and was not created by the script is refused before anything
changes. That covers a link, a directory with another owner, and one that inherits its access list.

Running the script again stops the service, replaces the binary and keeps the data. The service stays
stopped afterwards.

## Settings

1. Stop the service.
2. Edit `resolver_config.toml` in the data directory. See `packaging/linux/resolver_config.example.toml`.
3. Check the file: `& $exe config check --data-dir $data`.
4. Start the service.

The log is `<data directory>\logs\dnsqb-service.log`. The SCM events show a failed start. The browser
settings page: `& $exe admin setup-link --data-dir $data` (SERVICES.md).

## Remove

```powershell
.\uninstall-service.ps1          # removes the service and the binary, keeps the data
.\uninstall-service.ps1 -Purge   # also deletes the data directory (links in it are removed, not followed)
```
