# DNS Quorum Filter, server edition — Linux package

Releases built after T-313 carry the `.deb` and `.rpm` for x86_64 and aarch64, the bare static binary
(`chmod +x` after downloading it), and one `SHA256SUMS` for every file (earlier releases have no Linux files). Tested on Ubuntu Server 26.04 and Fedora Server 45, x86_64 (T-309).

Check a download: `sha256sum -c SHA256SUMS --ignore-missing`, and where it came from (needs the GitHub CLI,
signed in): `gh attestation verify <file> --repo user137/dns-quorum-filter --signer-workflow
user137/dns-quorum-filter/.github/workflows/release.yml --source-ref refs/tags/<tag>`. Install: `sudo apt install ./dnsqb-service_<version>_amd64.deb` or
`sudo dnf install ./dnsqb-service-<version>-1.x86_64.rpm`. A pre-release such as `1.0.0-rc.1` carries the package
version `1.0.0~rc.1`, which sorts below `1.0.0` (the file name keeps the `-`).

## From the signed repository (from 1.0.0)

`apt upgrade` / `dnf upgrade` then keep the service current. The repository holds the three newest releases,
built by `release.yml` and checked with `gh attestation verify` before signing
([`dns-quorum-filter-packages`](https://github.com/user137/dns-quorum-filter-packages)). Signing key: RSA 4096, no
expiry, fingerprint `C1B7 FBD2 2619 C93D 3A29 2ACB C4BA 2F6A 6C61 EC92` — compare it with `gpg --show-keys /etc/apt/keyrings/dns-quorum-filter.asc` or with
what dnf shows when it imports the key.

Debian 12+, Ubuntu 24.04+ (amd64, arm64):

```sh
sudo apt-get update && sudo apt-get install -y ca-certificates curl
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL https://user137.github.io/dns-quorum-filter-packages/key.asc -o /etc/apt/keyrings/dns-quorum-filter.asc
sudo curl -fsSL https://user137.github.io/dns-quorum-filter-packages/apt/dns-quorum-filter.sources -o /etc/apt/sources.list.d/dns-quorum-filter.sources
sudo apt-get update && sudo apt-get install dnsqb-service
```

Fedora, RHEL / Rocky / Alma 8+ (x86_64, aarch64):

```sh
sudo curl -fsSL https://user137.github.io/dns-quorum-filter-packages/rpm/dns-quorum-filter.repo -o /etc/yum.repos.d/dns-quorum-filter.repo
sudo dnf install dnsqb-service
```

The `.deb` files are the release files; the `.rpm` files carry the signature header, so their SHA-256 differs from
the release's `SHA256SUMS` (the payload is the same). Older version: `sudo apt-get install --allow-downgrades
dnsqb-service=<version>` or `sudo dnf downgrade dnsqb-service-<version>`.

The package installs `/usr/bin/dnsqb-service` and the `dnsqb-service` systemd unit. It enables
nothing, starts nothing, and leaves `resolv.conf`, systemd-resolved and the firewall alone; on a first
install it prints the next steps below.

## First start

```sh
sudo systemctl start dnsqb-service          # creates /var/lib/dns-quorum-filter
sudo dnsqb-service consent grant --data-dir /var/lib/dns-quorum-filter
sudo dnsqb-service status --data-dir /var/lib/dns-quorum-filter
sudo dnsqb-service selftest --data-dir /var/lib/dns-quorum-filter
sudo systemctl enable dnsqb-service         # optional: start at boot
```

`selftest` checks the settings files, the service, consent, the providers (one test query), port 53
and, if your blocklist has an entry, that it is blocked; each failure comes with what to do. Exit 0:
nothing failed; 1: a check failed; 2: the service does not answer. `--json` for monitoring. It does
not check the firewall or queries from other machines.

Until consent is given, every query gets SERVFAIL. Consent means each queried name is sent to the
filtering providers; `consent show` prints the text, and `consent grant` shows it before asking.

## Serve your network

After the first start the service answers only this machine. To filter the devices on your network
(the example: the server is `192.168.1.10`, the network `192.168.1.0/24`):

1. Give the server a fixed address: a DHCP reservation in the router, or a static address. If the
   address in `listen` is missing at start, the service does not start.
2. Add the network listener and restart:

   ```sh
   sudo systemctl stop dnsqb-service
   sudoedit /var/lib/dns-quorum-filter/resolver_config.toml
   ```

   Add at the end of the file:

   ```toml
   [lan]
   listen = ["192.168.1.10"]
   allow_from = ["192.168.1.0/24"]
   ```

   ```sh
   sudo dnsqb-service config check --data-dir /var/lib/dns-quorum-filter
   sudo systemctl start dnsqb-service
   ```

3. Open port 53 to that network: `sudo firewall-cmd --permanent --add-service=dns && sudo firewall-cmd --reload`
   (Fedora, RHEL) or `sudo ufw allow from 192.168.1.0/24 to any port 53` (Ubuntu with ufw on).
4. Test from another device on the network: `dig @192.168.1.10 example.com` (Windows:
   `Resolve-DnsName example.com -Server 192.168.1.10`) gets an answer, and a name from your blocklist
   gets `0.0.0.0`.
5. Set `192.168.1.10` as the only DNS server in the router's DHCP settings; a second DNS server there
   lets devices get around the filter. Devices pick it up when they renew their lease (reconnect).

The settings page shows the address, the allowed networks and the counters (address under Settings); `status`
prints them too. Encrypted DNS for the same devices (`doh_port`, `dot_port`) is under Settings.

## Settings

The service writes `/var/lib/dns-quorum-filter/resolver_config.toml` at the first settings change
(`consent grant` above); until then it runs on the defaults. Stop the service, edit that file,
check it, start it again: a change made while it runs is written over by the next settings change.

```sh
sudo systemctl stop dnsqb-service
sudoedit /var/lib/dns-quorum-filter/resolver_config.toml
sudo dnsqb-service config check --data-dir /var/lib/dns-quorum-filter
sudo systemctl start dnsqb-service
```

Edit the file in place with `sudoedit`. A file root creates or moves there (a `mktemp` copy, or
root's umask 077) can be mode 0600 and owned by root: the service can't read it. To use the
example, add only the tables the file doesn't have yet (`[admin]`, `[plain_dns]`, `[lan]`,
`[local_forwarder]`) at its end; never its `port` or `domain_sharing_consent` lines, which the file
already has (a second copy is an error; `not_given` withdraws consent). systemd allows 5 starts in
10 minutes. After a failed start (a broken setting), fix the file, then
`sudo systemctl reset-failed dnsqb-service` before starting again. `resolver_config.example.toml` here shows the server
tables (`[admin]`, `[plain_dns]`, `[lan]`, `[local_forwarder]`).

- `[lan]`: give the server a static address. `listen` names that address, and if it is missing at
  start (a new DHCP lease) the service does not start; the log names the address. The package
  opens no firewall port: Fedora Server's firewalld and an enabled ufw drop the network's queries
  until you allow them, for example
  `sudo firewall-cmd --permanent --add-service=dns && sudo firewall-cmd --reload` or
  `sudo ufw allow from 192.168.1.0/24 to any port 53`.
- `[lan] doh_port` / `dot_port` (usually 443 / 853): DoH and DoT for the same clients, TCP only. The
  certificate is `/var/lib/dns-quorum-filter/lan-cert.pem`, self-signed for the `listen` addresses only;
  `sudo dnsqb-service status --data-dir /var/lib/dns-quorum-filter` prints its SHA-256 and expiry. Copy
  it to each client and trust it as a root certificate (CONFIGURATION.md `[lan]`); a new address in
  `listen`, or the last 30 days of its 824, makes a new one at the next start, which clients must trust
  again. Open the ports too, for example `sudo firewall-cmd --permanent --add-service=dns-over-tls
  --add-service=https` or `sudo ufw allow from 192.168.1.0/24 to any port 853 proto tcp`. Test from a
  client: `openssl s_client -connect 192.168.1.10:853 -alpn dot -CAfile lan-cert.pem -verify_ip 192.168.1.10 -brief`
  must say `Verification: OK`; then `dig +tls -p 853 @192.168.1.10 example.com` (DoH: `+https -p 443`). `dig` 9.18
  cannot check a certificate for an IP address itself (`+tls-ca` fails with "TLS context cannot be created").
- DoH: `https://127.0.0.1:8443/dns-query`.
- Settings page: `127.0.0.1:8444`, over `ssh -L 8444:127.0.0.1:8444`; the first password via
  `sudo dnsqb-service admin setup-link --data-dir /var/lib/dns-quorum-filter`.
- Optional keys for the encrypted query log and cache: systemd credentials `dnsqb-persistence-key`,
  `dnsqb-personal-zone-key` (32 bytes each), `dnsqb-maxmind-credentials`
  (`{"account_id": "…", "license_key": "…"}`), in `/etc/credstore` (systemd 254 or newer).

## Removal

`apt remove` / `dnf remove` stops and disables the service and keeps the data;
`apt purge` deletes `/var/lib/private/dns-quorum-filter` too. After `dnf remove` (no purge on
Fedora), delete the data yourself:
`sudo rm -rf /var/lib/private/dns-quorum-filter /var/lib/dns-quorum-filter`.
