# DNS Quorum Filter, server edition — Linux package

Not released yet: these packages come only from CI artifacts (T-305 batch 7a).

The package installs `/usr/bin/dnsqb-service` and the `dnsqb-service` systemd unit. It enables
nothing, starts nothing, and leaves `resolv.conf`, systemd-resolved and the firewall alone.

## First start

```sh
sudo systemctl start dnsqb-service          # creates /var/lib/dns-quorum-filter
sudo dnsqb-service consent grant --data-dir /var/lib/dns-quorum-filter
sudo dnsqb-service status --data-dir /var/lib/dns-quorum-filter
sudo systemctl enable dnsqb-service         # optional: start at boot
```

Until consent is given, every query gets SERVFAIL. Consent means each queried name is sent to the
filtering providers; `consent show` prints the text, and `consent grant` shows it before asking.

## Settings

The service writes `/var/lib/dns-quorum-filter/resolver_config.toml` with the defaults on its
first start. Stop the service, edit that file, check it, start it again: a change made while it
runs is written over by the next settings change.

```sh
sudo systemctl stop dnsqb-service
sudoedit /var/lib/dns-quorum-filter/resolver_config.toml
sudo dnsqb-service config check --data-dir /var/lib/dns-quorum-filter
sudo systemctl start dnsqb-service
```

Edit the file in place (`sudoedit`, or `>>`): a file root creates or moves into that directory stays
root's, and the service then can't read it. To start from the example, copy its lines into the
existing file. systemd allows 5 starts in 10 minutes. After a failed start (a broken setting), fix the file, then
`sudo systemctl reset-failed dnsqb-service` before starting again. `resolver_config.example.toml` here shows the server
tables (`[admin]`, `[plain_dns]`, `[lan]`, `[local_forwarder]`).

- DoH: `https://127.0.0.1:8443/dns-query`.
- Settings page: `127.0.0.1:8444`, over `ssh -L 8444:127.0.0.1:8444`; the first password via
  `sudo dnsqb-service admin setup-link --data-dir /var/lib/dns-quorum-filter`.
- Optional keys for the encrypted query log and cache: systemd credentials `dnsqb-persistence-key`,
  `dnsqb-personal-zone-key` (32 bytes each), `dnsqb-maxmind-credentials`, in `/etc/credstore`
  (systemd 254 or newer).

## Removal

`apt remove` / `dnf remove` stops and disables the service and keeps the data;
`apt purge` deletes `/var/lib/private/dns-quorum-filter` too. After `dnf remove` (no purge on
Fedora), delete the data yourself: `sudo rm -rf /var/lib/private/dns-quorum-filter`.
