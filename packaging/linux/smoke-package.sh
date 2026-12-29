#!/bin/sh
# Smoke test of the .deb or .rpm on a throwaway host with systemd: the .deb
# on CI runners (T-305 batch 7a), both on the T-309 VMs (Ubuntu, Fedora
# Server). CI never runs the .rpm branch: its Fedora container has no systemd.
# Run as root:
#   sudo sh packaging/linux/smoke-package.sh dist/dnsqb-service_<version>_<arch>.deb
#   sudo sh packaging/linux/smoke-package.sh dist/dnsqb-service-<version>-1.<arch>.rpm
# Changes the host (installs, starts, removes the package and its data):
# never run it on a machine you keep.
set -eu
[ $# -eq 1 ] || { echo "usage: smoke-package.sh <package.deb|package.rpm>" >&2; exit 64; }
case "$1" in
    /*) pkg=$1 ;;
    *) pkg=./$1 ;;
esac
case "$pkg" in
    *.deb) kind=deb ;;
    *.rpm) kind=rpm ;;
    *) echo "usage: smoke-package.sh <package.deb|package.rpm>" >&2; exit 64 ;;
esac
data=/var/lib/dns-quorum-filter
cli="dnsqb-service"
blocked="blocked-by-smoke.test"

fail() { echo "::error::$*" >&2; journalctl -u dnsqb-service --no-pager -n 50 >&2 || true; exit 1; }
step() { echo "== $*"; }

# The service's MainPID.
main_pid() { systemctl show -p MainPID --value dnsqb-service; }

# Waits up to 20 s for `systemctl is-active` to print $1.
wait_state() {
    i=0
    while [ "$(systemctl is-active dnsqb-service || true)" != "$1" ]; do
        i=$((i + 1))
        [ "$i" -le 40 ] || fail "service not $1"
        sleep 0.5
    done
}

# Waits up to 20 s for the CLI to reach the running service.
wait_ready() {
    i=0
    until "$cli" status --data-dir "$data" > /dev/null 2>&1 || [ $? -eq 1 ]; do
        i=$((i + 1))
        [ "$i" -le 40 ] || fail "service never answered the CLI"
        sleep 0.5
    done
}

# Waits up to 20 s for a MainPID other than $1 and an active service.
wait_new_pid() {
    i=0
    while [ "$(main_pid)" = "$1" ] || [ "$(main_pid)" = 0 ] \
        || [ "$(systemctl is-active dnsqb-service || true)" != active ]; do
        i=$((i + 1))
        [ "$i" -le 40 ] || fail "$2"
        sleep 0.5
    done
}

# A failed start logs its reason before the process exits, and with
# Type=exec the unit is "active" until then: waits up to 20 s for it to leave.
wait_not_active() {
    i=0
    while [ "$(systemctl is-active dnsqb-service || true)" = active ]; do
        i=$((i + 1))
        [ "$i" -le 40 ] || fail "$1"
        sleep 0.5
    done
}

pkg_install() {
    if [ "$kind" = deb ]; then apt-get install -y -q "$@"; else dnf install -y -q "$@"; fi
}

# A record of $2 from server $1, with dig's extra flags after.
answer() {
    server=$1
    name=$2
    shift 2
    dig +short +time=5 +tries=1 "$@" "@$server" "$name" A
}

command -v dig > /dev/null || {
    if [ "$kind" = deb ]; then apt-get update -q && pkg_install bind9-dnsutils; else pkg_install bind-utils; fi
}

step "install: nothing enabled or started"
pkg_install "$pkg"
systemctl is-enabled dnsqb-service > /dev/null 2>&1 && fail "the package enabled the service"
systemctl is-active dnsqb-service > /dev/null 2>&1 && fail "the package started the service"
[ -x /usr/bin/dnsqb-service ] || fail "no binary"
[ -f /usr/share/doc/dnsqb-service/resolver_config.example.toml ] || fail "no example config"
systemd-analyze verify /usr/lib/systemd/system/dnsqb-service.service || fail "the unit does not verify"

step "first start, consent"
systemctl start dnsqb-service
wait_state active
wait_ready
code=0
"$cli" status --data-dir "$data" || code=$?
[ "$code" -eq 1 ] || fail "status before consent: expected 1, got $code"
code=0
"$cli" selftest --data-dir "$data" > selftest.txt || code=$?
cat selftest.txt
[ "$code" -eq 1 ] || fail "selftest before consent: expected 1, got $code"
grep -q '^\[FAIL\] consent ' selftest.txt || fail "selftest does not name the missing consent"
code=0
runuser -u nobody -- "$cli" selftest --data-dir "$data" > selftest.txt || code=$?
cat selftest.txt
[ "$code" -eq 2 ] || fail "selftest without root: expected 2, got $code"
grep -q 'sudo' selftest.txt || fail "selftest without root does not advise sudo"
grep -q 'start it' selftest.txt && fail "selftest without root advises starting a running service"
[ "$(grep -c '^\[FAIL\]' selftest.txt)" -eq 1 ] || fail "selftest without root: more than one failure"
"$cli" consent grant --yes --data-dir "$data" || fail "consent grant"
code=0
"$cli" status --data-dir "$data" || code=$?
[ "$code" -eq 0 ] || fail "status after consent: expected 0, got $code"
mode=$(stat -c %a "$(readlink -f "$data")")
[ "$mode" = 700 ] || fail "data directory mode $mode, expected 700"

step "settings: stop, edit, start"
systemctl stop dnsqb-service
wait_state inactive
config="$data/resolver_config.toml"
grep -q 'domain_sharing_consent = "given"' "$config" || fail "consent not in the file"
printf '\n[plain_dns]\nenabled = true\n' >> "$config"
lan_ip=$(ip -4 -o addr show scope global | awk '{ split($4, a, "/"); print a[1]; exit }')
case "$lan_ip" in
    10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) ;;
    *) lan_ip="" ;;
esac
if [ -n "$lan_ip" ]; then
    printf '\n[lan]\nlisten = ["%s"]\nallow_from = ["%s/32"]\ndoh_port = 443\ndot_port = 853\n' \
        "$lan_ip" "$lan_ip" >> "$config"
else
    echo "no private IPv4 address here: the LAN part is skipped"
fi
printf 'blocklist = ["%s"]\n' "$blocked" > "$data/overrides.toml"
systemctl start dnsqb-service
wait_state active
wait_ready

step "plain DNS on 127.0.0.1:53, UDP and TCP"
[ "$(answer 127.0.0.1 "$blocked")" = 0.0.0.0 ] || fail "UDP: the blocklisted name is not 0.0.0.0"
[ "$(answer 127.0.0.1 "$blocked" +tcp)" = 0.0.0.0 ] || fail "TCP: the blocklisted name is not 0.0.0.0"
[ "$(answer 127.0.0.1 localhost)" = 127.0.0.1 ] || fail "localhost is not 127.0.0.1"
[ "$(answer 127.0.0.1 "$blocked" +https -p 8443)" = 0.0.0.0 ] || fail "DoH: the blocklisted name is not 0.0.0.0"
# The one live upstream query: TLS roots and outbound access inside the sandbox.
answer 127.0.0.1 example.com | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' \
    || fail "example.com got no address through the providers"
curl -sfk -o /dev/null https://127.0.0.1:8443/health || fail "/health"
if [ -n "$lan_ip" ]; then
    step "LAN listener on $lan_ip:53"
    [ "$(answer "$lan_ip" "$blocked")" = 0.0.0.0 ] || fail "LAN: no answer to an allowed source"
    "$cli" status --data-dir "$data" | grep -q "LAN: $lan_ip:53" || fail "status does not show the LAN listener"
    step "LAN DoT on $lan_ip:853 and DoH on $lan_ip:443, trusting lan-cert.pem only"
    ca="$data/lan-cert.pem"
    [ -f "$ca" ] || fail "no lan-cert.pem"
    # The certificate by OpenSSL (dig 9.18 can't verify an IP: "TLS context cannot be
    # created"), the answers by dig over the same ports.
    for alpn_port in dot:853 h2:443; do
        said=$(echo | openssl s_client -connect "$lan_ip:${alpn_port#*:}" -alpn "${alpn_port%%:*}" \
            -CAfile "$ca" -verify_ip "$lan_ip" -verify_return_error -brief 2>&1) || true
        echo "$said" | grep -q '^Verification: OK' \
            || { echo "$said"; fail "port ${alpn_port#*:}: lan-cert.pem does not verify for $lan_ip"; }
    done
    [ "$(answer "$lan_ip" "$blocked" +tls -p 853)" = 0.0.0.0 ] || fail "DoT: no answer"
    [ "$(answer "$lan_ip" "$blocked" +https -p 443)" = 0.0.0.0 ] || fail "DoH: no answer"
    code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$ca" "https://$lan_ip/health")
    [ "$code" = 404 ] || fail "LAN DoH serves /health ($code)"
    "$cli" status --data-dir "$data" | grep -q "LAN DoH port 443, DoT port 853" \
        || fail "status does not show the encrypted LAN listeners"
fi

step "selftest: port 53 and the blocklist answer"
code=0
"$cli" selftest --data-dir "$data" > selftest.txt || code=$?
cat selftest.txt
[ "$code" -eq 0 ] || fail "selftest: expected 0, got $code"
for check in port_53 port_53_answers block doh_listener; do
    grep -q "^\[ ok \] $check " selftest.txt || fail "selftest: $check is not ok"
done
grep -q "^\[FAIL\] filtering " selftest.txt && fail "selftest: filtering failed"
grep -q "$blocked" selftest.txt && fail "selftest printed the blocklist entry"
"$cli" selftest --json --data-dir "$data" | grep -q '"exit": 0' || fail "selftest --json: exit is not 0"
rm -f selftest.txt

step "no domain in the service log; nothing refused by the sandbox"
journalctl -u dnsqb-service --no-pager | grep -q -e "$blocked" -e example.com && fail "a queried name is in the log"
journalctl -u dnsqb-service --no-pager | grep -qi "operation not permitted" && fail "the sandbox refused a call"
journalctl -u dnsqb-service --no-pager -n 40

step "kill -9: systemd restarts it"
pid=$(main_pid)
kill -9 "$pid"
wait_new_pid "$pid" "not restarted after kill -9"
wait_ready

step "upgrade in place keeps data and restarts the running service"
pid=$(main_pid)
if [ "$kind" = deb ]; then apt-get install -y -q --reinstall "$pkg"; else dnf reinstall -y -q "$pkg"; fi
wait_new_pid "$pid" "the upgrade did not restart the service"
wait_ready
grep -q 'domain_sharing_consent = "given"' "$config" || fail "upgrade lost the config"

if [ -n "$lan_ip" ]; then
    step "a LAN address already taken: the start fails and names it"
    systemctl stop dnsqb-service
    wait_state inactive
    python3 -c "
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('$lan_ip', 53))
time.sleep(60)
" &
    holder=$!
    sleep 1
    systemctl reset-failed dnsqb-service || true
    systemctl start dnsqb-service || true
    i=0
    until journalctl -u dnsqb-service --no-pager --since "-30s" | grep -q "$lan_ip"; do
        i=$((i + 1))
        [ "$i" -le 20 ] || fail "the bind failure does not name the address"
        sleep 0.5
    done
    wait_not_active "started although its LAN address is taken"
    kill "$holder"
    wait "$holder" 2> /dev/null || true
    systemctl stop dnsqb-service || true
    systemctl reset-failed dnsqb-service || true
fi

step "a broken setting: the start fails, fixing it and reset-failed recover"
systemctl stop dnsqb-service
wait_state inactive
good=$(mktemp)
cp "$config" "$good"
echo 'no_such_setting = 1' >> "$config"
"$cli" config check --data-dir "$data" > /dev/null 2>&1 && fail "config check accepted a broken file"
for _ in 1 2 3 4 5 6; do systemctl start dnsqb-service 2> /dev/null || true; done
# Not just "not active": with Restart=on-failure an auto-restart is still due until the start limit is
# used up, and it would pick up the file restored below without reset-failed.
wait_state failed
# Written back in place: a file root creates there stays root's, and the service can't read it.
cat "$good" > "$config"
rm "$good"
"$cli" config check --data-dir "$data" > /dev/null || fail "config check rejects the restored file"
systemctl reset-failed dnsqb-service
systemctl start dnsqb-service
wait_state active
wait_ready

step "an unreadable overrides.toml stops the start instead of dropping the blocklist"
systemctl stop dnsqb-service
wait_state inactive
overrides="$data/overrides.toml"
saved=$(mktemp)
cp "$overrides" "$saved"
moved=$(mktemp)
cp "$saved" "$moved"
mv "$moved" "$overrides"
systemctl reset-failed dnsqb-service || true
systemctl start dnsqb-service || true
i=0
until journalctl -u dnsqb-service --no-pager --since "-30s" | grep -q "failed to load overrides.toml"; do
    i=$((i + 1))
    [ "$i" -le 20 ] || fail "the unreadable overrides.toml is not named in the log"
    sleep 0.5
done
wait_not_active "started without the blocklist"
systemctl stop dnsqb-service || true
chown --reference="$data" "$overrides"
cmp -s "$saved" "$overrides" || fail "the operator's overrides.toml was changed"
rm "$saved"
# A stopped unit is not "failed" and may be unloaded already.
systemctl reset-failed dnsqb-service 2> /dev/null || true
systemctl start dnsqb-service
wait_state active
wait_ready
[ "$(answer 127.0.0.1 "$blocked")" = 0.0.0.0 ] || fail "the blocklist is not back"

step "remove disables and stops it and keeps the data; purge (or the README's rm) deletes it"
systemctl enable dnsqb-service
if [ "$kind" = deb ]; then apt-get remove -y -q dnsqb-service; else dnf remove -y -q dnsqb-service; fi
systemctl is-active dnsqb-service > /dev/null 2>&1 && fail "still running after remove"
[ -e /etc/systemd/system/multi-user.target.wants/dnsqb-service.service ] && fail "still enabled after remove"
[ -d /var/lib/private/dns-quorum-filter ] || fail "remove deleted the data"
if [ "$kind" = deb ]; then
    apt-get purge -y -q dnsqb-service
else
    # rpm has no purge: the README's command (packaging/linux/README.md, "Removal").
    rm -rf /var/lib/private/dns-quorum-filter /var/lib/dns-quorum-filter
fi
[ -e /var/lib/private/dns-quorum-filter ] && fail "purge left the data"
{ [ -e /var/lib/dns-quorum-filter ] || [ -L /var/lib/dns-quorum-filter ]; } && fail "purge left the data link"
echo "smoke: all passed"
