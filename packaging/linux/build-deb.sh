#!/bin/sh
# Builds dist/dnsqb-service_<version>_<arch>.deb from a prebuilt binary
# (T-305 batch 7a). Usage: build-deb.sh <x86_64|aarch64> <binary> <version>
set -eu
arch_in=$1
binary=$2
version=$3
case "$arch_in" in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) echo "unknown architecture: $arch_in" >&2; exit 64 ;;
esac
here=$(cd "$(dirname "$0")" && pwd)
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
install -D -m 0755 "$binary" "$root/usr/bin/dnsqb-service"
install -D -m 0644 "$here/dnsqb-service.service" "$root/usr/lib/systemd/system/dnsqb-service.service"
install -D -m 0644 "$here/resolver_config.example.toml" "$root/usr/share/doc/dnsqb-service/resolver_config.example.toml"
install -D -m 0644 "$here/README.md" "$root/usr/share/doc/dnsqb-service/README.md"
install -D -m 0644 "$here/../../LICENSE" "$root/usr/share/doc/dnsqb-service/copyright"
mkdir -p "$root/DEBIAN"
sed -e "s/@VERSION@/$version/" -e "s/@ARCH@/$arch/" "$here/debian/control.in" > "$root/DEBIAN/control"
for script in postinst prerm postrm; do
    install -m 0755 "$here/debian/$script" "$root/DEBIAN/$script"
done
mkdir -p dist
dpkg-deb --root-owner-group --build "$root" "dist/dnsqb-service_${version}_${arch}.deb"
