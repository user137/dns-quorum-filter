#!/bin/sh
# Builds dist/dnsqb-service-<cargo-version>-1.<arch>.rpm from a prebuilt binary
# (T-305 batch 7a, T-313): rpmbuild with the systemd macros in Fedora 45
# (pinned by digest), then installs the package there as a check. Needs
# docker. Run from the repository root.
# Usage: build-rpm.sh <x86_64|aarch64> <binary> <cargo-version>
set -eu
[ $# -eq 3 ] || { echo "usage: build-rpm.sh <x86_64|aarch64> <binary> <cargo-version>" >&2; exit 64; }
arch=$1
binary=$2
cargo_version=$3
case "$arch" in
    x86_64 | aarch64) ;;
    *) echo "unknown architecture: $arch" >&2; exit 64 ;;
esac
here=$(cd "$(dirname "$0")" && pwd)
version=$(sh "$here/pkg-version.sh" "$cargo_version")
case "$binary" in /*) echo "the binary path must be relative to the repository root" >&2; exit 64 ;; esac
mkdir -p dist
docker run --rm -v "$PWD:/src" -w /src \
    -e VERSION="$version" -e BINARY="/src/$binary" -e OWNER="$(id -u):$(id -g)" \
    fedora:45@sha256:a7d72ba2745b100a3351087472e5ee7b2450af7cf331e7673007e3817612839c sh -euc '
        dnf install -y -q rpm-build systemd-rpm-macros rpmlint
        # The "~" pre-release mark must sort below the release in this rpm.
        test "$(rpm --eval "%{lua:print(rpm.vercmp(\"1.0.0~rc.1\", \"1.0.0\"))}")" = -1
        rm -rf /tmp/rpm
        rpmbuild -bb --define "_topdir /tmp/rpm" --define "_version $VERSION" \
            --define "_binary $BINARY" --define "_srcdir /src/packaging/linux" \
            packaging/linux/rpm/dnsqb-service.spec
        mkdir -p /tmp/out
        cp /tmp/rpm/RPMS/*/*.rpm /tmp/out/
        rpmlint /tmp/out/*.rpm || true
        # The container image skips docs (tsflags=nodocs); a real install has them.
        dnf install -y -q --setopt=tsflags= /tmp/out/*.rpm
        test ! -e /etc/systemd/system/multi-user.target.wants/dnsqb-service.service
        dnsqb-service --help > /dev/null
        mkdir -p /tmp/check
        cp /usr/share/doc/dnsqb-service/resolver_config.example.toml /tmp/check/resolver_config.toml
        dnsqb-service config check --data-dir /tmp/check
        cp /tmp/out/*.rpm /src/dist/
        chown "$OWNER" /src/dist/*.rpm'
# GitHub renames release assets with "~" in the name, which would break
# `sha256sum -c`: the file carries the Cargo version, the package field the rpm one.
built="dist/dnsqb-service-$version-1.$arch.rpm"
named="dist/dnsqb-service-$cargo_version-1.$arch.rpm"
[ -f "$built" ] || { echo "rpmbuild made no $built" >&2; exit 1; }
[ "$built" = "$named" ] || mv "$built" "$named"
