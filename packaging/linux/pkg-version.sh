#!/bin/sh
# Prints the package version for a Cargo version (T-313): a pre-release
# "1.0.0-rc.1" becomes "1.0.0~rc.1", because rpm rejects "-" in Version and
# dpkg sorts "1.0.0-rc.1" above "1.0.0"; both sort "~" below the release.
# Build metadata ("+...") is refused: neither format orders it the way SemVer
# does. Usage: pkg-version.sh <cargo-version>
set -eu
if [ $# -ne 1 ] || [ -z "$1" ]; then
    echo "usage: pkg-version.sh <cargo-version>" >&2
    exit 64
fi
case "$1" in
    *[!0-9A-Za-z.-]*) echo "unsupported version: $1" >&2; exit 64 ;;
    [0-9]*) ;;
    *) echo "unsupported version: $1" >&2; exit 64 ;;
esac
printf '%s\n' "$1" | tr '-' '~'
