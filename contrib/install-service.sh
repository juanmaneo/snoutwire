#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: 2026 Snoutwire contributors
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077

usage() {
    echo "usage: sh contrib/install-service.sh [--stage DIRECTORY] BINARY [--join]" >&2
    exit 2
}

stage=
if [ "${1-}" = --stage ]; then
    [ "$#" -ge 3 ] || usage
    stage=$2
    shift 2
    [ -d "$stage" ] && [ ! -L "$stage" ] || {
        echo "staging directory must already exist and must not be a symlink" >&2
        exit 1
    }
    stage=$(CDPATH= cd -- "$stage" && pwd -P)
fi
[ "$#" -ge 1 ] || usage
binary=$1
shift
join=false
if [ "${1-}" = --join ]; then
    join=true
    shift
fi
[ "$#" -eq 0 ] || usage
[ -f "$binary" ] && [ -x "$binary" ] || {
    echo "provide a built Linux snout executable" >&2
    exit 1
}

source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
unit=$source_dir/snoutwire.service

if [ -z "$stage" ]; then
    [ "$(id -u)" -eq 0 ] || {
        echo "run the installer with sudo; --join reads the shared secret from stdin" >&2
        exit 1
    }
    command -v systemctl >/dev/null
    command -v systemd-analyze >/dev/null
    if systemctl is-active --quiet snoutwire.service; then
        echo "stop snoutwire.service before installing an update" >&2
        exit 1
    fi
    if [ -e /etc/systemd/system/snoutwire.service ] || [ -L /etc/systemd/system/snoutwire.service ]; then
        [ ! -L /etc/systemd/system/snoutwire.service ] && cmp -s "$unit" /etc/systemd/system/snoutwire.service || {
            echo "existing service differs; review it before replacing it (no unit was overwritten)" >&2
            exit 1
        }
    fi
fi
install -d -m 0755 "$stage/usr/local/bin" "$stage/etc/systemd/system"
install -m 0755 -- "$binary" "$stage/usr/local/bin/snout"
install -m 0644 -- "$unit" "$stage/etc/systemd/system/snoutwire.service"
if [ -n "$stage" ]; then
    echo "staged binary and service under $stage; no identity, account or live service was changed"
    exit 0
fi

systemd-analyze verify --man=no /etc/systemd/system/snoutwire.service
if [ -e /etc/snoutwire/group.secret ]; then
    if [ "$join" = true ]; then
        echo "node is already initialized; refusing to replace its group or consume a new secret" >&2
        exit 1
    fi
    /usr/local/bin/snout identity
elif [ "$join" = true ]; then
    /usr/local/bin/snout init --join -
else
    echo "Save the generated group secret privately; transfer only that secret to the other PCs."
    /usr/local/bin/snout init
fi
systemctl daemon-reload
systemctl enable --now snoutwire.service
echo "Service enabled. Follow startup and peer status: sudo journalctl -u snoutwire.service -f"
echo "A running service is not proof that a peer is UP; verify the peer logs and tunnel traffic."
