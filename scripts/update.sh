#!/bin/sh

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run as root"
    exit 1
fi

DIR_PREFIX='/usr/local'

set -x
make
install -D src/orcavpn $DIR_PREFIX/sbin/
make clean
systemctl restart orcavpn
