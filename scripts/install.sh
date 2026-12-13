#!/bin/sh

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run as root"
    exit 1
fi

if [ $# -ne 1 ]; then
    echo "Select configuration mode: server or client"
    exit 1
fi

DIR_PREFIX='/usr/local'
MODE=$1

if [ $MODE != "server" ] && [ $MODE != "client" ]; then
    echo "Invalid configuration mode"
    exit 1
fi

set -x
make
install -D src/orcavpn $DIR_PREFIX/sbin/
install -D scripts/vpn$MODE-setup.sh $DIR_PREFIX/sbin/
install -m 600 -D config/$MODE/orcavpn.conf $DIR_PREFIX/etc/
install -m 600 -D config/$MODE/orcavpn.env  $DIR_PREFIX/etc/
install -m 644 -D config/$MODE/orcavpn.service /etc/systemd/system/
make clean
systemctl enable orcavpn
