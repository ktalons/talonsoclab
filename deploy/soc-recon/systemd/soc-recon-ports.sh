#!/bin/sh
# ******************************************************************************
# *Title: soc-recon Published Ports*
# *Author: Kyle Versluis*
# *Description: Limits who can reach the ports Docker publishes on the box.*
# ******************************************************************************
# Run as root by soc-recon-ports.service each time docker.service starts
# (runbook 00, section 6). Docker forwards a published port to its container, so
# the packet never meets ufw's input rules. The DOCKER-USER chain is where the
# host gets its say. This replaces that chain in one step:
#   the dashboard and the API answer the admin sources only,
#   the agent ports answer the agent sources only,
#   everything else arriving on the LAN interface for a container is dropped.
# The last line, on exit 0, is:
#   published ports limited on <interface>: <n> admin, <n> agent sources
# Every other end is exit 1, which stock rule 40704 grades, and leaves the chain
# as it was.

set -eu

# *--- Configuration ---*

# SECURITY: root must not resolve its commands through a writable directory.
PATH=/usr/sbin:/usr/bin
export PATH
export LC_ALL=C

# The overrides exist for the tests. The unit unsets them.
if [ -n "${PORTS_PATH-}" ]; then
    PATH=$PORTS_PATH
fi
CONF=${PORTS_CONF:-/etc/default/soc-recon-ports}
OWNER=${PORTS_OWNER:-0}

# The host ports, as a client dials them. The dashboard's container port differs.
ADMIN_PORTS='443 55000'
AGENT_PORTS='1514 1515'

# *--- Helpers ---*

# NOTE: success is the flag, not the exit code. A shell that dies on an unset
# variable can reach this trap with a code of 0.
DONE=0
finish() {
    rc=$?
    trap - EXIT
    set +e
    if [ "$DONE" -ne 1 ]; then
        echo "published ports not limited (exit $rc), chain left as it was" >&2
        exit 1
    fi
}
trap finish EXIT

# Prints the value of one KEY=value line. The file is read, never sourced.
value() {
    sed -n "s/^$1=//p" "$CONF" | tail -n 1
}

# 0 when every word is an IPv4 address or an IPv4 network.
sources_ok() {
    [ -n "$1" ] || return 1
    for s in $1; do
        printf '%s\n' "$s" | grep -Eq \
            '^([0-9]{1,3}\.){3}[0-9]{1,3}(/([0-9]|[12][0-9]|3[0-2]))?$' || return 1
    done
}

# *--- Main Functions ---*

# SECURITY: whoever can write this file chooses who reaches the API.
if [ ! -f "$CONF" ] || [ -L "$CONF" ]; then
    echo "no settings file at $CONF" >&2
    exit 1
fi
mine=$(find "$CONF" -prune -user "$OWNER" ! -perm -020 ! -perm -002 -print)
if [ -z "$mine" ]; then
    echo "$CONF must be owned by root and writable by root only" >&2
    exit 1
fi

IF=$(value IF)
ADMIN=$(value ADMIN)
AGENTS=$(value AGENTS)

if ! printf '%s\n' "$IF" | grep -Eq '^[a-z][a-z0-9]{1,14}$'; then
    echo "IF is missing or not an interface name" >&2
    exit 1
fi
if ! sources_ok "$ADMIN"; then
    echo "ADMIN is missing or not a list of IPv4 sources" >&2
    exit 1
fi
if ! sources_ok "$AGENTS"; then
    echo "AGENTS is missing or not a list of IPv4 sources" >&2
    exit 1
fi

# NOTE: by this chain the destination port is already the container's, so the
# rules match the port the client dialled (ctorigdstport).
rules() {
    echo '*filter'
    echo ':DOCKER-USER - [0:0]'
    echo '-F DOCKER-USER'
    echo "-A DOCKER-USER -i $IF -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN"
    for s in $ADMIN; do
        for p in $ADMIN_PORTS; do
            echo "-A DOCKER-USER -i $IF -s $s -p tcp -m conntrack --ctorigdstport $p --ctdir ORIGINAL -j RETURN"
        done
    done
    for s in $AGENTS; do
        for p in $AGENT_PORTS; do
            echo "-A DOCKER-USER -i $IF -s $s -p tcp -m conntrack --ctorigdstport $p --ctdir ORIGINAL -j RETURN"
        done
    done
    echo "-A DOCKER-USER -i $IF -j DROP"
    echo 'COMMIT'
}

# One commit: the chain is the old rules or the new ones, never half of each.
rules | timeout -k 5 30 iptables-restore --noflush

# The lists are split on purpose. Every word passed sources_ok above.
# shellcheck disable=SC2086
set -- $ADMIN
admins=$#
# shellcheck disable=SC2086
set -- $AGENTS
echo "published ports limited on $IF: $admins admin, $# agent sources"
DONE=1
