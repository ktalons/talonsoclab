#!/bin/sh
# ******************************************************************************
# *Title: soc-recon Manager Check*
# *Author: Kyle Versluis*
# *Description: Restarts a Wazuh manager that came up with no daemons.*
# ******************************************************************************
# Run as root by soc-recon-manager-check.service each time docker.service starts
# (runbook 13, section 3). On a busy start wazuh-control can give up when the API
# misses its start window, and the container then reads Up with nothing in it.
# The last line, on exit 0, is one of:
#   manager daemons up, nothing done
#   manager daemons were down after a start, restarted
# Rule 100332 grades the second. Every other end is exit 1, which stock 40704
# grades.

set -eu

# *--- Configuration ---*

# SECURITY: root must not resolve its commands through a writable directory.
PATH=/usr/sbin:/usr/bin
export PATH
export LC_ALL=C

# The overrides exist for the tests. The unit unsets them.
if [ -n "${MANAGER_CHECK_PATH-}" ]; then
    PATH=$MANAGER_CHECK_PATH
fi
# One container start has to be this old before its daemons are judged.
GRACE=${MANAGER_CHECK_GRACE:-300}
# The pause between looks.
PAUSE=${MANAGER_CHECK_PAUSE:-60}
# Looks before giving up on a container that never settles.
LOOKS=15

# Three daemons every healthy manager runs. wazuh-control starts the API before
# all of them, so a start that died on the API has none.
DAEMONS='wazuh-db wazuh-analysisd wazuh-remoted'

# *--- Helpers ---*

# Runs on every exit. Wazuh rule 40704 alerts on a failed unit only when the
# journal says status=1/FAILURE, so every failure leaves as exit 1.
finish() {
    rc=$?
    trap '' HUP INT QUIT TERM
    trap - EXIT
    set +e
    if [ "$rc" -ne 0 ]; then
        echo "manager check failed (exit $rc)" >&2
        exit 1
    fi
}
trap finish EXIT
# NOTE: dash dies of an untrapped signal without running the EXIT trap.
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 131' QUIT
trap 'exit 143' TERM

dock() {
    timeout -k 5 60 docker "$@"
}

# Prints "<container id> <start time>" for the running manager, or nothing.
# Found by compose's labels, so root never reads a compose file.
# NOTE: each docker call is captured on its own, so a failed one is an error
# and not an empty answer.
running_start() {
    cid=$(dock ps -q --no-trunc \
        --filter label=com.docker.compose.project=soc-recon \
        --filter label=com.docker.compose.service=wazuh.manager) || return 1
    [ -n "$cid" ] || return 0
    dock inspect -f '{{.Id}} {{.State.StartedAt}}' "$cid"
}

# 0 when every daemon runs, 1 when any is missing, 2 when the list is unreadable.
# NOTE: docker top reads the host's process table. An exec into the container
# would need the manager's own tools and raise more audit alerts.
daemons_up() {
    list=$(dock top "$1" -eo pid,args) || return 2
    for d in $DAEMONS; do
        case $list in
            *"/var/ossec/bin/$d"*) ;;
            *) return 1 ;;
        esac
    done
}

# 0 when a Tier 2 hold stands. Any entry named HOLD is one, as in the manager's
# init. The path comes from the container's own bind.
held() {
    dir=$(dock inspect -f \
        '{{range .Mounts}}{{if eq .Destination "/srv/tier2"}}{{.Source}}{{end}}{{end}}' \
        "$1") || dir=
    if ! [ -d "$dir" ]; then
        echo "cannot read the backup hold, nothing restarted" >&2
        exit 1
    fi
    [ -e "$dir/HOLD" ] || [ -L "$dir/HOLD" ]
}

# *--- Preflight ---*

# Any docker command would socket-activate a daemon stopped on purpose.
if ! systemctl is-active --quiet docker.service; then
    echo "docker.service is not active, nothing checked" >&2
    exit 1
fi

# *--- Wait and look ---*

# A start seen for the first time gets the whole grace period, and so does a new
# one that replaces it, so a manager someone is recreating is never judged early.
# Down means missing in two looks on one start: a config push restarts the
# daemons and leaves them out for a moment.
seen=
misses=0
look=0
while :; do
    look=$((look + 1))
    if [ "$look" -gt "$LOOKS" ]; then
        echo "the manager container never settled, nothing restarted" >&2
        exit 1
    fi
    start=$(running_start)
    if [ -z "$start" ]; then
        seen=
        sleep "$PAUSE"
        continue
    fi
    if [ "$start" != "$seen" ]; then
        seen=$start
        misses=0
        sleep "$GRACE"
        continue
    fi
    up=0
    daemons_up "${start%% *}" || up=$?
    if [ "$up" -eq 0 ]; then
        echo "manager daemons up, nothing done"
        exit 0
    elif [ "$up" -eq 2 ]; then
        echo "cannot read the manager's process list, nothing restarted" >&2
        exit 1
    fi
    misses=$((misses + 1))
    [ "$misses" -lt 2 ] || break
    sleep "$PAUSE"
done

# *--- Restart ---*

id=${start%% *}
if held "$id"; then
    echo "manager daemons are down under a backup hold, nothing restarted" >&2
    exit 1
fi

# NOTE: one restart per run. A second failure is a fault to read, not a race.
timeout -k 5 180 docker restart "$id" >/dev/null

look=0
while [ "$look" -lt 5 ]; do
    look=$((look + 1))
    sleep "$PAUSE"
    if daemons_up "$id"; then
        echo "manager daemons were down after a start, restarted"
        exit 0
    fi
done
echo "manager daemons are still down after one restart" >&2
exit 1
