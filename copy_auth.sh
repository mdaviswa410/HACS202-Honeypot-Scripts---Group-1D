#!/bin/bash
set -eu
case "${1:-}" in honeypot|honeypot2|honeypot3|honeypot4) name=$1;; *) exit 2;; esac
source_log="/root/containers/$name/rootfs/var/log/auth.log"
[ -f "$source_log" ] && [ -r "$source_log" ] || { echo "$name: auth log is not readable" >&2; exit 1; }
exec tail -F -n +1 "$source_log" > "/root/${name}_auth.log" 8>&- 9>&-
