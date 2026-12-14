#!/usr/bin/env bash
# Phase 2: SSH auth log analysis. Usage: ./analyze_log.sh evidence_auth.log
L="$1"
echo "== 2.1 Failed passwords per username/source (spray = many users, one source) =="
grep "Failed password" "$L" | sed -E 's/.*for (\S+) from (\S+) port.*/\2 \1/' | sort | uniq -c
echo; echo "distinct usernames: $(grep 'Failed password' "$L" | sed -E 's/.*for (\S+) from.*/\1/' | sort -u | wc -l)"
echo "distinct sources of failures: $(grep 'Failed password' "$L" | sed -E 's/.*from (\S+) port.*/\1/' | sort -u)"
echo; echo "== 2.2 Successful logins (compare password vs publickey, internal vs external) =="
grep "Accepted" "$L"
echo; echo "== 2.3 Privilege escalation and persistence =="
grep -E "sudo|CRON" "$L"
