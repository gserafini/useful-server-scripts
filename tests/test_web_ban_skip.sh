#!/bin/bash
# The access-log ban tool: web words never ban a shared address, failed logins still do, everyone else is unaffected.
set -euo pipefail
SCRIPT="${SCRIPT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/scripts/csf_ban_wp_login_attackers}"
fail() { echo "FAIL: $1" >&2; exit 1; }
for f in keyword_rule_pattern filter_ipv4_records_against_policy load_web_ban_skip drop_web_ban_skips; do
    grep -q "^$f()" "$SCRIPT" || fail "missing $f"
    eval "$(sed -n "/^$f() {/,/^}/p" "$SCRIPT")"
done
eval "$(sed -n '/^declare -A keywords$/,/^)/p' "$SCRIPT")"
sandbox=$(mktemp -d); trap 'rm -rf "$sandbox"' EXIT
WEB_BAN_SKIP_LOG="$sandbox/skips.log"; policy="$sandbox/policy"
write() { printf '%s\n' "$@" > "$sandbox/conf"; chmod "${mode:-644}" "$sandbox/conf"; WEB_BAN_SKIP_FILE="$sandbox/conf" load_web_ban_skip "$policy"; }
records=$'198.51.100.7\t36\t.env\n198.51.101.7\t9\t.env\n203.0.113.5\t2\t.env'
write '# note' '' '198.51.100.0/24   # test' || fail 'a good file was refused'
out=$(drop_web_ban_skips '\.env' "$policy" <<< "$records")
[ "$out" = $'198.51.101.7\t9\t.env\n203.0.113.5\t2\t.env' ] || fail "a web word: $out"
grep -qE '^[0-9-]+ [0-9:]+ 198\.51\.100\.7 36 \.env$' "$sandbox/skips.log" || fail 'the skipped hit was not logged'
[ "$(wc -l < "$sandbox/skips.log")" = 1 ] || fail 'something else was logged as skipped'
# Every login word in the real list must still ban, and every other word must not.
logins=0 web=0
for key in "${!keywords[@]}"; do
    pattern=$(keyword_rule_pattern "$key"); kept=$(drop_web_ban_skips "$pattern" "$policy" <<< $'198.51.100.7\t500\tx')
    if grep -qiE 'login|xmlrpc|auth|password|register' <<< "$key ${keywords[$key]}"; then
        logins=$((logins+1)); [ -n "$kept" ] || fail "a failed-login word no longer bans: $key"
    else web=$((web+1)); [ -z "$kept" ] || fail "a web word still bans: $key"; fi
done
[ "$logins" -ge 6 ] && [ "$web" -ge 100 ] || fail "unexpected word list: $logins login, $web web"
[ -z "$(drop_web_ban_skips '\.env' "$policy" < /dev/null)" ] || fail 'empty input'
# A missing or damaged file means nothing is skipped.
bad() { write "$@" 2>/dev/null && fail "accepted: $*"; [ "$(drop_web_ban_skips '\.env' "$policy" <<< "$records")" = "$records" ] || fail "a damaged file still skipped: $*"; }
bad '0.0.0.0/0'; bad '198.51.100.0/8'; bad '198.51.100.0/24' 'nonsense'; bad '198.51.100.300/24'; bad '198.51.100.0/33'; bad '# only a note'
mode=666 bad '198.51.100.0/24'
WEB_BAN_SKIP_FILE="$sandbox/none" load_web_ban_skip "$policy" 2>/dev/null && fail 'accepted a missing file'
[ "$(drop_web_ban_skips '\.env' "$policy" <<< "$records")" = "$records" ] || fail 'a missing file still skipped'
grep -q '| *$' <(sed -n '/scan_log_file_list_for_keyword "\$keyword"/,/tee -a "\$TEMP_AGGREGATE_FILE"/p' "$SCRIPT") && sed -n '/scan_log_file_list_for_keyword "\$keyword"/,/tee -a "\$TEMP_AGGREGATE_FILE"/p' "$SCRIPT" | grep -q 'drop_web_ban_skips "\$keyword"' || fail 'the scan does not use it'
echo "PASS: web words skip shared addresses, $logins login words still ban, a damaged file changes nothing"
