#!/bin/bash
set -euo pipefail

SCRIPT="${SCRIPT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/scripts/csf_ban_wp_login_attackers}"

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

grep -q '^repopulate_ipset_from_tracking_file()' "$SCRIPT" || fail "missing repopulate_ipset_from_tracking_file helper"

grep -q '^CSF_REBUILD_LINE=' "$SCRIPT" || fail "missing persistent CSF rebuild hook command"
setup_block=$(sed -n '/^is_setup_complete() {/,/^}/p' "$SCRIPT")
printf '%s\n' "$setup_block" | grep -q 'CSF_REBUILD_LINE' || fail "setup check does not require the rebuild hook"

repopulate_block=$(sed -n '/^repopulate_ipset_from_tracking_file() {/,/^}/p' "$SCRIPT")
protected_block=$(sed -n '/^build_protected_ipv4_file() {/,/^}/p' "$SCRIPT")
policy_match_block=$(sed -n '/^ipv4_matches_policy_file() {/,/^}/p' "$SCRIPT")
policy_filter_block=$(sed -n '/^filter_ipv4_records_against_policy() {/,/^}/p' "$SCRIPT")
printf '%s\n' "$protected_block" | grep -q 'ip -4 -o addr show' || fail "rebuild protection does not discover local addresses"
printf '%s\n' "$protected_block" | grep -q 'CSF_ALLOW_FILE' || fail "rebuild protection does not load csf.allow"
printf '%s\n' "$protected_block" | grep -q 'CSF_IGNORE_FILE' || fail "rebuild protection does not load csf.ignore"
printf '%s\n' "$repopulate_block" | grep -q 'ipset restore' || fail "rebuild does not use atomic bulk restore"
printf '%s\n' "$repopulate_block" | grep -q 'protected' || fail "rebuild does not skip local addresses"

sandbox=$(mktemp -d)
trap 'rm -rf "$sandbox"' EXIT
cat > "$sandbox/tracking.log" <<'EOF'
203.0.113.10 # malicious source
10.20.30.40 # stale local self-ban
203.0.113.10 # duplicate source
192.0.2.50 # stale allowlisted source
192.0.2.60 # stale ignored source
999.0.0.1 # malformed source
EOF
printf '%s\n' '192.0.2.50 # trusted client' > "$sandbox/csf.allow"
printf '%s\n' '192.0.2.0/24 # trusted proxy range' > "$sandbox/csf.ignore"

IP_SET_NAME="high_volume_bans"
IP_TRACKING_FILE="$sandbox/tracking.log"
CSF_ALLOW_FILE="$sandbox/csf.allow"
CSF_IGNORE_FILE="$sandbox/csf.ignore"
MAX_BANS=250000

ip() {
    printf '%s\n' '2: eth0    inet 10.20.30.40/24 brd 10.20.30.255 scope global eth0'
}

ipset() {
    printf '%s\n' "$*" >> "$sandbox/ipset-calls.log"
    case "$1" in
        list|del)
            return 0
            ;;
        restore)
            cat > "$sandbox/restore-input.log"
            return 0
            ;;
    esac
    return 1
}

eval "$protected_block"
eval "$policy_match_block"
eval "$policy_filter_block"
eval "$repopulate_block"
rebuild_output=$(repopulate_ipset_from_tracking_file)

verify_rebuild_preserves_caller_ip() {
    local ip="198.51.100.42"
    repopulate_ipset_from_tracking_file >/dev/null
    [ "$ip" = "198.51.100.42" ]
}

verify_rebuild_preserves_caller_ip || fail "rebuild clobbered the caller's local IP variable"

grep -q '^add high_volume_bans 203\.0\.113\.10 -exist$' "$sandbox/restore-input.log" || fail "bulk restore omitted valid tracked IP"
if grep -q '10\.20\.30\.40' "$sandbox/restore-input.log"; then
    fail "bulk restore included assigned local IP"
fi
if grep -Eq '192\.0\.2\.(50|60)' "$sandbox/restore-input.log"; then
    fail "bulk restore included a CSF-protected IP"
fi
[ "$(grep -c '203\.0\.113\.10' "$sandbox/restore-input.log")" -eq 1 ] || fail "bulk restore did not deduplicate tracked IPs"
grep -q '^del high_volume_bans 10\.20\.30\.40 -exist$' "$sandbox/ipset-calls.log" || fail "rebuild did not remove stale live self-ban"
grep -q '^del high_volume_bans 192\.0\.2\.50 -exist$' "$sandbox/ipset-calls.log" || fail "rebuild did not remove stale live allowlisted ban"
grep -q '^del high_volume_bans 192\.0\.2\.60 -exist$' "$sandbox/ipset-calls.log" || fail "rebuild did not remove stale live ignored ban"
printf '%s\n' "$rebuild_output" | grep -q 'Skipped 1 malformed tracking entries' || fail "rebuild did not report malformed entry"
printf '%s\n' "$rebuild_output" | grep -q 'Skipped and removed 3 protected local/allowlisted entries' || fail "rebuild did not report protected entries"

# A failed kernel restore cannot be treated as a successful reload.
before=$(sha256sum "$IP_TRACKING_FILE")
ipset() { if [ "$1" = restore ]; then return 1; fi; return 0; }
if repopulate_ipset_from_tracking_file > "$sandbox/failed-restore"; then
    fail "kernel restore failure was masked"
fi
[ "$(sha256sum "$IP_TRACKING_FILE")" = "$before" ] || fail "failed restore changed tracker"
unset -f ip ipset
rm -rf "$sandbox"
trap - EXIT

whitelist_block=$(sed -n '/^perform_whitelist() {/,/^}/p' "$SCRIPT")
printf '%s\n' "$whitelist_block" | grep -q '/usr/sbin/csf -r' || fail "whitelist block missing csf reload"
printf '%s\n' "$whitelist_block" | grep -q 'repopulate_ipset_from_tracking_file' || fail "whitelist block does not repopulate live ipset after csf reload"

init_block=$(sed -n '/^perform_init() {/,/^}/p' "$SCRIPT")
printf '%s\n' "$init_block" | grep -q '/usr/sbin/csf -r' || fail "init block missing csf reload"
printf '%s\n' "$init_block" | grep -q 'repopulate_ipset_from_tracking_file' || fail "init block does not repopulate live ipset after csf reload"
printf '%s\n' "$init_block" | grep -q 'CSF_REBUILD_LINE' || fail "init block does not persist the rebuild hook"

grep -q -- '--rebuild-live-set' "$SCRIPT" || fail "help/argument parser missing --rebuild-live-set"

grep -q -- '--whitelist-local-addresses' "$SCRIPT" || fail "help/argument parser missing --whitelist-local-addresses"
grep -q '^perform_whitelist_local_addresses()' "$SCRIPT" || fail "missing perform_whitelist_local_addresses helper"
local_whitelist_block=$(sed -n '/^perform_whitelist_local_addresses() {/,/^}/p' "$SCRIPT")
printf '%s\n' "$local_whitelist_block" | grep -q '/usr/sbin/csf -r' || fail "local-address whitelist does not reload CSF"
printf '%s\n' "$local_whitelist_block" | grep -q 'repopulate_ipset_from_tracking_file' || fail "local-address whitelist does not rebuild the live ipset"
printf '%s\n' "$local_whitelist_block" | grep -q 'ip -4 -o addr show' || fail "local-address whitelist does not discover assigned IPv4 addresses"

grep -q '^MAX_BANS=250000$' "$SCRIPT" || fail "MAX_BANS must provide headroom for the tracked ban corpus"
grep -q '^resize_live_ipset()' "$SCRIPT" || fail "missing atomic resize_live_ipset helper"
grep -q '^ensure_live_ipset_capacity()' "$SCRIPT" || fail "missing ensure_live_ipset_capacity helper"
grep -q -- 'resize-live-set:' "$SCRIPT" || fail "argument parser missing --resize-live-set"

resize_block=$(sed -n '/^resize_live_ipset() {/,/^}/p' "$SCRIPT")
printf '%s\n' "$resize_block" | grep -q 'ipset swap' || fail "resize helper does not atomically swap the live set"
printf '%s\n' "$resize_block" | grep -q 'update_persistent_ipset_capacity' || fail "resize helper does not persist the new capacity"

persistence_block=$(sed -n '/^update_persistent_ipset_capacity() {/,/^}/p' "$SCRIPT")
printf '%s\n' "$persistence_block" | grep -q 'CSF_POST_FILE' || fail "capacity persistence helper does not update CSF recreation state"

blacklist_block=$(sed -n '/^perform_blacklist() {/,/^}/p' "$SCRIPT")
printf '%s\n' "$blacklist_block" | grep -q 'ensure_live_ipset_capacity' || fail "blacklist does not repair undersized live sets"
printf '%s\n' "$blacklist_block" | grep -q 'ipv4_matches_policy_file' ||
    fail "blacklist allow check is not CIDR-aware"

blacklist_sandbox=$(mktemp -d)
trap 'rm -rf "$blacklist_sandbox"' EXIT

cat > "$blacklist_sandbox/csf.allow" <<'EOF'
203.0.113.77 # trusted management endpoint
EOF

cat > "$blacklist_sandbox/csf.ignore" <<'EOF'
203.0.113.0/24 # trusted reverse-proxy range
EOF

CSF_ALLOW_FILE="$blacklist_sandbox/csf.allow"
CSF_IGNORE_FILE="$blacklist_sandbox/csf.ignore"
IP_SET_NAME="high_volume_bans"
ensure_setup() { return 0; }
ensure_live_ipset_capacity() { return 0; }
validate_ip() { return 0; }
ipset() {
    fail "protected blacklist request touched ipset"
}

eval "$blacklist_block"
set +e
allowlisted_output=$(perform_blacklist "203.0.113.77" "regression test" 2>&1)
allowlisted_status=$?
set -e

[ "$allowlisted_status" -eq 3 ] ||
    fail "allowlisted blacklist request exited $allowlisted_status instead of 3"
printf '%s\n' "$allowlisted_output" | grep -q 'protected by a local/csf.allow/csf.ignore IPv4 policy' ||
    fail "allowlisted blacklist refusal did not explain the trust-policy match"

set +e
ignored_output=$(perform_blacklist "203.0.113.78" "regression test" 2>&1)
ignored_status=$?
set -e

[ "$ignored_status" -eq 3 ] ||
    fail "ignored blacklist request exited $ignored_status instead of 3"
printf '%s\n' "$ignored_output" | grep -q 'protected by a local/csf.allow/csf.ignore IPv4 policy' ||
    fail "CIDR-ignored blacklist refusal did not explain the trust-policy match"

unset -f ensure_setup ensure_live_ipset_capacity validate_ip ipset perform_blacklist
rm -rf "$blacklist_sandbox"
trap - EXIT

rebuild_block=$(sed -n '/^perform_rebuild_live_set() {/,/^}/p' "$SCRIPT")
printf '%s\n' "$rebuild_block" | grep -q 'ensure_live_ipset_capacity' || fail "rebuild does not repair undersized live sets"

finalization_block=$(sed -n '/^echo "Banned IPs recorded in tracking file:/,$p' "$SCRIPT")
if printf '%s\n' "$finalization_block" | grep -Eq 'restartsrv_httpd|restartsrv_apache_php_fpm|systemctl restart httpd|service httpd restart'; then
    fail "routine log scans must not restart Apache or PHP-FPM"
fi

echo "PASS: csf_ban_wp_login_attackers restores and resizes the live ipset"
