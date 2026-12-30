# Changelog

## Unreleased

- `agent-batch` spreads jobs over all CPUs when the caller's control group has its own CPU limit. `config/systemd/claudegram-turn-cpu.conf` sets that limit for each agent room. Before, every room's browsers queued on CPUs 0–7 while the other 40 stood idle.

- `ffmpeg-agent.sh` keeps ffmpeg started by root on the same eight CPUs as the shared browsers. Five contact sheets at once used 40% less CPU time with identical pictures. Website accounts are not limited.

- Shared Chrome and Playwright MCP launchers now use the same eight logical CPUs for new jobs on a large Linux host. Offline jobs can join them with `agent-batch`.

- `crawler_ban_ignore.py` also keeps Meta's networks out of the automatic bans. Bans there stopped Facebook and Instagram from fetching the pictures of posts.
- `crawler_ban_ignore.py` keeps the published crawlers of Google, Bing, OpenAI, Apple, DuckDuckGo and Perplexity out of the automatic bans. It writes their ranges to `/etc/csf/crawler-networks.conf`, which `csf.ignore` includes. Not an allow list: bad requests are still refused. `csf_ban_wp_login_attackers` lifts existing bans on those addresses at its next run, and its policy check now takes one lookup per range size instead of one per range (61 seconds down to 3 with 190,000 bans on an old server).

- `csf_ban_wp_login_attackers --migrate-lfd-distributed`: check pending work in one pass over the live set, tracker and `csf.deny` before taking the CSF policy locks or copying the tracker. When every recent `LF_DISTATTACK` source is already live, tracked and out of `csf.deny`, the minute job returns in under a second without holding `/var/lock/csf-cidr-promotion.lock` or rewriting the tracker. Also filters protected addresses in one `gawk` pass instead of one process per address.

- `scripts/wp-network-cron/cli.py` runs WordPress with umask 022. It had passed on its own private umask, so files that plugins wrote during scheduled tasks could not be read by the web server (403).

- `devnull_guard.py` now prevents the damage it used to repair. It mounts `/dev/null` onto itself read-only: reading and writing work as before, but `mv`, `cp -a`, `install`, `rm`, `chmod` and `chown` onto it fail, for root too, and the file being moved survives. Skip with `--no-shield`. Take it down with `umount -l /dev/null` after creating `/etc/devnull-guard.disable`.

- `csf_ban_wp_login_attackers`: writers that work at the same moment no longer lose ban records. When the list changed after a command took its copy, the command now puts only its own changed lines into the current list. Writers publish in turn. An address that one side removed and the other rewrote follows the live set. `--clear` still stops instead of merging. A failed command keeps the lines it wanted to change (`changes`), not two full copies of the list. A refused address or a protected one in a batch leaves no folder. In a rehearsal with 114,000 records and 19 writers at once the old tool lost 637 records, the new one none.

- `scripts/wp-network-cron/cli.py` runs the scheduled tasks of every site of a WordPress network that has `DISABLE_WP_CRON` on. It reads what is due from the database and runs one site at a time through WP-CLI, outside the website's PHP pool. It can hold named tasks, start with a few sites, block and log all mail during a catch-up, and `check` exits 1 when a site falls behind.

- `csf_deny_dedupe.py` takes firewall-denial bans out of CSF's small deny list once the large `high_volume_bans` set holds them with one record. The ban never lapses, each run keeps a way back for 30 days, and a failed step puts the old list back. dc3-1 only.

- `wp-cpanel` keeps command-line PHP errors in a private file in the account's home. Before, a failed command run from a site folder wrote into that site's error log and looked like a live website failure. A log chosen with `php -d error_log=...` still wins.

- `csf_ban_wp_login_attackers` can leave shared addresses out of web-word bans. List narrow ranges in `/etc/csf/web_ban_skip.conf` (see `config/web_ban_skip.conf.example`). It is not an allow list: login words still ban, skipped hits are logged in `/var/log/web-ban-skips.log`, and a missing or damaged file changes nothing.

- Configure alert routing locally for both the null device guard and WhitelistMyIP. Set `CLAUDEGRAM_USER_ID` and `CLAUDEGRAM_WAKE_CHAT` in their host environments before updating. An invalid destination leaves the repair or hold intact and records a configuration error.

- Keep existing bans during automatic scans at capacity. Verify additions in the kernel before counting or tracking them. Report rejected candidates privately and return a failure when protection is incomplete.

- Fix WhitelistMyIP review wakes from the headless processor. Set `CLAUDEGRAM_USER_ID` to the verified owner ID in the host's systemd service environment. The processor passes that identity and the loopback production API URL only to the wake subprocess, while keeping the room destination explicit.
- Add `wordfence_feed_ban.py` (Python 3): reads Wordfence blocked-IP feeds from the sites listed in `/etc/wordfence-feed-ban.conf` and bans new public IPv4 sources through `csf_ban_wp_login_attackers --blacklist-file -`, one guarded batch per block type, so bans land in the tracked `high_volume_bans` ipset instead of the capped `csf.deny`. It uses exact membership, skips addresses that are already live, protected by the recursive CSF allow/ignore export, on Cloudflare's edge or local, caps new bans per run (default 2000), serializes with the tracking-writer lock, writes `/var/lib/wordfence-feed-ban/last-run.json` and supports `--dry-run`. Example config, cron and logrotate files are in `config/wordfence-feed-ban/`.
- Rework `wordfence_ban_ips.php` (hosts without Python 3): read sites from the same config file so no real site names live in this public repository; exact IPv4 membership replaces a substring test that treated 1.2.3.4 as banned when 11.2.3.45 was listed; validate public IPv4 sources; treat the helper plugin's empty 200 body as no blocks; add `dryrun=1`; and print nothing when nothing changed, so `| mail -E` sends mail only for real bans or errors.
- Rebuild WhitelistMyIP.com self-service unblocking (server_ops B2003). Since the serafini account moved to dc3-1 on 2026-10-22 it had silently done nothing: the root watcher was never started, and the version-checker lockdown returned 403. The intake endpoint now admits only the whitelistmyip.com host and is data-only. A systemd-triggered root processor (`whitelistmyip_process.py`) re-validates each request from a link-safe spool. It changes nothing for an IP that is not blocked, and holds deliberate bans, attack histories and incomplete evidence for approval. Otherwise it clears CSF, ipset and tracking bans and adds 30-day temp allows for TCP 80/443 only on dc3-1 and dc2-5. It also adds the wp-login GeoIP exception when needed, and emails one report per request. No request text ever reaches a shell. It replaces permanent all-ports `csf.allow` grants.
- Remove `inotify_watch_for_csf_whitelist_requests.sh`, `inotify_watch_for_csf_whitelist_additions.sh` and `whitelist_notify.sh`. The first ran a web-writable file as root with unescaped request fields; the second restarted Apache on every `csf.allow` change; the processor replaces the third.

- Count WordPress login volume from the actual requested login path, excluding login URLs in referrers, user agents and other routes' query strings. This prevents ordinary logged-out background requests from triggering the 100-request login ban.
- Add `config/tmpfiles.d/agentbrowser-tmp.conf` (installed to `/etc/tmpfiles.d/`): a 10-day age cleanup for `/var/lib/agentbrowser/tmp`, where Chrome launched through `chrome-agentbrowser` keeps its per-launch temp directories since `TMPDIR` moved out of `/tmp` (server_ops B1929).
- Add `wake_when_reachable.sh`: a silent scheduler check that queues one ClaudeGram wake the first time an SSH target answers (non-interactive probe with a timeout and strict host keys). First use: the MacBook Pro Node update.
- Add `kernel_fix_watch.sh`: a silent scheduler check that queues one ClaudeGram wake when a kernel CVE fix lands (KernelCare live patch or distro errata), and fails visibly when a check cannot run. First watch: CVE-2026-98432.
- Expose the complete protected IPv4 policy through read-only `--export-protected-ipv4`, so security consumers reuse recursive Includes, advanced filter operands and local-address protections without copying firewall logic.
- Keep the ModSecurity adapter fixture inside its own checkout when invoked from another working directory; cPanel securetmp can prohibit executing fixtures in /tmp.

- Make file blacklists normalize one tracker snapshot, bulk-add once and report every input, with independent live/persistence and bounded session-cleanup results.
- Coordinate all eight tracker writers through file-only locks and exact beforeimage guards; preserve concurrent winners, ownership and private failure evidence without automatic rollback or native replay.
- Add isolated concurrent CLI, recursive-hook, partial-failure, timeout and actual tracker-read-count regressions compatible with the legacy runtime.

- Return failure when a newly inserted manual/batch ban cannot be persisted in the tracker; retain live coverage and state the repair requirement instead of reporting success.

- Protect numeric IPv4/CIDR trust entries in recursive CSF Include files and advanced-filter address operands across scans, blacklist operations, reconciliation, migration, and rebuilds.
- Abort safely when trust policy files cannot be read, Includes cycle, or numeric address entries are malformed; publish the protected inventory only after complete validation.
- Run firewall regression tests against their own checkout by default, with an explicit `SCRIPT` override available for candidate verification.

## 2026-10-03

- Repair missing persistent tracking when a reviewed manual or batch blacklist is already live, preserving existing tracking reasons and uninterrupted firewall coverage.
- Return failure when the persistence repair cannot be written, while retaining protected-address checks and repeated session teardown.

## 2026-09-30

- Treat IPv4 CIDRs in `csf.allow` and `csf.ignore` as authoritative trust policy across automated scans, manual and batch blacklists, LF_DISTATTACK migration, reconciliation, and live-set rebuilds.
- Remove already tracked addresses covered by trusted CIDRs from `high_volume_bans`, preventing shared reverse-proxy ranges such as Cloudflare from becoming persistent false-positive blocks.
- Report CSF deny usage with the same active-entry accounting as the capacity guard, including valid leading-whitespace entries.

## 2026-09-29

- Queue a privacy-safe ClaudeGram server-operations investigation whenever WhitelistMyIP processes a client request, carrying the pre-reconciliation firewall evidence needed to explain the original block and eliminate false-positive detectors.
- Collapse repeated requests for the same IP into one investigation over ten minutes and retain email as a fallback if wake delivery is unavailable.

## 2026-09-28

- Preserve local and remote `high_volume_bans` membership and tracking reasons in WhitelistMyIP notification emails before allowlist reconciliation erases the transient deny evidence.
- Validate the requested IPv4 address before running firewall evidence checks or sending the notification.

## 2026-09-22

- Explain how to replace literal JSON-escaped `\n` separators with real newline-delimited input when `--blacklist-file` rejects a malformed batch.

## 2026-09-18

- Restrict the Apache `AH01071` detector to the actual `Primary script unknown` missing-file message so ordinary PHP application errors cannot count as probes.
- Stop promoting non-blocking OWASP ModSecurity warning IDs into persistent IP bans; disruptive custom rules and high-confidence request signatures remain enforced.
- Extract one validated source address per matched log event, preferring Apache's client metadata and ignoring duplicate remote fields or IPv4 values embedded in request data.

## 2026-09-17

- Preserve complete multiword attack signatures during log scanning, preventing legitimate substrings such as Jetpack's `grunion.css` from matching the `union select` detector.
- Deduplicate cPanel log aliases by device/inode so hard-linked domlogs cannot multiply one request into a threshold-crossing violation count.
- Make exact local, `csf.allow`, and `csf.ignore` IPv4 entries authoritative over `high_volume_bans` during scans and rebuilds, with a restart-free `--reconcile-allowlist` repair command.
- Reject exact `csf.allow` and `csf.ignore` entries at the central manual/batch blacklist boundary and the LF_DISTATTACK migration path so delegated callers cannot recreate protected bans.

## 2026-09-13

- Add read-only `--check-ip` output for live ipset, tracking, exact CSF deny, parent `/24`, and exact CSF allow coverage during incident response.

## 2026-09-12

- Add `--unblacklist` to reverse a tracked high-volume false-positive deny without creating an overly broad `csf.allow` trust entry.
- Clarify that `--blacklist-file` accepts bare IPv4 addresses one per line and one shared message argument.

## 2026-09-07

- Add `--blacklist-file` for preflighted, deduplicated batch containment from a file or stdin, with complete processing and an explicit partial-failure summary.
- Reject IPv4 addresses with out-of-range octets before firewall or tracking mutations.

## 2026-08-22

- Add a lock-protected `LF_DISTATTACK` migration that establishes persistent `high_volume_bans` coverage before selectively removing evictable exact-IP CSF entries, preserves protected and unrelated policy, and rolls back on any live-firewall failure.
- Set an explicit cron-safe system `PATH` so scheduled runs can always reach `ipset`, CSF, and other administrative binaries.

## 2026-07-27

- Add lock-protected, rollback-safe CSF `/24` promotion that establishes live parent coverage before removing child bans, refuses capacity-evicting changes, and verifies the final policy and firewall state.

## 2026-07-25

- Match `csf.allow` entries by their exact IP field, return a distinct failure status for protected blacklist targets, and print the exact removal-and-retry remedy so callers cannot report a skipped ban as successful.

## 2026-07-24

- Add a lock-protected ModSecurity adapter that reads the client IP from the CGI environment, replacing ineffective `exec` commands that attempted to pass arguments directly.

## 2026-07-20

- Preserve caller-local IP variables while rebuilding `high_volume_bans`, so whitelist/unblock completion output retains the target IP.

## 2026-07-17

- Persist `high_volume_bans` across CSF rebuilds by replaying its tracking file from `csfpost.sh`.
- Bulk-restore tracked bans, deduplicate entries, and exclude assigned local IPv4 addresses from replay.
- Add safe live-set resizing and local-address cleanup commands with regression coverage.

## 2026-10-27 — Match WP-CLI to the site PHP on dc3-1

The cPanel-aware `wp-cpanel` launcher selects the current WordPress root's PHP
for ordinary WP-CLI commands. This prevents PHP 8.2 Composer platform failures
on sites served by PHP 8.5, while retaining explicit PHP overrides and the
unmodified vendor PHAR/self-update target.
