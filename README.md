# Useful Server Scripts

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Bash](https://img.shields.io/badge/bash-4.0+-green.svg)](https://www.gnu.org/software/bash/)
[![Platform](https://img.shields.io/badge/platform-Linux-lightgrey.svg)](https://www.linux.org/)
[![Security](https://img.shields.io/badge/security-firewall-red.svg)](scripts/csf_ban_wp_login_attackers)
[![CSF Compatible](https://img.shields.io/badge/CSF-compatible-orange.svg)](https://configserver.com/cp/csf.html)
[![Maintenance](https://img.shields.io/badge/maintained-yes-brightgreen.svg)](https://github.com/gserafini/useful-server-scripts/commits/master)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](#contributing)

A collection of battle-tested bash scripts for Linux server administration, with a focus on security hardening, WordPress management, and cPanel/WHM server maintenance.

**Author**: Gabriel Serafini ([gserafini@gmail.com](mailto:gserafini@gmail.com))

## Table of Contents

- [Overview](#overview)
- [Security Warning](#security-warning)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Scripts](#scripts)
  - [csf_ban_wp_login_attackers](#csf_ban_wp_login_attackers)
  - [svn_add_remove](#svn_add_remove)
  - [get_nameservers.sh](#get_nameserverssh)
  - [ban_ips.sh](#ban_ipssh)
  - [fix_permissions](#fix_permissions)
  - [Other Utility Scripts](#other-utility-scripts)
- [License](#license)
- [Contributing](#contributing)

## Overview

This repository provides production-ready scripts for system administrators managing:

- **WordPress Servers**: Automated security monitoring and IP blocking
- **cPanel/WHM Environments**: Domain management and account maintenance
- **SVN-Managed Sites**: Version control workflow automation
- **General Server Security**: Rootkit scanning, permission fixes, process management

These scripts are designed to be installed system-wide and run with root privileges, typically via cron jobs or manual administrative tasks.

## Security Warning

**⚠️ CRITICAL: These scripts modify production firewall rules and system configurations.**

- All scripts require **root/sudo privileges**
- Scripts modify **live firewall rules** and can affect server connectivity
- Always test in a VM or staging environment first
- Review all scripts before running them on production systems
- Keep backups of firewall configurations before making changes
- The `--init` and `--clear` operations for csf_ban_wp_login_attackers are particularly sensitive

**Use at your own risk. Always understand what a script does before executing it.**

## Requirements

### Core Dependencies

- Linux server (tested on RHEL/CentOS and Debian/Ubuntu)
- Bash 4.0 or higher
- Root access

### Script-Specific Dependencies

| Script | Dependencies |
|--------|-------------|
| csf_ban_wp_login_attackers | `ipset`, `iptables`, `csf`, `whois`, `conntrack-tools` (optional), Apache logs |
| get_nameservers.sh | `dig`, `whois`, `/etc/userdomains` (cPanel) |
| ban_ips.sh | `csf`, `geoiplookup` |
| svn_add_remove | `svn` (Subversion) |
| commit_htaccess_files.sh | `svn`, `/etc/trueuserowners` (cPanel) |
| chkrootkit_output_clean | `chkrootkit` |

**Installing conntrack-tools** (recommended for csf_ban_wp_login_attackers):

```bash
# RHEL/CentOS
sudo yum install -y conntrack-tools ipset

# Debian/Ubuntu
sudo apt-get install -y conntrack ipset
```

## Installation

### Automated Installation (Recommended)

Clone the repository and run the install script:

```bash
git clone https://github.com/gserafini/useful-server-scripts.git
cd useful-server-scripts/
sudo ./install.sh
```

The install script will:

- Create symlinks for all scripts in `/usr/local/bin/`
- Detect and update existing symlinks
- Provide a summary of what was installed
- Show next steps for setup

### Manual Installation

Alternatively, you can manually symlink scripts to `/usr/local/bin/`:

```bash
cd useful-server-scripts/
for f in `ls scripts/` ; do sudo ln -s $PWD/scripts/$f /usr/local/bin/$f ; done
```

Both methods make all scripts available system-wide as commands (e.g., `sudo csf_ban_wp_login_attackers --init`).

## Quick Start

### For WordPress Security (csf_ban_wp_login_attackers)

1. **Install dependencies**:

   ```bash
   sudo yum install -y ipset conntrack-tools  # or apt-get on Debian/Ubuntu
   ```

2. **Initialize the system** (one-time setup):

   ```bash
   sudo csf_ban_wp_login_attackers --init
   ```

3. **Test a manual ban**:

   ```bash
   sudo csf_ban_wp_login_attackers --blacklist 1.2.3.4 "Test ban"
   ```

4. **Set up automated scanning** (add to root's crontab):

   ```bash
   # Run every 5 minutes
   */5 * * * * /usr/local/bin/csf_ban_wp_login_attackers
   ```

5. **Generate abuse reports**:

   ```bash
   sudo csf_ban_wp_login_attackers --abuse 1.2.3.4
   ```

### For SVN WordPress Management

In a WordPress directory managed by SVN:

```bash
svn_add_remove
```

Follow the interactive prompts to schedule additions/deletions.

### For cPanel Domain Information

```bash
# Human-readable output
get_nameservers.sh

# TSV format for spreadsheets
get_nameservers.sh --csv
```

## Scripts

### csf_ban_wp_login_attackers

**Primary script**: High-performance IP banning system using IPSET and CSF firewall integration.

**Purpose**: Automatically scan Apache logs for malicious activity (wp-login brute force, shell probes, ModSecurity violations) and ban offending IPs at the kernel level using IPSET.

**Key Features**:

- Handles 50,000+ bans efficiently using IPSET
- Integrates with CSF firewall via `/etc/csf/csfpost.sh`
- Replays the persistent tracking file automatically after every CSF rebuild
- Excludes assigned local, `csf.allow`, and `csf.ignore` IPv4 addresses from replay
- Refuses manual, batch, delegated, and LF_DISTATTACK migration bans for exact `csf.allow` or `csf.ignore` IPv4 entries
- Preserves complete multiword signatures, scans each hard-linked cPanel log only once, and counts one validated source IP per matched event
- Treats only precise missing-script messages and high-confidence blocking signatures as ban triggers, not generic PHP errors or non-blocking OWASP warnings
- Terminates existing connections when banning (requires conntrack-tools)
- Supports safe ModSecurity `exec` bans through a no-argument CGI adapter
- Generates abuse evidence reports with WHOIS integration
- Supports manual whitelist/blacklist management
- Automatic scans retain existing bans under capacity pressure. Repeated sources use no extra slots. On a full set or failed kernel insertion or readback, the scan keeps verified additions, exits nonzero, logs an error and saves the latest rejected candidates next to the tracker in a private file ending in `.last-rejected`. Review the ledger, live membership, tracker, trust policy and memory before retrying or increasing capacity. Allowlist reconciliation and deliberate removals still apply. A successful automatic scan atomically writes `.last-scan` beside the tracker with the start and end epoch seconds and verified new count. Partial failures do not advance this receipt.

#### Setup & Configuration

**One-time initialization** (creates IPSET table and firewall rules):

```bash
sudo csf_ban_wp_login_attackers --init
```

This creates:

- IPSET table named `high_volume_bans`
- iptables DROP rule in `/etc/csf/csfpost.sh`
- post-rebuild replay command in `/etc/csf/csfpost.sh`
- Tracking file at `/etc/csf/ipset_tracking_high_volume_bans.log`

#### Batch persistence and concurrent writers

`--blacklist-file` validates all nonempty inputs before setup or firewall work, canonicalizes IPv4 addresses, and reports each original input line, including duplicates, protected addresses and errors. It loads protected policy once and normalizes one private tracker snapshot once. Duplicate tracker rows keep the first permanent (`DO NOT DELETE`) reason when present; unrelated comments and unique reasons remain. Unsupported tracker rows stop the batch before its native add.

There are **two complete reads of the live tracker**, independent of batch size: the snapshot copy and a final SHA-256 beforeimage guard. Parsing/normalization happens once on the private snapshot. One `ipset restore` is attempted, followed by individual live membership checks. A native restore error can leave later commands unattempted; it is never replayed automatically. Only verified members receive missing persistent entries. The result for every input separates live/persistence qualification from session-cleanup status. Existing single-IP syntax and existing reasons remain supported.

All eight tracker writer families use a stable private sidecar lock for snapshot/publication: blacklist, distributed-LFD migration, unblacklist, protected reconciliation, local whitelist, initialization, clear, and automatic scan. Publication checks canonical path, device/inode, owner/group, link count, mode, size, timestamps and SHA-256; it atomically renames a same-filesystem candidate while preserving owner/group/mode. Symlinks, multiple links and foreign ownership are refused. Setup, kernel actions and recursive CSF reload hooks run outside this lock. A stale writer stops rather than overwriting another writer. This is file-publication protection, **not an atomic firewall transaction**. External editors must honor the sidecar lock; an uncoordinated write after the final guard is outside this protocol.

Kernel success followed by persistence failure returns nonzero and retains a root-private transaction directory with source/planned afterimage, hashes, metadata, native results and per-input failure receipt. Do not roll back or retry automatically: concurrent changes and live coverage must be reviewed first. Successful transactions discard their own known temporary files. The automatic scanner retains its existing native kernel planner; this change guards its tracker publication and reports unqualified kernel-plan outcomes rather than asserting every kernel operation succeeded.

Batch session cleanup has a ten-second aggregate scheduling budget and a two-second native KILL timeout per attempted IP. After the budget, remaining cleanup is explicitly `deferred_budget`, with no background leftovers. Exit 124/137 means bounded timeout; other unexpected exits are errors. Invoking cleanup does not prove active connections closed. Coverage and persistence remain independently reported. The runtime uses installed Bash/coreutils/flock/gawk, including legacy Bash 4.1/coreutils 8.4; Python and strace are fixture-test dependencies only.

Run only the isolated fixtures in a new private directory, never a live ban to test this feature:

```bash
fixture_dir=$(mktemp -d "$PWD/.fixture-run.XXXXXX")
chmod 700 "$fixture_dir"
TMPDIR="$fixture_dir" python3.12 -B -m unittest discover -s tests -p 'test_tracking_*.py'
TMPDIR="$fixture_dir" python3.12 -B tests/test_csf_blacklist_batch.py
TMPDIR="$fixture_dir" python3.12 -B tests/test_batch_cleanup.py
```

#### Daily Operations

**Manual IP management**:

```bash
# Ban an IP
sudo csf_ban_wp_login_attackers --blacklist 1.2.3.4 "Brute force wp-login"
# Alias: --block

# Ban a reviewed list after validating the entire input before any mutation
sudo csf_ban_wp_login_attackers --blacklist-file campaign-ips.txt "Distributed crawler campaign"

# One private tracker normalization, one native ipset restore, one guarded publication.
# Inspect every BATCH_INPUT disposition; nonzero may leave verified live coverage.
# Never blindly retry a partial failure: inspect the retained private evidence first.

# Read the reviewed list from stdin
printf '%s\n' 1.2.3.4 5.6.7.8 | sudo csf_ban_wp_login_attackers --blacklist-file - "Distributed crawler campaign"

# Reverse this tool's false-positive deny without globally allowlisting the IP
sudo csf_ban_wp_login_attackers --unblacklist 1.2.3.4 "Reviewed false positive"

# Inspect exact live, tracked, CSF deny, and CSF allow coverage without mutation
sudo csf_ban_wp_login_attackers --check-ip 1.2.3.4

# Whitelist an IP (adds to /etc/csf/csf.allow)
sudo csf_ban_wp_login_attackers --whitelist 1.2.3.4 "Trusted admin"
# Alias: --unblock

# Remove sources protected by local or CSF numeric trust policy from live/tracked bans
# without restarting or reloading CSF
sudo csf_ban_wp_login_attackers --reconcile-allowlist

# Clear all bans (DANGEROUS - requires confirmation)
sudo csf_ban_wp_login_attackers --clear
```

Numeric trust policy covers exact IPv4 addresses and CIDRs in `csf.allow` and
`csf.ignore`, recursive `Include` files, and numeric address operands in `s=` or
`d=` advanced-filter fields. Ports, owner fields, comments, IPv6, and hostnames
do not add IPv4 protection; this helper performs no DNS lookups. Address operands
conservatively protect the whole address/range regardless of port or direction;
standalone `s=`/`d=` address fields also receive this protection, without claiming
to validate a complete CSF rule.

CSF documents absolute Include paths with no trailing comments. The protection
helper also accepts relative paths resolved against the including file's directory
as a conservative extension. An Include must name one literal, unquoted path;
trailing comments are rejected. Missing/unreadable files (including either root
file), include cycles, and malformed numeric IPv4/CIDR entries abort the operation
before a partial policy can be used. The builder publishes only after validation;
on failure its output stays unchanged, including an already empty output. Builder
destinations must be regular private temporary files (or absent); symlinks and
directories are rejected.

**Automated scanning** (default mode, no flags):

```bash
sudo csf_ban_wp_login_attackers
```

Scans default log paths and bans IPs matching keyword patterns. Add to cron:

```bash
*/5 * * * * /usr/local/bin/csf_ban_wp_login_attackers
```

**ModSecurity persistent bans**:

ModSecurity 2.x executes external programs without command-line arguments. Rules
must call `modsecurity_persistent_blacklist` directly and rely on the CGI
`REMOTE_ADDR` environment variable:

```apache
SecRule REQUEST_URI "@rx malicious-pattern" \
  "phase:1,id:999999,deny,status:403,exec:'/usr/local/useful-server-scripts/scripts/modsecurity_persistent_blacklist'"
```

The adapter validates the client IPv4 address, serializes concurrent burst
matches, and invokes `csf_ban_wp_login_attackers --blacklist` through the
existing sudo policy.

**Custom log paths**:

```bash
sudo csf_ban_wp_login_attackers --logs "/var/log/apache2/access.log /var/log/nginx/access.log"
```

#### Abuse Reporting (Read-Only)

These commands generate evidence for reporting abuse to ISPs. They don't modify firewall state.

**Basic report** (default threshold: 100 keyword matches):

```bash
sudo csf_ban_wp_login_attackers --abuse 1.2.3.4
```

**Report with email draft** (includes WHOIS abuse contact lookup):

```bash
sudo csf_ban_wp_login_attackers --abuse-email --abuse 1.2.3.4
```

**Time-limited report** (last 7 days):

```bash
sudo csf_ban_wp_login_attackers --abuse-days 7 --abuse 1.2.3.4
```

**Custom threshold** (50 hits instead of 100):

```bash
sudo csf_ban_wp_login_attackers --abuse-min 50 --abuse 1.2.3.4
```

**Date range filtering**:

```bash
sudo csf_ban_wp_login_attackers --abuse-since "2025-10-01" --abuse-until "2025-10-15" --abuse 1.2.3.4
```

**Raw log search** (grep wrapper):

```bash
sudo csf_ban_wp_login_attackers --raw-grep '1.2.3.4'
# Alias: --raw-search
```

#### All Command-Line Options

| Flag | Description |
|------|-------------|
| `--init` | Initialize IPSET table and CSF integration (one-time setup) |
| `--rebuild-live-set` | Bulk-replay tracked bans while excluding local and CSF-protected IPv4 addresses/CIDRs |
| `--reconcile-allowlist` | Remove local and `csf.allow`/`csf.ignore` protected IPv4 addresses/CIDRs from live and tracked bans without a CSF reload |
| `--resize-live-set MAX` | Atomically resize the live set and persist its capacity |
| `--whitelist-local-addresses` | Remove assigned local addresses from bans and persist them in `csf.allow` |
| `--blacklist IP [MSG]` | Manually ban an IP (alias: `--block`); refuses exact `csf.allow` and `csf.ignore` entries |
| `--blacklist-file FILE|- [MSG]` | Preflight a file/stdin list, normalize the tracker once, bulk-add eligible IPs and itemize every input |
| `--unblacklist IP [MSG]` | Remove an exact IP from `high_volume_bans` and its tracking file without adding it to `csf.allow` or changing independent CSF deny policy |
| `--check-ip IP` | Report exact live ipset, tracking, CSF deny, parent `/24`, and CSF allow coverage without mutation |
| `--promote-cidr CIDR [MSG]` | Atomically replace covered CSF child bans with a canonical IPv4 `/24`; refuses unsafe capacity changes and rolls back on failure. Waits up to 30 seconds for another CSF policy change (`CSF_PROMOTE_LOCK_WAIT`) |
| `--migrate-lfd-distributed` | Preserve recent LFD `LF_DISTATTACK` blocks in `high_volume_bans`, then atomically remove only their evictable exact-IP CSF entries |
| `--whitelist IP [MSG]` | Remove IP from bans and add to CSF allow list (alias: `--unblock`) |
| `--clear` | Flush all bans from IPSET and tracking file (DANGEROUS) |
| `--logs "PATH1 PATH2"` | Override default log paths to scan |
| `--abuse IP [MIN_HITS]` | Generate abuse report (alias: `--abuse-report`) |
| `--abuse-min N` | Set default minimum hits for abuse reports |
| `--abuse-days N` | Restrict search to last N days (best-effort) |
| `--abuse-since STRING` | Filter logs by start date substring |
| `--abuse-until STRING` | Filter logs by end date substring |
| `--abuse-email` | Include WHOIS lookup and draft email in report |
| `--raw-grep STRING` | Search all logs for string (alias: `--raw-search`) |

#### Configuration Variables (in script)

Edit these at the top of the script if needed:

- `IP_SET_NAME`: IPSET table name (default: `high_volume_bans`)
- `MAX_BANS`: Maximum IPs in IPSET (default: 250,000)
- `MAX_PERMANENT_BANS`: Maximum automatic permanent labels (default: 5,000). The threshold does not trigger eviction.
- `MAX_VIOLATION_COUNT`: Threshold for permanent bans (default: 20 hits)
- `DEFAULT_LOG_PATHS`: Apache log locations to scan

#### Implementation Notes

- Reports are **non-destructive** - they read logs and write evidence to `/tmp`
- Date-range handling is **best-effort** based on log timestamp formats
- WHOIS abuse contact lookup is **heuristic** - always verify before emailing
- Requires **CSF installed** and configured before `--init`
- **conntrack-tools** optional but recommended for immediate session termination

---

### svn_add_remove

**Purpose**: Interactive SVN workflow helper for WordPress sites.

**Use Case**: After WordPress auto-updates, quickly schedule new/modified/removed files for SVN commit.

**What it does**:

1. Runs `svn status` to find unknown (`?`) and missing (`!`) files
2. Excludes cache files and error logs
3. Prompts to schedule additions and deletions
4. Handles replaced resources (`~`)
5. Fixes file ownership when run as root

**Usage**:

```bash
cd /path/to/wordpress
svn_add_remove
```

Follow interactive prompts to review and schedule changes.

**Requirements**: Subversion (`svn`)

---

### get_nameservers.sh

**Purpose**: Extract domain information for all accounts on a cPanel/WHM server.

**What it does**:

- Reads `/etc/userdomains` (cPanel's domain-to-user mapping)
- Filters for top-level domains (excludes subdomains)
- Queries DNS for A records using `dig`
- Performs WHOIS lookups for registrar and nameservers
- Groups output by cPanel user

**Usage**:

```bash
# Human-readable grouped output
get_nameservers.sh

# TSV format (tab-separated for spreadsheets)
get_nameservers.sh --csv
```

**Output includes**:

- Domain name
- IP address(es)
- Registrar
- Nameservers

**Requirements**: `dig`, `whois`, cPanel environment (`/etc/userdomains`)

---

### ban_ips.sh

**Purpose**: Bulk ban IPs from copy-pasted lists using CSF.

**What it does**:

1. Accepts multi-line input (paste IPs, press Enter, then Ctrl+D)
2. Extracts IPs using regex (handles various formats)
3. Performs GeoIP lookup for each IP
4. Bans via CSF with geographic metadata

**Usage**:

```bash
ban_ips.sh
# Paste IPs (one per line or mixed text)
# Press Ctrl+D to process
```

**Requirements**: `csf`, `geoiplookup`

---

### fix_permissions

**Purpose**: Recursively fix file and directory permissions for web files.

**What it does**:

- Sets files (`.php`, `.js`, `.png`, `.jpg`, `.jpeg`, `.txt`, `.css`) to `644`
- Sets directories to `755`
- Defaults to current directory or accepts path argument

**Usage**:

```bash
# Fix current directory
fix_permissions

# Fix specific path
fix_permissions /home/user/public_html
```

**Use Case**: After manual file uploads or ownership issues.

---

### Other Utility Scripts

#### CPU limits for background work

The shared Chrome and Playwright MCP launchers run through `agent-batch`. To put a whole
build or offline video job on the same CPUs, use `agent-batch COMMAND [ARG ...]`, for example
`agent-batch npm run build`. This requires Linux and Python 3 with affinity support.
The helper must be installed beside both launcher scripts. Use the normal installer for the CLI symlink.

`agent-batch` lets a job use eight CPUs, so programs that size their thread pools by CPU count stay
reasonable. Children inherit the same set. Which eight depends on the caller:

- **The caller's control group has its own CPU limit:** any eight, spread over the host. The limit is
  the budget. Work over it waits inside the group and does not count toward the load average.
- **No such limit:** the shared group 0–7. This caps CPU use, but jobs queue behind each other there
  and the queue counts as load.

A caller restricted to eight or fewer CPUs keeps its set. A larger restriction uses its overlap with
0–7, or its first eight IDs if disjoint. A program can change its own affinity. Existing work is not
affected.

`config/systemd/claudegram-turn-cpu.conf` is the limit for services that each run one agent room: 12 of
48 CPUs, with a low share so websites go first. Twelve browser tests at once took 8.8 seconds each with
it and 13.6 seconds in the shared group, and added about a third of the load.

`ffmpeg-agent.sh` sends plain `ffmpeg` commands through `agent-batch` when root starts them. ffmpeg opens
threads for every CPU it may use, so a few contact sheets or encodes at once can fill a server. Other
accounts, such as a website converting an upload, keep every CPU. To install it, move the real program
to `/usr/local/libexec/ffmpeg` and point `/usr/local/bin/ffmpeg` at the script. Later updates replace
only the libexec file. To undo it, run `mv -f /usr/local/libexec/ffmpeg /usr/local/bin/ffmpeg`.

Run `python3 -B tests/test_agent_batch.py` and both browser wrapper tests. On a graphics host,
verify actual browser, renderer and GPU thread masks during a sandboxed WebGL draw. The
parent process alone can miss a worker that independently selects other CPUs.

#### commit_htaccess_files.sh

Auto-commits modified `.htaccess` files across all cPanel accounts to SVN, then fixes ownership.

**Requirements**: `svn`, cPanel environment (`/etc/trueuserowners`)

```bash
sudo commit_htaccess_files.sh
```

---

#### chkrootkit_output_clean

Runs `chkrootkit -q` and filters known false positives (e.g., cPanel's port 465).

**Requirements**: `chkrootkit` installed at `/usr/local/src/chkrootkit`

```bash
chkrootkit_output_clean
```

---

#### kill_long_php.sh

Kills all PHP processes running longer than 1 hour.

**Usage**:

```bash
sudo kill_long_php.sh
```

**Use Case**: Terminate runaway PHP scripts consuming resources.

---

#### Private notification settings

For both the null device guard and the WhitelistMyIP processor, configure the verified
owner's numeric `CLAUDEGRAM_USER_ID` and the negative group ID `CLAUDEGRAM_WAKE_CHAT`
locally before deployment. Put the settings in the guard's root cron environment
and the processor's systemd service environment. Keep customer names, host identifiers
and room IDs out of the public source, examples and test data.

Run `scripts/devnull_guard.py` every minute as root. It repairs `/dev/null` and keeps
it mounted onto itself read-only, so reading and writing work but `mv`, `cp -a`, `rm`,
`chmod` and `chown` onto it fail. `touch /dev/null` fails too. To take the mount down,
create `/etc/devnull-guard.disable`, then run `umount -l /dev/null`. Use `--no-shield`
to repair only, and `--no-wake` to repair without sending alerts. Check the log for notification errors. Verify with
`unshare -m --propagation private python3.12 tests/test_devnull_guard.py` as root on a filesystem that supports
temporary device nodes. Never change the live null device to test the repair.

#### WhitelistMyIP.com self-service unblocking (`whitelistmyip_process.py`)

A client whose network our firewall blocked can restore their own access at
https://whitelistmyip.com/. That site (Namecheap `server182.web-hosting.com`, calling
from `198.54.114.2`; the site itself is `198.54.116.2`) calls
`serafinistudios.com/version-checker/whitelist_ip.php` with the visitor's IP,
name, email and website (server_ops B2003).

- **Intake.** `config/whitelistmyip/whitelist_ip.php` validates the request and
  writes one `0600` JSON file to `/home/serafini/whitelistmyip-spool/`. It
  returns the `{"success": bool}` shape the site expects and never runs a
  command. `config/whitelistmyip/version-checker.htaccess` admits only those two
  addresses as the real TCP peer (`CONN_REMOTE_ADDR`, so a relayed `X-Forwarded-For`
  cannot impersonate it) and keeps the rest of version-checker denied (B1587).
- **Trigger.** `whitelistmyip-process.path` starts the processor as root when a
  request appears; `whitelistmyip-process.timer` sweeps every 15 minutes.
- **Spool safety.** The processor opens the spool without following links,
  checks its owner and mode, and handles one file at a time. Each request is
  recorded before its file is removed, with at most 20 per run.
- **Evidence.** It re-validates every field and records the block evidence on
  dc3-1 and dc2-5: CSF deny and covering ranges, temp bans and allows,
  `high_volume_bans` set and tracking, CSF blocklists, Imunify360.
- **Not blocked: no firewall change.** The one exception is an Apache wp-login
  GeoIP exception (`Allow from IP` in `/root/csf_whitelist_ips.conf`, behind a
  passing `apachectl -t`) when that server's GeoIP data does not place the IP in
  the US.
- **What a client may lift.** Blocks our automation placed: lfd counts from
  `mod_security`, `cpanel`, `smtpauth`, `imapd`, `pop3d` and `ftpd`, and scanner
  bans with fewer than 20 violations.
- **Held for Gabriel.** Anything a person or a security sweep placed, a denied
  range, an external blocklist, an exploit signature, SSH brute force, 20+
  violations, or evidence that could not be read.
- **Unblocking.** It runs `csf -dr`, `csf -trd` (other temp allows survive) and
  `csf_ban_wp_login_attackers --unblacklist`, then adds 30-day `csf -ta` allows
  for TCP 80 and 443 inbound only. `ALLOWIN` outranks every ban, so the sites
  stay reachable, while mail, cPanel and SSH keep their brute-force protection.
  There is never a permanent all-ports `csf.allow` entry.
- **dc2-5.** It gets the same steps over SSH, receiving only the validated IP and
  an inert-ASCII comment, each shell-quoted and re-checked there.
- **Notification.** Gabriel gets one email per request (`[WhitelistMyIP.com] IP
  unblocked for NAME`, or "was not blocked", HELD or refused). When something
  was actually blocked, The Watcher gets a ClaudeGram wake to investigate the
  original block. The wake marks client text as untrusted and never asks the
  agent to approve. Repeats within 10 minutes are quiet; each IP is limited to
  5 processed requests a day, and at most 30 requests an hour may change
  anything. Emails about requests that changed nothing are capped at 10 an
  hour. If the spool becomes unusable or the processor fails, Gabriel gets an
  alert email, at most once every 6 hours.

```bash
whitelistmyip_process.py --status            # last 10 requests and any held ones
sudo whitelistmyip_process.py --dry-run      # read the spool, change nothing
sudo whitelistmyip_process.py --approve 1795000000-0123456789abcdef
journalctl -u whitelistmyip-process.service -n 50
```

Install on dc3-1:

```bash
install -d -o serafini -g serafini -m 0700 /home/serafini/whitelistmyip-spool
ln -s "$PWD/scripts/whitelistmyip_process.py" /usr/local/bin/whitelistmyip_process.py
install -m 0644 config/systemd/whitelistmyip-process.{service,path,timer} /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now whitelistmyip-process.path whitelistmyip-process.timer
install -o serafini -g serafini -m 0644 config/whitelistmyip/whitelist_ip.php \
  /home/serafini/public_html/version-checker/whitelist_ip.php
install -o serafini -g serafini -m 0644 config/whitelistmyip/version-checker.htaccess \
  /home/serafini/public_html/version-checker/.htaccess
```

Tests: `TMPDIR=$HOME/.cache python3.12 -B tests/test_whitelistmyip_process.py`
and `tests/test_whitelistmyip_endpoint.py` (the second needs a PHP CLI).

The previous design (`inotify_watch_for_csf_whitelist_requests.sh`,
`inotify_watch_for_csf_whitelist_additions.sh` and `whitelist_notify.sh`) was
removed for four reasons. Its root loop executed a web-written file with bash,
with the website and email fields reaching that shell unescaped. The endpoint
accepted calls from anywhere. Every requester got a permanent all-ports
`csf.allow` entry. The second loop restarted Apache on every `csf.allow` change.

---

#### restart_sshd.sh

Simple wrapper to restart SSH daemon.

---

#### rm_old_logs

Removes old log files (implementation TBD - check script for details).

---

#### ssh_count.sh

Counts active SSH connections.

---

## License

This project is licensed under the **MIT License** - see the [LICENSE](LICENSE) file for details.

Copyright (c) 2014 Gabriel Serafini

## Contributing

Contributions are welcome! Please:

1. **Test thoroughly** in a VM/staging environment
2. **Document changes** in commit messages
3. **Follow existing code style** (bash best practices, shellcheck compliance)
4. **Add usage examples** for new scripts or flags
5. **Update README.md** if adding new scripts or features

**Bug Reports**: Open an issue with reproduction steps and environment details.

**Security Issues**: Email [gserafini@gmail.com](mailto:gserafini@gmail.com) directly for security vulnerabilities.

---

**Repository**: [https://github.com/gserafini/useful-server-scripts](https://github.com/gserafini/useful-server-scripts)

**Built with assistance from**: Gemini Advanced (for csf_ban_wp_login_attackers and get_nameservers.sh)

### Room in CSF's deny list (dc3-1)

LFD writes a row to `/etc/csf/csf.deny` for every address it bans, and that list has a
fixed limit. Nearly all firewall-denial bans are also in the `high_volume_bans` set, which
has five times the room and drops the visitor earlier. `scripts/csf_deny_dedupe.py` says
which rows are only duplicates; `--apply` moves them out, and `--undo DIR` puts one run's
rows back. It never writes the large set or its record. Run it daily.

Test: `python3.12 -m unittest tests/test_csf_deny_dedupe.py` (made-up lists, no firewall).

### Search crawlers and automatic bans

A real crawler that follows a bad link looks like an attacker for one request, and a ban then hides your sites from
that search engine. `scripts/crawler_ban_ignore.py` writes the ranges that Google, Bing, OpenAI, Apple, DuckDuckGo and Perplexity publish to
`/etc/csf/crawler-networks.conf`. LFD and `csf_ban_wp_login_attackers` read them through `csf.ignore`, so they stop
banning those addresses, and the ban tool lifts bans it already has. Requests that break a rule are still refused.
Set it up once, then run it daily (`--also root@host:port` keeps a second server the same):

    touch /etc/csf/crawler-networks.conf
    echo "Include /etc/csf/crawler-networks.conf" >> /etc/csf/csf.ignore
    crawler_ban_ignore.py --apply --restart-lfd    # the daily run leaves out --restart-lfd

Meta publishes no list, so its own networks are in the script. Facebook and Instagram fetch the picture of every post
from there: a ban makes posts fail with "Only photo or video can be accepted as media type".

Test: `python3.12 tests/test_crawler_ban_ignore.py` (made-up lists, no firewall).

### Scheduled tasks for a WordPress network (`scripts/wp-network-cron`)

With `DISABLE_WP_CRON` on, every site of a network needs an outside trigger. A request to one site's `wp-cron.php` runs only that
site. `cli.py` runs them all, as the account that owns the site, from one line in `/etc/cron.d`:

```
*/10 * * * * ACCOUNT /usr/bin/python3.12 -I /usr/local/useful-server-scripts/scripts/wp-network-cron/cli.py --path /home/ACCOUNT/public_html run
```

- `list` shows what is due per site and changes nothing. `check` exits 1 when a site's tasks are more than 90 minutes late or keep failing.
- Settings are in `~/.wp-network-cron/config.json`: `hold` (tasks that never run), `only` (a few sites, for a staged start), `min_gap`
  (minutes between two runs of a site, default 45) and `fast` (another gap for one site). The log `run.log` is in the same folder.
- After a long pause, run `run --stop-mail` first. It does the overdue work, and blocks and logs every mail.

### cPanel WP-CLI launcher (dc3-1)

`scripts/wp-cpanel` is the dc3-1 `/usr/local/bin/wp` launcher. It uses cPanel's
CLI PHP selector with `--ea-reference-dir=.` so maintenance commands use the
PHP configured for the current WordPress directory, instead of the system
default selected from the root-owned PHAR directory. Always change into the
intended WordPress root before plain `wp` commands. For commands from elsewhere,
use the verified explicit `phpXX /usr/local/bin/wp --path=...` form.

The unmodified vendor PHAR is `/usr/local/lib/wp-cli/wp-cli.phar`. Both argv
arrays name that file so `wp cli update` updates the PHAR without replacing
the launcher. Explicit PHP invocations continue to work. This does not change
cPanel's system default or any site's web PHP configuration.

Errors from commands go to `~/.wp-cli/php-errors.log` (mode 0600) of the account
that runs them, not to `error_log` in the site folder. A failed command prints
only its exit code, so read that file for the reason. To choose another place,
use `php -d error_log=/path /usr/local/bin/wp ...`; an empty value prints errors
to stderr. The file is moved to `.1` when it passes 5 MB.

Before deployment, preserve/hash the installed PHAR, install an identical copy
at that library path, and test the staged launcher as the account owner with
`--info` and a read-only plugin-loading command. Only then atomically replace
`/usr/local/bin/wp` with the reviewed launcher. Keep the original PHAR as a
rollback receipt. Do not run the generic all-script symlink installer on this
launcher; deployment is explicit and dc3-1-only.

Test: `python3.12 tests/test_wp_cpanel.py` (requires cPanel EA PHP 8.2/8.5 and
the Share root). The fixture runs outside cPanel's noexec securetmp.

This repository uses `master`; publish the checked-out branch with
`git push origin HEAD` rather than assuming a `main` branch.
