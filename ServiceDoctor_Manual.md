# ServiceDoctor (`sdr`) — User Manual

ServiceDoctor is a lightweight, zero-dependency Python 3 diagnostic CLI for Linux that triages failed or flapping `systemd` services, port conflicts, daemon configuration syntax errors, missing executables/permissions, kernel OOM kills, timers, and slow boot chains from one command. Its primary short command is `sdr`, with `servicedoctor` installed as an alias.

## 1. Overview and Architecture

When a Linux service refuses to start or enters a restart loop, administrators usually run 5 to 7 separate commands. ServiceDoctor executes and correlates them automatically:

| Layer | Implementation | What It Detects |
| :--- | :--- | :--- |
| System Overview | `systemctl is-system-running`, `--failed`, batched `show` | Degraded state, failed units, high `NRestarts` or `auto-restart` loops |
| Journal Forensics | `journalctl -u <unit>` and `journalctl -k` | `PORT_IN_USE`, `OOM_KILLED`, `PERMISSION_DENIED`, `FILE_NOT_FOUND`, `CONFIG_ERROR`, `START_LIMIT_HIT`, `TIMEOUT`, `DEPENDENCY_FAILED` |
| Port Conflicts | `ss -tulpnH` + known daemon ports + journal port parsing | Another PID holding the service port, or port occupied while unit is stopped |
| Path & Permission Checks | `os.path`, `os.access`, `namei -l` | Missing `ExecStart` binary, non-executable binary, missing `WorkingDirectory` |
| Config & Unit Validation | Native validators (`nginx -t`, `sshd -t`, `cupsd -t`, etc.) + `systemd-analyze verify` | Config syntax errors and unit-file structural issues (permission errors reported cleanly as `skipped`) |
| Boot Analysis | `systemd-analyze`, `blame`, `critical-chain` | Stage breakdown, background/timer noise tagging, real critical-chain bottlenecks |
| Timers & Live Watch | `systemctl list-timers`, polling state diff | Timers targeting failed units, live `FAILED`/`RESTARTED`/`FLAPPING`/`RECOVERED`/`STOPPED` events |

ServiceDoctor uses only the Python 3.10+ standard library. No `pip install` is required.

## 2. Installation and System Links

Run the installer script from the `ServiceDoctor` directory:

```bash
cd ServiceDoctor
./install.sh
```

The installer creates the following symlinks (no `sudo` required):

| Installed Path | Purpose |
| :--- | :--- |
| `~/.local/bin/sdr` | Primary short CLI command |
| `~/.local/bin/servicedoctor` | Full-name alias pointing to the same script |
| `~/.local/share/man/man1/sdr.1` | Linux manual page (`man sdr`) |
| `~/.local/share/man/man1/servicedoctor.1` | Linux manual page alias (`man servicedoctor`) |

## 3. Command Reference

Running `sdr` without arguments defaults to `sdr check`. Every subcommand supports `--json`.

| Command | Summary |
| :--- | :--- |
| `sdr [check] [--user] [--restarts-min N] [--json]` | Overview of systemd state, failed units, flapping services, and recent kernel OOM events. |
| `sdr diagnose <unit> [options]` | Deep root-cause diagnostic for one unit (auto-appends `.service` when omitted). |
| `sdr boot [--top N] [--warn-sec SEC] [--json]` | Boot summary, slowest units (`blame` with background job tags), and `critical-chain`. |
| `sdr watch [--interval SEC] [--count N] [--user] [--json]` | Live monitoring of service state transitions and restart loops. |
| `sdr timers [--user] [--json]` | List systemd timers and flag any whose target service is failed. |

### Complete Options Table

| Subcommand | Flag | Default | Description |
| :--- | :--- | :--- | :--- |
| `check` | `--user` | off | Inspect `systemd --user` scope instead of system scope |
| `check` | `--restarts-min N` | `1` | Flag active services with `NRestarts >= N` |
| `diagnose` | `--user` | off | Query `systemd --user` scope |
| `diagnose` | `--lines N` | `80` | Trailing journal lines to inspect |
| `diagnose` | `--no-config` | off | Skip daemon-native configuration validator |
| `boot` | `--top N` | `15` | Maximum `blame` entries displayed |
| `boot` | `--warn-sec SEC` | `5.0` | Bottleneck warning threshold in seconds |
| `watch` | `--interval SEC` | `2.0` | Polling interval in seconds |
| `watch` | `--count N` | unlimited | Stop automatically after `N` polls |
| `watch` | `--user` | off | Monitor `systemd --user` scope |
| `timers` | `--user` | off | Inspect `systemd --user` timers |
| All | `--json` | off | Emit structured JSON (JSON Lines for `watch`) |
| Global | `-V`, `--version` | — | Print ServiceDoctor version and exit |

### Built-In Config Validators

| Unit Prefix | Validation Command |
| :--- | :--- |
| `nginx` | `nginx -t` |
| `ssh`, `sshd` | `sshd -t` |
| `apache2`, `httpd` | `apachectl configtest` |
| `cups`, `cupsd` | `cupsd -t` |
| `smbd`, `samba` | `testparm -s` |
| `named`, `bind9` | `named-checkconf` |
| `haproxy` | `haproxy -c -f /etc/haproxy/haproxy.conf` |

Note: When run without `sudo` and a validator cannot read root-only config files, `sdr` reports `[SKIP] requires root privileges` rather than a false failure.

## 4. Practical Troubleshooting Workflows

### Workflow A: Triaging a Failed Service After an Outage

1. Check overall system health, failed units, restart loops, and OOM events:

```bash
sdr
```

2. Run deep diagnosis on the failing service (with `sudo` for full `ss` PID visibility and config checks):

```bash
sudo sdr diagnose nginx
```

3. Review the `Diagnosis & Recommended Actions` block (for example stopping a conflicting process on port 80, fixing a syntax error, or clearing `start-limit-hit` via `sudo systemctl reset-failed nginx`).

### Workflow B: Catching an Intermittent / Flapping Service

Start live monitoring to capture transitions with timestamps:

```bash
sdr watch --interval 2
```

Stop with `Ctrl+C` when the failure occurs, then run `sudo sdr diagnose <unit>` on the offending service.

### Workflow C: Analyzing Slow Boot Times Safely

`systemd-analyze blame` mixes parallel background jobs (like `apt-daily-upgrade.service` or `fstrim.service`) with real boot blockers. Run:

```bash
sdr boot --top 12 --warn-sec 5
```

ServiceDoctor tags background/timer services as `[bg/timer]` and highlights actual `critical-chain` bottlenecks and slow wait-online delays.

### Workflow D: Checking Scheduled Timers

```bash
sdr timers
```

Any timer whose target `.service` is currently in `failed` state is highlighted with `[TARGET FAILED]` and exits with status `1`.

## 5. Diagnosis Codes Reference

| Code | Severity | Meaning | Typical Action |
| :--- | :--- | :--- | :--- |
| `FAILED_UNITS_PRESENT` | critical | One or more systemd units are failed | Run `sdr diagnose <unit>` |
| `SYSTEM_DEGRADED` | warn | systemd reports `degraded` state | Check `systemctl --failed` and `--user --failed` |
| `FLAPPING_SERVICES_DETECTED` | warn/critical | Services restarted or in `auto-restart` | Run `sdr diagnose <unit>` |
| `KERNEL_OOM_EVENTS` | warn | Kernel OOM killer terminated processes | Inspect `journalctl -k` and `free -h` |
| `UNIT_NOT_FOUND` | critical | No unit loaded under that name | Check unit list or retry with `--user` |
| `PORT_CONFLICT` | critical | Required port held by another PID or busy while unit stopped | Run `sudo ss -tulpn` and stop conflict or rebind port |
| `OOM_KILLED` | critical | Unit killed by OOM killer / SIGKILL | Review `MemoryMax`, swap, and memory leaks |
| `CONFIG_SYNTAX_ERROR` | critical | Config validator failed or journal reported syntax error | Re-run validator with `sudo`, fix config, restart |
| `MISSING_BINARY_OR_PATH` | critical | Missing `ExecStart` binary, `WorkingDirectory`, or `203/EXEC` | Check `systemctl cat <unit>` and path |
| `PERMISSION_DENIED` | critical | Non-executable binary or `EACCES`/`EPERM` in journal | Check ownership, `namei -l`, SELinux/AppArmor |
| `START_LIMIT_HIT` | critical | Too many rapid crashes triggered start-rate limit | Fix root cause, then `systemctl reset-failed <unit>` |
| `TIMEOUT_EXCEEDED` | critical | Service timed out during start or stop | Inspect full unit journal and dependencies |
| `DEPENDENCY_OR_CONDITION_FAILED` | warn | `Condition*`/`Assert*` returned `no` or dependency failed | Inspect `systemctl status` and `list-dependencies` |
| `UNIT_VERIFY_ERROR` | warn | `systemd-analyze verify` reported unit errors | Inspect unit file and drop-ins |
| `FLAPPING_SERVICE` | warn | `NRestarts >= 3` or `auto-restart` | Monitor with `sdr watch` |
| `BOOT_SLOW_WAIT_ONLINE` | warn | Wait-online service delayed boot | Review reverse dependencies before disabling |
| `BOOT_SLOW_CRITICAL_UNIT` | warn | Critical-chain unit exceeded `--warn-sec` | Run `sdr diagnose <unit>` |
| `HEALTHY` / `BOOT_HEALTHY` | ok | No faults or major bottlenecks detected | No action required |

## 6. Exit Codes and Environment

| Item | Meaning |
| :--- | :--- |
| Exit code `0` | Healthy or completed without critical faults |
| Exit code `1` | One or more critical faults detected (or failed timer target) |
| Exit code `2` | Invalid command-line argument |
| `NO_COLOR` | Disables ANSI terminal colors when set to any non-empty value |

## 7. Quick Verification and Manual Page

```bash
man sdr
sdr --version
python3 -m unittest discover -s tests -v
```
