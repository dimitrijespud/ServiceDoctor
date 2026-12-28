# ServiceDoctor (`sdr`)

A lightweight, zero-dependency Python 3 diagnostic CLI for Linux that triages failed or flapping **`systemd` services**, **port conflicts**, **configuration syntax errors**, **OOM killer events**, **timers**, and **slow boot chains** in one command.

Instead of running `systemctl status`, `journalctl -u`, `ss -tulpn`, `namei -l`, `nginx -t`, and `systemd-analyze` separately, run `sdr` to correlate every signal into one prioritized diagnosis report.

## Features

- **Zero Python dependencies** — Python 3.10+ standard library only (no `pip install`).
- **One-command triage (`sdr`)** — checks overall `systemd` state, failed units, batched `NRestarts` flapping detection, and recent kernel OOM killer events.
- **Deep unit diagnosis (`sdr diagnose <unit>`)** — correlates unit properties, `journalctl` error signatures, listening-port conflicts via `ss -tulpnH`, `ExecStart`/`WorkingDirectory` path checks (with `namei -l`), `systemd-analyze verify`, and native daemon config validators (`nginx -t`, `sshd -t`, `cupsd -t`, `apachectl configtest`, `testparm -s`, `named-checkconf`, `haproxy -c`).
- **Graceful unprivileged handling** — config validators that need root report `[SKIP] requires root privileges` rather than false failures.
- **Boot-time analysis (`sdr boot`)** — summarizes firmware/loader/kernel/initrd/userspace timings, flags post-boot background/timer jobs inside `blame`, and pinpoints real `critical-chain` bottlenecks.
- **Live flapping watcher (`sdr watch`)** — streams `FAILED`, `RESTARTED`, `FLAPPING`, `RECOVERED`, and `STOPPED` transitions (supports `--json` JSON Lines).
- **Timer health check (`sdr timers`)** — lists timers and flags any targeting a failed unit.
- **Linux `man` page & JSON output** — includes `man sdr` (`man servicedoctor`) and `--json` on every subcommand.

## Quick Install

```bash
git clone https://github.com/dimitrijespud/ServiceDoctor.git
cd ServiceDoctor
./install.sh
```

This marks `servicedoctor.py` executable, creates symlinks at `~/.local/bin/sdr` (primary command) and `~/.local/bin/servicedoctor` (alias), and installs `man sdr` / `man servicedoctor` into `~/.local/share/man/man1/`.

## Usage

```bash
# System-wide check of failed, flapping, and OOM-killed services (default)
sdr
sdr check --user --restarts-min 1

# Deep diagnosis on a unit (auto-appends .service if omitted)
sudo sdr diagnose nginx
sdr diagnose cups
sdr diagnose myapp --user --lines 150

# Analyze slow boot time and critical-chain bottlenecks
sdr boot --top 12 --warn-sec 4

# Watch service transitions live
sdr watch --interval 2

# List timers and highlight failed target services
sdr timers

# Machine-readable JSON output
sdr check --json
sdr diagnose cups --json
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

Tests cover unit property/duration parsing, timer parsing, journal error classification, `ss` IPv4/IPv6 parsing, port conflict detection, live temp-file path/permission checks, config validator permission handling, `systemd-analyze` parsing, `watch` state diffing, and all diagnosis rules.

## License

MIT License — see [LICENSE](LICENSE).
