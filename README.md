# 📂 File Access Monitoring System

A File Access Monitoring System developed as an **Operating Systems (OS) project** to understand how file access operations can be monitored and tracked in a computer system.

# File Access Monitor (FAM)

A Linux tool that watches your important files and tells you **what changed** and **who changed it**. It was built as an Operating Systems project and also touches security and data science.

```
What changed?  ->  baseline (SHA-256 hashes) + real-time watching (inotify)
Who did it?    ->  Linux auditd (user, program, process ID)
Can we trust the logs?  ->  signed baseline (HMAC) + hash-chained logs
```

## Contents

1. [What it does](#what-it-does)
2. [How it works](#how-it-works)
3. [Project structure](#project-structure)
4. [Requirements](#requirements)
5. [Installation](#installation)
6. [Quick start](#quick-start)
7. [Commands](#commands)
8. [The demo attack](#the-demo-attack)
9. [Turn on "who did it" (auditd)](#turn-on-who-did-it-auditd)
10. [Configuration](#configuration)
11. [Detection rules](#detection-rules)
12. [Dashboard and API](#dashboard-and-api)
13. [Anomaly detection](#anomaly-detection)
14. [How the monitor protects itself](#how-the-monitor-protects-itself)
15. [Use it on real files and as a service](#use-it-on-real-files-and-as-a-service)
16. [MongoDB (optional)](#mongodb-optional)
17. [Tests](#tests)
18. [Troubleshooting](#troubleshooting)
19. [Limitations](#limitations)
20. [Ideas for the future](#ideas-for-the-future)
21. [Team](#team)

## What it does

Attackers often change files quietly. They add a hidden user to `/etc/passwd`, plant an SSH key, make a program run as root, empty the logs, or encrypt hundreds of documents in seconds. FAM catches these actions:

- **Integrity monitoring.** It takes a signed "photo" (the baseline) of every watched file and finds files that are changed, added, removed, or have new permissions.
- **Real-time watching.** It uses the Linux kernel (inotify) to see changes the moment they happen.
- **Access monitoring.** It reads the Linux audit log (auditd) to add the user, program and process ID to each change.
- **Rules.** Seven rule groups decide if a change is dangerous. Every alert carries a MITRE ATT&CK technique ID.
- **Tamper-evident logs.** Events and alerts are stored in a hash chain, so an edited or deleted entry is detected.
- **Alerts.** Console always. Telegram and e-mail if you set them up.
- **Dashboard and API.** A web page and five JSON endpoints on `127.0.0.1:8000`.
- **Anomaly check.** A machine-learning model (Isolation Forest) finds unusual minutes of activity.

## How it works

```
watchdog (inotify) -> queue -> debounce -> hash + who (auditd) -> rules -> store -> alerts
                                                                              |        |
periodic full scan (source of truth) -----------------------------------------+        +-> console / Telegram / e-mail
                                                                              v
                                                              MongoDB (or files) -> dashboard + anomaly check
```

1. **Baseline.** `init` hashes every file and saves the result, signed with a secret key (HMAC).
2. **Watcher.** `watch` listens for file events. A queue passes them to a second thread, which waits until a file is quiet for 0.7 seconds (debounce) and then looks at it once.
3. **Who.** The pipeline asks the auditd reader which user and program changed the file (matched by path and time, within 5 seconds).
4. **Rules.** The rule engine turns the event into zero or more alerts with a severity and a MITRE ID.
5. **Store.** Events and alerts are saved with a hash chain, in MongoDB or in JSON Lines files.
6. **Alerts.** Alerts at medium or above are shown, and the same alert on the same file is repeated at most every 30 seconds.
7. **Safety net.** Every 10 minutes a full scan compares everything with the baseline, in case the kernel dropped an event.

## Project structure

```
file-access-monitor/
├── main.py              command line (9 commands)
├── config.yaml          all settings
├── demo.py              safe fake attack (stays inside ./watched)
├── requirements.txt     Python packages
├── fam.service          systemd unit (run at boot)
├── conftest.py          lets pytest import the fam package
├── fam/
│   ├── baseline.py      SHA-256 fingerprints, HMAC signing, compare
│   ├── common.py        helpers: time, patterns, config loading
│   ├── monitor.py       real-time watcher, pipeline, periodic scan, heartbeat
│   ├── audit.py         auditd log reader ("who did it")
│   ├── rules.py         detection rules with MITRE ATT&CK IDs
│   ├── store.py         MongoDB or JSON files, hash-chained
│   ├── alerts.py        console, Telegram, e-mail, cooldown
│   ├── anomaly.py       pandas + Isolation Forest
│   └── api.py           FastAPI endpoints + dashboard page
└── tests/
    └── test_core.py     13 tests
```

Folders created while it runs:

- `watched/` is the demo folder made by `demo.py prepare`.
- `data/` holds `baseline.json`, the secret key `.fam.key`, `events.jsonl`, `alerts.jsonl` and a `heartbeat` file. It is never watched.

## Requirements

- Linux (tested on Kali). It uses Linux-only features: inotify, file permissions and users, file locks and auditd.
- Python 3.10 or newer.
- Python packages from `requirements.txt`: watchdog, PyYAML, pymongo, fastapi, uvicorn, pandas, scikit-learn, pytest.
- Optional: `auditd` (for "who did it") and MongoDB.

Windows users: use WSL2 (Linux inside Windows) and keep the project in the Linux home folder, not in `/mnt/c`. In WSL2 the auditd part usually does not work, but everything else does.

## Installation

On Kali, Debian or Ubuntu:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip auditd

cd ~/file-access-monitor
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Use `source venv/bin/activate` every time you open a new terminal. The prompt shows `(venv)` when it is active.

## Quick start

Run the steps in this order. The order matters.

```bash
python demo.py prepare       # 1. make 26 fake files in ./watched
python main.py init          # 2. make the signed baseline  ->  "Baseline saved: 38 files"
python main.py check         # 3. compare now vs baseline   ->  "OK: every file matches the baseline."
```

Then use two terminal windows:

```bash
# Terminal 1: start the monitor and leave it running
python main.py watch

# Terminal 2: run the simulated attack, then look at the results
python demo.py attack
python main.py report
python main.py verify-logs
python main.py api           # dashboard at http://127.0.0.1:8000
```

Terminal 1 prints a red `[ALERT]` line for each attack step.

> Always run `demo.py prepare` before `demo.py attack`, `main.py init` and `main.py audit-setup`. If the `watched/` folder does not exist, the attack stops with `FileNotFoundError`, and `audit-setup` prints the wrong kind of rule for that folder.

## Commands

| Command | What it does | Exit code |
| --- | --- | --- |
| `python main.py init` | Makes the signed baseline of all watched files | 0 |
| `python main.py check` | One-time scan: compares files with the baseline and lists differences | 0 = all match, 1 = differences |
| `python main.py watch` | Real-time monitoring. Press Ctrl+C to stop | 0 |
| `python main.py report` | Totals, alerts by severity, most changed files, most active users, latest alerts | 0 |
| `python main.py verify-logs` | Checks the hash chain of events and alerts | 0 = OK, 2 = broken |
| `python main.py anomaly` | Machine-learning check for unusual spikes | 0 |
| `python main.py audit-setup` | Prints the `auditctl` commands for "who did it" | 0 |
| `python main.py api` | Starts the dashboard and API on `127.0.0.1:8000` | 0 |
| `python main.py status` | Is the monitor alive? Reads the heartbeat file | 0 = alive, 2 = dead or never ran |

`init` and `check` also stop with exit code 3 and a critical alert if the baseline itself was edited. Use `-c path/to/config.yaml` before the command to use another config file.

## The demo attack

`demo.py` only touches files inside `./watched`, so nothing real is changed.

`python demo.py prepare` creates 26 fake files: `etc/passwd`, `etc/shadow`, `etc/sudoers`, `home/.ssh/authorized_keys`, `bin/tool.sh`, `var/log/app.log` and 20 documents.

`python demo.py attack` runs these steps, with a 1.5-second pause between them:

| Step | The attacker | FAM raises | MITRE ID |
| --- | --- | --- | --- |
| 1 | Adds a backdoor user to `passwd` | `critical_file_change` | T1136.001 |
| 2 | Adds an SSH key | `critical_file_change` | T1098.004 |
| 3 | Sets `chmod 777` and the SUID bit | `world_writable`, `suid_sgid_set` | T1222.002, T1548.001 |
| 4 | Empties, then deletes a log | `log_truncated`, `log_deleted` | T1070.002 |
| 5 | Rewrites 20 files and makes 300 new ones | `mass_change` | T1486 |
| 6 | Edits `config.yaml` (only with `--tamper-self`) | `monitor_tampering` | T1562.001 |

After step 6, remove the last line of `config.yaml` (`# edited by demo attack`) and run `python main.py init` again.

Example output from a real run (paths shortened, some lines left out):

```
Watching 2 folder(s) and 2 file(s) | storage: files | who-did-it (auditd): OFF
[ALERT] HIGH critical_file_change: Critical file modified: watched/etc/passwd [T1136.001]
[ALERT] HIGH critical_file_change: Critical file modified: watched/home/.ssh/authorized_keys [T1098.004]
[ALERT] MEDIUM world_writable: File became world-writable (0777): watched/bin/tool.sh [T1222.002]
[ALERT] HIGH suid_sgid_set: SUID/SGID bit set (4755): watched/docs/doc_00.txt [T1548.001]
[ALERT] HIGH log_truncated: Log file got smaller (1340 -> 0 bytes): watched/var/log/app.log [T1070.002]
[ALERT] HIGH log_deleted: Log file deleted: watched/var/log/app.log [T1070.002]
[ALERT] CRITICAL mass_change: 50 files changed within 10s - possible ransomware [T1486]

$ python main.py verify-logs
events  OK: 326 entries checked - ok
alerts  OK: 32 entries checked - ok
```

To start again from a clean state, stop the monitor with Ctrl+C and run:

```bash
sudo rm -rf data watched
python demo.py prepare
python main.py init
```

## Turn on "who did it" (auditd)

Without auditd, the user column is empty and everything else still works.

1. Make sure auditd is running: `sudo systemctl enable --now auditd`
2. Create the demo files first: `python demo.py prepare`
3. Print the rules: `python main.py audit-setup`. For the demo folder it should print `-a always,exit -F dir=.../watched ...` as the first line.
4. Copy and run each `sudo auditctl ...` line it printed. `audit-setup` only prints them. It does not run them.
5. Check that records appear after you change a watched file: `sudo ausearch -k fam | tail`. "no matches" is normal until a file changes.
6. Start the monitor as root, using the Python of your virtual environment:

```bash
sudo $(which python) main.py watch
```

Plain `sudo python` uses the system Python, which does not have the installed packages.

Output then ends with the user and program, for example `MODIFIED watched/etc/passwd by kali (/usr/bin/nano)`. `user` is the login user (auid) and stays the same after `sudo`. `run_as` is the user the program ran as.

The rules from `auditctl` are lost at reboot. To keep them, put the same lines in `/etc/audit/rules.d/fam.rules` without the words `sudo auditctl`, for example `-a always,exit -F dir=/etc -F perm=wa -F key=fam`.

## Configuration

All settings are in `config.yaml`. Paths are relative to that file. If you change `config.yaml`, FAM sees it as a change to its own files, so run `python main.py init` afterwards.

| Setting | Default | Meaning |
| --- | --- | --- |
| `watch_paths` | `./watched` | Folders or single files to watch |
| `self_protect` | `true` | Watch FAM's own code and config. Set to `false` while you edit the code |
| `ignore_patterns` | `*.swp`, `*.tmp`, `*.pyc`, ... | Names to skip. `*` also matches `/` |
| `data_dir` | `./data` | Baseline, key, logs. Never watched |
| `max_hash_mb` | `200` | Files bigger than this are not hashed |
| `debounce_sec` | `0.7` | Wait until a file is quiet for this long |
| `scan_interval_sec` | `600` | Full scan every 10 minutes |
| `storage.use_mongo` | `true` | Falls back to files if MongoDB is not running |
| `storage.mongo_uri`, `storage.db_name` | `mongodb://localhost:27017`, `fam` | MongoDB connection |
| `storage.retention_days` | `30` | Old events delete themselves (TTL index) |
| `audit.enabled`, `audit.log_file`, `audit.key` | `true`, `/var/log/audit/audit.log`, `fam` | auditd reader |
| `alerts.min_notify_severity` | `medium` | Lowest severity that is shown or sent. Everything is still saved |
| `alerts.cooldown_sec` | `30` | Same rule on the same file notifies once in this time |
| `alerts.telegram` | empty | Bot token and chat ID. Better: set `FAM_TELEGRAM_TOKEN` and `FAM_TELEGRAM_CHAT` |
| `alerts.email` | off | SMTP settings. Set the password in `FAM_EMAIL_PASSWORD` |
| `rules.critical_files` | passwd, shadow, sudoers, authorized_keys, cron | Any change is an alert, with its MITRE ID |
| `rules.log_patterns` | `*.log`, `*/var/log/*` | Deleting or shrinking these is an alert |
| `rules.mass_change` | 50 files, 10 s, cooldown 60 s | Ransomware-like behaviour |
| `rules.odd_hours` | 22:00 to 05:00 | Night-time changes (low severity) |

## Detection rules

`fam/rules.py` looks at one event at a time. One event can raise several alerts, and the event gets the highest severity.

| Rule | Fires when | Severity | MITRE ID |
| --- | --- | --- | --- |
| `monitor_tampering` | FAM's own code or config changes | critical | T1562.001 |
| `critical_file_change` | passwd, shadow, sudoers, authorized_keys, cron files change | high | from `config.yaml` |
| `baseline_mismatch` | A file's content differs from the baseline | medium | T1565.001 |
| `baseline_file_removed` | A baseline file is deleted or moved away | medium | T1070.004 |
| `suid_sgid_set` | The SUID or SGID bit is newly set | high | T1548.001 |
| `world_writable` | A file becomes writable by everyone | medium | T1222.002 |
| `log_deleted`, `log_truncated` | A log is deleted, or becomes smaller | high | T1070.002 |
| `mass_change` | 50 different files change within 10 seconds | critical | T1486 |
| `odd_hours` | A change between 22:00 and 05:00 | low | T1078 |

You can look up any ID at [attack.mitre.org](https://attack.mitre.org).

## Dashboard and API

Start it with `python main.py api` and open <http://127.0.0.1:8000>. It listens only on `127.0.0.1`, so only this computer can open it. There is no login, so do not expose it to a network without adding one.

| Endpoint | Returns |
| --- | --- |
| `GET /` | The dashboard page (refreshes every 3 seconds) |
| `GET /api/summary` | Totals, alerts by severity, top files and users, heartbeat age |
| `GET /api/alerts?limit=50` | Newest alerts first (limit 1 to 500) |
| `GET /api/events?limit=100` | Newest events first (limit 1 to 1000) |
| `GET /api/verify` | Hash-chain check of events and alerts |

FastAPI also creates interactive documentation at <http://127.0.0.1:8000/docs>. The page shows file names as plain text only, so a file named like `<script>...` cannot attack the dashboard.

## Anomaly detection

`python main.py anomaly` counts events, distinct files and deletes per minute with pandas. An Isolation Forest (`contamination=0.05`) flags unusual minutes, and we keep only minutes that are also a real spike (z-score above 2 on the event count).

It needs about 20 minutes of data. With less, it says so and stops. It was tested on synthetic data only: one 120-event spike in a 90-minute series was flagged.

## How the monitor protects itself

- **Signed baseline.** HMAC-SHA256 with a random key in `data/.fam.key` (permission 600). An edited baseline stops the monitor with a critical alert.
- **Hash-chained logs.** Each entry holds the hash of the entry before it. `verify-logs` finds edited or deleted entries.
- **Watches itself.** A change to `main.py`, `config.yaml` or `fam/` raises `monitor_tampering`.
- **Heartbeat.** The monitor writes a time stamp every 30 seconds. `status` exits with code 2 if it is older than 120 seconds.
- **Safe dashboard.** File names are never inserted as HTML.

## Use it on real files and as a service

Edit `watch_paths` in `config.yaml`, for example:

```yaml
watch_paths: [/etc/passwd, /etc/sudoers, /etc/ssh, /home/you/.ssh]
```

Then run (root is needed to read some of these files):

```bash
sudo $(which python) main.py init
sudo $(which python) main.py watch
```

After a change you approve, run `init` again to accept the new state as "known good".

To run at boot, edit the two paths in `fam.service`, copy it to `/etc/systemd/system/`, then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now fam
journalctl -u fam -f
```

Add a cron job that runs `python main.py status` to notice a dead monitor (exit code 2).

## MongoDB (optional)

MongoDB is not needed. If it is not running, FAM prints `[store] MongoDB not available ... -> using files` and saves to `data/events.jsonl` and `data/alerts.jsonl`. This is normal. Everything works the same, including `verify-logs`.

To use MongoDB, start a server and keep `storage.mongo_uri` as it is:

```bash
sudo apt install -y docker.io
sudo systemctl enable --now docker
sudo docker run -d --name fam-mongo -p 27017:27017 mongo:7
```

MongoDB 5 and newer needs a CPU feature called AVX. In a virtual machine that may be hidden. If the container stops right away, use `mongo:4.4` instead. Collections are `events` and `alerts`, with indexes on path and time, on severity and time, a unique `seq`, and a TTL on old events. The baseline always stays a signed file (`data/baseline.json`). Old `.jsonl` history is not copied into MongoDB.

## Tests

```bash
python -m pytest -q
```

13 tests, no root, MongoDB or auditd needed:

| Area | Tests | What they prove |
| --- | --- | --- |
| Baseline | 3 | Finds changed, new and removed files; SHA-256 is correct; an edited baseline is rejected |
| Storage | 2 | The hash chain catches an edited or a deleted entry; two writers share one chain |
| Rules | 5 | Critical files, permissions, logs, mass change (fires once), monitor tampering |
| auditd | 3 | Parses audit lines, matches a file to its user and program, builds `auditctl` commands |

Expected result: `13 passed`.

## Troubleshooting

| You see | What it means | What to do |
| --- | --- | --- |
| `[store] MongoDB not available ... using files` | No MongoDB server is running | Nothing. This is normal. See [MongoDB](#mongodb-optional) if you want it |
| `FileNotFoundError: .../watched/etc/passwd` when running `demo.py attack` | The fake files do not exist yet | Run `python demo.py prepare`, then `python main.py init` |
| `audit-setup` prints `-w .../watched` instead of `-a always,exit -F dir=...` | The `watched/` folder did not exist when you ran it | Run `python demo.py prepare`, then `python main.py audit-setup` again |
| `No baseline yet. Run: python main.py init` | The baseline file is missing | Run `python main.py init` |
| `CRITICAL: baseline.json does not match its signature` (exit code 3) | The baseline or the key was changed or removed | If you trust the current files, remove `data/baseline.json` and `data/.fam.key` and run `init` |
| `[audit] cannot read /var/log/audit/audit.log -> 'who did it' is OFF` | auditd is not installed or you are not root | `sudo apt install auditd`, load the rules, run with `sudo $(which python)` |
| `ModuleNotFoundError` when using `sudo python ...` | `sudo` uses the system Python | Use `sudo $(which python) main.py ...` or `sudo venv/bin/python main.py ...` |
| `Permission denied` in `data/` | Some files were created by root | `sudo chown -R $USER data`, or run the command with `sudo $(which python)` |
| `config.yaml` or `fam/` reported as changed (critical) | Self-protection works: you edited FAM's own files | Run `python main.py init`. While you develop, set `self_protect: false` |
| `Could not start watching ... watch limit reached` | Too many files for inotify | `sudo sysctl fs.inotify.max_user_watches=524288` |
| `Need at least 20 minutes of data` from `anomaly` | Not enough history for the model | Let the monitor run longer |
| Dashboard says `cannot reach the API` | The API is not running | Start `python main.py api` in the project folder |

## Limitations

- The hash chain cannot detect deleted last lines of a log. Send logs to another machine as well.
- An attacker with root can stop the monitor or read its secret key. Run it as a root-owned service and send alerts off the machine (Telegram or e-mail).
- Files bigger than `max_hash_mb` are not hashed. The kernel can drop events, which is why the periodic scan exists.
- The anomaly check was tested on synthetic data only and needs about 20 minutes of data.
- The dashboard has no login and listens only on `127.0.0.1`.

Status of testing: the 13 unit tests pass, and the baseline, rules, storage and demo attack were run end to end. The auditd matching is tested on sample audit lines. These parts need checking on your own machine: real auditd records, the FastAPI dashboard, MongoDB, Telegram and e-mail alerts, and the systemd service.

## Ideas for the future

- `fanotify`, which gives the process ID directly without auditd.
- eBPF for very low-cost file activity tracing.
- Send alerts and logs to a separate machine.
- A Docker image and a Grafana board on MongoDB.
- Per-user baselines of normal behaviour and Sigma-style rule files.

## Team

| Member | Part | Files |
| --- | --- | --- |
| Member 1 (your name) | Foundation and baseline | `baseline.py`, `common.py`, `config.yaml`, `main.py` (init, check) |
| Member 2 (your name) | Real-time watching, auditd, live demo | `monitor.py`, `audit.py`, `demo.py` |
| Member 3 (your name) | Rules, storage, self-protection | `rules.py`, `store.py` |
| Member 4 (your name) | Alerts, anomaly check, API, dashboard, tests | `alerts.py`, `anomaly.py`, `api.py`, `tests/test_core.py`, `requirements.txt`, `fam.service` |

## References

- [MITRE ATT&CK](https://attack.mitre.org)
- [watchdog](https://github.com/gorakhargosh/watchdog) (Python inotify wrapper)
- [Linux Audit](https://github.com/linux-audit) and `man auditctl`
- [FastAPI](https://fastapi.tiangolo.com)
- [scikit-learn Isolation Forest](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html)
