# Installation

From a `git clone` or an unpacked zip of the repository, run `./netpqc` (Windows:
`netpqc.cmd`). That is the whole install. The first run creates a private Python
environment in `.venv` inside this folder and installs netpqc into it (about a minute for
the first download, 10 to 30 seconds with [uv](https://docs.astral.sh/uv/); it needs
internet access once). It then starts the dashboard and opens your browser, already signed
in. Every later run starts straight away.

You need Python 3.11, 3.12 or 3.13, or `uv`, which downloads a suitable Python by itself.
If neither is found, the launcher says what to install for your system.

To try it without touching a device, put `NETPQC_USE_MOCK=true` in a `.env` file (see
[Configuration file](configuration.md#configuration-file)), start the dashboard and scan any
address; the Cisco collector then answers with canned output. For real scans, set read-only
device credentials first (see [Device credentials](configuration.md#device-credentials)).

Any netpqc command works through the same launcher:

```
./netpqc scan 192.0.2.1 -m ssh -m tls_probe --eval-standard CNSA_2_0
./netpqc report 1 --format html -o scan-1.html
./netpqc serve --port 9000 --no-browser
```

## The launcher

**What the launcher does.** `./netpqc` (macOS, Linux) and `netpqc.cmd` (Windows) start
`bootstrap.py`, which uses only the Python standard library and never touches anything
outside this folder:

1. Finds a supported Python (or uses `uv`) and creates `.venv` here.
2. Installs netpqc into it in editable mode. After a `git pull` that changes
   `pyproject.toml` it installs again by itself, so updating is `git pull` and `./netpqc`.
3. Reads the `NETPQC_*` lines of `.env` in this folder, if there is one. Variables already
   set in your shell win. (Only the launcher reads `.env`; see
   [Configuration file](configuration.md#configuration-file).)
4. Runs `netpqc` with your arguments, or `netpqc serve` when you give none.

The scan database is `netpqc.db` in this folder, whatever directory you start the launcher
from, unless `NETPQC_DATABASE_URL` says otherwise.

**Optional parts.** These are not installed by default:

```
./netpqc setup --extras snmp           # SNMP vendor detection and CDP/LLDP table walks
./netpqc setup --extras postgres       # Postgres instead of SQLite
./netpqc setup --extras dev            # tests, ruff and mypy
./netpqc setup --extras snmp,postgres  # several at once; earlier choices are kept
```

**Updating.** With a clone, `git pull`. With a zip, unpack the new version over the old
folder (keep `netpqc.db`, `.env` and `.venv`). The next `./netpqc` refreshes the
dependencies if they changed, and the database is migrated when the server starts.

From the dashboard, **Settings > Updates** shows the running version, checks for a newer release on
GitHub and, in a git clone, updates to it. See [Updates](dashboard.md#updates). Restart
netpqc afterwards (Ctrl+C, then `./netpqc`): the new code runs only after a restart, and a
restart ends any scan in progress. A zip or package install is told where to download the
release; it never updates itself.

**Removing.** Delete the folder. Nothing is installed anywhere else. To rebuild the
environment from scratch, delete `.venv` and run `./netpqc` again.

**Using the command without `./`.** Activate the environment, and `netpqc` is on your path:
`source .venv/bin/activate` (Windows: `.venv\Scripts\activate`). `python -m netpqc` works
too.

**Troubleshooting.**

- `Permission denied` on a downloaded zip: run `sh netpqc`, or `chmod +x netpqc`.
- Windows PowerShell: run `.\netpqc.cmd`. The Windows launcher has not been run on
  Windows yet; please report problems.
- Debian or Ubuntu fail to create `.venv`: `sudo apt install python3-venv`.
- No internet, or a proxy: the first run needs a package index. Set `PIP_INDEX_URL` or
  `HTTPS_PROXY` as you would for pip, or use a machine with access and copy the folder.
- A failed install writes its output to `.netpqc-setup.log` in this folder.
- "The .venv folder here is not usable": that environment was not made by the launcher;
  delete it and run again.

## Manual install with pip

If you manage environments yourself:

```
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Optional extras:

```
pip install -e ".[dev,postgres]"   # Postgres instead of SQLite
pip install -e ".[dev,snmp]"       # SNMP vendor detection and CDP/LLDP table walks
```

## Setup with Poetry

Poetry 2.x reads the standard `[project]` table in `pyproject.toml`.

```
poetry install --extras dev
```

Add `--extras postgres` for Postgres. Run commands below with `poetry run` in front.
