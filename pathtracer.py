#!/usr/bin/env python3
# pip install requests
#
# DEPLOYMENT NOTE: The sender machine's IP must be in the PathTracer server's
# INGEST_ALLOWED_IPS allowlist. This script does not manage that allowlist.

import argparse
import json
import logging
import os
import signal
import sys
import time

import requests

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

HARD_MAX_BATCH = 1000
DEFAULT_INGEST_URL = "http://localhost:8000/api/ingest/alerts/"
DEFAULT_STATE_FILE = "./.suricata_agent.offset"
DEFAULT_INTERVAL = 30
DEFAULT_BATCH_SIZE = 500

REQUIRED_FIELDS = {"timestamp", "src_ip", "dest_ip"}


def parse_args():
    p = argparse.ArgumentParser(description="Poll Suricata eve.json and POST alerts to PathTracer.")
    p.add_argument("--eve-path", default=os.environ.get("EVE_PATH"))
    p.add_argument("--ingest-url", default=os.environ.get("INGEST_URL", DEFAULT_INGEST_URL))
    p.add_argument("--state-file", default=os.environ.get("STATE_FILE", DEFAULT_STATE_FILE))
    p.add_argument("--interval", type=int, default=int(os.environ.get("INTERVAL_SECONDS", DEFAULT_INTERVAL)))
    p.add_argument(
        "--batch-size",
        type=int,
        default=min(int(os.environ.get("BATCH_SIZE", DEFAULT_BATCH_SIZE)), HARD_MAX_BATCH),
    )
    p.add_argument("--once", action="store_true", help="Run a single tick and exit.")
    p.add_argument(
        "--log-level",
        default=os.environ.get("LOG_LEVEL", "INFO").upper(),
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
    )
    args = p.parse_args()

    if not args.eve_path:
        p.error("--eve-path / EVE_PATH is required.")

    args.batch_size = min(args.batch_size, HARD_MAX_BATCH)
    return args


# ---------------------------------------------------------------------------
# State file (byte offset + inode)
# ---------------------------------------------------------------------------

def load_state(state_file):
    try:
        with open(state_file) as f:
            d = json.load(f)
            return int(d.get("offset", 0)), d.get("inode")
    except (FileNotFoundError, json.JSONDecodeError, ValueError):
        return 0, None


def save_state(state_file, offset, inode):
    with open(state_file, "w") as f:
        json.dump({"offset": offset, "inode": inode}, f)


def get_inode(path):
    """Return a stable file identity token; inode on POSIX, None on Windows."""
    try:
        st = os.stat(path)
        if hasattr(st, "st_ino") and st.st_ino != 0:
            return st.st_ino
    except OSError:
        pass
    return None


# ---------------------------------------------------------------------------
# Event reading
# ---------------------------------------------------------------------------

def read_new_events(eve_path, offset, inode, state_file):
    """
    Returns (events, new_offset, new_inode).
    Resets offset to 0 on rotation (smaller file or changed inode).
    """
    try:
        stat = os.stat(eve_path)
        file_size = stat.st_size
        current_inode = get_inode(eve_path)
    except OSError as e:
        logging.warning("Cannot stat %s: %s", eve_path, e)
        return [], offset, inode

    rotated = False
    if current_inode is not None and inode is not None and current_inode != inode:
        logging.info("Inode changed — log rotated, resetting offset.")
        rotated = True
    elif file_size < offset:
        logging.info("File smaller than saved offset — log rotated, resetting offset.")
        rotated = True

    if rotated:
        offset = 0
        inode = current_inode

    events = []
    new_offset = offset

    try:
        with open(eve_path, "rb") as f:
            f.seek(offset)
            raw = f.read()
            new_offset = offset + len(raw)
    except OSError as e:
        logging.warning("Cannot read %s: %s", eve_path, e)
        return [], offset, inode

    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            logging.debug("Skipping malformed JSON line.")
            continue

        if event.get("event_type") != "alert":
            continue
        if not REQUIRED_FIELDS.issubset(event.keys()):
            continue
        alert = event.get("alert", {})
        if not alert.get("signature"):
            continue

        events.append(event)

    return events, new_offset, current_inode


# ---------------------------------------------------------------------------
# HTTP POST with retry
# ---------------------------------------------------------------------------

def post_batch(url, events):
    payload = json.dumps({"events": events})
    backoff = 1
    max_attempts = 5

    for attempt in range(1, max_attempts + 1):
        try:
            resp = requests.post(
                url,
                data=payload,
                headers={"Content-Type": "application/json"},
                timeout=15,
            )
            if resp.status_code == 200:
                try:
                    body = resp.json()
                    logging.info(
                        "POST ok | events=%d received=%s stored=%s dupes=%s invalid=%s "
                        "incidents_created=%s incidents_updated=%s",
                        len(events),
                        body.get("received", "?"),
                        body.get("stored", "?"),
                        body.get("skipped_duplicate", "?"),
                        body.get("skipped_invalid", "?"),
                        body.get("incidents_created", "?"),
                        body.get("incidents_updated", "?"),
                    )
                except Exception:
                    logging.info("POST ok | events=%d (unparseable response body)", len(events))
                return True
            elif 400 <= resp.status_code < 500:
                logging.error("4xx from server (%s) — skipping batch (client bug).", resp.status_code)
                return False  # don't retry
            else:
                logging.warning("5xx (%s) attempt %d/%d — retrying in %ds.", resp.status_code, attempt, max_attempts, backoff)
        except requests.exceptions.RequestException as e:
            logging.warning("Request error attempt %d/%d: %s — retrying in %ds.", attempt, max_attempts, e, backoff)

        if attempt < max_attempts:
            time.sleep(backoff)
            backoff = min(backoff * 2, 30)

    logging.error("All %d attempts failed for batch of %d events.", max_attempts, len(events))
    return False


# ---------------------------------------------------------------------------
# Tick
# ---------------------------------------------------------------------------

def tick(args, offset, inode):
    events, new_offset, new_inode = read_new_events(args.eve_path, offset, inode, args.state_file)

    if not events:
        logging.debug("No new alert events.")
        save_state(args.state_file, new_offset, new_inode)
        return new_offset, new_inode

    logging.info("Read %d new alert event(s).", len(events))

    batches = [events[i:i + args.batch_size] for i in range(0, len(events), args.batch_size)]
    for i, batch in enumerate(batches, 1):
        logging.debug("Posting batch %d/%d (%d events).", i, len(batches), len(batch))
        if not post_batch(args.ingest_url, batch):
            logging.error("Batch %d failed — offset NOT advanced to preserve re-delivery.", i)
            return offset, inode  # do not advance

    save_state(args.state_file, new_offset, new_inode)
    return new_offset, new_inode


# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------

_shutdown = False


def _handle_signal(signum, frame):
    global _shutdown
    logging.info("Signal %s received — shutting down after current tick.", signum)
    _shutdown = True


def main():
    args = parse_args()

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s %(message)s",
        stream=sys.stdout,
    )

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _handle_signal)
        except (OSError, ValueError):
            pass  # Windows doesn't have SIGTERM

    offset, inode = load_state(args.state_file)
    logging.info("Starting. eve=%s url=%s offset=%d", args.eve_path, args.ingest_url, offset)

    if args.once:
        tick(args, offset, inode)
        return

    while not _shutdown:
        t0 = time.monotonic()
        offset, inode = tick(args, offset, inode)
        elapsed = time.monotonic() - t0
        sleep_for = max(0.0, args.interval - elapsed)
        logging.debug("Tick done in %.1fs, sleeping %.1fs.", elapsed, sleep_for)

        # Sleep in small slices so SIGINT is responsive
        deadline = time.monotonic() + sleep_for
        while not _shutdown and time.monotonic() < deadline:
            time.sleep(min(1.0, deadline - time.monotonic()))

    logging.info("Exited cleanly.")


if __name__ == "__main__":
    main()


# =============================================================================
# DEPLOYMENT
# =============================================================================
#
# Simplest option (any OS): run without --once and let the built-in 30s loop
# manage cadence. No scheduler needed.
#
#   export EVE_PATH=/var/log/suricata/eve.json
#   export INGEST_URL=http://pathtracer.internal:8000/api/ingest/alerts/
#   python3 suricata_agent.py
#
# ─── Linux ───────────────────────────────────────────────────────────────────
#
# Option A — systemd timer (recommended):
#
#   /etc/systemd/system/suricata-agent.service:
#     [Unit]
#     Description=Suricata PathTracer Agent
#
#     [Service]
#     Environment=EVE_PATH=/var/log/suricata/eve.json
#     Environment=INGEST_URL=http://pathtracer.internal:8000/api/ingest/alerts/
#     ExecStart=/usr/bin/python3 /opt/suricata_agent.py
#     Restart=on-failure
#
#     [Install]
#     WantedBy=multi-user.target
#
#   systemctl enable --now suricata-agent.service
#
# Option B — cron (two staggered entries to approximate 30s cadence):
#
#   * * * * * EVE_PATH=/var/log/suricata/eve.json python3 /opt/suricata_agent.py --once
#   * * * * * EVE_PATH=/var/log/suricata/eve.json sleep 30 && python3 /opt/suricata_agent.py --once
#
# ─── macOS ───────────────────────────────────────────────────────────────────
#
# ~/Library/LaunchAgents/com.pathtracer.suricata-agent.plist:
#
#   <?xml version="1.0" encoding="UTF-8"?>
#   <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
#     "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
#   <plist version="1.0"><dict>
#     <key>Label</key><string>com.pathtracer.suricata-agent</string>
#     <key>ProgramArguments</key><array>
#       <string>/usr/bin/python3</string>
#       <string>/opt/suricata_agent.py</string>
#       <string>--once</string>
#     </array>
#     <key>EnvironmentVariables</key><dict>
#       <key>EVE_PATH</key><string>/var/log/suricata/eve.json</string>
#       <key>INGEST_URL</key><string>http://pathtracer.internal:8000/api/ingest/alerts/</string>
#     </dict>
#     <key>StartInterval</key><integer>30</integer>
#     <key>StandardOutPath</key><string>/var/log/suricata-agent.log</string>
#     <key>StandardErrorPath</key><string>/var/log/suricata-agent.log</string>
#   </dict></plist>
#
#   launchctl load ~/Library/LaunchAgents/com.pathtracer.suricata-agent.plist
#
# ─── Windows ─────────────────────────────────────────────────────────────────
#
# Task Scheduler (1-minute trigger with --once; true 30s cadence needs the
# built-in loop run as a service via NSSM or sc.exe instead):
#
#   schtasks /Create /SC MINUTE /MO 1 /TN "SuricataAgent" ^
#     /TR "cmd /c set EVE_PATH=C:\suricata\log\eve.json && python C:\opt\suricata_agent.py --once" ^
#     /F
#
# For true 30s cadence on Windows, run without --once as a service:
#   nssm install SuricataAgent python C:\opt\suricata_agent.py
#   nssm set SuricataAgent AppEnvironmentExtra EVE_PATH=C:\suricata\log\eve.json
#   nssm start SuricataAgent
#