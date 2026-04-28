# PathTracer Agent — Quick Start

## Install

```bash
pip install requests
```

## Run

```bash
python3 pathtracer.py --eve-path /var/log/suricata/eve.json
```

That's it. The agent polls `eve.json` every 30 seconds and forwards new alerts to PathTracer.

---

## Flags

| Flag | Env Var | Default | Description |
|------|---------|---------|-------------|
| `--eve-path` | `EVE_PATH` | **required** | Path to Suricata's `eve.json` |
| `--ingest-url` | `INGEST_URL` | `http://localhost:8000/api/ingest/alerts/` | PathTracer ingest endpoint |
| `--state-file` | `STATE_FILE` | `./.suricata_agent.offset` | Where to persist the read offset |
| `--interval` | `INTERVAL_SECONDS` | `30` | Poll interval in seconds |
| `--batch-size` | `BATCH_SIZE` | `500` | Events per POST (max 1000) |
| `--log-level` | `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR` |
| `--once` | — | off | Run one tick and exit (for cron/Task Scheduler) |

---

## Example with all flags

```bash
python3 pathtracer.py \
  --eve-path /var/log/suricata/eve.json \
  --ingest-url http://192.168.1.10:8000/api/ingest/alerts/ \
  --log-level DEBUG
```

> **Note:** The machine running this script must have its IP in the PathTracer server's `INGEST_ALLOWED_IPS` allowlist.