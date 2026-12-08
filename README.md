# SOC Login Triage Tool

A Python command-line utility for SOC Level 1 triage of failed authentication logs. It groups failed login attempts per IP address, detects burst activity within a configurable time window, classifies IP addresses (`internal`, `external`, `special`, `invalid`), logs execution details, exports a JSON summary report, and optionally enriches flagged external IPs via a threat lookup API.

## Features
- **CLI Interface (`argparse`)**: Configure input file, failure threshold, time window, report output path, log file path, and optional API enrichment.
- **Time-Window Burst Detection (`datetime`)**: Detects repeated failed login attempts occurring within a defined time window in seconds.
- **IP Scope Classification (`ipaddress`)**: Separates private/internal IPs, public/external IPs, special addresses, and malformed IP strings.
- **Threat Lookup (`requests`)**: Queries an external lookup endpoint with timeout and HTTP/network error handling.
- **Logging & Reporting (`logging`, `json`)**: Records execution events to both console and a log file, and writes structured JSON findings.

## Usage

Install dependencies and run the triage script:

```bash
pip install -r requirements.txt
python soc_triage.py --input sample_logs.csv --threshold 3 --window 300
```

To enable external IP lookup when an endpoint is configured via environment variables:

```bash
export TI_API_URL="[https://example-ti.local/api/check](https://example-ti.local/api/check)"
export TI_API_KEY="your_api_key"
python soc_triage.py --input sample_logs.csv --threshold 3 --window 300 --enrich
```

## Project Structure
- `soc_triage.py` — Main CLI script and triage logic.
- `sample_logs.csv` — Sample authentication log dataset for testing.
- `requirements.txt` — External Python dependencies.
- `.gitignore` — Ignored temporary, log, report, and environment files.
- `.github/workflows/triage.yml` — Automated GitHub Actions workflow to run the tool on pushes.
