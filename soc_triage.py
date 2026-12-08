import argparse
import csv
import ipaddress
import json
import logging
import os
from collections import defaultdict
from datetime import datetime
import requests


def get_cli_options():
    cli = argparse.ArgumentParser(
        description="SOC Level 1 login log triage and IP classification tool."
    )
    cli.add_argument("--input", required=True, help="Path to CSV log file")
    cli.add_argument(
        "--threshold", type=int, default=3, help="Failed attempts threshold (default: 3)"
    )
    cli.add_argument(
        "--window", type=int, default=300, help="Time window in seconds (default: 300)"
    )
    cli.add_argument(
        "--output", default="triage_report.json", help="Output report file path"
    )
    cli.add_argument(
        "--log-file", default="soc_triage.log", help="Log output file path"
    )
    cli.add_argument(
        "--enrich", action="store_true", help="Enrich external flagged IPs via threat API"
    )
    return cli.parse_args()


def init_logger(log_path):
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
        handlers=[
            logging.FileHandler(log_path, encoding="utf-8"),
            logging.StreamHandler(),
        ],
    )


def get_ip_scope(ip_text):
    try:
        ip_obj = ipaddress.ip_address(ip_text.strip())
        if ip_obj.is_private:
            return "internal"
        if ip_obj.is_global:
            return "external"
        return "special"
    except ValueError:
        return "invalid"


def to_datetime(raw_time):
    time_formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
    ]
    for fmt in time_formats:
        try:
            return datetime.strptime(raw_time.strip(), fmt)
        except ValueError:
            continue
    return None


def read_failed_logins(csv_file):
    grouped_attempts = defaultdict(list)

    with open(csv_file, mode="r", encoding="utf-8") as handle:
        rows = csv.DictReader(handle)
        for entry in rows:
            attempt_state = (entry.get("status") or "").strip().lower()
            src_ip = (entry.get("ip") or "").strip()
            raw_ts = (entry.get("timestamp") or "").strip()

            if attempt_state != "failed":
                continue

            parsed_dt = to_datetime(raw_ts)
            if parsed_dt is None:
                logging.warning(f"Ignored row due to bad timestamp: {raw_ts}")
                continue

            grouped_attempts[src_ip].append(parsed_dt)

    return grouped_attempts


def lookup_threat_ip(target_ip):
    endpoint = os.getenv("TI_API_URL", "https://example-ti.local/api/check")
    secret_key = os.getenv("TI_API_KEY", "")

    req_headers = {"Accept": "application/json"}
    if secret_key:
        req_headers["Key"] = secret_key

    query_params = {"ip": target_ip}

    try:
        api_reply = requests.get(endpoint, params=query_params, headers=req_headers, timeout=5)
        api_reply.raise_for_status()
        return api_reply.json()
    except requests.exceptions.RequestException as net_err:
        logging.error(f"Lookup failed for {target_ip}: {net_err}")
        return {"status": "error", "detail": str(net_err)}


def detect_suspicious_ips(grouped_attempts, max_allowed, window_sec, do_enrich=False):
    alerts = []

    for src_ip, hit_times in grouped_attempts.items():
        ip_category = get_ip_scope(src_ip)
        hit_times.sort()

        peak_hits = 1
        left = 0

        for right in range(len(hit_times)):
            while (hit_times[right] - hit_times[left]).total_seconds() > window_sec:
                left += 1
            current_hits = right - left + 1
            if current_hits > peak_hits:
                peak_hits = current_hits

        if peak_hits >= max_allowed:
            logging.warning(
                f"Suspicious activity from {src_ip} ({ip_category}) | peak_failed={peak_hits} in {window_sec}s"
            )
            item = {
                "ip": src_ip,
                "ip_type": ip_category,
                "total_failed_attempts": len(hit_times),
                "max_burst_in_window": peak_hits,
                "window_seconds": window_sec,
            }
            if do_enrich and ip_category == "external":
                item["enrichment"] = lookup_threat_ip(src_ip)
            alerts.append(item)
        else:
            logging.info(
                f"Normal traffic for {src_ip} ({ip_category}) ({peak_hits}/{max_allowed})"
            )

    return alerts


def write_summary_report(report_file, source_csv, max_allowed, window_sec, alerts):
    summary = {
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "source_file": source_csv,
        "threshold": max_allowed,
        "window_seconds": window_sec,
        "flagged_count": len(alerts),
        "alerts": alerts,
    }

    with open(report_file, mode="w", encoding="utf-8") as out:
        json.dump(summary, out, indent=2)

    logging.info(f"Saved triage report to {report_file}")


def main():
    opts = get_cli_options()
    init_logger(opts.log_file)

    if not os.path.exists(opts.input):
        logging.error(f"Input file does not exist: {opts.input}")
        return

    logging.info(f"Processing log file: {opts.input}")
    grouped_attempts = read_failed_logins(opts.input)
    alerts = detect_suspicious_ips(
        grouped_attempts=grouped_attempts,
        max_allowed=opts.threshold,
        window_sec=opts.window,
        do_enrich=opts.enrich,
    )
    write_summary_report(
        report_file=opts.output,
        source_csv=opts.input,
        max_allowed=opts.threshold,
        window_sec=opts.window,
        alerts=alerts,
    )


if __name__ == "__main__":
    main()
