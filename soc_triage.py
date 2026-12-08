import argparse
import ipaddress
import logging
from datetime import datetime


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

