import os
import json
import time
import argparse
from pathlib import Path
from typing import List, Dict, Any

import requests
import pandas as pd
from dotenv import load_dotenv


ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


def load_api_key() -> str:
    load_dotenv()
    api_key = os.getenv("ABUSEIPDB_API_KEY")
    if not api_key:
        raise ValueError(
            "ABUSEIPDB_API_KEY not found. Add it to your .env file."
        )
    return api_key


def read_ips(input_file: str) -> List[str]:
    with open(input_file, "r", encoding="utf-8") as f:
        ips = [line.strip() for line in f if line.strip()]
    return ips


def get_risk_level(score: int) -> str:
    if score >= 60:
        return "High"
    if score >= 20:
        return "Medium"
    return "Low"


def check_ip_abuseipdb(ip: str, api_key: str, max_age_days: int = 90) -> Dict[str, Any]:
    headers = {
        "Key": api_key,
        "Accept": "application/json",
    }

    params = {
        "ipAddress": ip,
        "maxAgeInDays": max_age_days,
        "verbose": "true",
    }

    response = requests.get(ABUSEIPDB_URL, headers=headers, params=params, timeout=30)
    response.raise_for_status()

    data = response.json().get("data", {})

    abuse_score = data.get("abuseConfidenceScore", 0)

    return {
        "ip": data.get("ipAddress", ip),
        "is_public": data.get("isPublic"),
        "ip_version": data.get("ipVersion"),
        "country_code": data.get("countryCode"),
        "usage_type": data.get("usageType"),
        "isp": data.get("isp"),
        "domain": data.get("domain"),
        "total_reports": data.get("totalReports", 0),
        "abuse_confidence_score": abuse_score,
        "last_reported_at": data.get("lastReportedAt"),
        "risk_level": get_risk_level(int(abuse_score)),
    }


def ensure_output_dir(output_dir: str) -> Path:
    path = Path(output_dir)
    path.mkdir(parents=True, exist_ok=True)
    return path


def save_text_report(results: List[Dict[str, Any]], output_file: Path) -> None:
    with open(output_file, "w", encoding="utf-8") as f:
        f.write("Threat Intelligence IP Reputation Report\n")
        f.write("=" * 70 + "\n\n")

        if not results:
            f.write("No results available.\n")
            return

        high_risk = [r for r in results if r["risk_level"] == "High"]
        medium_risk = [r for r in results if r["risk_level"] == "Medium"]
        low_risk = [r for r in results if r["risk_level"] == "Low"]

        f.write("1. Executive Summary\n")
        f.write("-" * 70 + "\n")
        f.write(f"Total IPs checked: {len(results)}\n")
        f.write(f"High risk IPs: {len(high_risk)}\n")
        f.write(f"Medium risk IPs: {len(medium_risk)}\n")
        f.write(f"Low risk IPs: {len(low_risk)}\n\n")

        f.write("2. Detailed Findings\n")
        f.write("-" * 70 + "\n")

        for item in results:
            f.write(f"IP Address: {item['ip']}\n")
            f.write(f"Risk Level: {item['risk_level']}\n")
            f.write(f"Abuse Confidence Score: {item['abuse_confidence_score']}\n")
            f.write(f"Total Reports: {item['total_reports']}\n")
            f.write(f"Country Code: {item['country_code']}\n")
            f.write(f"ISP: {item['isp']}\n")
            f.write(f"Usage Type: {item['usage_type']}\n")
            f.write(f"Domain: {item['domain']}\n")
            f.write(f"Last Reported At: {item['last_reported_at']}\n")
            f.write("-" * 70 + "\n")

        f.write("\n3. Analyst Notes\n")
        f.write("-" * 70 + "\n")
        f.write("IPs with high abuse confidence scores may indicate known malicious infrastructure.\n")
        f.write("These results should be used to support triage and investigation, not as the sole basis for blocking decisions.\n")


def save_csv_report(results: List[Dict[str, Any]], output_file: Path) -> None:
    df = pd.DataFrame(results)
    df.to_csv(output_file, index=False)


def save_json_report(results: List[Dict[str, Any]], output_file: Path) -> None:
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=4)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Check suspicious IPs against AbuseIPDB and generate a threat intelligence report."
    )
    parser.add_argument(
        "-i", "--input",
        required=True,
        help="Path to input file containing IP addresses, one per line"
    )
    parser.add_argument(
        "-o", "--output-dir",
        required=True,
        help="Directory where reports will be saved"
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=1.0,
        help="Delay in seconds between API requests (default: 1.0)"
    )

    args = parser.parse_args()

    api_key = load_api_key()
    ips = read_ips(args.input)
    output_dir = ensure_output_dir(args.output_dir)

    if not ips:
        print("No IPs found in input file.")
        return

    results = []

    for ip in ips:
        try:
            result = check_ip_abuseipdb(ip, api_key)
            results.append(result)
            print(f"Checked: {ip} | Risk: {result['risk_level']} | Score: {result['abuse_confidence_score']}")
        except requests.HTTPError as e:
            print(f"HTTP error checking {ip}: {e}")
        except requests.RequestException as e:
            print(f"Request error checking {ip}: {e}")
        except Exception as e:
            print(f"Unexpected error checking {ip}: {e}")

        time.sleep(args.delay)

    txt_file = output_dir / "threat_report.txt"
    csv_file = output_dir / "threat_report.csv"
    json_file = output_dir / "raw_results.json"

    save_text_report(results, txt_file)
    save_csv_report(results, csv_file)
    save_json_report(results, json_file)

    print("\nThreat intelligence enrichment completed.")
    print(f"Text report: {txt_file}")
    print(f"CSV report: {csv_file}")
    print(f"Raw JSON: {json_file}")


if __name__ == "__main__":
    main()
