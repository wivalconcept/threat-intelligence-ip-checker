# Threat Intelligence IP Reputation Checker

A Python-based cybersecurity tool that enriches suspicious IP addresses with threat intelligence data and generates investigation reports to support security analysis.

This project simulates a real SOC workflow by integrating threat intelligence into the investigation of suspicious activity identified from log analysis.

## 📌 Project Overview

Security analysts often investigate suspicious IP addresses to determine whether they are malicious. This project automates that process by:

querying threat intelligence sources (AbuseIPDB)

retrieving IP reputation data

assigning risk levels

generating structured investigation reports

## ⚙️ Features

Reads suspicious IPs from a file

Queries AbuseIPDB API for threat intelligence

Retrieves:

abuse confidence score

country

ISP

number of reports

Assigns risk levels (Low, Medium, High)

Generates reports in:

TXT

CSV

JSON

## 🧠 Detection Logic

Risk levels are assigned based on abuse confidence score:
```
0–19   → Low
20–59  → Medium
60+    → High
```
## 📁 Project Structure
```
threat-intelligence-ip-checker
│
├── data
│   └── suspicious_ips.txt
│
├── outputs
│   ├── threat_report.txt
│   ├── threat_report.csv
│   └── raw_results.json
│
├── src
│   └── ip_reputation_checker.py
│
├── .env.example
├── .gitignore
├── README.md
└── requirements.txt
```
## 🚀Installation

Clone the repository:
```
git clone https://github.com/wivalconcept/threat-intelligence-ip-checker.git
cd threat-intelligence-ip-checker
```
Install dependencies:
```
pip install -r requirements.txt
```
## 🔑 Setup (API Key)

Create a .env file:

ABUSEIPDB_API_KEY=your_api_key_here


## ▶️ Usage

Run the script:
```
python src/ip_reputation_checker.py -i data/suspicious_ips.txt -o outputs
```
## 📊 Sample Outputs

This project generates investigation artifacts:

Threat Report (TXT)

Threat Report (CSV)

Raw Results (JSON)

## 🔍 Example Output (Snippet)
```
IP Address: 218.188.2.4
Risk Level: High
Abuse Confidence Score: 85
Total Reports: 120
Country Code: HK
ISP: Example ISP
```
## 🛠️ Technologies Used

Python

Requests (API calls)

Pandas

JSON processing

Linux

## 🧩 Skills Demonstrated

Threat intelligence enrichment

Security investigation workflow

API integration

Log analysis support

Risk assessment and reporting

## 🔗 How It Fits Into My Cybersecurity Portfolio

This project is part of a 3-stage SOC workflow:

SSH Log Analysis → Identify suspicious activity

Brute Force Detection Dashboard → Detect attack patterns

Threat Intelligence Checker → Enrich and validate suspicious IPs

## 🚀 Future Improvements

Integration with VirusTotal API

Automated alerting system

Real-time log monitoring

Risk scoring enhancement

Dashboard integration

## 👤 Author

Valentine Chukwunwike
Cybersecurity Analyst | SOC | Threat Detection | Log Analysis
