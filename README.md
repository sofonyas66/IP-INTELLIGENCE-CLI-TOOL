# 💻 IP Intelligence CLI Tool

![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-blue?style=for-the-badge&logo=python&logoColor=white)
![Click](https://img.shields.io/badge/CLI-Click-black?style=for-the-badge&logo=click)
![Rich](https://img.shields.io/badge/UI-Rich-purple?style=for-the-badge)

A powerful, professional command-line interface for complex IPv4 network analysis, subnet mathematics, and OSINT gathering. Designed specifically for headless servers, network engineers, and CLI-native workflows.

This tool is the CLI companion to the [Web-based IP Intelligence Tool](https://github.com/sofonyas66/IP-INTELLIGENCE-TOOL).

## ✨ Features

- **Deep Analysis**: Complete IPv4 core evaluation, public/private classification, and bogon space verification.
- **Advanced Subnet Math (`subnet`, `vlsm`, `supernet`)**: Calculate subnets by count or required hosts, generate Variable Length Subnet Masks (VLSM), and summarize routes efficiently.
- **Comparison Engine (`compare`)**: Side-by-side analysis of two IPs with binary diffing, Hamming distances, and common ancestor logic.
- **Bulk Processing (`bulk`)**: Analyze hundreds of IPs rapidly via file input and structured JSON outputs.
- **Threat Intelligence (OSINT)**: Automatic geolocation, ASN, WHOIS, and Reverse DNS lookups straight from the terminal.
- **Beautiful Output**: Leveraging `rich` for crisp tables, colored scopes, binary visualization, and progress bars.

---

## 🚀 Installation & Setup

It is highly recommended to run this tool inside a Python Virtual Environment to keep your system dependencies pristine.

### 1. Clone the Repository
```bash
git clone https://github.com/sofonyas66/IP-INTELLIGENCE-CLI-TOOL.git
cd IP-INTELLIGENCE-CLI-TOOL
```

### 2. Create a Virtual Environment
Using Python 3's built-in `venv` module:
```bash
python3 -m venv venv
```

### 3. Activate the Virtual Environment
- **On Linux / macOS:**
  ```bash
  source venv/bin/activate
  ```
- **On Windows:**
  ```cmd
  venv\Scripts\activate
  ```

### 4. Install Requirements
The tool requires `click` (CLI framework), `rich` (terminal formatting), and `requests` (OSINT lookups).
```bash
pip install -r requirements.txt
```

---

## 📖 Usage Guide

You can run `iptool.py` directly (if marked executable) or invoke it via Python.

**Basic Analysis (Core + Network + Binary + OSINT)**
```bash
python iptool.py analyze 8.8.8.8
python iptool.py analyze 192.168.1.0/24 --no-osint
```

**Compare Two IP Addresses**
```bash
python iptool.py compare 8.8.8.8 1.1.1.1
```

**Subnetting Subcommands**
```bash
# Split a /24 into 4 equal subnets
python iptool.py subnet 192.168.1.0/24 --count 4

# Subnet to guarantee at least 50 hosts per network
python iptool.py subnet 192.168.1.0/24 --hosts 50

# VLSM calculation for subnets of sizes 50, 25, 10, 6, and 2 hosts
python iptool.py vlsm 10.0.0.0/24 --hosts 50 25 10 6 2
```

**Route Summarization (Supernetting)**
Combine multiple IP networks into a single summary block:
```bash
python iptool.py supernet 192.168.0.0/24 192.168.1.0/24 192.168.2.0/24
```

**Bulk Processing & Ranges**
Extract IP information rapidly from a file or range:
```bash
python iptool.py range 10.0.0.1 10.0.0.20
python iptool.py bulk ips.txt

# Export the results to JSON
python iptool.py bulk ips.txt --export json --output results.json
```

**JSON Output for Automation**
Almost all commands support the `--json` flag to pipe structured data payload to `jq` or other tools.
```bash
python iptool.py analyze 1.1.1.1 --json > cloudflare_intel.json
```

---

## 🤝 Contributing & License

Contributions, bug reports, and features are welcome! Feel free to open issues or submit Pull Requests.

Distributed under the MIT License.
