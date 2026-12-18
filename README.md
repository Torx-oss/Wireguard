# WIREGUARD SCANNER

**Hybrid Cross-Platform Security Triage Platform**

WireGuard Scanner is a Python-based defensive security inspection tool designed to help users identify potentially suspicious system activities through local device analysis.

It provides two operating modes: a command-line interface (CLI) and a responsive web dashboard.

## Features

### System Inspection
- Active process inspection
- Remote access tool detection
- Suspicious process name indicators
- Hidden monitoring indicators
- Startup and persistence inspection
- Remote service inspection

### Network Inspection
- Active external network connections
- DNS configuration inspection
- DNS cache inspection
- Network process identification

### Windows Security Inspection
- Microsoft Defender status
- Antivirus real-time protection status
- Defender detection history
- Executable Authenticode signature inspection
- Microphone and camera privacy history
- Scheduled task inspection

### Operating Modes

**1. CLI Mode**
- Terminal-based security inspection
- Scan progress information
- Text report generation
- Suitable for command-line workflows

**2. Web Dashboard Mode**
- Responsive browser-based dashboard
- Real-time scan progress updates
- Security findings overview
- INFO, REVIEW, and ERROR classification
- Finding filters
- TXT and JSON report exports
- Optional access-token authentication for network access

## Compatibility

| Platform | Support |
|---|---|
| Windows | Supported |
| Linux | Supported |
| macOS | Supported |

Some inspection modules are platform-specific. Windows-only checks are not available on Linux or macOS.

## Requirements

- Python 3.10 or newer recommended
- pip
- psutil

## Installation

Clone the repository:

```bash
git clone https://github.com/YOUR-USERNAME/WireGuard-Scanner.git
```

Enter the project directory:

```bash
cd WireGuard-Scanner
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

## Usage

### Web Dashboard Mode

```bash
python wireguard.py
```

Open your browser:

```text
http://127.0.0.1:8765
```

### CLI Mode

```bash
python wireguard.py --cli
```

Save a CLI report:

```bash
python wireguard.py --cli --output report.txt
```

### Network Dashboard Mode

To allow access from another device on a trusted local network:

```bash
python wireguard.py --host 0.0.0.0 --port 8765 --token YOUR_SECRET
```

Replace `YOUR_SECRET` with a strong access token.

**Security warning:** The built-in HTTP server does not encrypt traffic. Do not expose it directly to the public internet. Use a trusted network and an appropriately secured connection.

## Finding Classification

| Level | Description |
|---|---|
| INFO | Informational system observations |
| REVIEW | Indicators requiring manual investigation |
| ERROR | Inspection errors or unavailable components |

A REVIEW finding does not automatically indicate malware or unauthorized access.

## Project Limitations

- Detection relies partly on heuristic indicators.
- Process names alone cannot establish malicious activity.
- External connections are not automatically suspicious.
- Invalid executable signatures require further verification.
- Some checks require additional operating system permissions.
- A clean scan does not guarantee that a device is free from malware, spyware, or unauthorized monitoring.

## Security & Responsible Use

WireGuard Scanner is designed for defensive security inspection and authorized system analysis.

Use this software only on devices you own or have explicit permission to inspect.

The tool is read-only and does not automatically terminate processes, disable services, or remove files.

Always manually investigate findings before taking action.

## Contributing

Contributions, bug reports, feature suggestions, and improvements are welcome.

When submitting an issue, include:
- Operating system and version
- Python version
- Error messages
- Steps to reproduce the problem

## License

See the LICENSE file for licensing terms.

---

**WIREGUARD SCANNER v2.0.0**

*Local Defensive Security Analysis*