<div align="center">

# AegisScan 🔒


[![Python Version](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Maintained](https://img.shields.io/badge/maintained-yes-brightgreen.svg)](https://github.com/yourusername/aegisscan)
[![Security Scanner](https://img.shields.io/badge/security-scanner-red.svg)](https://github.com/yourusername/aegisscan)
[![Published](https://img.shields.io/badge/Published-MAT%20Journal-blue.svg)](https://matjournals.net/engineering/index.php/JIBDSN/article/view/1533)

**A powerful CLI-based web application security analyzer for detecting critical vulnerabilities**

*Developed by Aditya Pandey & Masood Aslam*

📄 **[Published in Journal of IoT-based Distributed Sensor Networks](https://matjournals.net/engineering/index.php/JIBDSN/article/view/1533)**

[Publication](#-publication) • [Features](#-features) • [Installation](#-installation) • [Usage](#-usage) • [Documentation](#-documentation)

</div>

---

## 📄 Publication

**AegisScan** has been officially published in the **Journal of IoT-based Distributed Sensor Networks** (e-ISSN: 3048-9202):

> **Aditya Pandey, Masood Aslam, and Shivam Tiwari.** "AegisScan: Command Line Interface Based Security Analyzer for Detecting Critical Web Vulnerabilities." *Journal of IoT-based Distributed Sensor Networks*, vol. 2, no. 1, March 2025.

📖 **Read the full paper**: [https://matjournals.net/engineering/index.php/JIBDSN/article/view/1533](https://matjournals.net/engineering/index.php/JIBDSN/article/view/1533)

**Abstract**: AegisScan is a comprehensive CLI tool designed to automate the detection of critical web application vulnerabilities, including SQL Injection, XSS, and CSRF. The tool provides an automated, lightweight, and scalable security scanning solution tailored for modern web applications with seamless CI/CD integration.

---

## 📋 Overview

**AegisScan** automates the detection of critical web application vulnerabilities (SQLi, XSS, CSRF) through an intuitive command-line interface. Designed for security professionals, penetration testers, and DevSecOps teams, it integrates industry-standard tools (SQLMap, XSStrike) with custom scanning engines to deliver comprehensive security assessments.

**Key Highlights:**
- 🎯 Detects SQLi, XSS, and CSRF vulnerabilities
- 🔄 Dual mode: Interactive menu & CLI arguments
- 📊 Multi-format reports (JSON, TXT, HTML)
- ⚡ Real-time progress tracking
- 🔧 CI/CD pipeline integration

---

## ✨ Features

- **🛡️ SQLi Scanner**: SQLMap integration with configurable depth, real-time payload tracking, automatic vulnerability type detection
- **🔥 XSS Scanner**: Dual-engine (custom + XSStrike), multi-threaded, form & URL parameter testing
- **🔒 CSRF Scanner**: Token strength analysis, entropy testing, Origin/Referer validation, auto-PoC generation
- **📊 Reports**: Multi-format output (JSON/TXT/HTML) with severity classification and remediation guidance
- **⚡ Performance**: Interactive & batch modes, real-time progress tracking, multi-threaded execution, graceful interruption

---

## 🚀 Installation

### Prerequisites

- **Python**: 3.8 or higher
- **Git**: For cloning the repository
- **SQLMap**: For SQL injection testing
- **XSStrike**: For XSS vulnerability detection

### Quick Start

```bash
# Clone the repository
git clone https://github.com/yourusername/aegisscan.git
cd aegisscan

# Create and activate virtual environment
python -m venv .venv

# On Windows
.\.venv\Scripts\activate

# On Linux/macOS
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Install AegisScan as a package
pip install .

# Initialize submodules (if using external tools as submodules)
git submodule update --init --recursive
```

### Installing External Tools

#### SQLMap Installation
```bash
# Option 1: Using pip
pip install sqlmap

# Option 2: From GitHub
git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git
cd sqlmap
```

#### XSStrike Installation
```bash
git clone https://github.com/s0md3v/XSStrike.git
cd XSStrike
pip install -r requirements.txt
```

### Verifying Installation

```bash
# Check if AegisScan is installed correctly
aegisscan --version

# Verify external tools
sqlmap --version
```

---

## 💻 Usage

AegisScan supports two modes of operation: **Interactive Mode** and **Command-Line Mode**.

### Interactive Mode

Simply run AegisScan without arguments to launch the interactive menu:

```bash
python security_scanner.py
```

**Interactive Menu Flow:**
1. **About AegisScan** - Learn about the tool and its capabilities
2. **Set Target for Scanning** - Enter target URL and select scan types
3. **Run Scans** - Choose from SQLi, XSS, CSRF, or run all scans
4. **View Results** - Real-time scanning progress and detailed reports

### Command-Line Mode

For automation and CI/CD integration:

```bash
# Run all scans on a target
aegisscan -u "https://example.com" --all

# Run specific scan types
aegisscan -u "https://example.com" --sqlmap
aegisscan -u "https://example.com" --xss
aegisscan -u "https://example.com" --csrf

# Customize scan depth and output
aegisscan -u "https://example.com" --all --depth 5 -f html -o security_report.html

# Run specific scans with JSON output
aegisscan -u "https://example.com" --sqlmap --xss --format json --output results.json
```

### Command-Line Options

| Option | Description | Default |
|--------|-------------|---------|
| `-u, --url` | Target URL to scan (required) | - |
| `--depth` | Scan depth level (1-5) | 3 |
| `--sqlmap` | Run SQL injection tests | False |
| `--xss` | Run XSS tests | False |
| `--csrf` | Run CSRF tests | False |
| `--all` | Run all security tests | False |
| `-f, --format` | Report format: json, txt, html | txt |
| `-o, --output` | Output file for the report | Auto-generated |
| `--version` | Display version information | - |

---

## 📁 Project Structure

```
aegisscan/
│
├── scanner/                    # Core scanning modules
│   ├── __init__.py            # Package initialization
│   ├── sql_injection.py       # SQLi scanner with SQLMap integration
│   ├── xss.py                 # XSS scanner with XSStrike integration
│   └── csrf.py                # Custom CSRF vulnerability scanner
│
├── utils/                      # Utility modules
│   └── progress.py            # Progress bar and status tracking
│
├── reports/                    # Generated security reports (gitignored)
│   └── csrf_poc/              # Auto-generated CSRF PoC files
│
├── logs/                       # Scan logs (gitignored)
│   └── sql_injection.log      # SQLi scanner logs
│
├── security_scanner.py         # Main CLI entry point
├── reports.py                  # Report generation engine
├── requirements.txt            # Python dependencies
├── setup.py                    # Package installation configuration
├── README.md                   # This file
├── PRD.md                      # Product Requirements Document
└── DevelopmentWalkthrough.md   # Development guidelines
```

---

## 🔧 Configuration

### Custom Scan Configuration

Modify scanner behavior by editing configuration in code:

```python
# CSRF Scanner Configuration Example
csrf_scanner = CSRFScanner(
    target, 
    config={
        'depth': 3,                      # Crawl depth
        'max_forms': 100,                # Maximum forms to test
        'randomness_threshold': 0.75,    # Token entropy threshold
        'token_samples': 8,              # Samples for token analysis
        'threads': 8,                    # Concurrent threads
        'generate_poc': True,            # Generate PoC files
        'verify_attacks': True           # Attempt forgery attacks
    }
)
```

### CI/CD Integration

#### GitHub Actions Example

```yaml
name: Security Scan

on: [push, pull_request]

jobs:
  security-check:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Code
        uses: actions/checkout@v3

      - name: Set up Python
        uses: actions/setup-python@v4
        with:
          python-version: '3.8'

      - name: Install Dependencies
        run: |
          pip install -r requirements.txt
          pip install .

      - name: Run Security Scanner
        run: |
          aegisscan -u "${{ secrets.TARGET_URL }}" --all --format json --output security-report.json

      - name: Upload Report
        uses: actions/upload-artifact@v3
        with:
          name: security-report
          path: security-report.json
```

---

## 📊 Report Examples

### Console Output

```bash
 █████╗ ███████╗ ██████╗ ██╗███████╗███████╗ ██████╗ █████╗ ███╗   ██╗
██╔══██╗██╔════╝██╔════╝ ██║██╔════╝██╔════╝██╔════╝██╔══██╗████╗  ██║
███████║█████╗  ██║  ███╗██║███████╗███████╗██║     ███████║██╔██╗ ██║
██╔══██║██╔══╝  ██║   ██║██║╚════██║╚════██║██║     ██╔══██║██║╚██╗██║
██║  ██║███████╗╚██████╔╝██║███████║███████║╚██████╗██║  ██║██║ ╚████║
╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═╝╚══════╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
-------------------By Aditya Pandey & Masood Aslam--------------------

AegisScan - Web Application Security Analyzer v0.1.0


AegisScan Interactive Mode
1. About AegisScan
2. Set Target for Scanning
3. Exit

Enter your choice (1-3): 2

Set Target URL
==============================

Enter target URL: http://testphp.vulnweb.com/

Target set to: http://testphp.vulnweb.com/
Press Enter to continue...

 █████╗ ███████╗ ██████╗ ██╗███████╗███████╗ ██████╗ █████╗ ███╗   ██╗
██╔══██╗██╔════╝██╔════╝ ██║██╔════╝██╔════╝██╔════╝██╔══██╗████╗  ██║
███████║█████╗  ██║  ███╗██║███████╗███████╗██║     ███████║██╔██╗ ██║
██╔══██║██╔══╝  ██║   ██║██║╚════██║╚════██║██║     ██╔══██║██║╚██╗██║
██║  ██║███████╗╚██████╔╝██║███████║███████║╚██████╗██║  ██║██║ ╚████║
╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═╝╚══════╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
-------------------By Aditya Pandey & Masood Aslam--------------------

Active Target: http://testphp.vulnweb.com/
================================================================================

Select Attack Type:
1. SQL Injection
2. XSS (Cross-Site Scripting) 
3. CSRF (Cross-Site Request Forgery)
4. Run All Scans
5. Go Back
6. Exit

Enter attack choice (1-6): 1

🚀 Starting SQL Injection scan...
This may take several minutes. Press Ctrl+C to cancel.

[*] Starting SQL injection scan
[*] Target: http://testphp.vulnweb.com/
[*] Starting SQLMap process...
[14:23:15] Progress:  15% [███░░░░░░░░░░░░░░░░░]
[14:23:16] [PAYLOAD #1] testing parameter 'id'
[14:23:17] [PAYLOAD #2] id=1' AND '1'='1
[14:23:18] [PAYLOAD #3] id=1' OR '1'='1
[14:23:19] [PAYLOAD #4] id=1' UNION SELECT NULL--
[14:23:21] Progress:  32% [██████░░░░░░░░░░░░░░]
[14:23:22] [PAYLOAD #5] id=1' AND 1=1--
[14:23:23] [*] testing for boolean-based blind SQL injection
[14:23:25] [PAYLOAD #6] id=1' AND SLEEP(5)--
[14:23:30] Progress:  58% [███████████░░░░░░░░░]
[14:23:31] [*] parameter 'id' appears to be vulnerable
[14:23:32] [*] the back-end DBMS is MySQL >= 5.0
[14:23:33] [PAYLOAD #7] id=1' AND EXTRACTVALUE(1,CONCAT(0x5c,VERSION()))--
[14:23:35] Progress:  85% [█████████████████░░░]
[14:23:36] [*] sqlmap identified 3 injection points
[14:23:38] Progress:  99% [███████████████████░]
[*] SQL injection scan completed.

🎯 SQL INJECTION SCAN REPORT
═══════════════════════════════════════════════════════════════
📅 Scan Date: 2025-04-19 14:23:15
⏱️  Duration: 0:00:23
🌐 Target: http://testphp.vulnweb.com/
🎲 Risk Level: 1
🧪 Payloads Tested: 42
✨ Found Vulnerabilities: 3

 DETAILED FINDINGS
═══════════════════════════════════════════════════════════════

1. [HIGH] Boolean-based blind SQL injection
   Parameter: id
   Details: Parameter is vulnerable to boolean-based blind SQL injection

2. [CRITICAL] Error-based SQL injection
   Parameter: id
   Details: Parameter is vulnerable to error-based SQL injection

3. [HIGH] Time-based blind SQL injection
   Parameter: search
   Details: Database: MySQL | Vulnerability: MySQL >= 5.0 time-based blind
═══════════════════════════════════════════════════════════════

Press Enter to continue...

🚀 Starting XSS scan...
This may take several minutes. Press Ctrl+C to cancel.

[Testing] 🚀 Initiating XSS scan on http://testphp.vulnweb.com/...
[Basic Testing] Starting quick XSS vulnerability checks...
[Basic Testing] Analyzing URL parameters...
[Basic Testing] Testing 3 URL parameters with 5 threads...
[Basic Testing] Found searchFor parameter. Testing for XSS...
[Basic Testing] Completed 28/45 tests...
[Basic Testing] 🔴 Vulnerability found in parameter 'searchFor'!
[Basic Testing] Completed 45/45 tests...
[Basic Testing] Basic testing completed. Found 2 vulnerabilities.
[Advanced Testing] Preparing for advanced XSS detection...
[Advanced Testing] Running XSStrike subprocess...
[Advanced Testing] Scanning ⣾ 
[Analysis] Parsing XSStrike results...
[Reporting] Generating final report...

╔══════════════════════════════════════════════════════════════╗
║                       XSS SCAN REPORT                        ║
╚══════════════════════════════════════════════════════════════╝

📋 SCAN SUMMARY
────────────────────────────────────────────────────────────────
🌐 Target: http://testphp.vulnweb.com/
📊 Status: ✅ Completed
⏱️  Started: 2025-04-19 14:24:05
⌛ Duration: 0:01:42
🧪 Payloads Tested: 87
✨ Vulnerabilities Found: 4
🚨 Overall Severity: High

🔍 DETAILED FINDINGS
────────────────────────────────────────────────────────────────

1. [High] XSS
   Parameter: searchFor
   Details: Parameter 'searchFor' is vulnerable to XSS using: <script>alert("XSS")</script>

2. [High] XSS
   Parameter: query
   Details: Parameter 'query' is vulnerable to XSS using: <img src=x onerror=alert("XSS")>

3. [Medium] Potential XSS
   Parameter: name
   Details: Found 3 reflections in the response

4. [High] DOM XSS
   Details: Potentially vulnerable objects found in client-side JavaScript

🛡️ RECOMMENDATIONS
────────────────────────────────────────────────────────────────
• Fix all identified vulnerabilities by implementing proper output encoding.
• Validate and sanitize all user inputs.
• Consider implementing a Content Security Policy (CSP).
• Use modern frameworks that automatically escape output.

✅ XSS Scan completed in 102.45 seconds!

⚠️  4 XSS vulnerabilities found!

Press Enter to continue...

🚀 Starting CSRF scan...
This may take several minutes. Press Ctrl+C to cancel.

[*] Starting CSRF scan
[*] Starting crawl of http://testphp.vulnweb.com/
[*] Crawling depth 1/3
[*] Crawling depth 2/3
[*] Crawling depth 3/3
[*] Crawl completed. Found 12 forms across 8 pages.
[*] Analyzing 12 forms for CSRF vulnerabilities
[*] Testing form 1/12: /login
[*] Testing form 2/12: /profile/update
[*] Testing form 3/12: /account/delete
[*] Testing form 4/12: /payment/process
[*] Testing form 5/12: /settings/change-password
[*] Testing form 6/12: /api/data/submit
[*] Testing form 7/12: /contact/send
[*] Testing form 8/12: /subscription/update
[*] Testing form 9/12: /admin/user/create
[*] Testing form 10/12: /forum/post
[*] Testing form 11/12: /cart/checkout
[*] Testing form 12/12: /newsletter/subscribe
[*] CSRF scan completed. Found 5 vulnerabilities.

✅ CSRF scan completed! Found 5 vulnerabilities.
📊 Report saved to: reports/csrf_report_20250419_142835.html

📋 Vulnerability Summary:
   High: 3
   Medium: 2
   Low: 0

⚠️ High Severity Findings Sample:
   1. http://testphp.vulnweb.com//profile/update - missing-token, forgery-possible
   2. http://testphp.vulnweb.com//account/delete - missing-token, origin-bypass
   3. http://testphp.vulnweb.com//payment/process - weak-token, forgery-possible

Press Enter to continue...

================================================================================
                         FINAL VULNERABILITY SUMMARY
================================================================================

📊 Total Vulnerabilities Detected: 12

By Category:
  🔴 SQL Injection:  3 vulnerabilities
     └─ High: 2, Critical: 1
  
  🟠 Cross-Site Scripting (XSS):  4 vulnerabilities
     └─ High: 3, Medium: 1
  
  🟡 Cross-Site Request Forgery (CSRF):  5 vulnerabilities
     └─ High: 3, Medium: 2

By Severity:
  🔴 CRITICAL: 1
  🔴 HIGH:     8
  🟠 MEDIUM:   3
  🟢 LOW:      0

📁 Reports Generated:
  ├─ reports/sql_injection_report_20250419_142415.txt
  ├─ reports/xss_report_20250419_142547.html
  ├─ reports/csrf_report_20250419_142835.html
  └─ reports/csrf_poc/csrf_poc_* (5 PoC files)

✅ Scan completed successfully!
⚠️  IMMEDIATE ACTION REQUIRED: 9 High/Critical vulnerabilities detected

================================================================================
```

### HTML Report Features

- **Executive Summary**: Overview of findings with severity breakdown
- **Detailed Vulnerabilities**: Each finding with full technical details
- **PoC Links**: Direct links to proof-of-concept files
- **Remediation Steps**: Actionable security recommendations
- **Responsive Design**: Professional, easy-to-read format

---

## 🔬 Technical Details

**Architecture**: Modular design with CLI layer (`security_scanner.py`), scanner modules (`scanner/`), report engine (`reports.py`), and utilities (`utils/`)

**Core Technologies**: Python 3.8+, requests, BeautifulSoup4, argparse, threading/concurrent.futures, colorama, SQLMap, XSStrike

**Dependencies**: See [`requirements.txt`](requirements.txt) for complete list

---

## 🧪 Testing

AegisScan is designed to be tested against intentionally vulnerable web applications:

### Recommended Test Targets

- **OWASP WebGoat**: Comprehensive security training platform
- **DVWA (Damn Vulnerable Web Application)**: PHP/MySQL web application
- **OWASP Juice Shop**: Modern vulnerable web application
- **testphp.vulnweb.com**: Public testing site for SQLi

### Running Tests

```bash
# Example test against a safe target
python security_scanner.py -u "http://testphp.vulnweb.com" --all

# Interactive testing
python security_scanner.py
# Then follow the menu to set target and run scans
```

> ⚠️ **Important**: Only scan applications you own or have explicit permission to test. Unauthorized security testing is illegal.

---

## 🛣️ Roadmap

**Current Version**: v0.1.0

**Upcoming**:
- Additional vulnerability types (Insecure Headers, SSRF, XXE)
- Custom payload configuration files
- Session management & authenticated scanning
- AI-powered anomaly detection
- REST API & web dashboard
- SIEM integration & CVSS scoring

---

## 📖 Documentation

- **[PRD.md](PRD.md)**: Product Requirements Document with detailed specifications
- **[DevelopmentWalkthrough.md](DevelopmentWalkthrough.md)**: Development guidelines and architecture
- **Code Documentation**: Inline comments and docstrings throughout the codebase

---

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

### Development Setup

```bash
# Clone and setup development environment
git clone https://github.com/yourusername/aegisscan.git
cd aegisscan
python -m venv .venv
source .venv/bin/activate  # or .\.venv\Scripts\activate on Windows
pip install -r requirements.txt
pip install -e .  # Install in editable mode
```

### Contribution Guidelines

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

---

## ⚖️ Legal Disclaimer

**AegisScan is designed for legitimate security testing purposes only.**

- Only use this tool on applications you own or have explicit written permission to test
- Unauthorized security testing is illegal and may violate laws such as the Computer Fraud and Abuse Act (CFAA)
- The developers assume no liability and are not responsible for any misuse or damage caused by this tool
- Always comply with your local laws and regulations

---

## 👥 Authors

**Developed by:**
- **Aditya Pandey** - Lead Developer & Security Researcher | Sharda University
- **Masood Aslam** - Co-Developer & Security Researcher | Sharda University
- **Shivam Tiwari** - Academic Supervisor & Mentor | Assistant Professor, Sharda University

---

## 🙏 Acknowledgments

- **SQLMap Project**: For the powerful SQL injection detection engine
- **XSStrike**: For advanced XSS vulnerability detection
- **OWASP**: For security testing resources and vulnerable applications
- **Python Community**: For excellent libraries and tools

---

## 📞 Support

For issues, questions, or suggestions:

- **Issues**: [GitHub Issues](https://github.com/yourusername/aegisscan/issues)
- **Email**: adpandeyindia1@gmail.com
- **Documentation**: See [PRD.md](PRD.md) and [DevelopmentWalkthrough.md](DevelopmentWalkthrough.md)

---

<div align="center">

**⭐ If you find AegisScan useful, please consider giving it a star! ⭐**

Made with ❤️ for the security community

</div>
