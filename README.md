# SYNEXS Scanner

**GhostLab — Tracking the dumb**

Professional vulnerability scanner with 26+ scanner modules and exploitation capabilities.

![Version](https://img.shields.io/badge/version-4.5-blue)
![Scanners](https://img.shields.io/badge/scanners-26+-green)
![OWASP](https://img.shields.io/badge/OWASP%20Top%2010-90%25+-orange)

## Features

### Interactive Menu System
- **Quick Scan** - Phase 1 scanners (~35 seconds)
- **Full Scan** - All 26 scanners (~2 minutes)
- **Custom Scan** - Select specific scanners
- **Exploit Mode** - Automatic vulnerability exploitation
- **Documentation** - Built-in help and guides

### 26 Advanced Scanners

**Phase 1 - Critical Web Vulnerabilities:**
- CSRF (Cross-Site Request Forgery)
- IDOR (Insecure Direct Object Reference)
- Authentication Bypass
- CORS Misconfiguration
- Open Redirect

**Phase 2 - Advanced Attack Vectors:**
- API Abuse & Rate Limiting
- Insecure Deserialization
- JWT Advanced Attacks
- WebSocket Security
- Path Traversal & Zip Slip
- Race Conditions
- Business Logic Flaws
- Prototype Pollution
- Subdomain Takeover
- Web Cache Poisoning

**Classic Scanners:**
- SQL Injection
- XSS (Cross-Site Scripting)
- XXE (XML External Entity)
- SSRF (Server-Side Request Forgery)
- LFI/RFI (File Inclusion)
- SSTI (Server-Side Template Injection)
- NoSQL Injection
- LDAP Injection
- GraphQL Injection
- Command Injection
- And more...

## Installation

### Prerequisites
```bash
# Install dependencies
sudo apt-get update
sudo apt-get install -y python3 python3-pip figlet lolcat
```

### Clone Repository
```bash
git clone https://github.com/gh0st-g/synexs-scanner.git
cd synexs-scanner
chmod +x synexs_scanner.sh
```

## Usage

### Interactive Mode (Recommended)
```bash
./synexs_scanner.sh
```

Follow the interactive prompts to:
1. Select scan type (Quick/Full/Custom/Exploit)
2. Enter target URL/IP
3. Configure options (verbose, save report)
4. View results

### Command Line Mode
```bash
# Quick scan (Phase 1 only)
python3 vuln_scanner.py -u http://target.com -t csrf idor auth_bypass cors open_redirect

# Full scan (all scanners)
python3 vuln_scanner.py -u http://target.com

# Specific scanners
python3 vuln_scanner.py -u http://target.com -t sqli xss csrf

# Verbose output with JSON report
python3 vuln_scanner.py -u http://target.com -v -o report.json
```

## Examples

### Example 1: Quick Security Assessment
```bash
./synexs_scanner.sh
# Select: 1 (Quick Scan)
# Target: http://192.168.1.100
# Verbose: no
# Save: yes
```

### Example 2: Custom Vulnerability Testing
```bash
./synexs_scanner.sh
# Select: 3 (Custom Scan)
# Target: http://example.com
# Scanners: sqli xss csrf jwt
# Verbose: yes
```

### Example 3: Authorized Penetration Testing
```bash
./synexs_scanner.sh
# Select: 4 (Exploit Mode)
# Proceed: yes
# Target: http://authorized-target.com
# Authorized: yes
```

## Features in Detail

### Exploit Mode
Automatically exploits found vulnerabilities:
- Generates PoC exploits (CSRF HTML, SQLi, XSS)
- Creates exploitation reports
- Supports AI-powered attack swarms
- **Requires explicit authorization**

### Report Generation
- JSON format with detailed findings
- CWE and OWASP mappings
- Severity ratings (INFO/LOW/MEDIUM/HIGH/CRITICAL)
- Remediation recommendations
- Evidence and proof-of-concept payloads

### Coverage
- **90%+ OWASP Top 10 2021**
- **26 scanner modules**
- **100+ attack patterns**
- **Real-world vulnerability detection**

## Legal Disclaimer

⚠️ **IMPORTANT:** This tool is for authorized security testing only.

- Only use on systems you own or have explicit written permission to test
- Unauthorized testing may be illegal in your jurisdiction
- The authors assume no liability for misuse of this tool
- Always obtain proper authorization before testing

## Project Structure

```
synexs-scanner/
├── synexs_scanner.sh          # Interactive scanner interface
├── vuln_scanner.py            # Core scanner engine
├── attack_profiles.json       # Attack configurations
├── scanner_modules/           # Individual scanner modules
│   ├── sqli_scanner.py
│   ├── xss_scanner.py
│   ├── csrf_scanner.py
│   ├── jwt_scanner.py
│   └── ... (26+ modules)
└── README.md
```

## Scanner Modules

Each scanner is independently developed and tested:
- Inherits from BaseScanner class
- CWE and OWASP compliant
- Configurable severity levels
- Detailed documentation
- Safe, non-destructive testing

## Requirements

- Python 3.6+
- Linux/Unix environment
- Network access to targets
- Authorization to test targets

## Contributing

Contributions are welcome! Please ensure:
- New scanners follow the BaseScanner interface
- Include CWE/OWASP mappings
- Add tests and documentation
- Follow security best practices

## Support

For issues, questions, or contributions:
- Open an issue on GitHub
- Follow responsible disclosure practices
- Respect security research ethics

## Roadmap

- [ ] Additional scanner modules
- [ ] Enhanced AI exploitation
- [ ] Real-time reporting dashboard
- [ ] Cloud infrastructure scanning
- [ ] Mobile app security testing
- [ ] API security automation

## License

See LICENSE file for details.

---

**GhostLab** - Making Security Testing Accessible
**Synexs** - Biological Cybersecurity Defense
