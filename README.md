# HTTP Security Header & Tech-Stack Auditor

A lightweight Python reconnaissance CLI tool designed for security researchers and bug bounty hunters to quickly audit target web applications for missing HTTP security headers and server technology version leaks.

## Features
- **Security Header Audit:** Checks for 6 critical defensive headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy`).
- **Information Disclosure Detection:** Identifies verbose server banners (`Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Generator`) that leak backend stack details.
- **Zero External Dependencies:** Built entirely with Python's standard library (`urllib` and `ssl`) for instant portability across Linux environments.
- **Security Score Summary:** Provides an instant baseline score out of 6 for quick target triaging.

## Requirements
- Python 3.x

## Usage
1. Clone the repository:
   ```bash
   git clone [https://github.com/refat-sec/security-header-auditor.git](https://github.com/refat-sec/security-header-auditor.git)
   cd security-header-auditor

1. Run the auditor:
   python3 header_auditor.py

2. Enter a target domain when prompted:
   Enter target domain (e.g., example.com): example.com

## Disclaimer
This tool is created for educational purposes and authorized security reconnaissance only. Always ensure you have explicit permission or a valid bug bounty scope before testing any target.
