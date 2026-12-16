import urllib.request
import urllib.error
import ssl

SECURITY_HEADERS = {
    "Strict-Transport-Security": "Protects against protocol downgrade & cookie hijacking (HSTS).",
    "Content-Security-Policy": "Mitigates Cross-Site Scripting (XSS) and data injection attacks.",
    "X-Frame-Options": "Prevents Clickjacking attacks by controlling iframe embedding.",
    "X-Content-Type-Options": "Prevents MIME-sniffing vulnerabilities.",
    "Referrer-Policy": "Controls how much referrer information is shared with requests.",
    "Permissions-Policy": "Restricts access to browser features like camera, mic, and location."
}

LEAK_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"]

def audit_url(url):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    print(f"\n[*] Auditing Target: {url}\n" + "=" * 55)

    ctx = ssl.create_default_context()
    req = urllib.request.Request(url, headers={"User-Agent": "SecHeaderAuditor/1.0"})

    try:
        with urllib.request.urlopen(req, timeout=8, context=ctx) as response:
            headers = dict(response.getheaders())
            print(f"[+] HTTP Status: {response.status}\n")

            print("--- [1] Missing Security Headers ---")
            missing_count = 0
            for header, desc in SECURITY_HEADERS.items():
                if header not in headers:
                    print(f"[!] MISSING: {header}\n    -> Risk: {desc}")
                    missing_count += 1
                else:
                    print(f"[✓] PRESENT: {header}")

            print("\n--- [2] Information Disclosure / Tech Leaks ---")
            leak_found = False
            for leak in LEAK_HEADERS:
                if leak in headers:
                    print(f"[!] LEAKED: {leak}: {headers[leak]}")
                    leak_found = True
            if not leak_found:
                print("[✓] No obvious server/framework version headers leaked.")

            score = len(SECURITY_HEADERS) - missing_count
            print(f"\n[*] Security Header Score: {score}/{len(SECURITY_HEADERS)}")

    except urllib.error.URLError as e:
        print(f"[-] Connection failed: {e.reason}")
    except Exception as e:
        print(f"[-] Error occurred: {e}")

if __name__ == "__main__":
    target = input("Enter target domain (e.g., example.com): ").strip()
    audit_url(target)
