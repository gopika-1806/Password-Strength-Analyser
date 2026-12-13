import urllib.request
import urllib.error
from urllib.parse import urlparse

def scan_website(url):

    print("\n================================")
    print("       VULNERABILITY SCANNER")
    print("================================")

    parsed = urlparse(url)

    # Safety: Scan only your own local test application
    if parsed.hostname not in ("localhost", "127.0.0.1"):
        print("Only localhost testing is allowed.")
        return

    try:
        request = urllib.request.Request(
            url,
            headers={"User-Agent": "MiniSecurityScanner/1.0"}
        )

        with urllib.request.urlopen(request, timeout=5) as response:
            headers = response.headers

            print("\nWebsite Status:", response.status)
            print("Website:", url)

            checks = {
                "Content-Security-Policy":
                    "Content Security Policy",
                "X-Frame-Options":
                    "Clickjacking Protection",
                "X-Content-Type-Options":
                    "MIME Sniffing Protection",
                "Referrer-Policy":
                    "Referrer Policy"
            }

            print("\n--- Security Scan Results ---\n")

            for header, name in checks.items():
                if header in headers:
                    print("[SAFE] " + name + " : Present")
                else:
                    print("[WARNING] " + name + " : Missing")

            if parsed.scheme == "https":
                if "Strict-Transport-Security" in headers:
                    print("[SAFE] HTTPS Security : Present")
                else:
                    print("[WARNING] HTTPS Security : Missing")

            print("\nScan Completed Successfully!")

    except urllib.error.URLError as error:
        print("Unable to connect:", error)
    except Exception as error:
        print("Error:", error)


print("Vulnerability Scanner")
print("---------------------")

website = input("Enter your local website URL: ")

scan_website(website)