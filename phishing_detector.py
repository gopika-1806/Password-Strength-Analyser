import re

def detect_phishing(email):

    score = 0
    reasons = []

    email = email.lower()

    suspicious_words = [
        "urgent", "verify your account",
        "password", "click here",
        "account suspended", "limited time",
        "bank details", "confirm your identity",
        "win a prize", "free gift"
    ]

    for word in suspicious_words:
        if word in email:
            score += 1
            reasons.append("Suspicious phrase found: " + word)

    if re.search(r'http[s]?://', email):
        score += 1
        reasons.append("Contains a web link")

    if re.search(r'\b\d{16}\b', email):
        score += 2
        reasons.append("Contains a 16-digit number")

    print("\n========== SCAN RESULT ==========")

    if score >= 3:
        print("Result: PHISHING EMAIL")
        print("Risk Level: HIGH")
    elif score >= 1:
        print("Result: SUSPICIOUS EMAIL")
        print("Risk Level: MEDIUM")
    else:
        print("Result: NO COMMON PHISHING INDICATORS FOUND")
        print("Risk Level: LOW")

    print("\nReasons:")
    if reasons:
        for reason in reasons:
            print("-", reason)
    else:
        print("No common suspicious indicators found.")

    print("\nScan Completed!")
    print("================================")


print("PHISHING EMAIL DETECTION MODEL")
print("--------------------------------")

email_text = input("Enter email content: ")

detect_phishing(email_text)