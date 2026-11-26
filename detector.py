import re
from urllib.parse import urlparse

# This transparent heuristic detector is designed as a safe starter/demo.
# It does not click, visit, or fetch URLs from the submitted email.
URGENT_TERMS = [
    "urgent", "immediately", "act now", "within 24 hours", "account suspended",
    "verify now", "limited time", "final warning", "action required"
]
CREDENTIAL_TERMS = [
    "password", " otp", "one-time password", "login details", "bank details",
    "credit card", "debit card", "cvv", "social security", " aadhaar"
]
PRIZE_TERMS = [
    "you have won", "winner", "claim your prize", "free gift", "cash prize",
    "lottery", "congratulations"
]
PAYMENT_TERMS = [
    "wire transfer", "gift card", "pay a fee", "processing fee", "payment required",
    "send money", "crypto wallet"
]
THREAT_TERMS = [
    "your account will be closed", "legal action", "penalty", "blocked permanently",
    "suspended", "unauthorized activity"
]

def find_urls(text):
    return re.findall(r"https?://[^\s<>\"]+|www\.[^\s<>\"]+", text, flags=re.I)

def suspicious_url_reason(url):
    cleaned = url.rstrip(".,);]")
    candidate = cleaned if cleaned.lower().startswith(("http://", "https://")) else "http://" + cleaned
    try:
        host = urlparse(candidate).hostname or ""
    except Exception:
        host = ""
    host = host.lower()
    reasons = []
    if not host:
        return ["A link could not be parsed safely."]
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        reasons.append("A link uses a raw IP address instead of a normal domain.")
    if host.startswith("xn--") or ".xn--" in host:
        reasons.append("A link contains an internationalized domain that may imitate another domain.")
    if len(host) > 45:
        reasons.append("A link has an unusually long domain name.")
    if host.count("-") >= 3:
        reasons.append("A link domain contains several hyphens.")
    return reasons

class EmailScamDetector:
    def analyze(self, subject, body):
        text = (subject + "\n" + body).lower()
        reasons = []
        score = 0

        groups = [
            (URGENT_TERMS, 18, "Urgent or pressure-based language was found."),
            (CREDENTIAL_TERMS, 25, "The message asks for sensitive credentials or financial information."),
            (PRIZE_TERMS, 18, "The message contains an unexpected prize or reward claim."),
            (PAYMENT_TERMS, 22, "The message requests unusual payment or money transfer."),
            (THREAT_TERMS, 18, "The message uses threats or account suspension language.")
        ]
        for terms, points, explanation in groups:
            if any(term in text for term in terms):
                score += points
                reasons.append(explanation)

        urls = find_urls(subject + "\n" + body)
        if urls:
            score += min(10, len(urls) * 3)
            reasons.append(f"The message contains {len(urls)} link(s). Do not open unknown links.")
            for url in urls:
                for reason in suspicious_url_reason(url):
                    if reason not in reasons:
                        score += 8
                        reasons.append(reason)

        if "dear customer" in text or "dear user" in text:
            score += 5
            reasons.append("The greeting is generic rather than personally addressed.")

        if re.search(r"\b\d{6}\b", text) and any(x in text for x in ["otp", "verify", "bank"]):
            score += 8
            reasons.append("A six-digit code appears alongside verification or banking language.")

        score = min(100, score)
        if score >= 55:
            label = "High Risk"
        elif score >= 25:
            label = "Suspicious"
        else:
            label = "Lower Risk"

        if not reasons:
            reasons.append("No common warning signs were detected by the basic checks.")

        return {
            "label": label,
            "risk_score": score,
            "reasons": reasons,
            "summary": (
                "This is a rule-based screening result, not proof that an email is safe or fraudulent. "
                "Verify the sender through an official channel before taking action."
            )
        }
