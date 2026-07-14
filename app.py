from flask import Flask, render_template, request
from urllib.parse import urlparse
from rapidfuzz import fuzz
from datetime import datetime
import whois
import ssl
import socket

from database import (
    create_table,
    save_scan,
    get_scans,
    get_total_scans,
    get_high_risk_scans
)

app = Flask(__name__)

create_table()

PHISHING_KEYWORDS = [
    "login",
    "verify",
    "secure",
    "account",
    "update",
    "bank",
    "paypal",
    "signin",
    "password",
    "wallet"
]

KNOWN_BRANDS = [
    "google",
    "paypal",
    "amazon",
    "microsoft",
    "facebook",
    "instagram",
    "linkedin",
    "github",
    "apple",
    "netflix"
]


def get_domain_age(domain):

    try:
        w = whois.whois(domain)

        creation_date = w.creation_date

        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        if creation_date:
            age = (datetime.now() - creation_date).days
            return age

    except Exception:
        pass

    return None


def check_brand_impersonation(domain):

    findings = []
    score = 0

    domain_name = domain.split(".")[0].lower()

    for brand in KNOWN_BRANDS:

        similarity = fuzz.ratio(
            domain_name,
            brand
        )

        if brand in domain_name:

            if domain_name != brand:

                findings.append(
                    f"Possible impersonation of {brand}"
                )

                score += 25

        elif similarity > 70:

            findings.append(
                f"Domain resembles {brand}"
            )

            score += 20

    return score, findings
def check_ssl(domain):

    try:

        context = ssl.create_default_context()

        with socket.create_connection(
            (domain, 443),
            timeout=5
        ) as sock:

            with context.wrap_socket(
                sock,
                server_hostname=domain
            ) as ssock:

                ssock.getpeercert()

                return True

    except:
        return False

def analyze_url(url):

    score = 0
    findings = []

    parsed = urlparse(url)

    domain = parsed.netloc

    # SSL Check
    ssl_valid = check_ssl(domain)

    if ssl_valid:

        findings.append(
            "Valid SSL certificate detected"
        )

    else:

        score += 20

        findings.append(
            "SSL certificate missing or invalid"
        )

    # HTTPS Check
    if not url.startswith("https://"):

        score += 30

        findings.append(
            "HTTPS encryption not detected"
        )

    # URL Length Check
    if len(url) > 50:

        score += 20

        findings.append(
            "URL is unusually long"
        )

    # @ Symbol Check
    if "@" in url:

        score += 20

        findings.append(
            "Contains @ symbol"
        )

    # Hyphen Check
    if "-" in domain:

        score += 10

        findings.append(
            "Hyphenated domain detected"
        )

    # Keyword Detection
    for keyword in PHISHING_KEYWORDS:

        if keyword in url.lower():

            score += 15

            findings.append(
                f"Suspicious keyword found: {keyword}"
            )

    # Brand Detection
    brand_score, brand_findings = \
        check_brand_impersonation(domain)

    score += brand_score

    findings.extend(
        brand_findings
    )

    # Domain Age Check
    domain_age = get_domain_age(domain)

    if domain_age is not None:

        if domain_age < 30:

            score += 30

            findings.append(
                "Very new domain (<30 days)"
            )

        elif domain_age < 180:

            score += 15

            findings.append(
                "Recently registered domain"
            )

    score = min(score, 100)

    if score >= 70:

        verdict = "HIGH RISK PHISHING"

    elif score >= 40:

        verdict = "SUSPICIOUS"

    else:

        verdict = "LIKELY SAFE"

    return {
        "score": score,
        "verdict": verdict,
        "domain": domain,
        "domain_age": domain_age,
        "ssl_valid": ssl_valid,
        "findings": findings
    }

def analyze_email(email_text):

    score = 0
    findings = []

    phishing_words = [
        "urgent",
        "verify",
        "password",
        "bank",
        "login",
        "account suspended",
        "click here",
        "limited time",
        "update account"
    ]

    for word in phishing_words:

        if word.lower() in email_text.lower():

            score += 10

            findings.append(
                f"Suspicious phrase found: {word}"
            )

    score = min(score, 100)

    if score >= 70:

        verdict = "HIGH RISK PHISHING"

    elif score >= 40:

        verdict = "SUSPICIOUS"

    else:

        verdict = "LIKELY SAFE"

    return {
        "score": score,
        "verdict": verdict,
        "findings": findings
    }


@app.route("/", methods=["GET", "POST"])
def home():

    result = None
    email_result = None

    if request.method == "POST":

        url = request.form.get("url")
        email_text = request.form.get("email")

        if url:

            result = analyze_url(url)

            save_scan(
                result["domain"],
                result["score"],
                result["verdict"]
            )

        if email_text:

            email_result = analyze_email(
                email_text
            )

    return render_template(
        "index.html",
        result=result,
        email_result=email_result,
        scans=get_scans(),
        total_scans=get_total_scans(),
        high_risk=get_high_risk_scans()
    )


if __name__ == "__main__":
    app.run(debug=True)