from flask import Flask, render_template, request
import validators
from urllib.parse import urlparse
import whois
from datetime import datetime
import requests
import re

app = Flask(__name__)

def load_blacklist():
    try:
        with open("blacklist.txt") as f:
            return set(line.strip().lower() for line in f if line.strip())
    except FileNotFoundError:
        return set()

BLACKLIST = load_blacklist()

# Step 1: Suggest fixes for common URL mistakes and return tips
def suggest_url_fix(url):
    tips = []
    original_url = url

    url = url.strip()
    if url != original_url:
        tips.append("Removed leading/trailing spaces.")

    # Spaces inside URL
    if ' ' in url:
        tips.append("Remove spaces inside the URL.")

    # Add scheme if missing
    if not re.match(r'^(http|https)://', url):
        tips.append("Added missing scheme: https://")
        url = "https://" + url

    # Fix common scheme typos
    if url.startswith("htp://"):
        tips.append("Corrected scheme typo 'htp://' → 'http://'")
        url = url.replace("htp://", "http://", 1)
    if url.startswith("https//"):
        tips.append("Corrected scheme typo 'https//' → 'https://'")
        url = url.replace("https//", "https://", 1)

    # Double dots in domain
    domain = urlparse(url).netloc
    if ".." in domain:
        tips.append("Domain contains invalid '..' (double dots).")

    # '@' in domain
    if '@' in domain:
        tips.append("URL contains '@', which may hide real domain.")

    # Validate after fixes
    if not validators.url(url):
        tips.append("URL still invalid after fixes; check manually.")

    return url, tips

# Step 2: Extract clean domain
def get_domain(url):
    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    if domain.startswith("www."):
        domain = domain[4:]
    return domain

# Step 3: Check blacklist
def is_blacklisted(domain):
    return domain in BLACKLIST

# Step 4: Get domain age (days)
def domain_age_days(domain):
    try:
        w = whois.whois(domain)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if isinstance(creation, datetime):
            return (datetime.now() - creation).days
        else:
            return None
    except Exception:
        return None

# Step 5: Check redirects & final URL
def get_redirect_info(url):
    try:
        r = requests.get(url, allow_redirects=True, timeout=5)
        return len(r.history), r.url
    except Exception:
        return 0, url

# Step 6: Analyze URL in detail
def analyze_url(url):
    report = []
    score = 0

    # Validate format
    if not validators.url(url):
        report.append("❌ Invalid URL format.")
        return report, score, False

    report.append("✅ URL format valid.")

    domain = get_domain(url)

    # Blacklist
    if is_blacklisted(domain):
        report.append(f"❌ Domain '{domain}' is blacklisted.")
        score += 5
    else:
        report.append(f"✅ Domain '{domain}' not blacklisted.")

    # Domain age
    age = domain_age_days(domain)
    if age is None:
        report.append("⚠️ Could not retrieve domain age.")
    elif age < 180:
        report.append(f"⚠️ Domain age is low ({age} days).")
        score += 2
    else:
        report.append(f"✅ Domain age is {age} days.")

    # Redirects
    redirects, final_url = get_redirect_info(url)
    if redirects > 0:
        report.append(f"⚠️ URL redirects {redirects} times, final: {final_url}")
        if redirects > 3:
            score += 2
    else:
        report.append("✅ No redirects detected.")

    # HTTPS
    if url.lower().startswith("https://"):
        report.append("✅ Uses HTTPS protocol.")
    else:
        report.append("⚠️ Does not use HTTPS.")
        score += 1

    # URL length
    length = len(url)
    if length > 75:
        report.append(f"⚠️ URL length {length} is suspiciously long.")
        score += 1
    else:
        report.append(f"✅ URL length {length} is normal.")

    # Suspicious keywords
    suspicious_words = ["login", "verify", "update", "free", "bonus", "secure", "account", "banking"]
    for word in suspicious_words:
        if word in url.lower():
            report.append(f"⚠️ URL contains suspicious keyword: '{word}'.")
            score += 1
            break

    safe = score < 3
    if safe:
        report.append("🎉 URL appears SAFE based on checks.")
    else:
        report.append("⚠️ URL appears SUSPICIOUS; be careful!")

    return report, score, safe

@app.route('/', methods=['GET', 'POST'])
def index():
    result = None
    url_input = ''
    if request.method == 'POST':
        url_input = request.form.get('url')
        fixed_url, tips = suggest_url_fix(url_input)
        analysis_report, score, safe = analyze_url(fixed_url)

        full_report = ["⚠️ Tips to improve URL:"]
        full_report += [f"- {tip}" for tip in tips]
        full_report.append("---")
        full_report += analysis_report

        result = {
            'url': fixed_url,
            'report': full_report,
            'score': score,
            'safe': safe
        }

    return render_template('index.html', result=result, url=url_input)

if __name__ == '__main__':
    app.run(debug=True)
