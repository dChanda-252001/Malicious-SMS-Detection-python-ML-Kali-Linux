import re
from urllib.parse import urlparse
import pandas as pd
import joblib
import whois

# Load ML model
model = joblib.load("model.pkl")

def extract_features(url):
    return {
        "url_length": len(url),
        "num_dots": url.count('.'),
        "has_https": 1 if "https" in url else 0,
        "has_ip": 1 if re.match(r'\d+\.\d+\.\d+\.\d+', url) else 0
    }

def predict_url(url):
    features = extract_features(url)
    df = pd.DataFrame([features])
    result = model.predict(df)[0]
    return result  # 0 or 1

def get_domain(url):
    parsed = urlparse(url)
    return parsed.netloc

def domain_age(domain):
    try:
        w = whois.whois(domain)
        return w.creation_date
    except:
        return None

def final_decision(url):
    url_lower = url.lower()

    # 🚨 Rule-based checks (very important)
    suspicious_keywords = [
        "login", "verify", "secure", "account", 
        "bank", "free", "win", "update", "urgent"
    ]

    if any(word in url_lower for word in suspicious_keywords):
        return "🚨 HIGH RISK - Suspicious Keywords"

    if url.count('.') > 4:
        return "🚨 HIGH RISK - Too many subdomains"

    if "http://" in url and "https" not in url:
        return "⚠️ MEDIUM RISK - Not secure (HTTP)"

    # ML check
    ml_result = predict_url(url)

    if ml_result == 1:
        return "🚨 HIGH RISK - ML Detected Malicious URL"

    return "✅ SAFE URL"