import joblib
import pandas as pd
from urllib.parse import urlparse
from feature_extraction import extract_features

model = joblib.load("model/phishing_model.pkl")

trusted_domains = {
    "google.com",
    "microsoft.com",
    "github.com",
    "wikipedia.org",
}

def check_url(url):
    hostname = urlparse(url).hostname or ""
    hostname = hostname.lower()

    if hostname.startswith("www."):
        hostname = hostname[4:]

    if hostname in trusted_domains:
        return "LEGITIMATE", 0.01

    features = extract_features(url)
    X = pd.DataFrame([features])

    prediction = model.predict(X)[0]
    probability = model.predict_proba(X)[0][1]

    result = "PHISHING" if prediction == 1 else "LEGITIMATE"

    return result, probability


test_urls = [
    "https://www.google.com",
    "https://www.microsoft.com",
    "https://www.python.org"
    "https://www.github.com",
    "https://www.wikipedia.org",
    "http://secure-login-example.test/account/verify",
    "http://account-verification-example.test/login",
    "http://security-update-example.test/verify",
    "http://payment-confirm-example.test/verify"
]

for url in test_urls:

    result, probability = check_url(url)

    print("----------------------------------------")
    print(url)
    print("Prediction :", result)
    print("Phishing Probability :", f"{probability * 100:.2f}%")