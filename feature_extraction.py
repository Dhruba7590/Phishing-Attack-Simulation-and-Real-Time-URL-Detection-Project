import re
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "login",
    "signin",
    "verify",
    "verification",
    "account",
    "secure",
    "security",
    "update",
    "password",
    "confirm",
    "banking",
    "payment",
    "credential"
]

def extract_features(url):
    """
    Extract numerical features from a URL.
    Handles malformed URLs safely.
    """

    url = str(url).strip()

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    hostname = ""
    path = ""
    query = ""

    try:
        parsed = urlparse(url)

        netloc = parsed.netloc

        if "@" in netloc:
            netloc = netloc.split("@")[-1]

        if netloc.startswith("["):

            closing = netloc.find("]")
            if closing != -1:
                hostname = netloc[1:closing]
            else:
                hostname = netloc
        else:
            hostname = netloc.split(":")[0]

        path = parsed.path or ""
        query = parsed.query or ""

    except Exception:
        hostname = ""
        path = ""
        query = ""

    features = {}

    features["url_length"] = len(url)
    features["hostname_length"] = len(hostname)
    features["path_length"] = len(path)
    features["query_length"] = len(query)
    features["dot_count"] = url.count(".")
    features["hyphen_count"] = url.count("-")
    features["underscore_count"] = url.count("_")
    features["slash_count"] = url.count("/")
    features["question_count"] = url.count("?")
    features["equal_count"] = url.count("=")
    features["at_count"] = url.count("@")
    features["digit_count"] = sum(
        char.isdigit() for char in url
    )
    features["special_char_count"] = sum(
        not char.isalnum() for char in url
    )
    features["has_https"] = int(
        url.startswith("https://")
    )
    ip_pattern = r"^(?:\d{1,3}\.){3}\d{1,3}$"

    features["has_ip"] = int(
        bool(re.match(ip_pattern, hostname))
    )
    url_lower = url.lower()

    suspicious_count = sum(
        word in url_lower
        for word in SUSPICIOUS_WORDS
    )

    features["suspicious_word_count"] = suspicious_count
    hostname_parts = hostname.split(".")

    features["subdomain_count"] = max(
        len(hostname_parts) - 2,
        0
    )

    return features

if __name__ == "__main__":

    test_urls = [
        "https://www.google.com",
        "http://secure-login-example.test/account/verify",
        "http://[invalid-ipv6-url"
    ]

    for test_url in test_urls:

        print("\nURL:")
        print(test_url)

        features = extract_features(test_url)

        print("\nFeatures:")

        for name, value in features.items():
            print(f"{name}: {value}")