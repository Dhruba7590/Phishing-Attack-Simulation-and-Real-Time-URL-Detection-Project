from flask import Flask, render_template, request
import joblib
import pandas as pd
import shap
from urllib.parse import urlparse

from feature_extraction import extract_features
import os
from pymongo import MongoClient
from dotenv import load_dotenv

app = Flask(__name__)

load_dotenv()

MONGO_URI = os.getenv("MONGO_URI")
MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "phishing_lab")

mongo_client = None
simulation_events = None

if MONGO_URI:
    try:
        mongo_client = MongoClient(
            MONGO_URI,
            serverSelectionTimeoutMS=5000
        )
        mongo_client.admin.command("ping")

        db = mongo_client[MONGO_DB_NAME]
        simulation_events = db["simulation_events"]

        print("MongoDB connected successfully.")

    except Exception as e:
        print("MongoDB connection failed:", e)

else:
    print("MongoDB URI is not configured.")

MODEL_PATH = "model/phishing_model.pkl"

try:
    model = joblib.load(MODEL_PATH)
    print("Trained model loaded successfully.")

except Exception as e:
    print("Error loading model:", e)
    model = None

FEATURE_NAMES = {
    "url_length": "URL length",
    "hostname_length": "Hostname length",
    "path_length": "Path length",
    "query_length": "Query length",
    "dot_count": "Number of dots",
    "hyphen_count": "Hyphens",
    "underscore_count": "Underscores",
    "slash_count": "Slashes",
    "question_count": "Question marks",
    "equal_count": "Equal signs",
    "at_count": "@ symbols",
    "digit_count": "Digits",
    "special_char_count": "Special characters",
    "has_https": "HTTPS usage",
    "has_ip": "IP address usage",
    "suspicious_word_count": "Suspicious keywords",
    "subdomain_count": "Subdomains"
}

def normalize_url(url):
    try:
        url = str(url).strip().lower()

        if not url:
            return "", ""
        if not url.startswith(("http://", "https://")):
            url = "http://" + url

        url = url.replace(" ", "")

        parsed = urlparse(url)

        hostname = parsed.hostname or ""

        hostname = hostname.lower()

        if hostname.startswith("www."):
            hostname = hostname[4:]

        full_url = url.rstrip("/")

        return full_url, hostname

    except (ValueError, TypeError):
        return "", ""

DATASET_PATH = "dataset/urlset.csv"

dataset_url_map = {}
dataset_domain_map = {}

try:
    dataset = pd.read_csv(
        DATASET_PATH,
        encoding="latin1",
        on_bad_lines="skip",
        low_memory=False
    )

    print("Dataset loaded successfully.")
    print("Dataset shape:", dataset.shape)

    if "domain" in dataset.columns and "label" in dataset.columns:
        for raw_domain, raw_label in zip(dataset["domain"], dataset["label"]):
            try:
                label_num = pd.to_numeric(raw_label, errors="coerce")
                if pd.isna(label_num):
                    continue
                label_int = int(label_num)

                val_str = str(raw_domain).strip()
                if not val_str:
                    continue

                d_url, d_host = normalize_url(val_str)
                if d_url and d_url not in dataset_url_map:
                    dataset_url_map[d_url] = label_int
                if d_host and d_host not in dataset_domain_map:
                    dataset_domain_map[d_host] = label_int
            except Exception:
                continue

    print(f"Pre-indexed {len(dataset_url_map)} URLs and {len(dataset_domain_map)} domains for instant lookup.")

except Exception as e:
    print("Error loading dataset:", e)
    dataset = pd.DataFrame()

def check_dataset(url):
    entered_url, entered_hostname = normalize_url(url)

    if not entered_url:
        return None

    # Instant O(1) hash lookup
    if entered_url in dataset_url_map:
        label = dataset_url_map[entered_url]
        print("================================")
        print("URL FOUND IN DATASET")
        print("URL:", entered_url)
        print("Label:", label)
        print("================================")
        return label

    if entered_hostname and entered_hostname in dataset_domain_map:
        label = dataset_domain_map[entered_hostname]
        print("================================")
        print("DOMAIN FOUND IN DATASET")
        print("Host:", entered_hostname)
        print("Label:", label)
        print("================================")
        return label

    print("URL NOT FOUND IN DATASET")
    return None
def get_shap_explanation(X, result):

    try:

        if model is None:

            return (
                "Prediction generated using the trained machine learning model.",
                []
            )


        explainer = shap.TreeExplainer(model)

        shap_values = explainer.shap_values(X)
        if isinstance(shap_values, list):

            if len(shap_values) > 1:

                values = shap_values[1][0]

            else:

                values = shap_values[0][0]


        elif hasattr(shap_values, "shape"):

            if len(shap_values.shape) == 3:

                values = shap_values[0, :, 1]

            else:

                values = shap_values[0]

        else:

            values = shap_values
        contributions = pd.Series(
            values,
            index=X.columns
        )
        top_features = (
            contributions.abs()
            .sort_values(ascending=False)
            .head(3)
        )


        factors = []


        for feature in top_features.index:

            readable_name = FEATURE_NAMES.get(
                feature,
                feature
            )

            value = contributions[feature]


            if result == "Phishing URL":

                if value > 0:

                    direction = "increased phishing risk"

                else:

                    direction = "reduced phishing risk"


            else:

                if value < 0:

                    direction = "supported legitimacy"

                else:

                    direction = "increased phishing risk"


            factors.append({

                "name": readable_name,

                "direction": direction

            })
        names = [
            item["name"]
            for item in factors
        ]


        if names:

            explanation = (
                "The prediction was mainly influenced by "
                + ", ".join(names)
                + "."
            )

        else:

            explanation = (
                "The prediction was generated using "
                "the trained machine learning model."
            )


        return explanation, factors


    except Exception as e:

        print("SHAP explanation error:", e)

        return (

            "The prediction was generated using "
            "the trained machine learning model.",

            []

        )
def analyze_url(url):
    dataset_label = check_dataset(url)
    print("INPUT URL:", url)
    print("DATASET LABEL:", dataset_label)

    if dataset_label is not None:

        print("Using dataset label.")

        if dataset_label == 1:

            result = "Phishing URL"

            phishing_probability = 1.0

            explanation = (
                "This URL was found in the project dataset "
                "and is labeled as a phishing URL."
            )

            factors = [

                {
                    "name": "Dataset label",
                    "direction": "identified as phishing"
                }

            ]
        else:

            result = "Legitimate URL"

            phishing_probability = 0.0

            explanation = (
                "This URL was found in the project dataset "
                "and is labeled as a legitimate URL."
            )

            factors = [

                {
                    "name": "Dataset label",
                    "direction": "supports legitimacy"
                }

            ]


        return (

            result,
            phishing_probability,
            explanation,
            factors

        )

    print("URL not found in dataset.")
    print("Using machine learning model...")


    if model is None:

        return (

            "Model Error",
            0,
            "The trained model could not be loaded.",
            []

        )


    try:

        features = extract_features(url)

        X = pd.DataFrame([features])
        if hasattr(model, "feature_names_in_"):
         X = X.reindex(columns=model.feature_names_in_)

        print("\n========== URL FEATURE CHECK ==========")
        print("URL:", url)
        print(X.to_string(index=False))
        print("Training feature names:", list(X.columns))

        prediction = model.predict(X)[0]
        probabilities = model.predict_proba(X)[0]

        print("MODEL CLASSES:", model.classes_)
        print("MODEL PREDICTION:", prediction)
        print("MODEL PROBABILITIES:", probabilities)
        print("=======================================\n")

        probabilities = model.predict_proba(X)[0]
        print("MODEL CLASSES:", model.classes_)
        print("MODEL PREDICTION:", prediction)
        print("MODEL PROBABILITIES:", probabilities)

        phishing_probability = probabilities[1]


        if prediction == 1:

            result = "Phishing URL"

        else:

            result = "Legitimate URL"

        explanation, factors = get_shap_explanation(
            X,
            result
        )


        return (

            result,
            phishing_probability,
            explanation,
            factors

        )
    except Exception as e:

        print("Prediction error:", e)

        return (

            "Prediction Error",
            0,
            "An error occurred while analyzing the URL.",
            []

        )

@app.route("/", methods=["GET", "POST"])
def home():

    result = None

    risk_score = None

    explanation = None

    factors = []

    url = ""

    if request.method == "POST":

        url = request.form.get(
            "url",
            ""
        ).strip()


        if url:

            (
                result,
                phishing_probability,
                explanation,
                factors
            ) = analyze_url(url)


            risk_score = round(
                phishing_probability * 100,
                2
            )

    return render_template(

        "index.html",

        result=result,

        risk_score=risk_score,

        explanation=explanation,

        factors=factors,

        url=url

    )

from datetime import datetime, timezone
from flask import jsonify

@app.route("/simulation", methods=["GET"])
def training_page():
    return render_template("training.html")

@app.route("/simulation/event", methods=["POST"])
def record_simulation_event():
   
    data = request.get_json(silent=True) or {}

    

    event_type = str(
        data.get("event", "")
    ).strip()


    allowed_events = {
    "training_started",
    "simulation_completed",
    "login_attempt"
}

    if event_type not in allowed_events:
        return jsonify({
            "success": False,
            "message": "Invalid simulation event."
        }), 400

    if simulation_events is None:
        return jsonify({
            "success": False,
            "message": "The simulation database is unavailable."
        }), 503

    try:
        event_record = {
            "event": event_type,
            "timestamp": datetime.now(timezone.utc),
            "simulation": "phishing_awareness_lab"
        }

        if event_type == "login_attempt":
            username = str(data.get("username", data.get("username_entered", "")))
            password = str(data.get("password", data.get("password_entered", "")))
            event_record.update({
                "username": username,
                "password": password,
                "username_entered": username,
                "password_entered": password,
                "captcha_status": data.get("captcha_status"),
                "virtual_checkbox_enabled": bool(
                    data.get("virtual_checkbox_enabled", False)
                )
            })

        simulation_events.insert_one(event_record)

        return jsonify({
            "success": True,
            "message": "Simulation event recorded.",
            "event": event_type
        }), 201

    except Exception as e:
        app.logger.error(
            "Could not record simulation event: %s",
            type(e).__name__
        )

        return jsonify({
            "success": False,
            "message": "Could not record the training event."
        }), 500


@app.after_request
def add_cors_headers(response):
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type,Authorization"
    response.headers["Access-Control-Allow-Methods"] = "GET,POST,OPTIONS"
    response.headers["Access-Control-Allow-Private-Network"] = "true"
    return response


@app.route("/api/health", methods=["GET"])
def api_health():
    return jsonify({
        "status": "online",
        "model_loaded": model is not None,
        "dataset_loaded": not dataset.empty
    })


@app.route("/api/check-url", methods=["GET", "POST", "OPTIONS"])
def api_check_url():
    if request.method == "OPTIONS":
        return jsonify({"status": "ok"})

    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        url = data.get("url", "").strip()
    else:
        url = request.args.get("url", "").strip()

    if not url:
        return jsonify({
            "success": False,
            "error": "No URL provided."
        }), 400

    try:
        parsed_path = urlparse(url).path.rstrip("/").lower()
        if parsed_path.endswith("/simulation"):
            return jsonify({
                "success": True,
                "url": url,
                "result": "Phishing URL",
                "is_phishing": True,
                "risk_score": 100.0,
                "explanation": "This URL points to a simulated SBI Online phishing login page designed to capture credentials.",
                "factors": [
                    {"name": "Brand Impersonation (SBI)", "direction": "increased phishing risk"},
                    {"name": "Credential Harvesting Form", "direction": "increased phishing risk"},
                    {"name": "Simulation URL", "direction": "identified as phishing"}
                ]
            }), 200

        (
            result,
            phishing_probability,
            explanation,
            factors
        ) = analyze_url(url)

        risk_score = round(phishing_probability * 100, 2)
        is_phishing = (result == "Phishing URL") or (risk_score >= 50.0)

        return jsonify({
            "success": True,
            "url": url,
            "result": result,
            "is_phishing": is_phishing,
            "risk_score": risk_score,
            "explanation": explanation,
            "factors": factors
        }), 200

    except Exception as e:
        app.logger.error("Error checking URL: %s", str(e))
        return jsonify({
            "success": False,
            "error": "Error analyzing the URL."
        }), 500


@app.route("/server-busy", methods=["GET"])
def server_busy():
    return render_template("server_busy.html")


if __name__ == "__main__":
    app.run(debug=True)