import joblib
import pandas as pd

try:
    from .feature_extraction import extract_features
except ImportError:
    from feature_extraction import extract_features


MODEL_PATH = "models/phishing_model_no_https.pkl"

# Experimental threshold selected from current external evaluation.
# Requires independent validation before production use.
PHISHING_THRESHOLD = 0.99

saved_data = joblib.load(MODEL_PATH)

model = saved_data["model"]
features = saved_data["features"]


def predict_url(url):
    extracted = extract_features(url)

    input_data = pd.DataFrame(
        [[extracted[name] for name in features]],
        columns=features
    )

    probabilities = model.predict_proba(input_data)[0]

    phishing_probability = float(
        probabilities[list(model.classes_).index(0)]
    )

    legitimate_probability = float(
        probabilities[list(model.classes_).index(1)]
    )

    result = (
        "PHISHING"
        if phishing_probability >= PHISHING_THRESHOLD
        else "LEGITIMATE"
    )

    return {
        "url": url,
        "result": result,
        "phishing_probability": round(phishing_probability * 100, 2),
        "legitimate_probability": round(legitimate_probability * 100, 2)
    }


if __name__ == "__main__":
    print("\n===== PhishGuard =====")
    url = input("Enter a URL: ").strip()

    if url:
        result = predict_url(url)
        print("\n===== Analysis Result =====")
        print("URL:", result["url"])
        print("Prediction:", result["result"])
        print("Phishing Score:", str(result["phishing_probability"]) + "%")
        print("Legitimate Score:", str(result["legitimate_probability"]) + "%")
    else:
        print("Please enter a valid URL.")
