import shap
import pandas as pd
import joblib

try:
    from .feature_extraction import extract_features
except ImportError:
    from feature_extraction import extract_features

MODEL_PATH = "models/phishing_model_no_https.pkl"

saved_data = joblib.load(MODEL_PATH)

model = saved_data["model"]
features = saved_data["features"]


def explain_prediction(url):
    extracted = extract_features(url)

    input_data = pd.DataFrame(
        [[extracted[name] for name in features]],
        columns=features
    )

    explainer = shap.TreeExplainer(model)
    explanation = explainer(input_data)

    values = explanation.values

    if values.ndim == 3:
        class_index = list(model.classes_).index(0)
        shap_values = values[0, :, class_index]
    else:
        shap_values = values[0]

    impact = pd.DataFrame({
        "Feature": features,
        "Value": input_data.iloc[0].values,
        "SHAP Impact": shap_values
    })

    impact["Absolute Impact"] = impact["SHAP Impact"].abs()

    return impact.sort_values(
        by="Absolute Impact",
        ascending=False
    )


if __name__ == "__main__":
    test_url = "https://www.google.com"
    result = explain_prediction(test_url)

    print("\n===== PhishGuard Explainable AI =====")
    print("Test URL:", test_url)
    print(result.head(10).to_string(index=False))
