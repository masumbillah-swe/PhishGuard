import pandas as pd
import joblib

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix
)

from feature_extraction import extract_features

print("Loading external dataset and model...")

df = pd.read_csv(
    "data/external/url_phish_external.csv"
).drop_duplicates(subset=["url"], keep="first")

bundle = joblib.load("models/phishing_model_no_domainlength.pkl")

model = bundle["model"]
features = bundle["features"]

X = pd.DataFrame(
    df["url"].apply(extract_features).tolist()
)[features]

y = df["label"].astype(int).to_numpy()

p = model.predict_proba(X)[:, list(model.classes_).index(0)]

print("\nROC-AUC:", round(roc_auc_score(y, p), 4))

print("\nThreshold | Accuracy | Precision | Recall | F1 | FPR")
print("-" * 65)

for t in [0.50, 0.60, 0.70, 0.80, 0.90, 0.95, 0.99]:
    pred = (p >= t).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y, pred, labels=[0, 1]
    ).ravel()

    fpr = fp / (fp + tn)

    print(
        f"{t:.2f}      | "
        f"{accuracy_score(y, pred):.4f}   | "
        f"{precision_score(y, pred, zero_division=0):.4f}   | "
        f"{recall_score(y, pred, zero_division=0):.4f} | "
        f"{f1_score(y, pred, zero_division=0):.4f} | "
        f"{fpr:.4f}"
    )

print("\nExternal evaluation completed.")
