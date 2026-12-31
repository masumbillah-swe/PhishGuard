import pandas as pd
import numpy as np
import tldextract

from sklearn.model_selection import StratifiedGroupKFold
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix
)

from feature_extraction import extract_features


print("Loading dataset...")
df = pd.read_csv("data/raw/PhiUSIIL_Phishing_URL_Dataset.csv")

# Remove exact duplicate URLs (labels already audited)
df = df.drop_duplicates(subset=["URL"], keep="first").reset_index(drop=True)


def get_domain(url):
    url = str(url)

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    ext = tldextract.extract(
        url,
        include_psl_private_domains=True
    )

    return ".".join(
        x for x in [ext.domain, ext.suffix] if x
    )


print("Extracting registered domains...")
groups = df["URL"].apply(get_domain)

print("Extracting URL features...")
X = pd.DataFrame(
    df["URL"].apply(extract_features).tolist()
)

y = df["label"].reset_index(drop=True)
groups = groups.reset_index(drop=True)

cv = StratifiedGroupKFold(
    n_splits=5,
    shuffle=True,
    random_state=42
)

results = []

print("\n===== 5-FOLD DOMAIN-GROUPED VALIDATION =====")

for fold, (train_idx, test_idx) in enumerate(
    cv.split(X, y, groups), start=1
):
    X_train, X_test = X.iloc[train_idx], X.iloc[test_idx]
    y_train, y_test = y.iloc[train_idx], y.iloc[test_idx]

    train_domains = set(groups.iloc[train_idx])
    test_domains = set(groups.iloc[test_idx])

    overlap = train_domains.intersection(test_domains)

    if overlap:
        raise RuntimeError("Domain leakage detected!")

    model = RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        n_jobs=-1
    )

    model.fit(X_train, y_train)

    predictions = model.predict(X_test)
    probabilities = model.predict_proba(X_test)[:, 0]

    metrics = {
        "accuracy": accuracy_score(y_test, predictions),
        "precision": precision_score(
            y_test, predictions, pos_label=0, zero_division=0
        ),
        "recall": recall_score(
            y_test, predictions, pos_label=0, zero_division=0
        ),
        "f1": f1_score(
            y_test, predictions, pos_label=0, zero_division=0
        ),
        "roc_auc": roc_auc_score(
            (y_test == 0).astype(int), probabilities
        )
    }

    results.append(metrics)

    print(f"\nFold {fold}")
    print("Train URLs:", len(train_idx))
    print("Test URLs:", len(test_idx))
    print("Train domains:", len(train_domains))
    print("Test domains:", len(test_domains))
    print("Domain overlap:", len(overlap))
    print("Accuracy:", round(metrics["accuracy"], 4))
    print("Phishing Precision:", round(metrics["precision"], 4))
    print("Phishing Recall:", round(metrics["recall"], 4))
    print("Phishing F1:", round(metrics["f1"], 4))
    print("Phishing ROC-AUC:", round(metrics["roc_auc"], 4))
    print("Confusion Matrix:")
    print(confusion_matrix(y_test, predictions, labels=[0, 1]))

result_df = pd.DataFrame(results)

print("\n===== FINAL CROSS-VALIDATION RESULTS =====")
for metric in result_df.columns:
    print(
        f"{metric}: "
        f"{result_df[metric].mean():.4f} "
        f"+/- {result_df[metric].std():.4f}"
    )

print("\nValidation completed.")
print("No model files were modified.")
