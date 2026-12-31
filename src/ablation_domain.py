import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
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

print("Loading datasets...")

train_df = pd.read_csv(
    "data/raw/PhiUSIIL_Phishing_URL_Dataset.csv"
)

external_df = pd.read_csv(
    "data/external/url_phish_external.csv"
).drop_duplicates(subset=["url"], keep="first")

X_train_all = pd.DataFrame(
    train_df["URL"].apply(extract_features).tolist()
).drop(columns=["IsHTTPS"])

y_train = train_df["label"]

X_external_all = pd.DataFrame(
    external_df["url"].apply(extract_features).tolist()
)

y_external = external_df["label"].astype(int).to_numpy()

experiments = {
    "Full_17": [],
    "No_DomainLength": ["DomainLength"],
    "No_DomainLength_Subdomain": [
        "DomainLength",
        "NoOfSubDomain"
    ]
}

X_train, X_test, y_train_split, y_test = train_test_split(
    X_train_all,
    y_train,
    test_size=0.2,
    random_state=42,
    stratify=y_train
)

for name, drop_features in experiments.items():

    print(f"\n===== {name} =====")

    features = [
        f for f in X_train.columns
        if f not in drop_features
    ]

    model = RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        n_jobs=-1
    )

    model.fit(X_train[features], y_train_split)

    internal_pred = model.predict(X_test[features])

    print(
        "Internal Accuracy:",
        round(accuracy_score(y_test, internal_pred), 4)
    )

    external_p = model.predict_proba(
        X_external_all[features]
    )[:, list(model.classes_).index(0)]

    external_pred = (external_p >= 0.5).astype(int)

    tn, fp, fn, tp = confusion_matrix(
        y_external,
        external_pred,
        labels=[0, 1]
    ).ravel()

    print("External Accuracy:", round(
        accuracy_score(y_external, external_pred), 4
    ))
    print("External Precision:", round(
        precision_score(y_external, external_pred, zero_division=0), 4
    ))
    print("External Recall:", round(
        recall_score(y_external, external_pred, zero_division=0), 4
    ))
    print("External F1:", round(
        f1_score(y_external, external_pred, zero_division=0), 4
    ))
    print("External ROC-AUC:", round(
        roc_auc_score(y_external, external_p), 4
    ))
    print("External FPR:", round(
        fp / (fp + tn), 4
    ))

print("\nExperiment completed.")
print("Original model and saved 17-feature model remain untouched.")
