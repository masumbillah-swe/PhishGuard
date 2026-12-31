import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

from feature_extraction import extract_features

print("Loading training dataset...")

df = pd.read_csv(
    "data/raw/PhiUSIIL_Phishing_URL_Dataset.csv"
)

print("Extracting features...")

X = pd.DataFrame(
    df["URL"].apply(extract_features).tolist()
)

y = df["label"]

# Remove HTTPS feature
X = X.drop(columns=["IsHTTPS"])

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

print("Training 17-feature Random Forest...")

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)

model.fit(X_train, y_train)

predictions = model.predict(X_test)

print("\nInternal Evaluation")
print("-------------------")
print("Accuracy:", accuracy_score(y_test, predictions))
print(classification_report(y_test, predictions))
print(confusion_matrix(y_test, predictions))

joblib.dump(
    {
        "model": model,
        "features": list(X.columns)
    },
    "models/phishing_model_no_https.pkl"
)

print("\nSaved: models/phishing_model_no_https.pkl")
print("Original model remains untouched.")
