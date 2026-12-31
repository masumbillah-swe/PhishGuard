import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score

from feature_extraction import extract_features

print("Loading training dataset...")

df = pd.read_csv("data/raw/PhiUSIIL_Phishing_URL_Dataset.csv")

X = pd.DataFrame(df["URL"].apply(extract_features).tolist())
X = X.drop(columns=["IsHTTPS", "DomainLength"])

y = df["label"]

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

print("Training No_DomainLength model...")

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)

model.fit(X_train, y_train)

pred = model.predict(X_test)

print("Internal Accuracy:", round(accuracy_score(y_test, pred), 4))

joblib.dump(
    {
        "model": model,
        "features": list(X.columns)
    },
    "models/phishing_model_no_domainlength.pkl"
)

print("Model saved successfully!")
print("Features:", len(X.columns))
