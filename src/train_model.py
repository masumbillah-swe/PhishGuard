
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


# Load dataset
print("Loading dataset...")

df = pd.read_csv(
    "data/raw/PhiUSIIL_Phishing_URL_Dataset.csv"
)


# Extract URL features using our own logic
print("Extracting URL features...")

X = pd.DataFrame(
    df["URL"].apply(extract_features).tolist()
)

y = df["label"]


# Split dataset
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)


# Train model
print("Training Random Forest model...")

model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)

model.fit(X_train, y_train)


# Evaluate model
predictions = model.predict(X_test)

print("\nModel Evaluation")
print("----------------")

print("Accuracy:", accuracy_score(y_test, predictions))

print("\nClassification Report:")
print(classification_report(y_test, predictions))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, predictions))


# Save model
joblib.dump(
    {
        "model": model,
        "features": list(X.columns)
    },
    "models/phishing_model.pkl"
)

print("\nNew model saved successfully!")
