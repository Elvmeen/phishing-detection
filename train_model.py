"""Train and evaluate the local phishing URL classifier."""
import os
from pathlib import Path
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from features import extract_features

ROOT = Path(__file__).resolve().parent
DATA_PATH = ROOT / "data" / "urls.csv"
# Vercel's deployed source directory is read-only. Its /tmp directory is writable.
MODEL_PATH = Path("/tmp/phishing_model.joblib") if os.environ.get("VERCEL") else ROOT / "model.joblib"
FEATURE_NAMES = list(extract_features("https://example.com").keys())


def load_dataset():
    frame = pd.read_csv(DATA_PATH)
    frame = frame.dropna(subset=["url", "label"])
    frame["label"] = frame["label"].astype(int)
    frame = frame[frame["label"].isin([0, 1])]
    frame = frame.drop_duplicates(subset=["url"])
    X = pd.DataFrame([extract_features(url) for url in frame["url"]], columns=FEATURE_NAMES)
    return X, frame["label"]


def train(save=True):
    X, y = load_dataset()
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )
    model = RandomForestClassifier(
        n_estimators=250, max_depth=8, min_samples_leaf=2,
        class_weight="balanced", random_state=42, n_jobs=-1
    )
    model.fit(X_train, y_train)
    predictions = model.predict(X_test)
    metrics = {
        "accuracy": round(float(accuracy_score(y_test, predictions)), 4),
        "report": classification_report(y_test, predictions, target_names=["Legitimate", "Phishing"], output_dict=True, zero_division=0),
        "confusion_matrix": confusion_matrix(y_test, predictions).tolist(),
        "dataset_size": int(len(y)),
        "test_size": int(len(y_test)),
    }
    if save:
        MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"model": model, "feature_names": FEATURE_NAMES, "metrics": metrics}, MODEL_PATH)
    return model, metrics


if __name__ == "__main__":
    _, results = train()
    print(f"Dataset records: {results['dataset_size']}")
    print(f"Hold-out accuracy: {results['accuracy']:.1%}")
    print("Confusion matrix [legitimate, phishing]:")
    print(results["confusion_matrix"])
    print("\nClassification report:")
    for label in ("Legitimate", "Phishing"):
        row = results["report"][label]
        print(f"{label}: precision={row['precision']:.2f}, recall={row['recall']:.2f}, f1={row['f1-score']:.2f}")
    print(f"\nSaved model to {MODEL_PATH}")
