"""
train_model.py
---------------
Trains a RandomForest classifier to detect phishing URLs and saves it
to model/phishing_model.pkl for the Flask app to load.
"""

import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, accuracy_score, confusion_matrix

from feature_extraction import FEATURE_NAMES

DATA_PATH = "data/legit_or_phishing.csv"
MODEL_PATH = "model/phishing_model.pkl"


def main():
    df = pd.read_csv(DATA_PATH)

    X = df[FEATURE_NAMES]
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=12,
        random_state=42,
        class_weight="balanced",
    )
    clf.fit(X_train, y_train)

    preds = clf.predict(X_test)
    acc = accuracy_score(y_test, preds)
    print(f"Test accuracy: {acc:.4f}\n")
    print("Classification report:")
    print(classification_report(y_test, preds, target_names=["Legitimate", "Phishing"]))
    print("Confusion matrix:")
    print(confusion_matrix(y_test, preds))

    # feature importance, useful to sanity-check the model
    importances = sorted(
        zip(FEATURE_NAMES, clf.feature_importances_), key=lambda x: -x[1]
    )
    print("\nTop features:")
    for name, score in importances[:10]:
        print(f"  {name:30s} {score:.4f}")

    joblib.dump(clf, MODEL_PATH)
    print(f"\nSaved model to {MODEL_PATH}")


if __name__ == "__main__":
    main()
