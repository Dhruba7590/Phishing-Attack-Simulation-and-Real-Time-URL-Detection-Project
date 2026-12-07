import os
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)

DATASET_PATH = "dataset/processed_urls.csv"

print("Loading processed dataset...")
df = pd.read_csv(DATASET_PATH)

print("\nDataset columns:")
print(df.columns.tolist())

print("\nLabel distribution:")
print(df["label"].value_counts())

print("\nLabel examples:")
print(df.groupby("label").head(3).to_string(index=False))

print("Dataset shape:", df.shape)
X = df.drop("label", axis=1)
y = df["label"]
print("Number of features:", X.shape[1])

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)
print("\nTraining samples:", len(X_train))
print("Testing samples:", len(X_test))

models = {

    "Logistic Regression": LogisticRegression(
        max_iter=1000,
        random_state=42
    ),

    "Decision Tree": DecisionTreeClassifier(
        random_state=42
    ),

    "Random Forest": RandomForestClassifier(
        n_estimators=100,
        random_state=42,
        n_jobs=-1,
        class_weight="balanced"
    )
}

results = {}

for name, model in models.items():

    print("\n================================")
    print("Training:", name)
    print("================================")

    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)

    accuracy = accuracy_score(y_test, y_pred)
    precision = precision_score(y_test, y_pred, zero_division=0)
    recall = recall_score(y_test, y_pred, zero_division=0)
    f1 = f1_score(y_test, y_pred, zero_division=0)

    results[name] = {
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1 Score": f1
    }
    print("Accuracy :", round(accuracy * 100, 2), "%")
    print("Precision:", round(precision * 100, 2), "%")
    print("Recall   :", round(recall * 100, 2), "%")
    print("F1 Score :", round(f1 * 100, 2), "%")

print("\n\n================================")
print("MODEL COMPARISON")
print("================================")

results_df = pd.DataFrame(results).T

print(results_df.round(4))
print("\nTraining final Random Forest model...")

final_model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)

final_model.fit(X_train, y_train)
final_pred = final_model.predict(X_test)

print("\n================================")
print("FINAL RANDOM FOREST RESULTS")
print("================================")

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        final_pred,
        target_names=["Legitimate", "Phishing"],
        zero_division=0
    )
)
print("Confusion Matrix:")
print(confusion_matrix(y_test, final_pred))
os.makedirs("model", exist_ok=True)
model_path = "model/phishing_model.pkl"
joblib.dump(final_model, model_path)
print("\nFinal model saved successfully!")
print("Location:", model_path)