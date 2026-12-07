import os
import pandas as pd
from feature_extraction import extract_features

input_path = "dataset/urlset.csv"

print("Loading PhishStorm dataset...")
df = pd.read_csv(input_path,encoding="latin1", on_bad_lines="skip")

print("Original dataset shape:", df.shape)
print("Columns:", list(df.columns))

print("\n========== DOMAIN LABEL CHECK ==========")

for domain in ["google.com", "gmail.com", "g00gle.com"]:
    matches = df[
        df["domain"].astype(str).str.contains(
            domain, case=False, regex=False, na=False
        )
    ]

    print(f"\nSearching for: {domain}")

    if matches.empty:
        print("Not found in original dataset.")
    else:
        print(matches[["domain", "label"]].head(10).to_string(index=False))

print("\n========== LABEL DISTRIBUTION ==========")
print(df["label"].value_counts(dropna=False))

print("========================================")

df = df[["domain", "label"]].copy()
df = df.dropna(subset=["domain", "label"])
before = len(df)
df = df.drop_duplicates(subset=["domain"])
after = len(df)
print("Duplicate URLs removed:", before - after)

df["label"] = pd.to_numeric(df["label"], errors="coerce")
df = df.dropna(subset=["label"])
df["label"] = df["label"].astype(int)

print("\nLabel distribution:")
print(df["label"].value_counts())
print("\nExtracting URL features...")
print("This may take a few minutes...")

feature_rows = []

for i, url in enumerate(df["domain"]):
    feature_rows.append(extract_features(url))
    if (i + 1) % 10000 == 0:
        print(f"Processed {i + 1} URLs")

X = pd.DataFrame(feature_rows)
X["label"] = df["label"].values

os.makedirs("dataset", exist_ok=True)
output_path = "dataset/processed_urls.csv"
X.to_csv(output_path, index=False)

print("\n================================")
print("DATASET PREPARATION COMPLETE")
print("================================")
print("Processed dataset shape:", X.shape)
print("\nFeatures:")
print(list(X.columns))
print("\nSaved to:")
print(output_path)