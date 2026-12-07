import os
import pandas as pd
import joblib
import shap
import matplotlib.pyplot as plt

DATASET_PATH = "dataset/processed_urls.csv"
MODEL_PATH = "model/phishing_model.pkl"

print("Loading dataset...")

df = pd.read_csv(DATASET_PATH)

X = df.drop("label", axis=1)

print("Dataset loaded:", X.shape)
print("Loading trained model...")

model = joblib.load(MODEL_PATH)

print("Model loaded successfully!")
sample_size = 300

X_sample = X.sample(
    n=sample_size,
    random_state=42
)

print("SHAP sample size:", X_sample.shape)
print("\nCreating SHAP explainer...")

explainer = shap.TreeExplainer(model)

shap_values = explainer.shap_values(X_sample)

print("SHAP values calculated successfully!")

if isinstance(shap_values, list):

    phishing_shap = shap_values[1]

else:

    if len(shap_values.shape) == 3:
        phishing_shap = shap_values[:, :, 1]
    else:
        phishing_shap = shap_values
os.makedirs("results", exist_ok=True)
print("\nCreating SHAP summary plot...")

plt.figure()

shap.summary_plot(
    phishing_shap,
    X_sample,
    show=False
)

plt.tight_layout()

summary_path = "results/shap_summary.png"

plt.savefig(
    summary_path,
    dpi=300,
    bbox_inches="tight"
)

plt.close()

print("Saved:", summary_path)
print("\nCreating SHAP feature importance plot...")

plt.figure()

shap.summary_plot(
    phishing_shap,
    X_sample,
    plot_type="bar",
    show=False
)

plt.tight_layout()

bar_path = "results/shap_feature_importance.png"

plt.savefig(
    bar_path,
    dpi=300,
    bbox_inches="tight"
)

plt.close()

print("Saved:", bar_path)
print("\n================================")
print("SHAP ANALYSIS COMPLETE")
print("================================")

print("Generated files:")

print(summary_path)
print(bar_path)