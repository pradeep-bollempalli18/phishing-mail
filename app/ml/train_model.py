"""
Machine Learning Training Module
Trains a Logistic Regression model on the phishing dataset.
Supports sample training (1000 rows) and full dataset training.
"""
import os
import sys
import time
import pandas as pd
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
from sklearn.preprocessing import StandardScaler
import joblib

# Add project root to path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, PROJECT_ROOT)

from app.features.feature_engineering import extract_features_from_text, FEATURE_NAMES


def load_and_prepare_data(csv_path: str, sample_size: int = None) -> pd.DataFrame:
    """
    Load CSV dataset and prepare it.
    - Renames columns: 'Email Text' → 'text', 'Email Type' → 'label'
    - Encodes labels: 'Safe Email' → 0, 'Phishing Email' → 1
    - Basic text cleaning
    """
    print(f"[*] Loading dataset from: {csv_path}")
    df = pd.read_csv(csv_path)
    print(f"[*] Dataset shape: {df.shape}")
    print(f"[*] Columns: {list(df.columns)}")

    # Rename columns
    column_mapping = {}
    for col in df.columns:
        col_lower = col.strip().lower()
        if "text" in col_lower or "email text" in col_lower or "content" in col_lower:
            column_mapping[col] = "text"
        elif "type" in col_lower or "label" in col_lower:
            column_mapping[col] = "label"

    if column_mapping:
        df = df.rename(columns=column_mapping)
        print(f"[*] Renamed columns: {column_mapping}")

    # Ensure required columns exist
    if "text" not in df.columns or "label" not in df.columns:
        raise ValueError(f"Dataset must have 'text' and 'label' columns. Found: {list(df.columns)}")

    # Drop rows with missing text
    df = df.dropna(subset=["text"])
    df["text"] = df["text"].astype(str)

    # Encode labels
    label_mapping = {
        "Safe Email": 0,
        "Phishing Email": 1,
        "safe email": 0,
        "phishing email": 1,
        "safe": 0,
        "phishing": 1,
        0: 0,
        1: 1,
    }
    df["label"] = df["label"].map(label_mapping)
    df = df.dropna(subset=["label"])
    df["label"] = df["label"].astype(int)

    # Basic text cleaning
    df["text"] = df["text"].str.lower()
    df["text"] = df["text"].str.replace(r'[^\w\s@./:-]', ' ', regex=True)
    df["text"] = df["text"].str.replace(r'\s+', ' ', regex=True)
    df["text"] = df["text"].str.strip()

    print(f"[*] Label distribution:\n{df['label'].value_counts()}")

    # Sample if requested
    if sample_size and sample_size < len(df):
        df = df.sample(n=sample_size, random_state=42).reset_index(drop=True)
        print(f"[*] Sampled {sample_size} rows for training")

    return df


def train_model(csv_path: str, sample_size: int = None, model_dir: str = None):
    """
    Full training pipeline:
    1. Load and preprocess data
    2. Extract features
    3. Train Logistic Regression
    4. Evaluate
    5. Save model + scaler
    """
    start_time = time.time()

    if model_dir is None:
        model_dir = os.path.join(PROJECT_ROOT, "models")
    os.makedirs(model_dir, exist_ok=True)

    # Load data
    df = load_and_prepare_data(csv_path, sample_size)

    # Extract features
    print("[*] Extracting features...")
    feature_matrix = []
    for idx, text in enumerate(df["text"]):
        if idx % 200 == 0:
            print(f"    Processing row {idx}/{len(df)}...")
        features = extract_features_from_text(text)
        feature_matrix.append(features)

    X = np.array(feature_matrix)
    y = df["label"].values

    print(f"[*] Feature matrix shape: {X.shape}")

    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # Scale features
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # Feature importance weighting
    # Amplify phishing-specific signals, dampen length-biased features
    # Feature order: [number_of_urls, avg_url_length, max_url_length,
    #   presence_of_ip_in_url, number_of_suspicious_words,
    #   number_of_special_characters, email_length, number_of_digits,
    #   has_html_tags, number_of_exclamation_marks, number_of_uppercase_words,
    #   sender_domain_mismatch, subject_has_re_or_fwd, url_to_text_ratio]
    feature_weights = np.array([
        2.5,   # number_of_urls           — HIGH importance
        1.2,   # avg_url_length           — moderate
        1.0,   # max_url_length           — moderate
        2.0,   # presence_of_ip_in_url    — HIGH importance
        2.5,   # number_of_suspicious_words — HIGH importance
        0.3,   # number_of_special_characters — LOW (causes false positives)
        0.2,   # email_length             — LOW (causes false positives)
        0.3,   # number_of_digits         — LOW (causes false positives)
        0.8,   # has_html_tags            — moderate
        0.7,   # number_of_exclamation_marks — moderate
        0.8,   # number_of_uppercase_words — moderate
        2.0,   # sender_domain_mismatch   — HIGH importance
        0.5,   # subject_has_re_or_fwd    — low
        1.5,   # url_to_text_ratio        — moderate-high
    ])

    print(f"[*] Applying feature weights: {feature_weights}")
    X_train_weighted = X_train_scaled * feature_weights
    X_test_weighted = X_test_scaled * feature_weights

    # Save feature weights alongside model
    weights_path = os.path.join(model_dir, "feature_weights.pkl")
    joblib.dump(feature_weights, weights_path)

    # Train model
    print("[*] Training Logistic Regression model...")
    model = LogisticRegression(
        max_iter=1000,
        C=1.0,
        solver="lbfgs",
        random_state=42,
        class_weight="balanced",
    )
    model.fit(X_train_weighted, y_train)

    # Evaluate
    y_pred = model.predict(X_test_weighted)
    accuracy = accuracy_score(y_test, y_pred)
    report = classification_report(y_test, y_pred, target_names=["Safe", "Phishing"])

    print(f"\n[*] Model Accuracy: {accuracy:.4f}")
    print(f"[*] Classification Report:\n{report}")

    # Print feature importance (model coefficients * feature weights)
    if hasattr(model, "coef_"):
        coef = model.coef_[0]
        weighted_importance = np.abs(coef * feature_weights)
        from app.features.feature_engineering import FEATURE_NAMES
        print("[*] Feature Importance (weighted):")
        for name, imp in sorted(zip(FEATURE_NAMES, weighted_importance), key=lambda x: -x[1]):
            print(f"    {name:35s} → {imp:.4f}")

    # Save model and scaler
    model_path = os.path.join(model_dir, "phishing_model.pkl")
    scaler_path = os.path.join(model_dir, "scaler.pkl")

    joblib.dump(model, model_path)
    joblib.dump(scaler, scaler_path)

    elapsed = time.time() - start_time
    print(f"\n[✓] Model saved to: {model_path}")
    print(f"[✓] Scaler saved to: {scaler_path}")
    print(f"[✓] Feature weights saved to: {weights_path}")
    print(f"[✓] Training completed in {elapsed:.2f} seconds")

    return {
        "accuracy": round(accuracy, 4),
        "model_path": model_path,
        "scaler_path": scaler_path,
        "weights_path": weights_path,
        "training_time": round(elapsed, 2),
        "dataset_size": len(df),
        "report": report,
    }


if __name__ == "__main__":
    """
    Run this script directly to train the model.
    Usage:
        python -m app.ml.train_model              # Full training
        python -m app.ml.train_model --sample 1000  # Sample training
    """
    import argparse

    parser = argparse.ArgumentParser(description="Train phishing detection model")
    parser.add_argument("--csv", type=str, default=None, help="Path to CSV dataset")
    parser.add_argument("--sample", type=int, default=None, help="Sample size for testing (e.g., 1000)")
    args = parser.parse_args()

    # Find CSV file
    csv_path = args.csv
    if not csv_path:
        data_dir = os.path.join(PROJECT_ROOT, "data")
        for fname in os.listdir(data_dir):
            if fname.endswith(".csv"):
                csv_path = os.path.join(data_dir, fname)
                break

    if not csv_path or not os.path.exists(csv_path):
        print("[!] No CSV dataset found. Place your phishing_dataset.csv in the data/ folder.")
        sys.exit(1)

    result = train_model(csv_path, sample_size=args.sample)
    print(f"\n{'='*50}")
    print(f"Training Summary:")
    print(f"  Dataset size: {result['dataset_size']} rows")
    print(f"  Accuracy:     {result['accuracy']*100:.2f}%")
    print(f"  Time:         {result['training_time']}s")
    print(f"{'='*50}")
