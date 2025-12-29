"""
ML Model Training Script
Train XGBoost/RandomForest model for phishing detection
"""

import os
import sys
import numpy as np
import pandas as pd
import joblib
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score, roc_auc_score
import warnings
warnings.filterwarnings('ignore')

# Add parent directory to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.feature_extractor import URLFeatureExtractor


class PhishingModelTrainer:
    """Train and evaluate phishing detection models"""

    def __init__(self):
        self.model = None
        self.feature_names = None
        self.model_path = os.path.join(os.path.dirname(__file__), 'models', 'phishing_model.pkl')

    def load_dataset(self, phishing_urls_file: str = None, legitimate_urls_file: str = None) -> pd.DataFrame:
        """
        Load and prepare dataset
        You can provide your own dataset files or use mock data
        """
        # Create sample dataset if files not provided
        if phishing_urls_file is None or not os.path.exists(phishing_urls_file):
            print("[!] Using mock dataset for demonstration")
            return self._create_mock_dataset()

        # Load from files
        print(f"[*] Loading phishing URLs from {phishing_urls_file}")
        phishing_urls = pd.read_csv(phishing_urls_file, header=None, names=['url'])
        phishing_urls['label'] = 1

        print(f"[*] Loading legitimate URLs from {legitimate_urls_file}")
        legitimate_urls = pd.read_csv(legitimate_urls_file, header=None, names=['url'])
        legitimate_urls['label'] = 0

        # Combine datasets
        df = pd.concat([phishing_urls, legitimate_urls], ignore_index=True)
        df = df.sample(frac=1).reset_index(drop=True)  # Shuffle

        print(f"[+] Loaded {len(df)} URLs ({len(phishing_urls)} phishing, {len(legitimate_urls)} legitimate)")

        return df

    def _create_mock_dataset(self) -> pd.DataFrame:
        """
        Create a mock dataset for demonstration
        In production, replace this with real PhishTank + Alexa Top 1M data
        """
        # Phishing-like URLs
        phishing_urls = [
            'http://secure-login.xyz/verify-account.php?id=12345',
            'http://192.168.1.1/paypal/login.html',
            'https://www.paypa1.com/signin',
            'http://account-verify-amazon.tk/update',
            'https://secure-banking-update.ml/confirm.php',
            'http://apple-id-verify.ga/account',
            'https://microsoft-security-alert.cf/update',
            'http://dropbox-share-file-urgent.xyz/download',
            'https://facebook-security-check.top/login',
            'http://google-account-suspended.work/verify',
            'http://urgent-action-required-paypal.info/signin',
            'https://verify-your-account-now.xyz/update.php',
            'http://12.34.56.78/login/index.html',
            'https://secure-update-required.tk/banking',
            'http://confirm-identity-amazon.ml/account',
        ] * 10  # Repeat to get more samples

        # Legitimate URLs
        legitimate_urls = [
            'https://www.google.com',
            'https://www.github.com',
            'https://www.stackoverflow.com',
            'https://www.amazon.com',
            'https://www.microsoft.com',
            'https://www.apple.com',
            'https://www.facebook.com',
            'https://www.twitter.com',
            'https://www.linkedin.com',
            'https://www.reddit.com',
            'https://www.wikipedia.org',
            'https://www.youtube.com',
            'https://www.netflix.com',
            'https://www.adobe.com',
            'https://www.salesforce.com',
        ] * 10  # Repeat to get more samples

        # Create DataFrame
        df = pd.DataFrame({
            'url': phishing_urls + legitimate_urls,
            'label': [1] * len(phishing_urls) + [0] * len(legitimate_urls)
        })

        df = df.sample(frac=1).reset_index(drop=True)  # Shuffle

        return df

    def extract_features_from_urls(self, urls: list, include_whois: bool = False) -> pd.DataFrame:
        """
        Extract features from list of URLs
        """
        print(f"[*] Extracting features from {len(urls)} URLs...")

        extractor = URLFeatureExtractor()
        features_list = []

        for i, url in enumerate(urls):
            if i % 50 == 0:
                print(f"  Progress: {i}/{len(urls)}")

            try:
                # Extract basic features (fast)
                features = extractor.extract_url_lexical_features(url)
                features.update(extractor.extract_domain_features(url))

                # WHOIS is slow, skip for training unless specified
                if include_whois:
                    from utils.whois_utils import WHOISAnalyzer
                    whois_analyzer = WHOISAnalyzer()
                    whois_info = whois_analyzer.get_domain_age(url)
                    features['domain_age_days'] = whois_info.get('age_days', -1)
                else:
                    features['domain_age_days'] = -1

                features_list.append(features)

            except Exception as e:
                print(f"  Error extracting features for {url}: {e}")
                features_list.append({})

        print("[+] Feature extraction complete")

        return pd.DataFrame(features_list)

    def train_model(self, X_train, y_train, model_type: str = 'xgboost'):
        """
        Train the ML model
        """
        print(f"[*] Training {model_type} model...")

        if model_type == 'xgboost':
            self.model = XGBClassifier(
                n_estimators=100,
                max_depth=6,
                learning_rate=0.1,
                random_state=42,
                eval_metric='logloss'
            )
        elif model_type == 'randomforest':
            self.model = RandomForestClassifier(
                n_estimators=100,
                max_depth=10,
                random_state=42,
                n_jobs=-1
            )
        else:
            raise ValueError(f"Unknown model type: {model_type}")

        # Train
        self.model.fit(X_train, y_train)

        # Cross-validation score
        cv_scores = cross_val_score(self.model, X_train, y_train, cv=5, scoring='accuracy')
        print(f"[+] Cross-validation accuracy: {cv_scores.mean():.4f} (+/- {cv_scores.std():.4f})")

        return self.model

    def evaluate_model(self, X_test, y_test):
        """
        Evaluate the trained model
        """
        print("\n[*] Evaluating model...")

        # Predictions
        y_pred = self.model.predict(X_test)
        y_pred_proba = self.model.predict_proba(X_test)[:, 1]

        # Metrics
        accuracy = accuracy_score(y_test, y_pred)
        roc_auc = roc_auc_score(y_test, y_pred_proba)

        print(f"\nAccuracy: {accuracy:.4f}")
        print(f"ROC-AUC: {roc_auc:.4f}")

        print("\nConfusion Matrix:")
        print(confusion_matrix(y_test, y_pred))

        print("\nClassification Report:")
        print(classification_report(y_test, y_pred, target_names=['Legitimate', 'Phishing']))

        # Feature importance
        if hasattr(self.model, 'feature_importances_'):
            feature_importance = pd.DataFrame({
                'feature': self.feature_names,
                'importance': self.model.feature_importances_
            }).sort_values('importance', ascending=False)

            print("\nTop 10 Most Important Features:")
            print(feature_importance.head(10))

        return {
            'accuracy': accuracy,
            'roc_auc': roc_auc
        }

    def save_model(self):
        """
        Save the trained model
        """
        # Create models directory if it doesn't exist
        os.makedirs(os.path.dirname(self.model_path), exist_ok=True)

        # Save model and feature names
        model_data = {
            'model': self.model,
            'feature_names': self.feature_names
        }

        joblib.dump(model_data, self.model_path)
        print(f"\n[+] Model saved to {self.model_path}")

    def run_training_pipeline(self, phishing_file: str = None, legitimate_file: str = None,
                            model_type: str = 'xgboost'):
        """
        Complete training pipeline
        """
        print("=" * 80)
        print("Phishing Detection Model Training Pipeline")
        print("=" * 80)

        # Load dataset
        df = self.load_dataset(phishing_file, legitimate_file)

        # Extract features
        X = self.extract_features_from_urls(df['url'].tolist(), include_whois=False)
        y = df['label']

        # Store feature names
        self.feature_names = X.columns.tolist()

        # Remove any NaN values
        X = X.fillna(0)

        # Split dataset
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )

        print(f"\n[*] Training set: {len(X_train)} samples")
        print(f"[*] Test set: {len(X_test)} samples")

        # Train model
        self.train_model(X_train, y_train, model_type=model_type)

        # Evaluate model
        metrics = self.evaluate_model(X_test, y_test)

        # Save model
        self.save_model()

        print("\n" + "=" * 80)
        print("Training Complete!")
        print("=" * 80)

        return metrics


def main():
    """Main training function"""
    trainer = PhishingModelTrainer()

    # If you have actual datasets, provide the file paths here
    # Example:
    # phishing_file = 'data/raw/phishing_urls.csv'
    # legitimate_file = 'data/raw/legitimate_urls.csv'

    # For now, use mock data
    trainer.run_training_pipeline(
        phishing_file=None,
        legitimate_file=None,
        model_type='xgboost'  # or 'randomforest'
    )


if __name__ == '__main__':
    main()
