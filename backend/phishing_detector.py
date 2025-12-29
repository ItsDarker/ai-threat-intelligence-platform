"""
ML-Based Phishing Detection Engine
Classifies URLs and emails as phishing or legitimate
"""

import os
import sys
import joblib
import numpy as np
import pandas as pd
from typing import Dict, Tuple
from datetime import datetime

# Add parent directory to path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.feature_extractor import URLFeatureExtractor, EmailFeatureExtractor
from utils.whois_utils import WHOISAnalyzer
from utils.favicon_hash import FaviconAnalyzer


class PhishingDetector:
    """Main phishing detection class using ML model"""

    def __init__(self, model_path: str = None):
        """
        Initialize the phishing detector
        """
        if model_path is None:
            model_path = os.path.join(os.path.dirname(__file__), 'models', 'phishing_model.pkl')

        self.model_path = model_path
        self.model = None
        self.feature_names = None

        # Load model if it exists
        if os.path.exists(model_path):
            self.load_model()
        else:
            print(f"[!] Warning: Model not found at {model_path}")
            print("[!] Please train the model first using train_model.py")

    def load_model(self):
        """Load the trained ML model"""
        try:
            model_data = joblib.load(self.model_path)
            self.model = model_data['model']
            self.feature_names = model_data['feature_names']
            print(f"[+] Model loaded successfully from {self.model_path}")
        except Exception as e:
            print(f"[-] Error loading model: {e}")
            self.model = None

    def extract_features(self, url: str, include_whois: bool = True) -> Dict:
        """
        Extract all features from a URL for classification
        """
        features = {}

        # Extract URL features
        url_extractor = URLFeatureExtractor()
        features.update(url_extractor.extract_all_features(url))

        # Add WHOIS features if requested (slower but more accurate)
        if include_whois:
            whois_analyzer = WHOISAnalyzer()
            whois_info = whois_analyzer.get_domain_age(url)

            features['domain_age_days'] = whois_info.get('age_days', -1)
            features['is_registered'] = 1 if whois_info.get('is_registered') else 0
            features['domain_reputation'] = whois_analyzer.get_domain_reputation_score(url)

        # Add favicon features (optional)
        try:
            favicon_analyzer = FaviconAnalyzer()
            favicon_info = favicon_analyzer.analyze_favicon(url)
            features['has_favicon'] = 1 if favicon_info.get('has_favicon') else 0
            features['favicon_is_impersonation'] = 1 if favicon_info.get('is_impersonation') else 0
        except:
            features['has_favicon'] = 0
            features['favicon_is_impersonation'] = 0

        return features

    def predict_url(self, url: str, include_whois: bool = False) -> Dict:
        """
        Predict if a URL is phishing or legitimate
        Returns: {
            'url': str,
            'prediction': 'phishing' or 'safe',
            'confidence': float (0-1),
            'risk_score': float (0-100),
            'features': dict,
            'timestamp': datetime
        }
        """
        result = {
            'url': url,
            'prediction': 'unknown',
            'confidence': 0.0,
            'risk_score': 0.0,
            'features': {},
            'timestamp': datetime.utcnow(),
            'error': None
        }

        try:
            # Extract features
            features = self.extract_features(url, include_whois=include_whois)
            result['features'] = features

            # If model is not loaded, use heuristic-based detection
            if self.model is None:
                result.update(self._heuristic_detection(features))
                return result

            # Prepare features for model
            feature_vector = self._prepare_feature_vector(features)

            # Make prediction
            prediction = self.model.predict(feature_vector)[0]
            probabilities = self.model.predict_proba(feature_vector)[0]

            # Get confidence (probability of predicted class)
            confidence = max(probabilities)

            # Determine result
            result['prediction'] = 'phishing' if prediction == 1 else 'safe'
            result['confidence'] = float(confidence)
            result['risk_score'] = float(probabilities[1] * 100)  # Phishing probability as percentage

            # Add risk level
            if result['risk_score'] >= 80:
                result['risk_level'] = 'critical'
            elif result['risk_score'] >= 60:
                result['risk_level'] = 'high'
            elif result['risk_score'] >= 40:
                result['risk_level'] = 'medium'
            elif result['risk_score'] >= 20:
                result['risk_level'] = 'low'
            else:
                result['risk_level'] = 'minimal'

        except Exception as e:
            result['error'] = str(e)
            print(f"[-] Error predicting URL: {e}")

        return result

    def predict_email(self, email_body: str, sender: str = '', subject: str = '') -> Dict:
        """
        Predict if an email is phishing
        """
        result = {
            'prediction': 'unknown',
            'confidence': 0.0,
            'risk_score': 0.0,
            'timestamp': datetime.utcnow(),
            'error': None
        }

        try:
            # Extract email features
            email_extractor = EmailFeatureExtractor()
            features = email_extractor.extract_email_features(email_body, sender, subject)

            # Use heuristic detection for emails (can be enhanced with email-specific ML model)
            result.update(self._heuristic_email_detection(features))

        except Exception as e:
            result['error'] = str(e)

        return result

    def _prepare_feature_vector(self, features: Dict) -> np.ndarray:
        """
        Convert feature dictionary to numpy array for model prediction
        """
        if self.feature_names is None:
            # Use all numeric features
            feature_values = [v for v in features.values() if isinstance(v, (int, float))]
            return np.array([feature_values])

        # Use predefined feature order
        feature_values = []
        for feature_name in self.feature_names:
            value = features.get(feature_name, 0)
            if not isinstance(value, (int, float)):
                value = 0
            feature_values.append(value)

        return np.array([feature_values])

    def _heuristic_detection(self, features: Dict) -> Dict:
        """
        Heuristic-based phishing detection (fallback when ML model not available)
        """
        risk_score = 0
        risk_factors = []

        # Check suspicious indicators
        if features.get('has_ip_address', 0) == 1:
            risk_score += 20
            risk_factors.append('Contains IP address')

        if features.get('url_length', 0) > 75:
            risk_score += 15
            risk_factors.append('Unusually long URL')

        if features.get('has_suspicious_keywords', 0) == 1:
            risk_score += 15
            risk_factors.append('Contains suspicious keywords')

        if features.get('is_https', 0) == 0:
            risk_score += 10
            risk_factors.append('No HTTPS')

        if features.get('ssl_valid', 1) == 0:
            risk_score += 15
            risk_factors.append('Invalid SSL certificate')

        if features.get('is_suspicious_tld', 0) == 1:
            risk_score += 10
            risk_factors.append('Suspicious TLD')

        if features.get('domain_age_days', 999) < 30 and features.get('domain_age_days', 999) >= 0:
            risk_score += 20
            risk_factors.append('Recently registered domain')

        if features.get('num_subdomains', 0) > 3:
            risk_score += 10
            risk_factors.append('Excessive subdomains')

        if features.get('favicon_is_impersonation', 0) == 1:
            risk_score += 25
            risk_factors.append('Favicon impersonation detected')

        if features.get('url_entropy', 0) > 4.5:
            risk_score += 10
            risk_factors.append('High URL entropy (randomness)')

        # Clamp risk score
        risk_score = min(100, risk_score)

        return {
            'prediction': 'phishing' if risk_score >= 50 else 'safe',
            'confidence': min(0.95, risk_score / 100.0),
            'risk_score': float(risk_score),
            'risk_factors': risk_factors,
            'risk_level': 'critical' if risk_score >= 80 else 'high' if risk_score >= 60 else 'medium' if risk_score >= 40 else 'low'
        }

    def _heuristic_email_detection(self, features: Dict) -> Dict:
        """
        Heuristic-based email phishing detection
        """
        risk_score = 0
        risk_factors = []

        if features.get('has_urgent_keywords', 0) == 1:
            risk_score += 20
            risk_factors.append('Urgent language detected')

        if features.get('has_financial_keywords', 0) == 1:
            risk_score += 15
            risk_factors.append('Financial keywords detected')

        if features.get('num_links', 0) > 5:
            risk_score += 15
            risk_factors.append('Excessive links')

        if features.get('has_mismatched_links', 0) == 1:
            risk_score += 25
            risk_factors.append('Mismatched link text and URL')

        if features.get('sender_has_numbers', 0) == 1:
            risk_score += 10
            risk_factors.append('Suspicious sender address')

        # Clamp risk score
        risk_score = min(100, risk_score)

        return {
            'prediction': 'phishing' if risk_score >= 50 else 'safe',
            'confidence': min(0.95, risk_score / 100.0),
            'risk_score': float(risk_score),
            'risk_factors': risk_factors,
            'risk_level': 'critical' if risk_score >= 80 else 'high' if risk_score >= 60 else 'medium' if risk_score >= 40 else 'low'
        }

    def batch_predict(self, urls: list, include_whois: bool = False) -> list:
        """
        Predict multiple URLs at once
        """
        results = []
        for url in urls:
            result = self.predict_url(url, include_whois=include_whois)
            results.append(result)

        return results


def main():
    """Test the phishing detector"""
    detector = PhishingDetector()

    # Test URLs
    test_urls = [
        'https://www.google.com',
        'http://secure-login-verify.xyz/account/update?id=12345',
        'http://192.168.1.1/login.php',
        'https://www.github.com'
    ]

    print("=" * 80)
    print("Phishing Detection Test")
    print("=" * 80)

    for url in test_urls:
        print(f"\nTesting: {url}")
        result = detector.predict_url(url)

        print(f"  Prediction: {result['prediction']}")
        print(f"  Risk Score: {result['risk_score']:.1f}%")
        print(f"  Confidence: {result['confidence']:.2f}")
        print(f"  Risk Level: {result.get('risk_level', 'unknown')}")

        if 'risk_factors' in result:
            print(f"  Risk Factors: {', '.join(result['risk_factors'])}")


if __name__ == '__main__':
    main()
