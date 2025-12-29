"""
Feature Extraction Utilities for Phishing Detection
Extracts features from URLs, emails, and HTML content
"""

import re
import math
import socket
import ssl
from urllib.parse import urlparse, parse_qs
from datetime import datetime
from typing import Dict, List, Tuple
import tldextract
import requests
from bs4 import BeautifulSoup
import validators


class URLFeatureExtractor:
    """Extract features from URLs for ML classification"""

    @staticmethod
    def extract_all_features(url: str) -> Dict:
        """
        Extract all features from a URL
        Returns a dictionary of features for ML model
        """
        features = {}

        # Basic URL features
        features.update(URLFeatureExtractor.extract_url_lexical_features(url))

        # Domain features
        features.update(URLFeatureExtractor.extract_domain_features(url))

        # SSL/Certificate features
        features.update(URLFeatureExtractor.extract_ssl_features(url))

        # Content-based features (if URL is accessible)
        try:
            features.update(URLFeatureExtractor.extract_content_features(url))
        except:
            # If we can't fetch the page, use default values
            features.update({
                'has_login_form': 0,
                'has_external_resources': 0,
                'num_redirects': 0,
                'page_rank': 0
            })

        return features

    @staticmethod
    def extract_url_lexical_features(url: str) -> Dict:
        """
        Extract lexical features from URL string
        """
        features = {}

        # URL length
        features['url_length'] = len(url)

        # Number of dots
        features['num_dots'] = url.count('.')

        # Number of hyphens
        features['num_hyphens'] = url.count('-')

        # Number of underscores
        features['num_underscores'] = url.count('_')

        # Number of slashes
        features['num_slashes'] = url.count('/')

        # Number of question marks
        features['num_question_marks'] = url.count('?')

        # Number of equal signs
        features['num_equal_signs'] = url.count('=')

        # Number of @ symbols (suspicious)
        features['num_at_symbols'] = url.count('@')

        # Number of ampersands
        features['num_ampersands'] = url.count('&')

        # Number of digits
        features['num_digits'] = sum(c.isdigit() for c in url)

        # Number of parameters
        parsed = urlparse(url)
        features['num_parameters'] = len(parse_qs(parsed.query))

        # TLD features
        extracted = tldextract.extract(url)
        features['tld_length'] = len(extracted.suffix)

        # Check for IP address in URL
        features['has_ip_address'] = 1 if URLFeatureExtractor._has_ip_address(url) else 0

        # URL entropy (randomness)
        features['url_entropy'] = URLFeatureExtractor._calculate_entropy(url)

        # Domain entropy
        features['domain_entropy'] = URLFeatureExtractor._calculate_entropy(extracted.domain)

        # Check for suspicious keywords
        suspicious_keywords = ['login', 'verify', 'account', 'update', 'secure', 'bank',
                              'paypal', 'amazon', 'confirm', 'suspended', 'locked']
        features['has_suspicious_keywords'] = 1 if any(kw in url.lower() for kw in suspicious_keywords) else 0

        # Protocol
        features['is_https'] = 1 if parsed.scheme == 'https' else 0

        # Subdomain count
        features['num_subdomains'] = len(extracted.subdomain.split('.')) if extracted.subdomain else 0

        # Domain length
        features['domain_length'] = len(extracted.domain)

        # Check for punycode (internationalized domain)
        features['is_punycode'] = 1 if 'xn--' in url else 0

        # Check for port in URL
        features['has_port'] = 1 if parsed.port is not None else 0

        return features

    @staticmethod
    def extract_domain_features(url: str) -> Dict:
        """
        Extract domain-related features
        """
        features = {}
        extracted = tldextract.extract(url)
        domain = f"{extracted.domain}.{extracted.suffix}"

        # Check if domain is in common TLDs
        common_tlds = ['com', 'org', 'net', 'edu', 'gov']
        features['is_common_tld'] = 1 if extracted.suffix in common_tlds else 0

        # Suspicious TLDs
        suspicious_tlds = ['tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'work']
        features['is_suspicious_tld'] = 1 if extracted.suffix in suspicious_tlds else 0

        # Check domain length vs entropy ratio
        if len(extracted.domain) > 0:
            features['domain_entropy_ratio'] = URLFeatureExtractor._calculate_entropy(extracted.domain) / len(extracted.domain)
        else:
            features['domain_entropy_ratio'] = 0

        return features

    @staticmethod
    def extract_ssl_features(url: str) -> Dict:
        """
        Extract SSL certificate features
        """
        features = {}
        parsed = urlparse(url)

        if parsed.scheme != 'https':
            features['has_ssl'] = 0
            features['ssl_valid'] = 0
            features['ssl_age_days'] = -1
            return features

        try:
            hostname = parsed.netloc.split(':')[0]
            context = ssl.create_default_context()

            with socket.create_connection((hostname, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()

                    features['has_ssl'] = 1
                    features['ssl_valid'] = 1

                    # Certificate age
                    not_before = datetime.strptime(cert['notBefore'], '%b %d %H:%M:%S %Y %Z')
                    age = (datetime.now() - not_before).days
                    features['ssl_age_days'] = age

                    # Certificate issuer
                    issuer = dict(x[0] for x in cert['issuer'])
                    features['ssl_issuer_known'] = 1 if any(org in issuer.get('organizationName', '')
                                                             for org in ['Let\'s Encrypt', 'DigiCert', 'Comodo', 'GoDaddy']) else 0

        except Exception as e:
            features['has_ssl'] = 1
            features['ssl_valid'] = 0
            features['ssl_age_days'] = -1
            features['ssl_issuer_known'] = 0

        return features

    @staticmethod
    def extract_content_features(url: str, timeout: int = 10) -> Dict:
        """
        Extract content-based features by fetching the page
        """
        features = {}

        try:
            response = requests.get(url, timeout=timeout, allow_redirects=True,
                                   headers={'User-Agent': 'Mozilla/5.0'})

            # Number of redirects
            features['num_redirects'] = len(response.history)

            # Parse HTML
            soup = BeautifulSoup(response.content, 'html.parser')

            # Check for login forms
            forms = soup.find_all('form')
            login_keywords = ['login', 'password', 'signin', 'username']
            features['has_login_form'] = 1 if any(
                any(kw in str(form).lower() for kw in login_keywords) for form in forms
            ) else 0

            # Check for external resources
            external_count = 0
            domain = urlparse(url).netloc

            # Check images
            for img in soup.find_all('img'):
                src = img.get('src', '')
                if src and urlparse(src).netloc and urlparse(src).netloc != domain:
                    external_count += 1

            # Check scripts
            for script in soup.find_all('script'):
                src = script.get('src', '')
                if src and urlparse(src).netloc and urlparse(src).netloc != domain:
                    external_count += 1

            features['has_external_resources'] = 1 if external_count > 0 else 0
            features['external_resource_count'] = external_count

            # Page title check
            title = soup.find('title')
            features['has_title'] = 1 if title else 0

            # Check for obfuscated JavaScript
            scripts = soup.find_all('script')
            features['has_obfuscated_js'] = 1 if any(
                len(str(script)) > 1000 and str(script).count('\\x') > 10 for script in scripts
            ) else 0

            # Check for iframes
            features['has_iframe'] = 1 if soup.find('iframe') else 0

            # Meta refresh redirect
            meta_refresh = soup.find('meta', attrs={'http-equiv': 'refresh'})
            features['has_meta_refresh'] = 1 if meta_refresh else 0

        except Exception as e:
            # Default values if we can't fetch the page
            features['num_redirects'] = 0
            features['has_login_form'] = 0
            features['has_external_resources'] = 0
            features['external_resource_count'] = 0
            features['has_title'] = 0
            features['has_obfuscated_js'] = 0
            features['has_iframe'] = 0
            features['has_meta_refresh'] = 0

        return features

    @staticmethod
    def _has_ip_address(url: str) -> bool:
        """Check if URL contains an IP address"""
        ip_pattern = re.compile(r'(\d{1,3}\.){3}\d{1,3}')
        return bool(ip_pattern.search(url))

    @staticmethod
    def _calculate_entropy(text: str) -> float:
        """Calculate Shannon entropy of text"""
        if not text:
            return 0

        entropy = 0
        for char in set(text):
            prob = text.count(char) / len(text)
            entropy -= prob * math.log2(prob)

        return entropy


class EmailFeatureExtractor:
    """Extract features from email content"""

    @staticmethod
    def extract_email_features(email_body: str, sender: str = '', subject: str = '') -> Dict:
        """
        Extract features from email content for phishing detection
        """
        features = {}

        # Email body features
        features['email_length'] = len(email_body)
        features['num_links'] = len(re.findall(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+', email_body))

        # Suspicious keywords
        urgent_keywords = ['urgent', 'immediate', 'action required', 'verify', 'suspend', 'locked', 'confirm']
        features['has_urgent_keywords'] = 1 if any(kw in email_body.lower() for kw in urgent_keywords) else 0

        # Financial keywords
        financial_keywords = ['bank', 'paypal', 'credit card', 'account', 'payment', 'transfer', 'invoice']
        features['has_financial_keywords'] = 1 if any(kw in email_body.lower() for kw in financial_keywords) else 0

        # Check for HTML content
        features['is_html'] = 1 if '<html' in email_body.lower() or '<body' in email_body.lower() else 0

        # Sender features
        if sender:
            features['sender_has_numbers'] = 1 if any(c.isdigit() for c in sender) else 0
            features['sender_length'] = len(sender)

        # Subject features
        if subject:
            features['subject_length'] = len(subject)
            features['subject_has_urgent'] = 1 if any(kw in subject.lower() for kw in urgent_keywords) else 0

        # Check for mismatched links (link text vs href)
        features['has_mismatched_links'] = EmailFeatureExtractor._check_mismatched_links(email_body)

        return features

    @staticmethod
    def _check_mismatched_links(email_body: str) -> int:
        """Check if email has mismatched anchor text and href"""
        try:
            soup = BeautifulSoup(email_body, 'html.parser')
            links = soup.find_all('a')

            for link in links:
                href = link.get('href', '')
                text = link.get_text()

                # Check if text looks like a URL but differs from href
                if validators.url(text) and text != href:
                    return 1

            return 0
        except:
            return 0


def main():
    """Test feature extraction"""
    # Test URL features
    test_url = "https://secure-login-verify.xyz/account/update?id=12345"
    extractor = URLFeatureExtractor()
    features = extractor.extract_all_features(test_url)

    print("URL Features:")
    for key, value in features.items():
        print(f"  {key}: {value}")


if __name__ == '__main__':
    main()
