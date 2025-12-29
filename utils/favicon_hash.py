"""
Favicon Hash Utilities
Compare favicon hashes to detect phishing sites impersonating legitimate brands
"""

import requests
import mmh3
import hashlib
from io import BytesIO
from urllib.parse import urljoin, urlparse
from typing import Optional, Dict
from PIL import Image


class FaviconAnalyzer:
    """Analyze and compare favicon hashes"""

    # Known favicon hashes for popular sites (example hashes)
    KNOWN_FAVICONS = {
        'Google': -1506509513,
        'Facebook': 1727862311,
        'PayPal': 1234567890,  # Placeholder - replace with actual
        'Amazon': 987654321,    # Placeholder - replace with actual
        'Microsoft': -123456789, # Placeholder - replace with actual
        'Apple': 456789123,      # Placeholder - replace with actual
    }

    @staticmethod
    def fetch_favicon(url: str) -> Optional[bytes]:
        """
        Fetch favicon from a URL
        Tries multiple common locations
        """
        parsed = urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"

        # Common favicon locations
        favicon_urls = [
            urljoin(url, '/favicon.ico'),
            urljoin(base_url, '/favicon.ico'),
            urljoin(base_url, '/favicon.png'),
            urljoin(base_url, '/apple-touch-icon.png'),
        ]

        # Try to get favicon from HTML link tag
        try:
            response = requests.get(url, timeout=10, headers={'User-Agent': 'Mozilla/5.0'})
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(response.content, 'html.parser')

            # Look for favicon link tags
            icon_link = soup.find('link', rel=lambda x: x and 'icon' in x.lower())
            if icon_link and icon_link.get('href'):
                favicon_urls.insert(0, urljoin(url, icon_link['href']))

        except:
            pass

        # Try each URL
        for favicon_url in favicon_urls:
            try:
                response = requests.get(favicon_url, timeout=5,
                                       headers={'User-Agent': 'Mozilla/5.0'})

                if response.status_code == 200:
                    return response.content

            except:
                continue

        return None

    @staticmethod
    def calculate_mmh3_hash(favicon_bytes: bytes) -> int:
        """
        Calculate MurmurHash3 of favicon (Shodan-style)
        """
        import base64

        # Encode to base64
        favicon_b64 = base64.encodebytes(favicon_bytes)

        # Calculate hash
        hash_value = mmh3.hash(favicon_b64)

        return hash_value

    @staticmethod
    def calculate_md5_hash(favicon_bytes: bytes) -> str:
        """
        Calculate MD5 hash of favicon
        """
        return hashlib.md5(favicon_bytes).hexdigest()

    @staticmethod
    def analyze_favicon(url: str) -> Dict:
        """
        Analyze favicon from a URL and compare against known brands
        """
        result = {
            'url': url,
            'has_favicon': False,
            'mmh3_hash': None,
            'md5_hash': None,
            'matched_brand': None,
            'is_impersonation': False,
            'error': None
        }

        try:
            # Fetch favicon
            favicon_bytes = FaviconAnalyzer.fetch_favicon(url)

            if not favicon_bytes:
                result['error'] = 'Could not fetch favicon'
                return result

            result['has_favicon'] = True

            # Calculate hashes
            result['mmh3_hash'] = FaviconAnalyzer.calculate_mmh3_hash(favicon_bytes)
            result['md5_hash'] = FaviconAnalyzer.calculate_md5_hash(favicon_bytes)

            # Check against known brands
            for brand, known_hash in FaviconAnalyzer.KNOWN_FAVICONS.items():
                if result['mmh3_hash'] == known_hash:
                    result['matched_brand'] = brand

                    # Check if domain actually belongs to the brand
                    domain = urlparse(url).netloc.lower()

                    # Simple check - in production, use a more sophisticated method
                    if brand.lower() not in domain:
                        result['is_impersonation'] = True

                    break

        except Exception as e:
            result['error'] = str(e)

        return result

    @staticmethod
    def get_favicon_similarity(url1: str, url2: str) -> float:
        """
        Compare similarity between two favicons
        Returns similarity score 0.0 to 1.0
        """
        try:
            favicon1 = FaviconAnalyzer.fetch_favicon(url1)
            favicon2 = FaviconAnalyzer.fetch_favicon(url2)

            if not favicon1 or not favicon2:
                return 0.0

            # Compare using MD5 hash (simple method)
            hash1 = FaviconAnalyzer.calculate_md5_hash(favicon1)
            hash2 = FaviconAnalyzer.calculate_md5_hash(favicon2)

            if hash1 == hash2:
                return 1.0

            # For more sophisticated comparison, use perceptual hashing
            # This would require additional libraries like imagehash

            return 0.0

        except:
            return 0.0

    @staticmethod
    def add_known_favicon(brand: str, url: str) -> bool:
        """
        Add a known favicon to the database
        """
        try:
            favicon_bytes = FaviconAnalyzer.fetch_favicon(url)

            if not favicon_bytes:
                return False

            mmh3_hash = FaviconAnalyzer.calculate_mmh3_hash(favicon_bytes)
            FaviconAnalyzer.KNOWN_FAVICONS[brand] = mmh3_hash

            print(f"Added {brand}: {mmh3_hash}")
            return True

        except Exception as e:
            print(f"Error adding favicon: {e}")
            return False


def build_known_favicons_db():
    """
    Build a database of known favicons from legitimate sites
    Run this periodically to update the hash database
    """
    legitimate_sites = {
        'Google': 'https://www.google.com',
        'Facebook': 'https://www.facebook.com',
        'PayPal': 'https://www.paypal.com',
        'Amazon': 'https://www.amazon.com',
        'Microsoft': 'https://www.microsoft.com',
        'Apple': 'https://www.apple.com',
        'GitHub': 'https://www.github.com',
        'LinkedIn': 'https://www.linkedin.com',
        'Twitter': 'https://www.twitter.com',
        'Instagram': 'https://www.instagram.com',
    }

    print("Building known favicons database...")
    print("=" * 60)

    analyzer = FaviconAnalyzer()

    for brand, url in legitimate_sites.items():
        print(f"Fetching {brand}...")
        analyzer.add_known_favicon(brand, url)

    print("=" * 60)
    print("Known Favicons Database:")
    print(FaviconAnalyzer.KNOWN_FAVICONS)


def main():
    """Test favicon analysis"""
    # Build the known favicons database
    # build_known_favicons_db()

    # Test analyzing a URL
    test_url = "https://www.google.com"
    analyzer = FaviconAnalyzer()

    result = analyzer.analyze_favicon(test_url)

    print(f"\nFavicon Analysis for {test_url}:")
    for key, value in result.items():
        print(f"  {key}: {value}")


if __name__ == '__main__':
    main()
