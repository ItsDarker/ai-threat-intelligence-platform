"""
WHOIS Utilities
Domain age and registration information extraction
"""

import whois
from datetime import datetime
from typing import Dict, Optional
import tldextract


class WHOISAnalyzer:
    """Analyze domain registration and age information"""

    @staticmethod
    def get_domain_age(domain: str) -> Dict:
        """
        Get domain age and registration information
        Returns dictionary with age in days and registration details
        """
        result = {
            'domain': domain,
            'age_days': -1,
            'creation_date': None,
            'expiration_date': None,
            'registrar': None,
            'is_registered': False,
            'error': None
        }

        try:
            # Extract domain from URL if needed
            if domain.startswith('http'):
                extracted = tldextract.extract(domain)
                domain = f"{extracted.domain}.{extracted.suffix}"

            # Query WHOIS
            w = whois.whois(domain)

            if w:
                result['is_registered'] = True

                # Handle creation date (can be a list or single value)
                creation_date = w.creation_date
                if isinstance(creation_date, list):
                    creation_date = creation_date[0]

                if creation_date:
                    result['creation_date'] = creation_date
                    age = (datetime.now() - creation_date).days
                    result['age_days'] = age

                # Handle expiration date
                expiration_date = w.expiration_date
                if isinstance(expiration_date, list):
                    expiration_date = expiration_date[0]

                if expiration_date:
                    result['expiration_date'] = expiration_date
                    days_until_expiry = (expiration_date - datetime.now()).days
                    result['days_until_expiry'] = days_until_expiry

                # Registrar information
                result['registrar'] = w.registrar
                result['name_servers'] = w.name_servers

                # Categorize age
                if result['age_days'] >= 0:
                    if result['age_days'] < 30:
                        result['age_category'] = 'very_new'
                    elif result['age_days'] < 365:
                        result['age_category'] = 'new'
                    elif result['age_days'] < 365 * 2:
                        result['age_category'] = 'established'
                    else:
                        result['age_category'] = 'old'

        except Exception as e:
            result['error'] = str(e)
            result['is_registered'] = False

        return result

    @staticmethod
    def is_recently_registered(domain: str, days_threshold: int = 30) -> bool:
        """
        Check if domain was registered recently (potential phishing indicator)
        """
        info = WHOISAnalyzer.get_domain_age(domain)

        if info['age_days'] >= 0:
            return info['age_days'] < days_threshold

        return False

    @staticmethod
    def get_domain_reputation_score(domain: str) -> float:
        """
        Calculate a simple reputation score based on WHOIS data
        0.0 (very suspicious) to 1.0 (trustworthy)
        """
        info = WHOISAnalyzer.get_domain_age(domain)
        score = 0.5  # Default neutral score

        if not info['is_registered']:
            return 0.0

        # Age factor (older domains are generally more trustworthy)
        if info['age_days'] >= 0:
            if info['age_days'] < 7:
                score -= 0.3
            elif info['age_days'] < 30:
                score -= 0.2
            elif info['age_days'] < 180:
                score -= 0.1
            elif info['age_days'] > 365 * 2:
                score += 0.2

        # Registrar factor (known registrars are good)
        if info['registrar']:
            trusted_registrars = ['GoDaddy', 'Namecheap', 'Google', 'Amazon', 'Cloudflare']
            if any(tr.lower() in info['registrar'].lower() for tr in trusted_registrars):
                score += 0.1

        # Expiration factor (long expiration = more trustworthy)
        if info.get('days_until_expiry', 0) > 365:
            score += 0.1

        # Clamp score between 0 and 1
        return max(0.0, min(1.0, score))


def main():
    """Test WHOIS utilities"""
    test_domains = [
        'google.com',
        'github.com',
        'newly-created-phishing-site.xyz'
    ]

    analyzer = WHOISAnalyzer()

    for domain in test_domains:
        print(f"\n{'='*60}")
        print(f"Analyzing: {domain}")
        print('='*60)

        info = analyzer.get_domain_age(domain)
        for key, value in info.items():
            print(f"  {key}: {value}")

        reputation = analyzer.get_domain_reputation_score(domain)
        print(f"  reputation_score: {reputation:.2f}")


if __name__ == '__main__':
    main()
