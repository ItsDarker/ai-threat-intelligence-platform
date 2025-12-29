"""
OSINT Data Aggregator
Collects threat intelligence from multiple public APIs
"""

import os
import time
import requests
from datetime import datetime
from typing import Dict, List, Optional
import virustotal_python
from OTXv2 import OTXv2
import json
from pymongo import MongoClient
from dotenv import load_dotenv

load_dotenv()


class OSINTCollector:
    """Aggregates threat intelligence from multiple OSINT sources"""

    def __init__(self, mongo_uri: str = None):
        # API Keys (use environment variables or placeholders)
        self.vt_api_key = os.getenv('VIRUSTOTAL_API_KEY', 'YOUR_VT_API_KEY')
        self.abuseipdb_api_key = os.getenv('ABUSEIPDB_API_KEY', 'YOUR_ABUSEIPDB_API_KEY')
        self.otx_api_key = os.getenv('OTX_API_KEY', 'YOUR_OTX_API_KEY')

        # MongoDB connection
        self.mongo_uri = mongo_uri or os.getenv('MONGO_URI', 'mongodb://localhost:27017/')
        self.client = MongoClient(self.mongo_uri)
        self.db = self.client['threat_intelligence']

        # Collections
        self.iocs = self.db['iocs']
        self.phishing_urls = self.db['phishing_urls']
        self.malicious_ips = self.db['malicious_ips']
        self.threat_feeds = self.db['threat_feeds']

        # Initialize API clients
        self.otx = OTXv2(self.otx_api_key) if self.otx_api_key != 'YOUR_OTX_API_KEY' else None

    def fetch_phishtank_urls(self, limit: int = 1000) -> List[Dict]:
        """
        Fetch phishing URLs from PhishTank
        """
        print("[*] Fetching PhishTank data...")
        try:
            url = "http://data.phishtank.com/data/online-valid.json"
            response = requests.get(url, timeout=30)

            if response.status_code == 200:
                data = response.json()[:limit]

                for entry in data:
                    ioc_data = {
                        'type': 'url',
                        'value': entry.get('url'),
                        'source': 'PhishTank',
                        'confidence': 'high',
                        'threat_type': 'phishing',
                        'target': entry.get('target', 'unknown'),
                        'submission_time': entry.get('submission_time'),
                        'verified': entry.get('verified', False),
                        'collected_at': datetime.utcnow(),
                        'metadata': entry
                    }

                    # Upsert to MongoDB
                    self.phishing_urls.update_one(
                        {'value': ioc_data['value']},
                        {'$set': ioc_data},
                        upsert=True
                    )

                print(f"[+] PhishTank: Collected {len(data)} phishing URLs")
                return data
            else:
                print(f"[-] PhishTank API error: {response.status_code}")
                return []

        except Exception as e:
            print(f"[-] Error fetching PhishTank: {str(e)}")
            return []

    def fetch_abuseipdb(self, ip: str = None, days: int = 30) -> Dict:
        """
        Fetch malicious IP reports from AbuseIPDB
        """
        print(f"[*] Fetching AbuseIPDB data...")
        try:
            if ip:
                # Check specific IP
                url = 'https://api.abuseipdb.com/api/v2/check'
                params = {
                    'ipAddress': ip,
                    'maxAgeInDays': days,
                    'verbose': True
                }
            else:
                # Get blacklist (requires higher tier API)
                url = 'https://api.abuseipdb.com/api/v2/blacklist'
                params = {
                    'confidenceMinimum': 75,
                    'limit': 1000
                }

            headers = {
                'Accept': 'application/json',
                'Key': self.abuseipdb_api_key
            }

            response = requests.get(url, headers=headers, params=params, timeout=30)

            if response.status_code == 200:
                data = response.json()

                if ip:
                    # Single IP check
                    ip_data = data.get('data', {})
                    ioc_data = {
                        'type': 'ip',
                        'value': ip_data.get('ipAddress'),
                        'source': 'AbuseIPDB',
                        'confidence': 'high' if ip_data.get('abuseConfidenceScore', 0) > 75 else 'medium',
                        'threat_type': 'malicious_ip',
                        'abuse_score': ip_data.get('abuseConfidenceScore'),
                        'country': ip_data.get('countryCode'),
                        'usage_type': ip_data.get('usageType'),
                        'collected_at': datetime.utcnow(),
                        'metadata': ip_data
                    }

                    self.malicious_ips.update_one(
                        {'value': ioc_data['value']},
                        {'$set': ioc_data},
                        upsert=True
                    )
                else:
                    # Blacklist
                    blacklist = data.get('data', [])
                    for ip_entry in blacklist:
                        ioc_data = {
                            'type': 'ip',
                            'value': ip_entry.get('ipAddress'),
                            'source': 'AbuseIPDB',
                            'confidence': 'high',
                            'threat_type': 'malicious_ip',
                            'abuse_score': ip_entry.get('abuseConfidenceScore'),
                            'country': ip_entry.get('countryCode'),
                            'collected_at': datetime.utcnow(),
                            'metadata': ip_entry
                        }

                        self.malicious_ips.update_one(
                            {'value': ioc_data['value']},
                            {'$set': ioc_data},
                            upsert=True
                        )

                    print(f"[+] AbuseIPDB: Collected {len(blacklist)} malicious IPs")

                return data
            else:
                print(f"[-] AbuseIPDB API error: {response.status_code}")
                return {}

        except Exception as e:
            print(f"[-] Error fetching AbuseIPDB: {str(e)}")
            return {}

    def fetch_virustotal_ioc(self, ioc: str, ioc_type: str = 'domain') -> Dict:
        """
        Fetch IOC information from VirusTotal
        ioc_type: 'domain', 'ip', 'url', 'file_hash'
        """
        print(f"[*] Fetching VirusTotal data for {ioc}...")
        try:
            if self.vt_api_key == 'YOUR_VT_API_KEY':
                print("[-] VirusTotal API key not configured")
                return {}

            base_url = "https://www.virustotal.com/api/v3"
            headers = {'x-apikey': self.vt_api_key}

            # Construct endpoint based on IOC type
            if ioc_type == 'domain':
                endpoint = f"{base_url}/domains/{ioc}"
            elif ioc_type == 'ip':
                endpoint = f"{base_url}/ip_addresses/{ioc}"
            elif ioc_type == 'url':
                import base64
                url_id = base64.urlsafe_b64encode(ioc.encode()).decode().strip("=")
                endpoint = f"{base_url}/urls/{url_id}"
            elif ioc_type == 'file_hash':
                endpoint = f"{base_url}/files/{ioc}"
            else:
                return {}

            response = requests.get(endpoint, headers=headers, timeout=30)

            if response.status_code == 200:
                data = response.json()
                attributes = data.get('data', {}).get('attributes', {})

                ioc_data = {
                    'type': ioc_type,
                    'value': ioc,
                    'source': 'VirusTotal',
                    'threat_type': 'malicious' if attributes.get('last_analysis_stats', {}).get('malicious', 0) > 0 else 'clean',
                    'malicious_votes': attributes.get('last_analysis_stats', {}).get('malicious', 0),
                    'total_votes': sum(attributes.get('last_analysis_stats', {}).values()),
                    'reputation': attributes.get('reputation', 0),
                    'collected_at': datetime.utcnow(),
                    'metadata': attributes
                }

                # Store in appropriate collection
                self.iocs.update_one(
                    {'value': ioc_data['value'], 'type': ioc_type},
                    {'$set': ioc_data},
                    upsert=True
                )

                print(f"[+] VirusTotal: {ioc} - {ioc_data['malicious_votes']}/{ioc_data['total_votes']} malicious")
                return ioc_data
            else:
                print(f"[-] VirusTotal API error: {response.status_code}")
                return {}

        except Exception as e:
            print(f"[-] Error fetching VirusTotal: {str(e)}")
            return {}

    def fetch_otx_pulses(self, limit: int = 50) -> List[Dict]:
        """
        Fetch threat intelligence pulses from AlienVault OTX
        """
        print("[*] Fetching AlienVault OTX pulses...")
        try:
            if not self.otx:
                print("[-] OTX API key not configured")
                return []

            pulses = self.otx.getall()
            results = pulses.get('results', [])[:limit]

            for pulse in results:
                indicators = pulse.get('indicators', [])

                for indicator in indicators:
                    ioc_data = {
                        'type': indicator.get('type'),
                        'value': indicator.get('indicator'),
                        'source': 'AlienVault OTX',
                        'pulse_name': pulse.get('name'),
                        'threat_type': ', '.join(pulse.get('tags', [])),
                        'description': pulse.get('description'),
                        'author': pulse.get('author_name'),
                        'collected_at': datetime.utcnow(),
                        'metadata': {
                            'pulse_id': pulse.get('id'),
                            'created': pulse.get('created'),
                            'modified': pulse.get('modified'),
                            'tlp': pulse.get('tlp', 'white')
                        }
                    }

                    self.iocs.update_one(
                        {'value': ioc_data['value'], 'type': ioc_data['type']},
                        {'$set': ioc_data},
                        upsert=True
                    )

            print(f"[+] AlienVault OTX: Collected {len(results)} pulses")
            return results

        except Exception as e:
            print(f"[-] Error fetching OTX: {str(e)}")
            return []

    def collect_all_feeds(self):
        """
        Main collection function to fetch from all sources
        """
        print("=" * 60)
        print("Starting OSINT Threat Intelligence Collection")
        print("=" * 60)

        results = {
            'timestamp': datetime.utcnow(),
            'sources': {}
        }

        # PhishTank
        phishtank_data = self.fetch_phishtank_urls(limit=500)
        results['sources']['phishtank'] = len(phishtank_data)

        # AbuseIPDB (if API key is configured)
        if self.abuseipdb_api_key != 'YOUR_ABUSEIPDB_API_KEY':
            abuseipdb_data = self.fetch_abuseipdb()
            results['sources']['abuseipdb'] = len(abuseipdb_data.get('data', []))

        # AlienVault OTX
        otx_data = self.fetch_otx_pulses(limit=50)
        results['sources']['otx'] = len(otx_data)

        # Save collection summary
        self.threat_feeds.insert_one(results)

        print("=" * 60)
        print("Collection Complete!")
        print(f"Total IOCs collected: {sum(results['sources'].values())}")
        print("=" * 60)

        return results

    def search_ioc(self, ioc_value: str, ioc_type: str = None) -> List[Dict]:
        """
        Search for an IOC in the database
        """
        query = {'value': ioc_value}
        if ioc_type:
            query['type'] = ioc_type

        results = list(self.iocs.find(query))
        return results

    def get_recent_threats(self, hours: int = 24, limit: int = 100) -> List[Dict]:
        """
        Get recently collected threats
        """
        from datetime import timedelta
        cutoff = datetime.utcnow() - timedelta(hours=hours)

        query = {'collected_at': {'$gte': cutoff}}
        results = list(self.iocs.find(query).sort('collected_at', -1).limit(limit))

        return results


def main():
    """Test the OSINT collector"""
    collector = OSINTCollector()

    # Collect all feeds
    collector.collect_all_feeds()

    # Example: Search for a specific domain
    # results = collector.search_ioc('example.com', 'domain')
    # print(f"Found {len(results)} results")


if __name__ == '__main__':
    main()
