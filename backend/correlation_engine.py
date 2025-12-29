"""
Threat Intelligence Correlation Engine
Uses Neo4j to visualize relationships between IOCs
"""

import os
from datetime import datetime
from typing import Dict, List, Optional
from neo4j import GraphDatabase
from dotenv import load_dotenv
from pymongo import MongoClient

load_dotenv()


class ThreatCorrelationEngine:
    """Correlate threat intelligence and visualize relationships using Neo4j"""

    def __init__(self, neo4j_uri: str = None, neo4j_user: str = None, neo4j_password: str = None,
                 mongo_uri: str = None):
        # Neo4j connection
        self.neo4j_uri = neo4j_uri or os.getenv('NEO4J_URI', 'bolt://localhost:7687')
        self.neo4j_user = neo4j_user or os.getenv('NEO4J_USER', 'neo4j')
        self.neo4j_password = neo4j_password or os.getenv('NEO4J_PASSWORD', 'password')

        try:
            self.driver = GraphDatabase.driver(
                self.neo4j_uri,
                auth=(self.neo4j_user, self.neo4j_password)
            )
            print(f"[+] Connected to Neo4j at {self.neo4j_uri}")
        except Exception as e:
            print(f"[-] Failed to connect to Neo4j: {e}")
            self.driver = None

        # MongoDB connection for fetching IOCs
        self.mongo_uri = mongo_uri or os.getenv('MONGO_URI', 'mongodb://localhost:27017/')
        self.mongo_client = MongoClient(self.mongo_uri)
        self.db = self.mongo_client['threat_intelligence']

    def close(self):
        """Close database connections"""
        if self.driver:
            self.driver.close()
        if self.mongo_client:
            self.mongo_client.close()

    def create_ioc_node(self, ioc_type: str, ioc_value: str, properties: Dict = None):
        """
        Create an IOC node in Neo4j
        """
        if not self.driver:
            return False

        with self.driver.session() as session:
            query = f"""
            MERGE (ioc:{ioc_type.upper()} {{value: $value}})
            SET ioc += $properties
            RETURN ioc
            """

            properties = properties or {}
            properties['created_at'] = datetime.utcnow().isoformat()

            session.run(query, value=ioc_value, properties=properties)

        return True

    def create_relationship(self, source_type: str, source_value: str,
                          target_type: str, target_value: str,
                          relationship_type: str, properties: Dict = None):
        """
        Create a relationship between two IOCs
        """
        if not self.driver:
            return False

        with self.driver.session() as session:
            query = f"""
            MATCH (source:{source_type.upper()} {{value: $source_value}})
            MATCH (target:{target_type.upper()} {{value: $target_value}})
            MERGE (source)-[r:{relationship_type}]->(target)
            SET r += $properties
            RETURN r
            """

            properties = properties or {}
            properties['created_at'] = datetime.utcnow().isoformat()

            session.run(query,
                       source_value=source_value,
                       target_value=target_value,
                       properties=properties)

        return True

    def import_iocs_from_mongodb(self, limit: int = 1000):
        """
        Import IOCs from MongoDB into Neo4j graph
        """
        print("[*] Importing IOCs from MongoDB to Neo4j...")

        if not self.driver:
            print("[-] Neo4j connection not available")
            return

        # Fetch IOCs from MongoDB
        iocs = list(self.db.iocs.find().limit(limit))
        phishing_urls = list(self.db.phishing_urls.find().limit(limit))
        malicious_ips = list(self.db.malicious_ips.find().limit(limit))

        all_iocs = iocs + phishing_urls + malicious_ips

        print(f"[*] Found {len(all_iocs)} IOCs to import")

        # Import each IOC
        for ioc in all_iocs:
            ioc_type = ioc.get('type', 'unknown')
            ioc_value = ioc.get('value')

            if not ioc_value:
                continue

            # Node properties
            properties = {
                'source': ioc.get('source', 'unknown'),
                'threat_type': ioc.get('threat_type', 'unknown'),
                'confidence': ioc.get('confidence', 'unknown'),
                'collected_at': ioc.get('collected_at', datetime.utcnow()).isoformat()
            }

            # Create node
            self.create_ioc_node(ioc_type, ioc_value, properties)

            # Create relationships if metadata contains related IOCs
            metadata = ioc.get('metadata', {})

            # Example: Link domains to IPs
            if ioc_type == 'domain' and 'resolved_ips' in metadata:
                for ip in metadata['resolved_ips']:
                    self.create_ioc_node('ip', ip)
                    self.create_relationship('domain', ioc_value, 'ip', ip, 'RESOLVES_TO')

        print("[+] Import complete")

    def find_related_iocs(self, ioc_type: str, ioc_value: str, depth: int = 2) -> List[Dict]:
        """
        Find IOCs related to a given IOC
        """
        if not self.driver:
            return []

        with self.driver.session() as session:
            query = f"""
            MATCH path = (start:{ioc_type.upper()} {{value: $value}})-[*1..{depth}]-(related)
            RETURN related, relationships(path) as rels
            LIMIT 100
            """

            result = session.run(query, value=ioc_value)

            related_iocs = []
            for record in result:
                node = record['related']
                related_iocs.append({
                    'labels': list(node.labels),
                    'properties': dict(node)
                })

            return related_iocs

    def get_ioc_timeline(self, ioc_type: str, ioc_value: str) -> List[Dict]:
        """
        Get timeline of activity for an IOC
        """
        # Query MongoDB for historical data
        query = {'type': ioc_type, 'value': ioc_value}
        results = list(self.db.iocs.find(query).sort('collected_at', 1))

        timeline = []
        for result in results:
            timeline.append({
                'timestamp': result.get('collected_at'),
                'source': result.get('source'),
                'threat_type': result.get('threat_type'),
                'metadata': result.get('metadata', {})
            })

        return timeline

    def find_common_infrastructure(self, ioc_type: str = 'ip') -> List[Dict]:
        """
        Find IOCs that share common infrastructure (e.g., multiple domains on same IP)
        """
        if not self.driver:
            return []

        with self.driver.session() as session:
            query = f"""
            MATCH (shared:{ioc_type.upper()})<-[:RESOLVES_TO|HOSTED_ON]-(ioc)
            WITH shared, count(ioc) as connections, collect(ioc.value) as connected_iocs
            WHERE connections > 1
            RETURN shared.value as infrastructure, connections, connected_iocs
            ORDER BY connections DESC
            LIMIT 50
            """

            result = session.run(query)

            infrastructure = []
            for record in result:
                infrastructure.append({
                    'infrastructure': record['infrastructure'],
                    'connections': record['connections'],
                    'connected_iocs': record['connected_iocs']
                })

            return infrastructure

    def get_graph_data(self, center_ioc_type: str = None, center_ioc_value: str = None,
                      limit: int = 100) -> Dict:
        """
        Get graph data for visualization
        Returns nodes and edges in a format suitable for D3.js or similar
        """
        if not self.driver:
            return {'nodes': [], 'edges': []}

        with self.driver.session() as session:
            if center_ioc_type and center_ioc_value:
                # Get graph centered on specific IOC
                query = f"""
                MATCH (center:{center_ioc_type.upper()} {{value: $value}})
                OPTIONAL MATCH (center)-[r]-(connected)
                RETURN center, r, connected
                LIMIT {limit}
                """
                result = session.run(query, value=center_ioc_value)
            else:
                # Get general graph
                query = f"""
                MATCH (n)-[r]-(m)
                RETURN n, r, m
                LIMIT {limit}
                """
                result = session.run(query)

            nodes = {}
            edges = []

            for record in result:
                # Add nodes
                for key in ['center', 'n', 'connected', 'm']:
                    if key in record.keys() and record[key]:
                        node = record[key]
                        node_id = node.element_id
                        if node_id not in nodes:
                            nodes[node_id] = {
                                'id': node_id,
                                'label': list(node.labels)[0] if node.labels else 'Unknown',
                                'value': node.get('value', 'N/A'),
                                'properties': dict(node)
                            }

                # Add edges
                if 'r' in record.keys() and record['r']:
                    rel = record['r']
                    edges.append({
                        'source': rel.start_node.element_id,
                        'target': rel.end_node.element_id,
                        'type': rel.type,
                        'properties': dict(rel)
                    })

            return {
                'nodes': list(nodes.values()),
                'edges': edges
            }

    def detect_phishing_campaigns(self) -> List[Dict]:
        """
        Detect potential phishing campaigns by finding clusters of related IOCs
        """
        if not self.driver:
            return []

        with self.driver.session() as session:
            # Find groups of URLs sharing similar patterns or infrastructure
            query = """
            MATCH (url:URL)-[:RESOLVES_TO]->(ip:IP)<-[:RESOLVES_TO]-(other_url:URL)
            WHERE url <> other_url
            WITH ip, collect(DISTINCT url.value) as urls
            WHERE size(urls) >= 3
            RETURN ip.value as shared_ip, urls, size(urls) as campaign_size
            ORDER BY campaign_size DESC
            LIMIT 20
            """

            result = session.run(query)

            campaigns = []
            for record in result:
                campaigns.append({
                    'shared_infrastructure': record['shared_ip'],
                    'urls': record['urls'],
                    'size': record['campaign_size'],
                    'type': 'phishing_campaign'
                })

            return campaigns

    def clear_graph(self):
        """
        Clear all nodes and relationships (use with caution!)
        """
        if not self.driver:
            return False

        with self.driver.session() as session:
            session.run("MATCH (n) DETACH DELETE n")

        print("[+] Graph cleared")
        return True


def main():
    """Test correlation engine"""
    engine = ThreatCorrelationEngine()

    # Example: Import IOCs from MongoDB
    # engine.import_iocs_from_mongodb(limit=100)

    # Example: Create sample graph
    print("[*] Creating sample threat intelligence graph...")

    # Create some sample IOCs
    engine.create_ioc_node('ip', '192.168.1.100', {'threat_type': 'malicious', 'source': 'test'})
    engine.create_ioc_node('domain', 'phishing-site.xyz', {'threat_type': 'phishing', 'source': 'test'})
    engine.create_ioc_node('domain', 'another-phish.xyz', {'threat_type': 'phishing', 'source': 'test'})
    engine.create_ioc_node('url', 'http://phishing-site.xyz/login', {'threat_type': 'phishing', 'source': 'test'})

    # Create relationships
    engine.create_relationship('domain', 'phishing-site.xyz', 'ip', '192.168.1.100', 'RESOLVES_TO')
    engine.create_relationship('domain', 'another-phish.xyz', 'ip', '192.168.1.100', 'RESOLVES_TO')
    engine.create_relationship('url', 'http://phishing-site.xyz/login', 'domain', 'phishing-site.xyz', 'BELONGS_TO')

    print("[+] Sample graph created")

    # Find related IOCs
    print("\n[*] Finding IOCs related to 192.168.1.100...")
    related = engine.find_related_iocs('ip', '192.168.1.100')
    print(f"[+] Found {len(related)} related IOCs")

    # Get graph data
    print("\n[*] Getting graph data...")
    graph_data = engine.get_graph_data(limit=50)
    print(f"[+] Graph has {len(graph_data['nodes'])} nodes and {len(graph_data['edges'])} edges")

    engine.close()


if __name__ == '__main__':
    main()
