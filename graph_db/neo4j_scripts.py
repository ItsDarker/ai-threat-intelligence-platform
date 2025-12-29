"""
Neo4j Helper Scripts
Utility scripts for managing the Neo4j threat correlation database
"""

from neo4j import GraphDatabase
import os
from dotenv import load_dotenv

load_dotenv()


class Neo4jManager:
    """Manage Neo4j database operations"""

    def __init__(self):
        self.uri = os.getenv('NEO4J_URI', 'bolt://localhost:7687')
        self.user = os.getenv('NEO4J_USER', 'neo4j')
        self.password = os.getenv('NEO4J_PASSWORD', 'password')
        self.driver = GraphDatabase.driver(self.uri, auth=(self.user, self.password))

    def close(self):
        """Close database connection"""
        if self.driver:
            self.driver.close()

    def create_indexes(self):
        """Create indexes for better performance"""
        with self.driver.session() as session:
            # Create index on IOC value
            session.run("CREATE INDEX ioc_value IF NOT EXISTS FOR (n) ON (n.value)")

            # Create index on IOC type
            session.run("CREATE INDEX ioc_type IF NOT EXISTS FOR (n:IP) ON (n.value)")
            session.run("CREATE INDEX domain_value IF NOT EXISTS FOR (n:DOMAIN) ON (n.value)")
            session.run("CREATE INDEX url_value IF NOT EXISTS FOR (n:URL) ON (n.value)")

            print("[+] Indexes created successfully")

    def create_constraints(self):
        """Create uniqueness constraints"""
        with self.driver.session() as session:
            # Ensure unique IOCs
            try:
                session.run("CREATE CONSTRAINT unique_ip IF NOT EXISTS FOR (n:IP) REQUIRE n.value IS UNIQUE")
                session.run("CREATE CONSTRAINT unique_domain IF NOT EXISTS FOR (n:DOMAIN) REQUIRE n.value IS UNIQUE")
                session.run("CREATE CONSTRAINT unique_url IF NOT EXISTS FOR (n:URL) REQUIRE n.value IS UNIQUE")
                session.run("CREATE CONSTRAINT unique_hash IF NOT EXISTS FOR (n:HASH) REQUIRE n.value IS UNIQUE")

                print("[+] Constraints created successfully")
            except Exception as e:
                print(f"[!] Some constraints may already exist: {e}")

    def get_statistics(self):
        """Get database statistics"""
        with self.driver.session() as session:
            # Count nodes by type
            result = session.run("""
                MATCH (n)
                RETURN labels(n)[0] as type, count(n) as count
                ORDER BY count DESC
            """)

            print("\nNode Statistics:")
            print("-" * 40)
            for record in result:
                print(f"{record['type']}: {record['count']}")

            # Count relationships
            result = session.run("""
                MATCH ()-[r]->()
                RETURN type(r) as type, count(r) as count
                ORDER BY count DESC
            """)

            print("\nRelationship Statistics:")
            print("-" * 40)
            for record in result:
                print(f"{record['type']}: {record['count']}")

    def clear_database(self):
        """Clear all data (use with caution!)"""
        with self.driver.session() as session:
            session.run("MATCH (n) DETACH DELETE n")
            print("[+] Database cleared")

    def sample_queries(self):
        """Run some sample queries"""
        with self.driver.session() as session:
            print("\nSample Queries:")
            print("-" * 40)

            # Find most connected nodes
            print("\nMost Connected IOCs:")
            result = session.run("""
                MATCH (n)-[r]-()
                RETURN n.value as ioc, labels(n)[0] as type, count(r) as connections
                ORDER BY connections DESC
                LIMIT 10
            """)
            for record in result:
                print(f"  {record['type']}: {record['ioc']} ({record['connections']} connections)")

            # Find clusters
            print("\nPhishing Clusters (IPs with multiple domains):")
            result = session.run("""
                MATCH (ip:IP)<-[:RESOLVES_TO]-(domain:DOMAIN)
                WITH ip, collect(domain.value) as domains
                WHERE size(domains) > 1
                RETURN ip.value as ip, size(domains) as domain_count, domains
                ORDER BY domain_count DESC
                LIMIT 5
            """)
            for record in result:
                print(f"  {record['ip']}: {record['domain_count']} domains")

    def export_to_csv(self, output_dir='data/export'):
        """Export graph data to CSV"""
        import csv
        import os

        os.makedirs(output_dir, exist_ok=True)

        with self.driver.session() as session:
            # Export nodes
            result = session.run("MATCH (n) RETURN n")
            with open(f'{output_dir}/nodes.csv', 'w', newline='') as f:
                writer = csv.writer(f)
                writer.writerow(['id', 'label', 'value', 'properties'])
                for record in result:
                    node = record['n']
                    writer.writerow([
                        node.element_id,
                        list(node.labels)[0] if node.labels else 'Unknown',
                        node.get('value', 'N/A'),
                        dict(node)
                    ])

            # Export relationships
            result = session.run("MATCH ()-[r]->() RETURN r")
            with open(f'{output_dir}/relationships.csv', 'w', newline='') as f:
                writer = csv.writer(f)
                writer.writerow(['source', 'target', 'type', 'properties'])
                for record in result:
                    rel = record['r']
                    writer.writerow([
                        rel.start_node.element_id,
                        rel.end_node.element_id,
                        rel.type,
                        dict(rel)
                    ])

            print(f"[+] Data exported to {output_dir}")


def main():
    """Main function with CLI menu"""
    manager = Neo4jManager()

    print("=" * 60)
    print("Neo4j Database Manager")
    print("=" * 60)

    while True:
        print("\nOptions:")
        print("1. Create indexes and constraints")
        print("2. View statistics")
        print("3. Run sample queries")
        print("4. Export to CSV")
        print("5. Clear database (WARNING: deletes all data)")
        print("6. Exit")

        choice = input("\nEnter your choice (1-6): ").strip()

        if choice == '1':
            manager.create_indexes()
            manager.create_constraints()
        elif choice == '2':
            manager.get_statistics()
        elif choice == '3':
            manager.sample_queries()
        elif choice == '4':
            manager.export_to_csv()
        elif choice == '5':
            confirm = input("Are you sure you want to clear all data? (yes/no): ")
            if confirm.lower() == 'yes':
                manager.clear_database()
            else:
                print("Cancelled")
        elif choice == '6':
            print("Goodbye!")
            break
        else:
            print("Invalid choice")

    manager.close()


if __name__ == '__main__':
    main()
