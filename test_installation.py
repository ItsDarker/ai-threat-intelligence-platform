"""
Installation Test Script
Verify that all components are properly installed and configured
"""

import sys
import os


def test_python_version():
    """Test Python version"""
    print("Testing Python version...")
    version = sys.version_info
    if version.major >= 3 and version.minor >= 9:
        print(f"✓ Python {version.major}.{version.minor}.{version.micro}")
        return True
    else:
        print(f"✗ Python {version.major}.{version.minor}.{version.micro} - Need Python 3.9+")
        return False


def test_imports():
    """Test importing required packages"""
    print("\nTesting package imports...")
    packages = [
        ('flask', 'Flask'),
        ('pymongo', 'MongoDB driver'),
        ('neo4j', 'Neo4j driver'),
        ('sklearn', 'scikit-learn'),
        ('xgboost', 'XGBoost'),
        ('pandas', 'pandas'),
        ('requests', 'requests'),
        ('bs4', 'BeautifulSoup4'),
    ]

    all_ok = True
    for package, name in packages:
        try:
            __import__(package)
            print(f"✓ {name}")
        except ImportError:
            print(f"✗ {name} - Not installed")
            all_ok = False

    return all_ok


def test_mongodb():
    """Test MongoDB connection"""
    print("\nTesting MongoDB connection...")
    try:
        from pymongo import MongoClient
        client = MongoClient('mongodb://localhost:27017/', serverSelectionTimeoutMS=5000)
        client.admin.command('ping')
        print("✓ MongoDB connection successful")
        return True
    except Exception as e:
        print(f"✗ MongoDB connection failed: {e}")
        print("  Make sure MongoDB is running on localhost:27017")
        return False


def test_neo4j():
    """Test Neo4j connection"""
    print("\nTesting Neo4j connection...")
    try:
        from neo4j import GraphDatabase
        driver = GraphDatabase.driver('bolt://localhost:7687', auth=('neo4j', 'password'))
        with driver.session() as session:
            session.run("RETURN 1")
        driver.close()
        print("✓ Neo4j connection successful")
        return True
    except Exception as e:
        print(f"✗ Neo4j connection failed: {e}")
        print("  Make sure Neo4j is running on localhost:7687")
        print("  Default credentials: neo4j/password")
        return False


def test_project_structure():
    """Test project structure"""
    print("\nTesting project structure...")
    required_paths = [
        'backend/app.py',
        'backend/phishing_detector.py',
        'backend/osint_collector.py',
        'frontend/index.html',
        'frontend/dashboard.js',
        'utils/feature_extractor.py',
        'requirements.txt',
        'README.md'
    ]

    all_ok = True
    for path in required_paths:
        if os.path.exists(path):
            print(f"✓ {path}")
        else:
            print(f"✗ {path} - Missing")
            all_ok = False

    return all_ok


def test_model():
    """Test if ML model exists"""
    print("\nTesting ML model...")
    model_path = 'backend/models/phishing_model.pkl'

    if os.path.exists(model_path):
        print(f"✓ Model found at {model_path}")
        return True
    else:
        print(f"✗ Model not found at {model_path}")
        print("  Run: python backend/train_model.py")
        return False


def test_env_file():
    """Test environment configuration"""
    print("\nTesting environment configuration...")

    if os.path.exists('.env'):
        print("✓ .env file exists")
        return True
    else:
        print("✗ .env file not found")
        print("  Copy .env.example to .env")
        return False


def run_all_tests():
    """Run all tests"""
    print("=" * 60)
    print("AI-Powered Threat Intelligence System - Installation Test")
    print("=" * 60)

    results = {}

    results['python'] = test_python_version()
    results['imports'] = test_imports()
    results['project'] = test_project_structure()
    results['env'] = test_env_file()
    results['model'] = test_model()
    results['mongodb'] = test_mongodb()
    results['neo4j'] = test_neo4j()

    print("\n" + "=" * 60)
    print("Test Results Summary")
    print("=" * 60)

    total = len(results)
    passed = sum(1 for v in results.values() if v)

    for test, result in results.items():
        status = "✓ PASS" if result else "✗ FAIL"
        print(f"{test.upper()}: {status}")

    print(f"\nTotal: {passed}/{total} tests passed")

    if passed == total:
        print("\n🎉 All tests passed! You're ready to go!")
        print("\nNext steps:")
        print("1. If model test failed, run: python backend/train_model.py")
        print("2. Start the server: python backend/app.py")
        print("3. Visit: http://localhost:5000")
    else:
        print("\n⚠️  Some tests failed. Please fix the issues above.")
        print("\nQuick fixes:")
        if not results['imports']:
            print("- Install packages: pip install -r requirements.txt")
        if not results['mongodb']:
            print("- Start MongoDB: sudo systemctl start mongodb")
        if not results['neo4j']:
            print("- Start Neo4j: sudo systemctl start neo4j")
        if not results['env']:
            print("- Create .env: cp .env.example .env")
        if not results['model']:
            print("- Train model: python backend/train_model.py")

    print("\n" + "=" * 60)


if __name__ == '__main__':
    run_all_tests()
