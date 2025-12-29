"""
Flask Backend API
Main application with all endpoints for the threat intelligence system
"""

import os
import sys
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
from datetime import datetime, timedelta
from dotenv import load_dotenv
from pymongo import MongoClient
from apscheduler.schedulers.background import BackgroundScheduler
import atexit
from bson import ObjectId
from flask.json.provider import DefaultJSONProvider

# Import our modules
from phishing_detector import PhishingDetector
from osint_collector import OSINTCollector
from correlation_engine import ThreatCorrelationEngine
from alerts import AlertSystem, setup_default_alert_rules

load_dotenv()


# Custom JSON Provider to handle MongoDB ObjectId serialization
class CustomJSONProvider(DefaultJSONProvider):
    def default(self, obj):
        if isinstance(obj, ObjectId):
            return str(obj)
        if isinstance(obj, datetime):
            return obj.isoformat()
        return super().default(obj)


# Initialize Flask app
app = Flask(__name__, static_folder='../frontend', static_url_path='')
app.json = CustomJSONProvider(app)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'your-secret-key-change-this')
app.config['JWT_SECRET_KEY'] = os.getenv('JWT_SECRET_KEY', 'your-jwt-secret-key')
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(hours=24)

# Enable CORS
CORS(app)

# Initialize JWT
jwt = JWTManager(app)

# Initialize MongoDB
mongo_uri = os.getenv('MONGO_URI', 'mongodb://localhost:27017/')
mongo_client = MongoClient(mongo_uri)
db = mongo_client['threat_intelligence']

# Initialize components
phishing_detector = PhishingDetector()
osint_collector = OSINTCollector(mongo_uri=mongo_uri)
correlation_engine = ThreatCorrelationEngine(mongo_uri=mongo_uri)
alert_system = AlertSystem(mongo_uri=mongo_uri)

# Setup alert rules
setup_default_alert_rules(alert_system)

# Initialize background scheduler for OSINT collection
scheduler = BackgroundScheduler()


def scheduled_osint_collection():
    """Background job to collect OSINT data every 6 hours"""
    print(f"[*] Running scheduled OSINT collection at {datetime.utcnow()}")
    try:
        osint_collector.collect_all_feeds()
        # Import new IOCs into Neo4j
        correlation_engine.import_iocs_from_mongodb(limit=500)
    except Exception as e:
        print(f"[-] Error in scheduled collection: {e}")


# Schedule OSINT collection every 6 hours
scheduler.add_job(
    func=scheduled_osint_collection,
    trigger="interval",
    hours=6,
    id='osint_collection',
    name='Collect OSINT threat intelligence',
    replace_existing=True
)

scheduler.start()

# Shut down the scheduler when exiting the app
atexit.register(lambda: scheduler.shutdown())


# ============================================================================
# AUTHENTICATION ENDPOINTS
# ============================================================================

@app.route('/api/auth/login', methods=['POST'])
def login():
    """
    User login endpoint
    """
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')

    # Simple authentication (in production, use proper user management)
    if username == os.getenv('ADMIN_USERNAME', 'admin') and \
       password == os.getenv('ADMIN_PASSWORD', 'admin'):
        access_token = create_access_token(identity=username)
        return jsonify({
            'success': True,
            'access_token': access_token,
            'username': username
        }), 200
    else:
        return jsonify({
            'success': False,
            'message': 'Invalid credentials'
        }), 401


# ============================================================================
# PHISHING DETECTION ENDPOINTS
# ============================================================================

@app.route('/api/scan/url', methods=['POST'])
def scan_url():
    """
    Scan a URL for phishing
    """
    data = request.get_json()
    url = data.get('url')

    if not url:
        return jsonify({'error': 'URL is required'}), 400

    # Perform scan
    result = phishing_detector.predict_url(url, include_whois=data.get('include_whois', False))

    # Store scan result
    scan_record = {
        'type': 'url_scan',
        'url': url,
        'result': result,
        'timestamp': datetime.utcnow(),
        'user_ip': request.remote_addr
    }

    try:
        # Save to both 'scans' and 'scan_results' collections for compatibility
        insert_result = db.scans.insert_one(scan_record.copy())
        db.scan_results.insert_one(scan_record.copy())
        print(f"[+] Scan result saved successfully. ID: {insert_result.inserted_id}")
    except Exception as e:
        print(f"[-] Error saving scan result to MongoDB: {e}")
        # Continue even if save fails - return the result to user

    # Check if we should create an alert
    if result['risk_score'] >= 80:
        alert_system.evaluate_alert_rules({
            'type': 'phishing_detection',
            'url': url,
            'risk_score': result['risk_score'],
            'prediction': result['prediction']
        })

    return jsonify(result), 200


@app.route('/api/scan/email', methods=['POST'])
def scan_email():
    """
    Scan email content for phishing
    """
    data = request.get_json()
    email_body = data.get('email_body')
    sender = data.get('sender', '')
    subject = data.get('subject', '')

    if not email_body:
        return jsonify({'error': 'Email body is required'}), 400

    # Perform scan
    result = phishing_detector.predict_email(email_body, sender, subject)

    # Store scan result
    scan_record = {
        'type': 'email_scan',
        'sender': sender,
        'subject': subject,
        'result': result,
        'timestamp': datetime.utcnow(),
        'user_ip': request.remote_addr
    }

    try:
        # Save to both 'scans' and 'scan_results' collections for compatibility
        insert_result = db.scans.insert_one(scan_record.copy())
        db.scan_results.insert_one(scan_record.copy())
        print(f"[+] Email scan result saved successfully. ID: {insert_result.inserted_id}")
    except Exception as e:
        print(f"[-] Error saving email scan result to MongoDB: {e}")
        # Continue even if save fails - return the result to user

    return jsonify(result), 200


@app.route('/api/scan/batch', methods=['POST'])
def scan_batch():
    """
    Scan multiple URLs at once
    """
    data = request.get_json()
    urls = data.get('urls', [])

    if not urls or not isinstance(urls, list):
        return jsonify({'error': 'URLs array is required'}), 400

    # Limit batch size
    if len(urls) > 100:
        return jsonify({'error': 'Maximum 100 URLs per batch'}), 400

    results = phishing_detector.batch_predict(urls)

    return jsonify({'results': results}), 200


# ============================================================================
# THREAT INTELLIGENCE ENDPOINTS
# ============================================================================

@app.route('/api/threat/search', methods=['GET'])
def search_threat():
    """
    Search for IOC in threat intelligence database
    """
    ioc_value = request.args.get('ioc')
    ioc_type = request.args.get('type')

    if not ioc_value:
        return jsonify({'error': 'IOC value is required'}), 400

    # Search in MongoDB
    results = osint_collector.search_ioc(ioc_value, ioc_type)

    # Also check VirusTotal if not found locally
    if not results and ioc_type:
        vt_result = osint_collector.fetch_virustotal_ioc(ioc_value, ioc_type)
        if vt_result:
            results = [vt_result]

    return jsonify({
        'ioc': ioc_value,
        'type': ioc_type,
        'results': results,
        'count': len(results)
    }), 200


@app.route('/api/threat/recent', methods=['GET'])
def recent_threats():
    """
    Get recently collected threats
    """
    hours = int(request.args.get('hours', 24))
    limit = int(request.args.get('limit', 100))

    threats = osint_collector.get_recent_threats(hours=hours, limit=limit)

    return jsonify({
        'threats': threats,
        'count': len(threats)
    }), 200


@app.route('/api/threat/stats', methods=['GET'])
def threat_stats():
    """
    Get threat intelligence statistics
    """
    stats = {
        'total_iocs': db.iocs.count_documents({}),
        'phishing_urls': db.phishing_urls.count_documents({}),
        'malicious_ips': db.malicious_ips.count_documents({}),
        'total_scans': db.scans.count_documents({}),
        'alerts': db.alerts.count_documents({}),
        'last_collection': db.threat_feeds.find_one(sort=[('timestamp', -1)])
    }

    # Get stats by source
    pipeline = [
        {'$group': {'_id': '$source', 'count': {'$sum': 1}}},
        {'$sort': {'count': -1}}
    ]
    stats['by_source'] = list(db.iocs.aggregate(pipeline))

    # Get stats by threat type
    pipeline = [
        {'$group': {'_id': '$threat_type', 'count': {'$sum': 1}}},
        {'$sort': {'count': -1}}
    ]
    stats['by_threat_type'] = list(db.iocs.aggregate(pipeline))

    return jsonify(stats), 200


# ============================================================================
# CORRELATION ENDPOINTS
# ============================================================================

@app.route('/api/correlation/related', methods=['GET'])
def get_related_iocs():
    """
    Find IOCs related to a given IOC
    """
    ioc_type = request.args.get('type')
    ioc_value = request.args.get('value')
    depth = int(request.args.get('depth', 2))

    if not ioc_type or not ioc_value:
        return jsonify({'error': 'IOC type and value are required'}), 400

    related = correlation_engine.find_related_iocs(ioc_type, ioc_value, depth)

    return jsonify({
        'ioc': {'type': ioc_type, 'value': ioc_value},
        'related': related,
        'count': len(related)
    }), 200


@app.route('/api/correlation/graph', methods=['GET'])
def get_correlation_graph():
    """
    Get graph data for visualization
    """
    ioc_type = request.args.get('type')
    ioc_value = request.args.get('value')
    limit = int(request.args.get('limit', 100))

    graph_data = correlation_engine.get_graph_data(ioc_type, ioc_value, limit)

    return jsonify(graph_data), 200


@app.route('/api/correlation/timeline', methods=['GET'])
def get_ioc_timeline():
    """
    Get timeline of activity for an IOC
    """
    ioc_type = request.args.get('type')
    ioc_value = request.args.get('value')

    if not ioc_type or not ioc_value:
        return jsonify({'error': 'IOC type and value are required'}), 400

    timeline = correlation_engine.get_ioc_timeline(ioc_type, ioc_value)

    return jsonify({
        'ioc': {'type': ioc_type, 'value': ioc_value},
        'timeline': timeline
    }), 200


@app.route('/api/correlation/campaigns', methods=['GET'])
def detect_campaigns():
    """
    Detect phishing campaigns
    """
    campaigns = correlation_engine.detect_phishing_campaigns()

    return jsonify({
        'campaigns': campaigns,
        'count': len(campaigns)
    }), 200


# ============================================================================
# ALERT ENDPOINTS
# ============================================================================

@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    """
    Get recent alerts
    """
    hours = int(request.args.get('hours', 24))
    severity = request.args.get('severity')

    alerts = alert_system.get_recent_alerts(hours=hours, severity=severity)

    return jsonify({
        'alerts': alerts,
        'count': len(alerts)
    }), 200


@app.route('/api/alerts/<alert_id>/resolve', methods=['POST'])
@jwt_required()
def resolve_alert(alert_id):
    """
    Mark an alert as resolved
    """
    success = alert_system.mark_alert_resolved(ObjectId(alert_id))

    return jsonify({'success': success}), 200


# ============================================================================
# OSINT COLLECTION ENDPOINTS
# ============================================================================

@app.route('/api/osint/collect', methods=['POST'])
@jwt_required()
def trigger_osint_collection():
    """
    Manually trigger OSINT collection
    """
    try:
        results = osint_collector.collect_all_feeds()
        return jsonify({
            'success': True,
            'results': results
        }), 200
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


# ============================================================================
# SCAN HISTORY ENDPOINTS
# ============================================================================

@app.route('/api/scans/history', methods=['GET'])
def get_scan_history():
    """
    Get scan history
    """
    limit = int(request.args.get('limit', 50))
    scan_type = request.args.get('type')

    query = {}
    if scan_type:
        query['type'] = scan_type

    scans = list(db.scans.find(query).sort('timestamp', -1).limit(limit))

    return jsonify({
        'scans': scans,
        'count': len(scans)
    }), 200


# ============================================================================
# FRONTEND ROUTES
# ============================================================================

@app.route('/')
def index():
    """Serve the frontend"""
    return send_from_directory(app.static_folder, 'index.html')


@app.route('/health')
def health():
    """Health check endpoint"""
    # Check Neo4j connection
    neo4j_status = 'disconnected'
    try:
        if correlation_engine.driver:
            correlation_engine.driver.verify_connectivity()
            neo4j_status = 'connected'
    except Exception as e:
        neo4j_status = f'error: {str(e)}'

    # Check MongoDB connection
    mongodb_status = 'disconnected'
    try:
        if mongo_client:
            mongo_client.admin.command('ping')
            mongodb_status = 'connected'
    except Exception as e:
        mongodb_status = f'error: {str(e)}'

    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.utcnow().isoformat(),
        'services': {
            'mongodb': mongodb_status,
            'neo4j': neo4j_status,
            'phishing_detector': 'ready' if phishing_detector.model else 'model not loaded',
            'scheduler': 'running' if scheduler.running else 'stopped'
        }
    }), 200


# ============================================================================
# ERROR HANDLERS
# ============================================================================

@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Not found'}), 404


@app.errorhandler(500)
def internal_error(error):
    return jsonify({'error': 'Internal server error'}), 500


# ============================================================================
# MAIN
# ============================================================================

if __name__ == '__main__':
    # Check if model exists, if not, warn user
    if not phishing_detector.model:
        print("\n" + "=" * 80)
        print("WARNING: ML model not found!")
        print("Please run 'python backend/train_model.py' to train the model first.")
        print("The system will use heuristic-based detection until a model is trained.")
        print("=" * 80 + "\n")

    # Run the app
    port = int(os.getenv('PORT', 5000))
    debug = os.getenv('DEBUG', 'True').lower() == 'true'

    print("\n" + "=" * 80)
    print("AI-Powered Threat Intelligence and Phishing Detection System")
    print("=" * 80)
    print(f"Server running on http://localhost:{port}")
    print(f"API Documentation: http://localhost:{port}/health")
    print("=" * 80 + "\n")

    app.run(host='0.0.0.0', port=port, debug=debug)
