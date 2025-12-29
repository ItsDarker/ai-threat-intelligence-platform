# Quick Start Guide

Get up and running with the AI-Powered Threat Intelligence System in 5 minutes!

## Prerequisites

- Python 3.9+
- MongoDB (or use Docker)
- Neo4j (or use Docker)

## Option 1: Docker Quick Start (Recommended)

```bash
# 1. Clone and navigate
cd phishing_detection_project

# 2. Copy environment file
cp .env.example .env

# 3. Start everything with Docker
docker-compose up -d

# 4. Wait 30 seconds for services to start, then visit:
# - Dashboard: http://localhost:5000
# - Neo4j Browser: http://localhost:7474 (user: neo4j, pass: password)
```

## Option 2: Local Quick Start

### Step 1: Install Dependencies

```bash
# Install Python packages
pip install -r requirements.txt

# Download NLTK data
python -c "import nltk; nltk.download('punkt'); nltk.download('stopwords')"
```

### Step 2: Setup Databases

**MongoDB:**
```bash
# Ubuntu/Debian
sudo systemctl start mongodb

# macOS
brew services start mongodb-community

# Windows: Start MongoDB service from Services
```

**Neo4j:**
```bash
# Ubuntu/Debian
sudo systemctl start neo4j

# macOS
brew services start neo4j

# Windows: 

```

### Step 3: Configure Environment

```bash

# Edit .env and add your API keys 
nano .env
```

### Step 4: Train the ML Model

```bash
python backend/train_model.py
```

This creates a phishing detection model using mock data. For production, use real datasets.

### Step 5: Start the Server

```bash
python backend/app.py
```

### Step 6: Access the Dashboard

Open your browser to: http://localhost:5000

## First Steps

### 1. Scan a URL

Navigate to the **Scan** section and try:

```
https://www.google.com (safe)
http://192.168.1.1/login.php (suspicious)
```

### 2. Collect Threat Intelligence

```bash
# Manual collection
python backend/osint_collector.py
```

Or use the API:
```bash
curl -X POST http://localhost:5000/api/osint/collect
```

### 3. View IOC Relationships

Go to the **Graph** section to see threat correlations (after importing IOCs).

### 4. Search for Threats

Use the **Threats** section to search for:
- IP addresses
- Domains
- URLs
- File hashes

## Test the API

### Scan a URL
```bash
curl -X POST http://localhost:5000/api/scan/url \
  -H "Content-Type: application/json" \
  -d '{"url": "http://suspicious-site.xyz"}'
```

### Search IOC
```bash
curl "http://localhost:5000/api/threat/search?ioc=example.com&type=domain"
```

### Get Statistics
```bash
curl http://localhost:5000/api/threat/stats
```

## Common Issues

### "Model not found"
```bash
python backend/train_model.py
```

### "MongoDB connection failed"
```bash
# Check MongoDB is running
sudo systemctl status mongodb
# Or start it
sudo systemctl start mongodb
```

### "Neo4j connection failed"
```bash
# Check Neo4j is running
sudo systemctl status neo4j
# Or start it
sudo systemctl start neo4j

# Verify credentials in .env match Neo4j (default: neo4j/password)
```

### API Keys Not Working
- PhishTank works without API key
- Other services need valid keys in .env
- See README.md for where to get API keys

## What's Next?

1. **Add Real Data**: Replace mock training data with real PhishTank + Alexa datasets
2. **Configure Alerts**: Setup email/Slack notifications in .env
3. **Import IOCs**: Import threat intelligence into Neo4j for correlation
4. **Schedule Jobs**: The system auto-collects OSINT every 6 hours when running
5. **Customize Rules**: Add custom alert rules in `backend/alerts.py`

## Production Deployment

For production:

1. Use strong passwords (change defaults in .env)
2. Enable HTTPS (use nginx reverse proxy)
3. Add rate limiting
4. Use gunicorn instead of Flask dev server:
   ```bash
   gunicorn -w 4 -b 0.0.0.0:5000 backend.app:app
   ```
5. Setup monitoring and logging
6. Regular database backups

## Getting Help

- Check README.md for detailed documentation
- Review code comments for implementation details
- Check logs in console output
- Verify database connections with `/health` endpoint

## Example Workflow

```bash
# 1. Train model
python backend/train_model.py

# 2. Start server
python backend/app.py &

# 3. Collect threat data
curl -X POST http://localhost:5000/api/osint/collect

# 4. Scan a suspicious URL
curl -X POST http://localhost:5000/api/scan/url \
  -H "Content-Type: application/json" \
  -d '{"url": "http://phishing-test.com"}'

# 5. View in dashboard
open http://localhost:5000
```

That's it! You're ready to detect phishing and analyze threats.
