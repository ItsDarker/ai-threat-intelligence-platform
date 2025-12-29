"""
Alert and Notification System
Send alerts via email and Slack
"""

import os
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime
from typing import Dict, List, Optional
from slack_sdk import WebClient
from slack_sdk.errors import SlackApiError
from dotenv import load_dotenv
from pymongo import MongoClient
import json

load_dotenv()


class AlertSystem:
    """Manage alerts and notifications for threat detection"""

    def __init__(self, mongo_uri: str = None):
        # Email configuration
        self.smtp_server = os.getenv('SMTP_SERVER', 'smtp.gmail.com')
        self.smtp_port = int(os.getenv('SMTP_PORT', '587'))
        self.smtp_username = os.getenv('SMTP_USERNAME', 'your-email@gmail.com')
        self.smtp_password = os.getenv('SMTP_PASSWORD', 'your-password')
        self.from_email = os.getenv('FROM_EMAIL', self.smtp_username)

        # Slack configuration
        self.slack_token = os.getenv('SLACK_BOT_TOKEN', 'xoxb-your-token')
        self.slack_channel = os.getenv('SLACK_CHANNEL', '#security-alerts')

        try:
            self.slack_client = WebClient(token=self.slack_token)
        except:
            self.slack_client = None
            print("[!] Slack client not initialized (invalid token)")

        # MongoDB for storing alerts
        self.mongo_uri = mongo_uri or os.getenv('MONGO_URI', 'mongodb://localhost:27017/')
        self.mongo_client = MongoClient(self.mongo_uri)
        self.db = self.mongo_client['threat_intelligence']
        self.alerts_collection = self.db['alerts']

        # Alert rules
        self.alert_rules = []

    def send_email_alert(self, subject: str, body: str, to_emails: List[str],
                        html: bool = False) -> bool:
        """
        Send email alert
        """
        try:
            # Create message
            msg = MIMEMultipart('alternative')
            msg['Subject'] = subject
            msg['From'] = self.from_email
            msg['To'] = ', '.join(to_emails)

            # Add body
            if html:
                msg.attach(MIMEText(body, 'html'))
            else:
                msg.attach(MIMEText(body, 'plain'))

            # Send email
            with smtplib.SMTP(self.smtp_server, self.smtp_port) as server:
                server.starttls()
                server.login(self.smtp_username, self.smtp_password)
                server.send_message(msg)

            print(f"[+] Email alert sent to {', '.join(to_emails)}")
            return True

        except Exception as e:
            print(f"[-] Failed to send email: {e}")
            return False

    def send_slack_alert(self, message: str, channel: str = None,
                        blocks: List[Dict] = None) -> bool:
        """
        Send Slack alert
        """
        if not self.slack_client:
            print("[-] Slack client not available")
            return False

        try:
            channel = channel or self.slack_channel

            if blocks:
                response = self.slack_client.chat_postMessage(
                    channel=channel,
                    blocks=blocks,
                    text=message  # Fallback text
                )
            else:
                response = self.slack_client.chat_postMessage(
                    channel=channel,
                    text=message
                )

            print(f"[+] Slack alert sent to {channel}")
            return True

        except SlackApiError as e:
            print(f"[-] Failed to send Slack alert: {e.response['error']}")
            return False

    def create_alert(self, alert_type: str, severity: str, title: str,
                    description: str, metadata: Dict = None,
                    notify_email: bool = True, notify_slack: bool = True) -> Dict:
        """
        Create and send an alert
        """
        alert = {
            'type': alert_type,
            'severity': severity,  # critical, high, medium, low
            'title': title,
            'description': description,
            'metadata': metadata or {},
            'timestamp': datetime.utcnow(),
            'status': 'new',
            'notified': {
                'email': False,
                'slack': False
            }
        }

        # Store alert in database
        result = self.alerts_collection.insert_one(alert)
        alert['_id'] = result.inserted_id

        # Send notifications
        if notify_email:
            alert['notified']['email'] = self._send_alert_email(alert)

        if notify_slack:
            alert['notified']['slack'] = self._send_alert_slack(alert)

        return alert

    def _send_alert_email(self, alert: Dict) -> bool:
        """
        Send alert via email
        """
        subject = f"[{alert['severity'].upper()}] {alert['title']}"

        body = f"""
Security Alert

Severity: {alert['severity'].upper()}
Type: {alert['type']}
Time: {alert['timestamp']}

{alert['description']}

Metadata:
{json.dumps(alert.get('metadata', {}), indent=2)}

---
This is an automated alert from the Threat Intelligence System
        """

        # Get recipient emails (from config or default)
        recipients = os.getenv('ALERT_EMAILS', 'security@example.com').split(',')

        return self.send_email_alert(subject, body, recipients)

    def _send_alert_slack(self, alert: Dict) -> bool:
        """
        Send alert via Slack with rich formatting
        """
        # Color based on severity
        color_map = {
            'critical': '#FF0000',
            'high': '#FF6600',
            'medium': '#FFCC00',
            'low': '#00CC00'
        }
        color = color_map.get(alert['severity'], '#808080')

        # Create Slack blocks for rich formatting
        blocks = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f":rotating_light: {alert['title']}"
                }
            },
            {
                "type": "section",
                "fields": [
                    {
                        "type": "mrkdwn",
                        "text": f"*Severity:*\n{alert['severity'].upper()}"
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*Type:*\n{alert['type']}"
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*Time:*\n{alert['timestamp']}"
                    }
                ]
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Description:*\n{alert['description']}"
                }
            }
        ]

        # Add metadata if present
        if alert.get('metadata'):
            metadata_text = json.dumps(alert['metadata'], indent=2)
            blocks.append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"```{metadata_text}```"
                }
            })

        return self.send_slack_alert(
            message=f"[{alert['severity'].upper()}] {alert['title']}",
            blocks=blocks
        )

    def add_alert_rule(self, rule_name: str, condition: callable, action: callable):
        """
        Add a custom alert rule
        condition: function that takes an event and returns True if alert should fire
        action: function that takes an event and creates the alert
        """
        self.alert_rules.append({
            'name': rule_name,
            'condition': condition,
            'action': action
        })

    def evaluate_alert_rules(self, event: Dict):
        """
        Evaluate all alert rules against an event
        """
        for rule in self.alert_rules:
            try:
                if rule['condition'](event):
                    rule['action'](event)
            except Exception as e:
                print(f"[-] Error evaluating rule {rule['name']}: {e}")

    def get_recent_alerts(self, hours: int = 24, severity: str = None) -> List[Dict]:
        """
        Get recent alerts
        """
        from datetime import timedelta
        cutoff = datetime.utcnow() - timedelta(hours=hours)

        query = {'timestamp': {'$gte': cutoff}}
        if severity:
            query['severity'] = severity

        alerts = list(self.alerts_collection.find(query).sort('timestamp', -1))
        return alerts

    def mark_alert_resolved(self, alert_id) -> bool:
        """
        Mark an alert as resolved
        """
        result = self.alerts_collection.update_one(
            {'_id': alert_id},
            {'$set': {'status': 'resolved', 'resolved_at': datetime.utcnow()}}
        )
        return result.modified_count > 0


# Predefined alert rule examples
def setup_default_alert_rules(alert_system: AlertSystem):
    """
    Setup default alert rules
    """

    # Rule 1: High risk phishing detection
    def high_risk_phishing_condition(event):
        return (event.get('type') == 'phishing_detection' and
                event.get('risk_score', 0) >= 80)

    def high_risk_phishing_action(event):
        alert_system.create_alert(
            alert_type='phishing_detection',
            severity='critical',
            title=f"High Risk Phishing Site Detected: {event.get('url')}",
            description=f"A phishing site with risk score {event.get('risk_score')}% was detected.",
            metadata=event,
            notify_email=True,
            notify_slack=True
        )

    alert_system.add_alert_rule('high_risk_phishing', high_risk_phishing_condition, high_risk_phishing_action)

    # Rule 2: New malicious IP with multiple domains
    def malicious_ip_campaign_condition(event):
        return (event.get('type') == 'malicious_infrastructure' and
                event.get('connected_domains', 0) >= 5)

    def malicious_ip_campaign_action(event):
        alert_system.create_alert(
            alert_type='phishing_campaign',
            severity='high',
            title=f"Potential Phishing Campaign Detected: {event.get('ip')}",
            description=f"IP {event.get('ip')} is hosting {event.get('connected_domains')} phishing domains.",
            metadata=event,
            notify_email=True,
            notify_slack=True
        )

    alert_system.add_alert_rule('malicious_ip_campaign', malicious_ip_campaign_condition, malicious_ip_campaign_action)

    print("[+] Default alert rules configured")


def main():
    """Test alert system"""
    alert_system = AlertSystem()

    # Setup default rules
    setup_default_alert_rules(alert_system)

    # Test creating an alert
    print("[*] Creating test alert...")

    alert = alert_system.create_alert(
        alert_type='test',
        severity='medium',
        title='Test Alert',
        description='This is a test alert from the system',
        metadata={'test': True, 'value': 123},
        notify_email=False,  # Set to True if email is configured
        notify_slack=False   # Set to True if Slack is configured
    )

    print(f"[+] Alert created: {alert['_id']}")

    # Test alert rule evaluation
    print("\n[*] Testing alert rules...")

    test_event = {
        'type': 'phishing_detection',
        'url': 'http://phishing-test.xyz',
        'risk_score': 85
    }

    alert_system.evaluate_alert_rules(test_event)


if __name__ == '__main__':
    main()
