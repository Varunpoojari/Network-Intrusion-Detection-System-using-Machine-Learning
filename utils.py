# utils.py
"""Utility functions for the NIDS"""

import logging
from logging.handlers import RotatingFileHandler
import json
import os
import re
from datetime import datetime, timezone
from urllib.parse import unquote_plus

# Matched against the normalised payload (decoded, lower case, single spaces).
SUSPICIOUS_PATTERNS = [
    re.compile(pattern) for pattern in (
        r'\beval ?\(',
        r'\bexec ?\(',
        r'<script\b',
        r'\bunion (?:all |distinct )?select\b',
        r'\bdrop table\b',
    )
]

def normalise_payload(payload):
    """Undo common ways of hiding an attack string from a text match

    Percent-decodes twice (to catch double encoding), turns inline SQL comments
    into spaces, collapses runs of whitespace and lower-cases the result.
    """
    for _ in range(2):
        payload = unquote_plus(payload)
    # Bounded, so a payload full of unclosed "/*" cannot stall the analyser
    payload = re.sub(r'/\*.{0,200}?\*/', ' ', payload, flags=re.DOTALL)
    return re.sub(r'\s+', ' ', payload).lower()

def setup_logging(config):
    """Set up logging configuration"""
    logger = logging.getLogger('NIDS')
    logger.setLevel(logging.INFO)

    # Calling this more than once must not stack handlers, otherwise every
    # message is emitted once per call.
    if logger.handlers:
        return logger

    # Create handlers
    file_handler = RotatingFileHandler(
        config['log_file'],
        maxBytes=10000000,
        backupCount=5
    )
    console_handler = logging.StreamHandler()

    # Create formatters and add it to handlers
    formatter = logging.Formatter(config['log_format'])
    file_handler.setFormatter(formatter)
    console_handler.setFormatter(formatter)

    # Add handlers to the logger
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)

    return logger

def utc_timestamp():
    """Current time as a timezone-aware ISO 8601 string"""
    return datetime.now(timezone.utc).isoformat()

def _load_alerts(filename):
    """Read the stored alerts, moving an unreadable file out of the way

    A damaged alerts file is still evidence: it is renamed, never overwritten.
    """
    try:
        with open(filename, 'r') as f:
            alerts = json.load(f)
    except FileNotFoundError:
        return []
    except ValueError:  # invalid JSON, or bytes that are not text
        alerts = None

    if isinstance(alerts, list):
        return alerts

    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    backup = f"{filename}.corrupt-{stamp}"
    os.replace(filename, backup)
    logging.getLogger('NIDS').error(
        "Alerts file %s was unreadable; kept as %s", filename, backup
    )
    return []

def save_alert(alert_data, filename='alerts.json'):
    """Save alert data to JSON file"""
    alerts = _load_alerts(filename)

    # Copy so the caller's dict is not modified as a side effect.
    alert = dict(alert_data)
    # Keep the detection time if the alert has one: the time of writing is not
    # when the event happened, and replacing it would skew an incident timeline.
    alert.setdefault('timestamp', utc_timestamp())
    alerts.append(alert)

    # Write to a temporary file and rename, so an interrupted write cannot
    # leave a truncated alerts file behind.
    tmp_name = f"{filename}.tmp"
    with open(tmp_name, 'w') as f:
        json.dump(alerts, f, indent=4)
    os.replace(tmp_name, filename)

class PacketAnalyzer:
    """Analyze network packets for specific patterns"""

    @staticmethod
    def calculate_packet_rate(packet_count, duration):
        """Calculate packet rate"""
        return packet_count / duration if duration > 0 else 0

    @staticmethod
    def detect_port_scan(port_attempts, threshold):
        """Detect potential port scanning"""
        return len(port_attempts) > threshold

    @staticmethod
    def analyze_payload(payload):
        """Analyze packet payload for suspicious patterns"""
        if isinstance(payload, (bytes, bytearray)):
            payload = bytes(payload).decode('utf-8', errors='replace')
        # Check the decoded text too: unquote_plus turns "+" into a space, and
        # stripping comments can remove code that sits between "/*" and "*/".
        candidates = (normalise_payload(payload), payload.lower())
        return any(
            pattern.search(text)
            for pattern in SUSPICIOUS_PATTERNS
            for text in candidates
        )

class AlertManager:
    """Manage and format security alerts"""

    def __init__(self, logger):
        self.logger = logger

    def generate_alert(self, alert_type, details):
        """Generate formatted security alert"""
        alert = {
            'type': alert_type,
            'timestamp': utc_timestamp(),
            'details': details
        }
        self.logger.warning(f"Security Alert: {alert_type}")
        save_alert(alert)
        return alert

    def check_threshold(self, value, threshold):
        """Check if value exceeds threshold"""
        return value > threshold
