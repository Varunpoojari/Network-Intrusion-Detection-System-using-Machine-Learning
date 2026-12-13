# Usage Guide

## Basic Usage

### Simulation Mode

Run the system with simulated data:
```bash
python network_ids.py
```

Live packet capture is not implemented yet.

## Planned Features

These describe the goal of the project; only the simulation mode above runs today.

### 1. Traffic Analysis
- Packet size monitoring
- Protocol analysis
- Port scanning detection
- Traffic rate calculation

### 2. Attack Detection
- DoS (Denial of Service)
- Port scanning
- Privilege escalation
- Unauthorized access

### 3. Alerting System
- Real-time alerts
- Confidence scoring
- Alert logging
- Email notifications (optional)

## Configuration Options

### Alert Thresholds

Modify in `config.py`:
```python
ALERT_THRESHOLDS = {
    'confidence_threshold': 0.8,
    'port_scan_threshold': 100,
    'dos_packet_threshold': 1000
}
```

### Logging Settings

```python
LOG_CONFIG = {
    'log_file': 'nids.log',
    'log_level': 'INFO',
    'log_format': '%(asctime)s - %(levelname)s - %(message)s'
}
```

## Using the Classes Directly

```python
from network_ids import NetworkIDS

ids = NetworkIDS()
X, y = ids.preprocess_data(ids.generate_sample_data(5000))
ids.train(X, y)
for label, confidence in ids.classify(X[:5]):
    print(label, round(confidence, 2))
```

## Best Practices

1. Regular Updates
   - Keep the system updated
   - Regularly retrain the model
   - Update attack signatures

2. Performance Optimization
   - Adjust packet capture settings
   - Optimize alert thresholds
   - Monitor system resources

3. Security Considerations
   - Regular security audits
   - Access control implementation
   - Secure data handling
