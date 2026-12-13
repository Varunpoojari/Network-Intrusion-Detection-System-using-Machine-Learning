"""Simulation mode for the NIDS.

Trains a Random Forest on synthetic connection records and raises alerts for
the ones it classifies as attacks. No packets are captured and no real traffic
is used, so the scores printed here describe how separable the synthetic data
is, not how well the model would detect real attacks.
"""

import argparse

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split

from config import (
    ALERT_THRESHOLDS,
    ATTACK_TYPES,
    FEATURES,
    LOG_CONFIG,
    MODEL_PARAMS,
    TRAINING_PARAMS,
)
from utils import AlertManager, setup_logging

# IANA protocol numbers
PROTOCOLS = {'ICMP': 1, 'TCP': 6, 'UDP': 17}

# Per class: mean packet size (bytes), mean connection duration (s), mean packet
# rate (packets/s), protocol weights (ICMP, TCP, UDP) and candidate ports.
PROFILES = {
    'normal': (600, 30.0, 20, (0.05, 0.75, 0.20), (53, 80, 443, 993)),
    'dos': (80, 1.0, 2000, (0.30, 0.50, 0.20), (80, 443)),
    'probe': (60, 0.1, 200, (0.20, 0.70, 0.10), tuple(range(1, 1025))),
    'privilege': (300, 300.0, 5, (0.0, 1.0, 0.0), (22, 23, 3389)),
    'access': (200, 5.0, 8, (0.0, 1.0, 0.0), (21, 22, 23, 445)),
}


class NetworkIDS:
    """Random Forest classifier over synthetic connection records."""

    def __init__(self, seed=TRAINING_PARAMS['random_state']):
        self.rng = np.random.default_rng(seed)
        self.model = RandomForestClassifier(**MODEL_PARAMS)

    def generate_sample_data(self, n_samples=1000):
        """Return synthetic records in the class proportions of ATTACK_TYPES."""
        if n_samples < 1:
            raise ValueError("n_samples must be at least 1")

        labels = list(ATTACK_TYPES)
        counts = {label: int(n_samples * ATTACK_TYPES[label]) for label in labels}
        counts['normal'] += n_samples - sum(counts.values())  # rounding remainder

        frames = [self._records(label, counts[label]) for label in labels]
        df = pd.concat(frames, ignore_index=True)
        return df.iloc[self.rng.permutation(len(df))].reset_index(drop=True)

    def _records(self, label, count):
        size, duration, rate, weights, ports = PROFILES[label]
        packet_size = np.clip(self.rng.normal(size, size * 0.4, count), 40, 1500)
        packets_per_second = self.rng.gamma(4.0, rate / 4.0, count)
        return pd.DataFrame({
            'packet_size': packet_size,
            'connection_duration': self.rng.exponential(duration, count),
            'protocol': self.rng.choice(list(PROTOCOLS), count, p=weights),
            'port': self.rng.choice(ports, count),
            'packets_per_second': packets_per_second,
            'bytes_per_second': packets_per_second * packet_size,
            'label': label,
        })

    def preprocess_data(self, df):
        """Split records into a numeric feature matrix and the label column."""
        X = df[FEATURES].copy()
        X['protocol'] = X['protocol'].map(PROTOCOLS)
        if X['protocol'].isna().any():
            raise ValueError(f"protocol must be one of {', '.join(PROTOCOLS)}")
        return X.to_numpy(dtype=float), df['label']

    def train(self, X, y):
        self.model.fit(X, y)

    def classify(self, X):
        """Return a list of (predicted label, confidence) pairs."""
        probabilities = self.model.predict_proba(X)
        best = probabilities.argmax(axis=1)
        return [
            (str(self.model.classes_[column]), float(probabilities[row, column]))
            for row, column in enumerate(best)
        ]


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run the NIDS on synthetic traffic.")
    parser.add_argument('-n', '--samples', type=int, default=5000,
                        help="number of synthetic records (default: 5000)")
    args = parser.parse_args(argv)
    # Stratified splitting needs at least two records of the rarest class
    if args.samples < 100:
        parser.error("--samples must be at least 100")

    ids = NetworkIDS()
    df = ids.generate_sample_data(args.samples)
    train_df, test_df = train_test_split(df, stratify=df['label'], **TRAINING_PARAMS)
    ids.train(*ids.preprocess_data(train_df))

    X_test, y_test = ids.preprocess_data(test_df)
    results = ids.classify(X_test)
    print("Held-out results on SYNTHETIC data:")
    print(classification_report(y_test, [label for label, _ in results], zero_division=0))

    alerts = AlertManager(setup_logging(LOG_CONFIG))
    threshold = ALERT_THRESHOLDS['confidence_threshold']
    detections = [
        (row, label, confidence)
        for row, (label, confidence) in enumerate(results)
        if label != 'normal' and confidence >= threshold
    ]
    for row, label, confidence in detections[:5]:
        record = test_df.iloc[row]
        alerts.generate_alert(label, {
            'protocol': str(record['protocol']),
            'port': int(record['port']),
            'confidence': round(confidence, 3),
            'simulated': True,
        })
    print(f"{len(detections)} of {len(results)} test records crossed the alert "
          f"threshold; wrote {min(len(detections), 5)} to alerts.json")


if __name__ == '__main__':
    main()
