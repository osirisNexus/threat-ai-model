import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

def generate_mock_logs():
    """Synthetic Network Traffic Logs with some anomolies"""
    np.random.seed(42)
    
    # Simulate 200 normal requests (low payload size, steady request frequency)
    normal_traffic = np.random.normal(loc=[10, 50], scale=[2, 10], size=(200, 2))
    #loc: set mean for each column with first column cetnering around ten and then next column around 50
    #scale: standard deviation so the spread for each which we set going form 2 to 10
    #size: output creates 200 rwos with 2 columns; recall first column mean is around 10 and other is 50
    print(normal_traffic)
    
    # Simulate 5 malicious attacks (massive spikes or rapid bursts)
    malicious_traffic = np.array([
        [95, 800],  # Massive payload (possible data exfiltration)
        [90, 850],
        [5, 900],
        [88, 40],   # Extremely fast, tight frequency burst (possible DoS attack)
        [99, 12]
    ])
    
    all_traffic = np.vstack([normal_traffic, malicious_traffic])
    return pd.DataFrame(all_traffic, columns=['requests_per_min', 'payload_size_kb'])

def train_and_detect():
    """Traimning to test for deviation"""
    print("[*] Generating mock network log data...")
    df = generate_mock_logs()
    
    # Initialize Isolation Forest (contamination represents expected % of anomalies)
    model = IsolationForest(contamination=0.03, random_state=42)
    
    print("[*] Training AI Anomaly Detection Model...")
    model.fit(df)
    
    # Predict anomalies: 1 = normal traffic, -1 = flagged threat
    df['prediction'] = model.predict(df)
    
    # Filter and display detected threats
    threats = df[df['prediction'] == -1]
    
    print(f"\n[!] ALERT: Detected {len(threats)} potential threats!")
    print(threats[['requests_per_min', 'payload_size_kb']])

if __name__ == "__main__":
    train_and_detect()
