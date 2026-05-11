#!/usr/bin/env python3
"""
train_model.py — IoT Shield ML Training Script
Run from ~/iot_security/ BEFORE starting the web app.

Usage:
  python3 train_model.py              # train ALL 7 devices
  python3 train_model.py camera       # train ONE device
  python3 train_model.py camera router bulb  # train SPECIFIC devices

What it does:
  1. Trains Isolation Forest + One-Class SVM on normal traffic for each device
  2. Simulates mixed traffic (normal + 5 attack types)
  3. Runs anomaly detection and evaluates accuracy
  4. Saves model  -> logs/ml_models/<device>.pkl
     Saves results-> logs/ml_results/<device>.json
  Once saved, the IoT Shield web app can load results instantly.
"""

import sys, time

try:
    from anomaly_detector import (
        DEVICE_PROFILES, train_and_save, detect_and_save
    )
except ImportError as e:
    print(f"[ERROR] Could not import anomaly_detector: {e}")
    print("Make sure you are running from ~/iot_security/")
    sys.exit(1)

BAR   = "=" * 58
DBAR  = "-" * 58

def banner():
    print(f"\n{BAR}")
    print("  IoT Shield — ML Anomaly Detection Training")
    print("  Isolation Forest + One-Class SVM")
    print(f"{BAR}\n")

def train_device(device_type):
    print(f"{DBAR}")
    print(f"  Device : {device_type.upper()}")
    print(f"{DBAR}")
    t0 = time.time()
    print("[1/2] Training model...")
    train_and_save(device_type, verbose=True)
    print("[2/2] Running detection simulation...")
    detect_and_save(device_type, verbose=True)
    elapsed = round(time.time()-t0, 1)
    print(f"  Done in {elapsed}s\n")

def main():
    banner()
    all_devices = list(DEVICE_PROFILES.keys())

    if len(sys.argv) > 1:
        targets = sys.argv[1:]
        invalid = [d for d in targets if d not in all_devices]
        if invalid:
            print(f"[ERROR] Unknown device(s): {', '.join(invalid)}")
            print(f"Available: {', '.join(all_devices)}")
            sys.exit(1)
    else:
        targets = all_devices
        print(f"Training all {len(targets)} devices: {', '.join(targets)}\n")

    total_start = time.time()
    for dt in targets:
        train_device(dt)

    total = round(time.time()-total_start, 1)
    print(f"{BAR}")
    print(f"  All done in {total}s")
    print(f"  {len(targets)} model(s) ready.")
    print(f"  Start the app: python3 shield_app.py")
    print(f"  Then open the Anomaly Detection tab.")
    print(f"{BAR}\n")

if __name__ == "__main__":
    main()
