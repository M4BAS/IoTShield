"""
anomaly_detector.py — IoT Traffic Anomaly Detection
Algorithms : Isolation Forest (primary) + One-Class SVM (comparison)
Features   : port, packet_size, frequency, protocol, hour_of_day, duration
Storage    : models  -> logs/ml_models/<device>.pkl
             results -> logs/ml_results/<device>.json
Public API used by shield_app.py:
    list_trained()       -> {device_type: bool, ...}
    load_results(device) -> dict | None
"""

import os, json, pickle, random, time, warnings
import numpy as np
warnings.filterwarnings("ignore")

from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import StandardScaler

# Always resolve paths relative to THIS FILE's location — not the CWD
_BASE      = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR  = os.path.join(_BASE, "logs", "ml_models")
RESULT_DIR = os.path.join(_BASE, "logs", "ml_results")
os.makedirs(MODEL_DIR,  exist_ok=True)
os.makedirs(RESULT_DIR, exist_ok=True)

DEVICE_PROFILES = {
    "camera":     {"ports":[554,8554,80,443],     "pkt_size":(800,1400), "frequency":(20,60),    "protocol":[0,1], "duration":(30,3600)},
    "router":     {"ports":[80,443,53,8080,22],   "pkt_size":(64,512),   "frequency":(5,30),     "protocol":[0,1], "duration":(1,120)},
    "bulb":       {"ports":[9999,56700,80],       "pkt_size":(32,128),   "frequency":(0.1,2),    "protocol":[0,1], "duration":(0.5,5)},
    "thermostat": {"ports":[80,443,8883],         "pkt_size":(64,256),   "frequency":(0.05,1),   "protocol":[0],   "duration":(1,10)},
    "plug":       {"ports":[9999,80],             "pkt_size":(32,96),    "frequency":(0.1,1),    "protocol":[0,1], "duration":(0.5,3)},
    "tv":         {"ports":[1925,8080,443,9197],  "pkt_size":(256,1200), "frequency":(2,20),     "protocol":[0,1], "duration":(60,7200)},
    "lock":       {"ports":[80,443,8443],         "pkt_size":(64,256),   "frequency":(0.01,0.5), "protocol":[0],   "duration":(0.5,2)},
}

ATTACK_PATTERNS = [
    {"name":"Port Scan",         "ports":list(range(1,1025,7)), "pkt_size":(40,64),    "frequency":(50,200),  "protocol":[0,2], "duration":(0.01,0.1)},
    {"name":"Brute Force",       "ports":[23,22,80,8080],       "pkt_size":(128,256),  "frequency":(30,100),  "protocol":[0],   "duration":(0.5,2)},
    {"name":"Data Exfiltration", "ports":[4444,8888,6666,1337], "pkt_size":(1200,1500),"frequency":(40,150),  "protocol":[0,1], "duration":(10,300)},
    {"name":"DDoS Amplification","ports":[53,123,1900,11211],   "pkt_size":(512,1500), "frequency":(200,1000),"protocol":[1,2], "duration":(0.1,1)},
    {"name":"Telnet Intrusion",  "ports":[23],                  "pkt_size":(32,128),   "frequency":(1,10),    "protocol":[0],   "duration":(30,600)},
]

DEVICE_IP_MAP = {
    "camera":"172.20.0.10","router":"172.20.0.20","bulb":"172.20.0.30",
    "thermostat":"172.20.0.40","plug":"172.20.0.50","tv":"172.20.0.60","lock":"172.20.0.70",
}

def _feat(port, pkt, freq, proto, hour, dur):
    return [float(port), float(pkt), float(freq), float(proto), float(hour), float(dur)]

def _gen_normal(device_type, n=600, seed=42):
    rng = np.random.RandomState(seed)
    p   = DEVICE_PROFILES[device_type]
    return np.array([_feat(
        rng.choice(p["ports"]), rng.uniform(*p["pkt_size"]),
        rng.uniform(*p["frequency"]), rng.choice(p["protocol"]),
        rng.randint(0,24), rng.uniform(*p["duration"])
    ) for _ in range(n)], dtype=float)

def _gen_attacks(n=60):
    X, names = [], []
    for _ in range(n):
        a = random.choice(ATTACK_PATTERNS)
        X.append(_feat(
            random.choice(a["ports"]), random.uniform(*a["pkt_size"]),
            random.uniform(*a["frequency"]), random.choice(a["protocol"]),
            random.randint(0,23), random.uniform(*a["duration"])
        ))
        names.append(a["name"])
    return np.array(X, dtype=float), names

def _model_path(dt):  return os.path.join(MODEL_DIR,  f"{dt}.pkl")
def _result_path(dt): return os.path.join(RESULT_DIR, f"{dt}.json")


def train_and_save(device_type, verbose=True):
    """Train IF + SVM on normal traffic and save model to disk."""
    if device_type not in DEVICE_PROFILES:
        raise ValueError(f"Unknown device: {device_type}")
    if verbose: print(f"  Generating 600 normal traffic samples for {device_type}...")
    t0  = time.time()
    X   = _gen_normal(device_type, n=600)
    sc  = StandardScaler()
    Xs  = sc.fit_transform(X)
    if verbose: print(f"  Training Isolation Forest...")
    ifm = IsolationForest(n_estimators=200, contamination=0.05, random_state=42, n_jobs=-1)
    ifm.fit(Xs)
    if verbose: print(f"  Training One-Class SVM...")
    svm = OneClassSVM(kernel="rbf", nu=0.05, gamma="scale")
    svm.fit(Xs)
    ms  = round((time.time()-t0)*1000, 1)
    with open(_model_path(device_type), "wb") as f:
        pickle.dump({"scaler":sc,"if_model":ifm,"svm_model":svm,"device_type":device_type,"train_ms":ms}, f)
    if verbose: print(f"  Model saved -> {_model_path(device_type)}  ({ms} ms)")
    return ms


def detect_and_save(device_type, verbose=True):
    """Load model, run detection on mixed traffic, save results to disk."""
    mp = _model_path(device_type)
    if not os.path.exists(mp):
        raise FileNotFoundError(f"No model for '{device_type}'. Train first.")
    with open(mp,"rb") as f:
        m = pickle.load(f)
    sc, ifm, svm = m["scaler"], m["if_model"], m["svm_model"]

    if verbose: print(f"  Generating test traffic (80 normal + 40 attack)...")
    rng    = np.random.RandomState(99)
    Xn     = _gen_normal(device_type, n=80, seed=99)
    Xa, an = _gen_attacks(n=40)
    X_all  = np.vstack([Xn, Xa])
    y_true = np.array([1]*80+[-1]*40)
    labels = np.array(["Normal"]*80+an)
    idx    = rng.permutation(len(X_all))
    X_all, y_true, labels = X_all[idx], y_true[idx], labels[idx]

    Xs      = sc.transform(X_all)
    ifp     = ifm.predict(Xs)
    ifs     = ifm.score_samples(Xs)
    svmp    = svm.predict(Xs)
    smin,smax = ifs.min(), ifs.max()
    apct    = ((smax-ifs)/(smax-smin+1e-9)*100).round(2)

    tp=tn=fp=fn=0
    samples, atk_counts = [], {}
    for i in range(len(X_all)):
        pa = ifp[i]==-1;  ta = y_true[i]==-1
        if   pa and ta:      tp+=1
        elif not pa and not ta: tn+=1
        elif pa and not ta:  fp+=1
        else:                fn+=1
        lbl = str(labels[i])
        if pa and lbl!="Normal": atk_counts[lbl]=atk_counts.get(lbl,0)+1
        f=X_all[i]
        samples.append({
            "index":int(i),"port":int(f[0]),"packet_size":round(float(f[1]),1),
            "frequency":round(float(f[2]),4),"protocol":["TCP","UDP","ICMP"][int(f[3])%3],
            "hour":int(f[4]),"duration":round(float(f[5]),2),
            "anomaly_score":float(apct[i]),
            "if_label":"Anomaly" if pa else "Normal",
            "svm_label":"Anomaly" if svmp[i]==-1 else "Normal",
            "true_label":lbl,"is_anomaly":bool(pa),
        })

    prec=tp/(tp+fp) if (tp+fp) else 0
    rec =tp/(tp+fn) if (tp+fn) else 0
    f1  =2*prec*rec/(prec+rec+1e-9)
    acc =(tp+tn)/len(X_all)

    result = {
        "device_type":device_type,"device_ip":DEVICE_IP_MAP.get(device_type,"N/A"),
        "total_samples":len(X_all),"anomalies_detected":int(np.sum(ifp==-1)),"true_attacks":40,
        "metrics":{
            "accuracy":round(acc*100,1),"precision":round(prec*100,1),
            "recall":round(rec*100,1),"f1_score":round(f1*100,1),
            "false_positives":fp,"false_negatives":fn,
        },
        "attack_types_detected":atk_counts,"samples":samples,"trained_ms":m["train_ms"],
    }
    with open(_result_path(device_type),"w") as f:
        json.dump(result,f)
    if verbose:
        mx=result["metrics"]
        print(f"  Anomalies : {result['anomalies_detected']}/{result['total_samples']}")
        print(f"  Accuracy  : {mx['accuracy']}%  |  Precision: {mx['precision']}%  |  Recall: {mx['recall']}%  |  F1: {mx['f1_score']}%")
        print(f"  Attacks   : {list(atk_counts.keys())}")
        print(f"  Saved     -> {_result_path(device_type)}")
    return result


# ── Shield app API ────────────────────────────────────────────────────────────
def list_trained():
    """Return {device_type: bool} — True if results file exists on disk."""
    return {dt: os.path.exists(_result_path(dt)) for dt in DEVICE_PROFILES}

def load_results(device_type):
    """Return saved detection results dict, or None if not found."""
    rp = _result_path(device_type)
    if not os.path.exists(rp):
        return None
    with open(rp) as f:
        return json.load(f)
