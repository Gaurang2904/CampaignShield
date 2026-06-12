"""
Synthetic demo data generator.
Produces 40,000 realistic network flow records with:
  - 3 coordinated botnet "campaigns" (tight behavioral clusters)
  - 1 background noise cluster
  - Realistic timestamps, port patterns, protocol mixes
"""

import random
import numpy as np
import pandas as pd
from datetime import datetime, timedelta

RANDOM_SEED = 42
random.seed(RANDOM_SEED)
np.random.seed(RANDOM_SEED)

# Known CTU-13 botnet IPs (used in demo threat intel mock)
_BOTNET_CAMPAIGN_IPS = {
    0: [f"147.32.84.{i}" for i in range(165, 175)],   # Campaign 0 — Neris-like
    1: [f"147.32.84.{i}" for i in range(180, 188)],   # Campaign 1 — Rbot-like
    2: [f"10.0.0.{i}"    for i in range(50,  60)],    # Campaign 2 — scan campaign
}
_NORMAL_IPS = [f"192.168.1.{i}" for i in range(1, 51)]

BASE_TIME = datetime(2023, 6, 1, 0, 0, 0)


def _campaign_flows(campaign_id: int, n: int) -> list[dict]:
    """Generate flows for a single botnet campaign."""
    ips    = _BOTNET_CAMPAIGN_IPS[campaign_id]
    rows   = []
    protos = ["tcp"] * 8 + ["udp"] * 2  # mostly TCP
    # Beacon interval: tight CoV (C2 bot) — every ~30s with small jitter
    beacon_interval = 30.0

    for _ in range(n):
        src_ip = random.choice(ips)
        # Clustered dst IPs (C2 server or scan targets)
        if campaign_id == 2:
            dst_ip = f"185.220.{random.randint(1,5)}.{random.randint(1,254)}"
            dst_port = random.choice([22, 23, 80, 443, 8080])
        else:
            dst_ip   = f"77.{campaign_id + 100}.{random.randint(1,10)}.{random.randint(1,254)}"
            dst_port = random.choice([6667, 1080, 443, 8080])  # IRC/proxy

        # Night-time bias (22:00–04:00)
        hour = random.choices(range(24), weights=[1]*22 + [5]*2, k=1)[0]
        # Tight beacon timing with small jitter
        jitter = np.random.normal(0, 2)
        ts = BASE_TIME + timedelta(
            days=random.randint(0, 6),
            hours=hour,
            minutes=random.randint(0, 59),
            seconds=max(0, beacon_interval + jitter),
        )
        proto      = random.choice(protos)
        src_bytes  = random.randint(200, 2000)
        dst_bytes  = random.randint(50, 500)
        duration   = abs(np.random.normal(0.08, 0.02))  # short SYN-like

        rows.append({
            "ts":       ts,
            "src_ip":   src_ip,
            "dst_ip":   dst_ip,
            "src_port": random.randint(1024, 65535),
            "dst_port": dst_port,
            "proto":    proto,
            "src_bytes": src_bytes,
            "dst_bytes": dst_bytes,
            "duration":  duration,
            "label":    f"Botnet-C{campaign_id}",
        })
    return rows


def _background_flows(n: int) -> list[dict]:
    """Generate normal/background traffic flows."""
    rows = []
    for _ in range(n):
        src_ip   = random.choice(_NORMAL_IPS)
        dst_ip   = f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
        dst_port = random.choice([80, 443, 53, 22, 25, 110, 143, 3306])
        hour     = random.randint(8, 20)  # daytime traffic
        ts = BASE_TIME + timedelta(
            days=random.randint(0, 6),
            hours=hour,
            minutes=random.randint(0, 59),
            seconds=random.randint(0, 59),
        )
        proto     = random.choice(["tcp"] * 6 + ["udp"] * 3 + ["icmp"])
        src_bytes = random.randint(100, 50000)
        dst_bytes = random.randint(200, 200000)
        duration  = abs(np.random.exponential(2.0))

        rows.append({
            "ts":        ts,
            "src_ip":    src_ip,
            "dst_ip":    dst_ip,
            "src_port":  random.randint(1024, 65535),
            "dst_port":  dst_port,
            "proto":     proto,
            "src_bytes": src_bytes,
            "dst_bytes": dst_bytes,
            "duration":  duration,
            "label":     "Background",
        })
    return rows


def generate_demo_flows(n: int = 40000) -> pd.DataFrame:
    """
    Generate n synthetic flows:
      30% campaign 0, 20% campaign 1, 20% campaign 2, 30% background.
    """
    c0 = _campaign_flows(0, int(n * 0.30))
    c1 = _campaign_flows(1, int(n * 0.20))
    c2 = _campaign_flows(2, int(n * 0.20))
    bg = _background_flows(n - len(c0) - len(c1) - len(c2))

    all_rows = c0 + c1 + c2 + bg
    random.shuffle(all_rows)
    df = pd.DataFrame(all_rows)
    df["ts"] = pd.to_datetime(df["ts"])
    print(f"[demo] Generated {len(df):,} synthetic flows.")
    return df.reset_index(drop=True)
