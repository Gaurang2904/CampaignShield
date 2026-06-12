"""
Phase 1 — Data Ingestion
Reads CTU-13 Binetflow CSVs directly from a zip archive (no extraction needed).
Normalises to a unified schema and writes to MySQL flows table.
"""

import os
import zipfile
import argparse
import uuid
import io
from datetime import datetime

import pandas as pd
from dotenv import load_dotenv

load_dotenv()

IOT_PORTS = {
    23, 2323, 8080, 8443, 5555, 7547, 37777, 9527,
    554, 1900, 5000, 49152
}


def _parse_ts(val):
    for fmt in ("%Y/%m/%d %H:%M:%S.%f", "%Y/%m/%d %H:%M:%S",
                "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(str(val).strip(), fmt)
        except ValueError:
            continue
    return None


def _normalise(df: pd.DataFrame) -> pd.DataFrame:
    """
    Flexible normaliser that handles both CTU-13 binetflow format and
    the netflow CSV format (e.g. ctu13_scenario1.csv).

    Binetflow cols: StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,...,TotBytes,SrcBytes,Label
    Netflow CSV:    SrcAddr,DstAddr,Proto,Sport,Dport,State,...,StartTime,...,SrcBytes,DstBytes,Dur,...,Label
    """
    df = df.copy()
    df.columns = [c.strip() for c in df.columns]

    # Detect format variant
    has_dir      = "Dir" in df.columns
    has_dstbytes = "DstBytes" in df.columns

    # Timestamp — vectorized parsing (100x faster than row-by-row apply)
    ts_col = "StartTime" if "StartTime" in df.columns else df.columns[0]
    df["ts"] = pd.to_datetime(df[ts_col], format="mixed", dayfirst=False, errors="coerce")

    # IPs
    df["src_ip"] = df["SrcAddr"].astype(str).str.strip()
    df["dst_ip"] = df["DstAddr"].astype(str).str.strip()

    # Ports
    df["src_port"] = pd.to_numeric(df.get("Sport", 0), errors="coerce").fillna(0).astype(int)
    df["dst_port"] = pd.to_numeric(df.get("Dport", 0), errors="coerce").fillna(0).astype(int)

    # Protocol
    df["proto"] = df["Proto"].astype(str).str.strip().str.lower()

    # Bytes — handle both formats
    df["src_bytes"] = pd.to_numeric(df.get("SrcBytes", 0), errors="coerce").fillna(0).astype(int)
    if has_dstbytes:
        df["dst_bytes"] = pd.to_numeric(df["DstBytes"], errors="coerce").fillna(0).clip(lower=0).astype(int)
    elif "TotBytes" in df.columns:
        df["dst_bytes"] = (
            pd.to_numeric(df["TotBytes"], errors="coerce").fillna(0)
            - df["src_bytes"]
        ).clip(lower=0).astype(int)
    else:
        df["dst_bytes"] = 0

    # Duration
    dur_col = "Dur" if "Dur" in df.columns else None
    df["duration"] = pd.to_numeric(df[dur_col], errors="coerce").fillna(0.0) if dur_col else 0.0

    # Label — normalise to simple category
    df["label"] = df["Label"].astype(str).str.strip()
    # CTU-13 netflow format: "flow=From-Botnet-V48.1-UDP-Established" → keep as-is; "Botnet" substring check works

    keep = ["ts", "src_ip", "dst_ip", "src_port", "dst_port",
            "proto", "src_bytes", "dst_bytes", "duration", "label"]
    df = df[keep].dropna(subset=["ts", "src_ip", "dst_ip"])
    df = df[df["src_ip"].str.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")]
    return df.reset_index(drop=True)


def list_binetflow_files(zip_path: str) -> list[str]:
    with zipfile.ZipFile(zip_path, "r") as zf:
        return [n for n in zf.namelist() if n.endswith(".binetflow")]


def read_binetflow_from_zip(zip_path: str, member: str) -> pd.DataFrame:
    with zipfile.ZipFile(zip_path, "r") as zf:
        with zf.open(member) as f:
            raw = io.TextIOWrapper(f, encoding="utf-8", errors="replace")
            df = pd.read_csv(raw, low_memory=False)
    return df


def ingest_zip(zip_path: str, job_id: str | None = None, max_scenarios: int | None = None) -> str:
    from database.db import get_session, Job, Flow

    job_id = job_id or str(uuid.uuid4())
    session = get_session()

    try:
        job = Job(
            id=job_id,
            source=zip_path,
            status="running",
            phase=1,
            created_at=datetime.utcnow(),
            updated_at=datetime.utcnow(),
        )
        session.merge(job)
        session.commit()

        members = list_binetflow_files(zip_path)
        if not members:
            raise FileNotFoundError("No .binetflow files found in zip.")

        if max_scenarios:
            members = members[:max_scenarios]

        print(f"[ingest] Found {len(members)} binetflow file(s) in zip.")

        total_rows = 0
        for member in members:
            print(f"[ingest] Reading {member} ...")
            try:
                raw_df = read_binetflow_from_zip(zip_path, member)
                norm_df = _normalise(raw_df)
            except Exception as e:
                print(f"[ingest] Skipping {member}: {e}")
                continue

            norm_df["job_id"] = job_id
            records = norm_df.to_dict(orient="records")

            CHUNK = 5000
            for i in range(0, len(records), CHUNK):
                session.bulk_insert_mappings(Flow, records[i:i + CHUNK])
                session.commit()

            total_rows += len(norm_df)
            print(f"[ingest]   -> {len(norm_df):,} rows inserted.")

        job.status = "done"
        job.phase = 1
        job.updated_at = datetime.utcnow()
        session.merge(job)
        session.commit()
        print(f"[ingest] Done. Total rows: {total_rows:,}  job_id={job_id}")
        return job_id

    except Exception as e:
        session.rollback()
        raise
    finally:
        session.close()


def ingest_csv(csv_path: str, job_id: str | None = None) -> str:
    """Ingest a single unzipped binetflow CSV."""
    from database.db import get_session, Job, Flow

    job_id = job_id or str(uuid.uuid4())
    session = get_session()

    try:
        job = Job(
            id=job_id,
            source=csv_path,
            status="running",
            phase=1,
            created_at=datetime.utcnow(),
            updated_at=datetime.utcnow(),
        )
        session.merge(job)
        session.commit()

        raw_df = pd.read_csv(csv_path, low_memory=False)
        norm_df = _normalise(raw_df)
        norm_df["job_id"] = job_id

        records = norm_df.to_dict(orient="records")
        CHUNK = 5000
        for i in range(0, len(records), CHUNK):
            session.bulk_insert_mappings(Flow, records[i:i + CHUNK])
            session.commit()

        job.status = "done"
        job.phase = 1
        job.updated_at = datetime.utcnow()
        session.merge(job)
        session.commit()
        print(f"[ingest] Done. {len(norm_df):,} rows  job_id={job_id}")
        return job_id

    except Exception as e:
        session.rollback()
        raise
    finally:
        session.close()


def ingest_csv_to_df(csv_path: str, sample: int | None = None) -> pd.DataFrame:
    """
    Read CTU-13 CSV with stratified sampling: keeps ALL botnet rows +
    a proportional sample of background rows. This ensures botnet traffic
    is always represented even when it appears late in the file.
    """
    print(f"[ingest] Reading {csv_path} (stratified sample) ...")
    botnet_chunks, bg_chunks = [], []
    total_read = 0

    for chunk in pd.read_csv(csv_path, chunksize=200_000, low_memory=False):
        total_read += len(chunk)
        is_botnet = chunk["Label"].astype(str).str.contains("Botnet", case=False, na=False)
        botnet_chunks.append(chunk[is_botnet])
        bg_sample = chunk[~is_botnet].sample(frac=0.04, random_state=42)
        bg_chunks.append(bg_sample)
        print(f"[ingest]   read {total_read:,} rows, "
              f"botnet so far: {sum(len(b) for b in botnet_chunks):,}", flush=True)

    botnet_df = pd.concat(botnet_chunks, ignore_index=True) if botnet_chunks else pd.DataFrame()
    bg_df     = pd.concat(bg_chunks,     ignore_index=True) if bg_chunks     else pd.DataFrame()

    combined = pd.concat([botnet_df, bg_df], ignore_index=True)
    if sample and len(combined) > sample:
        # Keep all botnet rows, sample remaining from background
        n_bg = min(sample - len(botnet_df), len(bg_df))
        combined = pd.concat([botnet_df, bg_df.sample(n=max(0, n_bg), random_state=42)], ignore_index=True)

    norm = _normalise(combined)
    print(f"[ingest] {len(norm):,} rows loaded  "
          f"({norm['label'].str.contains('Botnet', case=False, na=False).sum():,} botnet).")
    return norm


def ingest_zip_to_df(zip_path: str, max_scenarios: int | None = None) -> pd.DataFrame:
    """Read CTU-13 zip directly into a normalised DataFrame (no DB write)."""
    members = list_binetflow_files(zip_path)
    if not members:
        raise FileNotFoundError("No .binetflow files found in zip.")
    if max_scenarios:
        members = members[:max_scenarios]

    dfs = []
    for member in members:
        print(f"[ingest] Reading {member} ...")
        try:
            raw_df = read_binetflow_from_zip(zip_path, member)
            dfs.append(_normalise(raw_df))
        except Exception as e:
            print(f"[ingest] Skipping {member}: {e}")

    if not dfs:
        raise ValueError("No valid binetflow files could be parsed.")
    combined = pd.concat(dfs, ignore_index=True)
    print(f"[ingest] Total rows: {len(combined):,}")
    return combined


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CampaignShield Phase 1 — Ingest")
    parser.add_argument("--zip", help="Path to CTU-13 zip archive")
    parser.add_argument("--csv", help="Path to a single binetflow CSV")
    parser.add_argument("--job-id", help="Optional job ID")
    parser.add_argument("--max-scenarios", type=int, help="Limit number of binetflow files to process")
    args = parser.parse_args()

    if args.zip:
        ingest_zip(args.zip, args.job_id, args.max_scenarios)
    elif args.csv:
        ingest_csv(args.csv, args.job_id)
    else:
        zip_path = os.getenv("CTU13_ZIP")
        if zip_path and os.path.exists(zip_path):
            ingest_zip(zip_path, args.job_id)
        else:
            print("Provide --zip or --csv, or set CTU13_ZIP in .env")
