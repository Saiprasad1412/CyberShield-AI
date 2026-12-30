"""Offline research only: derive feature-vectors from publisher PCAPs, join expert flow labels.

No executables, endpoints or packet payload are extracted or executed. Data must have
come from the documented IoT-23 archive; this never sends packets or opens sockets.
"""
from __future__ import annotations
import argparse
import heapq
from collections import defaultdict, Counter
import csv
import json
import lzma
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cybershield.flows import analyze_pcap
from cybershield.model_features import FEATURES, vector

# Keep same Torii-family captures together if more are added later. Explicit assignments
# are predetermined, not chosen after inspecting evaluation metrics.
ROUND1 = {
    "CTU-IoT-Malware-Capture-3-1": "train",
    "CTU-IoT-Malware-Capture-8-1": "validation",
    "CTU-Honeypot-Capture-4-1": "test",
    "CTU-IoT-Malware-Capture-42-1": "train",
    "CTU-IoT-Malware-Capture-20-1": "test",
    "CTU-IoT-Malware-Capture-21-1": "test",
    "CTU-IoT-Malware-Capture-34-1": "test",
}

# Round 1 holdout is now development data; it is NOT reused as a test.
ROUND2 = {**ROUND1, "CTU-Honeypot-Capture-4-1": "train",
          "CTU-IoT-Malware-Capture-20-1": "train",
          "CTU-IoT-Malware-Capture-21-1": "train",
          "CTU-IoT-Malware-Capture-34-1": "train",
          "CTU-IoT-Malware-Capture-1-1": "test",
          "CTU-Honeypot-Capture-7-3": "test"}

def key(proto, src, sp, dst, dp):
    return (proto.upper(), *sorted(((src, int(sp)), (dst, int(dp)))))

def load_labels(path, observed_keys=None):
    index = defaultdict(list)
    with path.open(encoding="utf-8", errors="replace") as stream:
        return _read_labels(stream, observed_keys)

def _read_labels(stream, observed_keys):
    index = defaultdict(list)
    for line in stream:
        if line.startswith("#") or not line.strip():
            continue
        # v1 Zeek output has standard tab-separated fields followed by a label
        # and detailed-label separated by whitespace.
        fields = line.split()
        if len(fields) < 22:
            continue
        try:
            ts = float(fields[0])
            group = key(fields[6], fields[2], fields[3], fields[4], fields[5])
            duration = 0.0 if fields[8] == "-" else float(fields[8])
            label = fields[-2].lower()
        except (ValueError, IndexError):
            continue
        if label not in ("benign", "malicious") or duration < 0:
            continue
        if observed_keys is None or group in observed_keys:
            index[group].append((ts, ts + duration, int(label == "malicious")))
    return {k: sorted(v) for k, v in index.items()}

def match_label(flow, index):
    """Every observed packet must match a covering expert interval of the same class."""
    group = key(flow["protocol"], flow["source_ip"], flow["source_port"],
                flow["destination_ip"], flow["destination_port"])
    rows = index.get(group, [])
    timestamps = flow.get("packet_timestamps", [])
    if not rows or not timestamps:
        return None
    ends = [[], []]
    pos = 0
    assigned = None
    for ts in sorted(timestamps):
        while pos < len(rows) and rows[pos][0] <= ts + .005:
            start, end, label = rows[pos]
            heapq.heappush(ends[label], end)
            pos += 1
        for heap in ends:
            while heap and heap[0] < ts - .005:
                heapq.heappop(heap)
        active = [label for label, heap in enumerate(ends) if heap]
        if len(active) != 1:
            return None
        if assigned is not None and active[0] != assigned:
            return None
        assigned = active[0]
    return assigned

def prepare(directory, out, round_number=2):
    splits = ROUND1 if round_number == 1 else ROUND2
    summary = {}
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as target:
        writer = csv.writer(target)
        writer.writerow(["capture", "split", "label", *FEATURES])
        for group, split in splits.items():
            folder = directory / group
            if not folder.exists():
                continue
            captures = sorted(folder.glob("*.pcap")) + sorted(folder.glob("*.pcap.xz"))
            labels = folder / "conn.log.labeled"
            if len(captures) != 1 or not labels.is_file():
                continue
            raw = captures[0].read_bytes()
            if captures[0].suffix == ".xz":
                raw = lzma.decompress(raw, memlimit=128 * 1024 * 1024)
            prefix = 500_000 if group == "CTU-IoT-Malware-Capture-1-1" else None
            data = analyze_pcap(raw, max_capture_bytes=160 * 1024 * 1024,
                                max_packets=700_000, max_flows=500_000, include_timestamps=True, research_prefix_packets=prefix)
            observed = {key(f["protocol"], f["source_ip"], f["source_port"], f["destination_ip"], f["destination_port"]) for f in data["flows"]}
            index = load_labels(labels, observed)
            counts = Counter()
            for flow in data["flows"]:
                label = match_label(flow, index)
                if label is None:
                    counts["unmatched_or_ambiguous"] += 1
                    continue
                counts[str(label)] += 1
                writer.writerow([group, split, label, *vector(flow)])
            summary[group] = {"split": split, "observed_flows": data["flow_count"], "packets_observed": data["packets_observed"], "research_prefix_packets": prefix, **counts}
            print(group, summary[group], flush=True)
    return summary

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--round", type=int, choices=[1,2], default=2)
    args = parser.parse_args()
    print(json.dumps(prepare(args.directory, args.output, args.round), indent=2))