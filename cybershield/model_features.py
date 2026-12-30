"""Shared model features, deliberately excluding identities and exact endpoint ports."""
import math

FEATURES = ("tcp", "duration_seconds", "forward_packets", "reverse_packets",
            "forward_bytes", "reverse_bytes", "syn_count", "fin_count", "rst_count", "ack_count")
MODEL_SCHEMA = "flow-v1-log1p"

def vector(flow):
    """Transform nonnegative measured features identically in training and inference."""
    if flow.get("protocol") not in ("TCP", "UDP"):
        raise ValueError("Unsupported protocol")
    values = [1.0 if flow["protocol"] == "TCP" else 0.0]
    for name in FEATURES[1:]:
        value = float(flow[name])
        if not math.isfinite(value) or value < 0:
            raise ValueError("Invalid flow measurement")
        values.append(math.log1p(value))
    return values