import unittest
from cybershield.flows import analyze_pcap, sample_capture
from cybershield.model_features import FEATURES, vector
from scripts.prepare_iot23 import key, match_label

class ModelFeatureTests(unittest.TestCase):
    def test_identity_not_in_model_features(self):
        flow = analyze_pcap(sample_capture())["flows"][0]
        self.assertNotIn("packet_timestamps", flow)
        v = vector(flow)
        self.assertEqual(len(v), len(FEATURES))
        self.assertEqual(v, vector({**flow, "source_ip": "203.0.113.99", "source_port": 12345}))
    def test_label_requires_every_packet_and_one_class(self):
        f = analyze_pcap(sample_capture(), include_timestamps=True)["flows"][0]
        k = key(f["protocol"], f["source_ip"], f["source_port"], f["destination_ip"], f["destination_port"])
        start, finish = f["first_seen"], f["last_seen"]
        self.assertEqual(match_label(f, {k: [(start, finish, 1)]}), 1)
        self.assertIsNone(match_label(f, {k: [(start, start, 1)]}))
        self.assertIsNone(match_label(f, {k: [(start, finish, 0), (start, finish, 1)]}))
        self.assertIsNone(match_label(f, {k: [(start, start, 1), (start+.5, finish, 0)]}))
    def test_model_vector_rejects_missing_or_invalid(self):
        f = analyze_pcap(sample_capture())["flows"][0]
        with self.assertRaises(ValueError):
            vector({**f, "forward_bytes": -1})

if __name__ == "__main__":
    unittest.main()