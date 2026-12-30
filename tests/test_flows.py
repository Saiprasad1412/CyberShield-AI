import unittest
from cybershield.flows import analyze_pcap, sample_capture, CaptureError, MAX_CAPTURE_BYTES

class FlowTests(unittest.TestCase):
    def test_sample_bidirectional_metadata(self):
        result = analyze_pcap(sample_capture())
        self.assertEqual(result["packets_observed"], 5)
        self.assertEqual(result["flow_count"], 2)
        self.assertFalse(result["classification_available"])
        first = result["flows"][0]
        self.assertEqual((first["forward_packets"], first["reverse_packets"]), (3, 1))
        self.assertEqual(first["syn_count"], 2)
        self.assertEqual(first["verdict"], "insufficient_evidence")
        self.assertIsNotNone(first["bytes_per_second"])
        self.assertIsNone(result["flows"][1]["bytes_per_second"])

    def test_no_payload_or_false_label(self):
        result = analyze_pcap(sample_capture())
        for flow in result["flows"]:
            self.assertNotIn("payload", flow)
            self.assertEqual(flow["verdict"], "insufficient_evidence")

    def test_invalid_and_truncated_file(self):
        for body in (b"bad", sample_capture()[:-4], b"\x00" * 24, b"x" * (MAX_CAPTURE_BYTES + 1)):
            with self.subTest(length=len(body)), self.assertRaises(CaptureError):
                analyze_pcap(body)

    def test_deterministic(self):
        self.assertEqual(analyze_pcap(sample_capture()), analyze_pcap(sample_capture()))

if __name__ == "__main__":
    unittest.main()