import unittest
from cybershield.flows import analyze_pcap, sample_capture
from cybershield.research_model import get_model, assess_result
from cybershield.model_features import vector

class ResearchModelTests(unittest.TestCase):
    def test_native_model_and_evidence(self):
        model=get_model()
        self.assertIsNotNone(model)
        result=assess_result(analyze_pcap(sample_capture()))
        self.assertTrue(result["research_only"])
        self.assertEqual(result["assessed_flows"],2)
        self.assertEqual(result["suspicious_flows"],1)
        self.assertEqual(result["no_flag_flows"],1)
        for flow in result["flows"]:
            self.assertTrue(flow["reasons"])
            value, contributions=model.score_vector(vector(flow))
            baseline=sum(t["probability"][0] for t in model.trees)/len(model.trees)
            self.assertAlmostEqual(value,baseline+sum(contributions),places=8)

    def test_outside_model_range_is_not_certified_safe(self):
        model=get_model()
        flow=analyze_pcap(sample_capture())["flows"][0]
        flow["forward_bytes"]=1e15
        assessment=model.assess(flow)
        self.assertEqual(assessment["verdict"],"insufficient_evidence")
        self.assertIsNone(assessment["score"])

if __name__=="__main__":
    unittest.main()