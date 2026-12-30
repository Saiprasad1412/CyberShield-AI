"""Research-only scoring for the explicitly packaged, preselected IoT-23 model."""
import json
from pathlib import Path
import math
from functools import lru_cache
from cybershield.model_features import FEATURES, MODEL_SCHEMA, vector

MODEL_PATH = Path(__file__).resolve().parents[1] / "models" / "flow-research-v2.json"

class ResearchForest:
    def __init__(self, path=MODEL_PATH):
        if path.stat().st_size > 30 * 1024 * 1024:
            raise ValueError("Unexpected model artifact size")
        self.data=json.loads(path.read_text(encoding="utf-8"))
        if self.data["schema"]!=MODEL_SCHEMA or self.data["features"]!=list(FEATURES):
            raise ValueError("Incompatible flow model")
        self.trees=self.data["trees"]
        self.threshold=float(self.data["threshold"])
        if not self.trees or not 0 <= self.threshold <= 1:
            raise ValueError("Invalid model artifact")

    def score_vector(self, features):
        if len(features)!=len(FEATURES) or not all(math.isfinite(x) for x in features):
            raise ValueError("Invalid input vector")
        outputs, contributions = [], [0.0]*len(features)
        for tree in self.trees:
            node=0
            for _ in range(len(tree["feature"])):
                feature=tree["feature"][node]
                if feature < 0:
                    outputs.append(tree["probability"][node])
                    break
                child=tree["left"][node] if features[feature] <= tree["threshold"][node] else tree["right"][node]
                contributions[feature] += tree["probability"][child] - tree["probability"][node]
                node=child
            else:
                raise ValueError("Invalid model tree")
        count=len(outputs)
        return sum(outputs)/count, [c/count for c in contributions]

    def assess(self, flow):
        values=vector(flow)
        bounds=self.data["bounds"]
        outside=[f for f,v,lo,hi in zip(FEATURES,values,bounds["min"],bounds["max"]) if v<lo-1e-9 or v>hi+1e-9]
        if outside:
            return {"verdict":"insufficient_evidence","score":None,"reasons":["Outside training feature range: "+", ".join(outside)]}
        score, contribution=self.score_vector(values)
        top=sorted(zip(FEATURES,contribution),key=lambda pair:abs(pair[1]),reverse=True)[:3]
        reasons=[f"{feature.replace('_',' ')} {'raised' if value>0 else 'lowered'} the research score" for feature,value in top if value!=0]
        return {"verdict":"suspicious_signal" if score>=self.threshold else "no_flag",
                "score":round(score,4),"reasons":reasons}

@lru_cache(maxsize=1)
def get_model():
    if not MODEL_PATH.is_file():
        return None
    return ResearchForest()

def assess_result(result):
    # Bounded UI inference: only display the top 250 observed flows. No verdict
    # for flows not scored, and never equate a low score with a safe device.
    try:
        model=get_model()
    except (OSError, ValueError, KeyError, TypeError):
        model=None
    if model is None:
        return result
    scored=0
    suspicious=no_flag=insufficient=0
    for flow in result["flows"][:250]:
        try:
            outcome=model.assess(flow)
        except (ValueError, KeyError, TypeError, IndexError):
            outcome={"verdict":"insufficient_evidence","score":None,"reasons":["Model input unavailable."]}
        flow.update(outcome)
        scored += outcome["score"] is not None
        suspicious += outcome["verdict"]=="suspicious_signal"
        no_flag += outcome["verdict"]=="no_flag"
        insufficient += outcome["verdict"]=="insufficient_evidence"
    result.update(classification_available=True, research_only=True, scored_flows=scored,
                  suspicious_flows=suspicious, no_flag_flows=no_flag, insufficient_flows=insufficient,
                  assessed_flows=min(250,len(result["flows"])), model_version=model.data["version"])
    result["limitations"][-1] = "Research model trained on IoT-23 captures; a low score cannot establish safety. The held-out recall was 65.9% and false-positive rate 10.1%."
    return result