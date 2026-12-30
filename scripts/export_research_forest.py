"""Re-fit the preselected round-two Random Forest, export auditable native JSON."""
import hashlib
import json
from pathlib import Path
import sys
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cybershield.model_features import FEATURES, MODEL_SCHEMA
from scripts.benchmark_models import split_data

def export(data_path, report_path, model_path):
    report = json.loads(report_path.read_text())
    if report["selected"] != "random_forest" or report["schema"] != MODEL_SCHEMA:
        raise ValueError("Wrong preselected benchmark model")
    data = pd.read_csv(data_path)
    partitions = split_data(data)
    train=partitions["train"]
    X=train[list(FEATURES)]
    model=RandomForestClassifier(n_estimators=120, min_samples_leaf=3, class_weight="balanced", random_state=42,n_jobs=2)
    model.fit(X,train.label)
    trees=[]
    for est in model.estimators_:
        t=est.tree_
        counts=t.value[:,0,:]
        p=counts[:,1]/counts.sum(axis=1)
        trees.append({"left":t.children_left.tolist(),"right":t.children_right.tolist(),
            "feature":t.feature.tolist(),"threshold":t.threshold.tolist(),"probability":p.tolist()})
    artifact={"schema":MODEL_SCHEMA,"name":"Random Forest research model","version":"iot23-round2",
              "features":list(FEATURES),"threshold":report["heldout_test"]["threshold"],
              "bounds":{"min":X.min().tolist(),"max":X.max().tolist()},
              "trees":trees,"metrics":report["heldout_test"],
              "groups":report["groups"],"evaluation":"Research-only IoT dataset; scores not calibrated."}
    model_path.parent.mkdir(parents=True,exist_ok=True)
    model_path.write_text(json.dumps(artifact,separators=(",",":")),encoding="utf-8")
    print("trees",len(trees),"bytes",model_path.stat().st_size,"sha256",hashlib.sha256(model_path.read_bytes()).hexdigest())
    # Verify the exact exported tree decisions against sklearn on a held-out subset,
    # without changing the preselected model or threshold.
    from cybershield.research_model import ResearchForest
    loaded=ResearchForest(model_path)
    samples=partitions["test"][list(FEATURES)].iloc[:1000]
    expected=model.predict_proba(samples)[:,1]
    actual=np.array([loaded.score_vector(row.tolist())[0] for _,row in samples.iterrows()])
    assert np.allclose(expected, actual, atol=1e-8), "Export mismatch"
    print("Native JSON parity verified for", len(samples),"heldout vectors")

if __name__=="__main__":
    export(Path(sys.argv[1]),Path(sys.argv[2]),Path(sys.argv[3]))