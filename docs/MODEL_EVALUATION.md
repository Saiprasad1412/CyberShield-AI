# Research evaluation and provenance

This is a research-grade, domain-limited model, not a production security system.
IoT-23 by Sebastian Garcia, Agustin Parmisano and Maria Jose Erquiaga (2020),
[DOI 10.5281/zenodo.4743746](https://doi.org/10.5281/zenodo.4743746), CC BY 4.0.
[Publisher dataset description](https://www.stratosphereips.org/datasets-iot23).
Original research runs are kept entirely on D: in the ignored .test-cache/iot23
directory. Only model artifacts and aggregate benchmark JSON are included. No PCAPs,
raw endpoints, original labels or training CSVs are bundled. We downloaded only
research PCAP and labeled connection log files; no malware executables were obtained,
run, or contacted. The repaired capture 42-1 and split benign capture 7-3 came from
the publisher's [IoT-23 v2 directory](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/).
The 42-1 v1 capture was structurally malformed, so its repaired v2 PCAP was used with
published labels. The 7-3 capture had no fully matched flow labels and was excluded.

## Reproduction and split
- Run scripts/prepare_iot23.py with --round 1 or --round 2, passing the downloaded
  scenario directory and an output CSV. Each scenario directory holds one PCAP and
  its publisher conn.log.labeled; the prepare script permits the compressed benign
  capture. Review ROUND1/ROUND2 for exact groups.
- Every packet in a grouped flow must be covered by a matching expert-labeled
  interval of one consistent class, with 5 ms timestamp tolerance. Ambiguous or
  unmatched flows are excluded rather than imputed. Flows are grouped using the
  exact same implementation as live and PCAP analysis (60 s inactivity).
- Model inputs comprise ten measured features (TCP indicator, duration, directional
  packet/byte counts and TCP flag counts), with log1p on nonnegative measurements.
  No exact IP, port, capture identity, or timestamps enter the models. Duplicate
  vectors within each partition and across previous partitions are removed;
  conflicting labels are excluded. The first 500,000 chronological packets of
  large held-out capture 1-1 were used to bound offline memory and runtime.
- Train, validation and holdout file groups are disjoint. Validation determines
  the threshold and model choice. Only chosen model evaluated on test.
  Round 1 holdout becomes development data in round 2; round 2 has a new holdout.
  Test data were not used to tune the round-two threshold or classifier.
- Compare Logistic Regression, Random Forest, HistGradientBoosting, CatBoost,
  LightGBM and Isolation Forest. XGBoost and deep Autoencoder were not necessary
  for this round; further datasets and calibration are required, not more model names.
- Use scripts/benchmark_models.py with the prepared CSV and benchmark output path.
  The second-round Random Forest is exported with scripts/export_research_forest.py.
  The JSON representation has exact prediction parity for 1,000 holdout vectors
  against scikit-learn, verified without pickle. Raw model score is not calibrated.
  Per-flow tree-path score contributions show which measurements raised/lowered
  a model score; those are not attack attribution or causal proof.

## Metrics
| Round | Selected model | independent holdout | PR-AUC | precision | recall | F1 | FPR |
|---|---|---:|---:|---:|---:|---:|---:|
| 1 | CatBoost | 6,581 | .8798 | .7927 | .0678 | .1249 | .0387 |
| 2 | Random Forest | 6,840 | .9672 | .9735 | .6591 | .7861 | .1006 |

Round two confusion matrix: TN 930, FP 104, FN 1,979, TP 3,827.
Training 35,723 unique vectors, validation 2,280, holdout 6,840.
Holdout is a single contributing IoT scenario after the unmatched benign scenario
was excluded; it is not broad evidence of desktop or enterprise detection quality.
Training and heldout distributions differ; recall and false-positive rate do not meet
a production acceptance threshold. Never label a low score “Normal” or safe; use
“No flag” (not proof of safety), “Suspicious signal,” or “Insufficient evidence.”
Outside-training-range flows abstain. Scores are descriptive model outputs, not
probabilities of malicious activity. Additional independent desktop/network datasets,
capture/label compatibility, calibration, and a real local pilot are needed.

Model JSON SHA-256: 94018c40a80cc0932e90c8f8120b8f1adf53c80edc802af83009e11d7fed6ed0