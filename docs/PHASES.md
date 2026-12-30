# CyberShield AI v2 — phased upgrade

## Phase 1 — baseline audit (completed)
Original source: D:\Project Copy\CODE; original data: D:\Project Copy\DATASET.
Release checkout: D:\Network-Anomaly-Detection, baseline commit 7cbc718. The original and main branch are untouched. Work only on feature/advanced-network-monitoring until local review approval.

- Current stack: Flask, Jinja/HTML/CSS, MongoDB for local accounts; public demo bypasses database and disables registration. Saved CatBoost CBM has 15 numeric KDD Cup 1999 features. Current UI is a manual form and static feature/chart screen, not monitoring.
- Original model and release model SHA-256 are identical: D15DD80B08D1C27974E3CAE317400EE23BDA53D8AF07453CCBE96EF4366B7F28.
- Dataset: 494,021 rows, 41 features + label; 97,278 normal and 396,743 attack rows. 348,435 duplicate rows. The historical random split has 72,920 of 98,805 test feature rows matching a training feature row (73.8%). The notebook fits label encoders before split and uses the test partition for early stopping/model selection. This is not an independent evaluation.
- Reproduction with saved model, same random split and encoded features: confusion matrix [[19339,14],[26,79426]], precision 0.999824, recall 0.999673, F1 0.999748, average precision 0.999999. These are historical development measurements only; not modern network detection accuracy. Do not advertise them as new unbiased metrics.
- Legacy features such as 'hot', encoded service identifiers and historical host/connection counters have no simple one-to-one mapping from a short modern capture. Never fill them with guessed zeros or feed unrelated flow metrics into that classifier.
- UI issues: duplicate marketing/quick-access cards, malformed decorative characters, static metrics, and unjustified “System Protected & Ready” claim. Demo needs one clear entry, honest actual status and actionable evidence.
- Security audit: no CSRF token or throttling on legacy auth, passwords require stronger validation, no explicit account uniqueness constraint, logout uses GET, and the historical manual classifier accepts arbitrary integer encodings. Keep public registration disabled until improved. No credentials copied or exposed.
- Dependency audit: existing pins need review before deployment. Use an isolated D-drive virtual environment, retain Flask during initial migration, separate inference and extraction from UI, and avoid migrating working components just for novelty.

## Phase 2 — offline flow analysis
Implement bounded classic PCAP parser and deterministic synthetic sample, bidirectional flow aggregation, actionable metadata table and consent-gated file processing. Record capture limitations and avoid payload storage. No model verdict on new flows until a matching model exists; mark “Insufficient evidence.” PCAPNG/mixed links and broad protocol support are follow-up compatibility work.

## Phase 3 — reproducible flow model
Choose documented labeled flow captures with reproducible extraction and licensing. CICIDS2017/2018 are candidates, not proof of current-world accuracy. Match training and inference schemas exactly. Partition by independent capture/session/time groups, remove leakage features and duplicates, reserve a final untouched evaluation set. Compare a simple baseline plus CatBoost, LightGBM/XGBoost and anomaly detection; evaluate PR-AUC, precision/recall/F1, false-positive rate, calibration, latency and unseen captures. Separate evidence from uncertainty.

## Phase 4 — local capture agent
Windows opt-in only, select adapter and elapsed limit, capture own authorized traffic metadata, show Start/Stop and explicit consent every session. Verify Npcap licensing and installation requirements; do not bundle the driver without permission. Do not start real capture or install drivers without user consent. Bind local controls to loopback and use short-lived authorization, no broad CORS. No payload decryption, credentials, packet injection or scanning external hosts.

## Phase 5 — dashboard and reports
Polished, compact security operations dashboard: scan status, flow/alert filters, evidence details, session history, export, model version and limitations, privacy controls and responsive light/dark themes. Hosted sample demo must remain clearly labeled. Store only consented derived metadata; no raw packet persistence.

## Phase 6 — verification and release
Regression tests, model metrics, malformed uploads, authorization, agent stop/start, accessibility, browser test on local preview. Present local preview for approval. Push and Render redeploy only after explicit approval. No real network capture on Render.
## Current checkpoint — local v2 preview
- Phase 1 audit and phase 2 classic PCAP/sample extraction complete.
- Phase 3 two independent research benchmarks completed. Round-2 Random Forest native JSON export and 1,000-vector prediction parity verified. Its holdout performance (precision 97.4%, recall 65.9%, PR-AUC 0.967, FPR 10.1%) is clearly disclosed; production security certification is not claimed.
- Phase 4 consent-gated, own-interface local agent implemented. Simulated start/stop, missing driver, owner isolation and remote-origin rejection tested. Npcap is absent on this computer, so actual network capture requires the owner's driver-installation and per-session capture consent.
- Phase 5 modern landing, scan workspace, experimental evidence, search/signal filter, owner-scoped optional history, reports, Model Lab, privacy page and local auth protections implemented. Existing manual classifier retained as optional historical compatibility.
- Phase 6: 23 tests passed; desktop 1280px and mobile 390px key layouts checked in light/dark theme; local Edge sample produced 5 packets/2 flows, one suspicious research signal, explanation expansion, filtering and saved summary verified. Real local HTTP multipart synthetic PCAP upload returned 200, PDF and CSV returned 200 with correct media types. Browser file chooser needs extension file-access permission; no extra permissions were enabled. No actual private packet capture occurred. Existing MongoDB accounts/database untouched.
- Original source D:\Project Copy and release branch main (7cbc718) still preserved. No push or redeploy until approved.
## Revised Phase 4 - browser-first (owner decision)
The owner explicitly chose no Npcap, desktop agent or extension. The normal interface does not expose local capture or detect the driver. Preview launcher disables the experimental agent. Browser diagnostics are the primary action: four bounded same-origin GET requests, elapsed-response observations, HTTPS/local transport and optional browser network estimates. Analysis takes place in the browser and offers exactly two completed-check labels: Normal connection and Suspicious connection signal. Cancelled/incomplete checks produce no verdict. Timing and failed requests are only diagnostic symptoms, not network intrusion detection. Optional authorized PCAP upload retains the separately validated research model and its uncertainty labels. No packets are captured by the browser and diagnostics are not persisted or submitted; ordinary HTTP access logs still apply. Browser APIs vary by platform; estimates may be unavailable.

- Browser check unit coverage: stable secure and local connections, timing spikes, slow response, failures, HTTP, incomplete results. Python route tests ensure no driver lookup and no-cache probe. 32 automated checks passed.
- Model and PCAP research work remains separate. No model is applied to incompatible browser observations.
- Review before any GitHub push or Render redeploy; old deployment remains unchanged.
