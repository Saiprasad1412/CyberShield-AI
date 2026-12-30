# CyberShield AI v2 architecture

```mermaid
flowchart LR
  U[User consent] --> P[PCAP upload / synthetic sample]
  U --> B[Browser-only connection check]
  B --> D[Four same-origin probes + browser hints]
  D --> C[Local diagnostic rules / JSON report]
  P --> F[Bounded flow accumulator]
  F --> M[Research model - shared feature schema]
  M --> V[Evidence and research scores]
  V --> R[Optional aggregate-only history / exports]
```

Flask and Jinja are retained intentionally: the original API and model were already
Python-based, and a responsive, modern UI with progressive enhancement can run on
a single small Render service without introducing a second server or JS build chain.
Code is now modular and testable. API/React migration can follow if product needs
justify it rather than changing stack for appearance alone.

- cybershield/flows.py: strict classic PCAP boundaries, limits on file/packet/flow
  count, metadata aggregation for supported TCP/UDP Ethernet/raw IP.
- cybershield/model_features.py and research_model.py: one feature schema,
  native JSON inference, uncertainty, research-only contributions.
- cybershield/capture_agent.py: local-only, explicit per-session consent, Npcap
  adapter detection, own assigned IPv4 BPF filter, no promiscuous capture or packet
  storage, opt-in start/stop, 15/30/60-second limit, 50,000 packet cap and progress.
  Owner chose browser-first; experimental local capture is disabled by default and hidden from the UI. No Npcap installation or real capture authorized.
- static/js/browser-check.js: browser-only rules and local result/report; no packet capture, no private address discovery, no third-party requests. See MDN Network Information and Performance APIs for browser support constraints.
- cybershield/history.py: opt-in SQLite aggregate-only summaries with owner
  isolation and retention controls. No packet payload or endpoint address retention.
  Historic demo sessions are scoped by random session token; durable production
  history requires a configured persistent store, not free-tier ephemeral storage.
- CSRF checks protect capture, scan, legacy prediction and account changes; local
  capture checks loopback peer, request host, origin and owner. Demo uses no MongoDB,
  and registration is blocked. Local sign-in uses the existing MongoDB schema if
  explicitly configured, no original database migration or data modification performed.
- Local preview uses randomly generated session secret and D-drive cache. Private
  input is never sent to a paid external API.
- Render demo should remain read-only sample/offline analysis, local capture off,
  explicit upload consent and limits checked, non-demo auth and persistence activated
  only after review.

## Deployment gate
Do not push or redeploy without Sai's explicit review and approval. No Npcap installation or actual local capture is part of the browser-first plan.