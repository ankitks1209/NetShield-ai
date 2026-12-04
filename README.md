# NetShield AI

NetShield AI combines authenticated flow monitoring, supervised dataset classification, and persistent incident triage. The existing Apple-style glassmorphism interface is preserved.

This version repairs the security and ingestion foundation. It does **not** claim validated live intrusion classification, zero-day prediction, lossless capture, or production accuracy.

## Data paths

- **CICIDS2017 / UNSW-NB15 replay:** one collector per configured dataset processes every row once per API process. Viewers subscribe to results; opening or closing a browser does not start or stop collection.
- **Live Zeek:** reads standard JSON or TSV `conn.log`, preserves endpoint direction, UTC event time, duration in seconds, payload bytes, IP bytes, and packet counts. Complete-line checkpoints are saved after durable flow writes. Rotation and copy-truncation are handled; malformed and incomplete records are reported.
- **REST inference:** uses the same model input contract and persistent incident service as replay.
- **Simulations:** marked explicitly, excluded from operational metrics by default, and never sent to webhooks.

Live Zeek records currently carry an **UNKNOWN** verdict. The old four-field/zero-filled CICIDS vector was invalid and has been removed. A versioned four-feature candidate is available for explicit shadow observation, but it failed its offline acceptance checks and cannot activate live classification. Completed Zeek connection logs are flow records, not a per-packet feed: long-lived connections may be logged later than individual packets.

## Requirements and setup

Use Docker Compose v2, or Python with the backend requirements and a Node version supported by the checked-in Vite version. The backend Docker image uses Python 3.12; the frontend builder uses Node 20. Existing model files are trusted joblib artifacts and must be supplied locally; never load untrusted joblib/pickle files.

The following files are intentionally excluded from Git:

- `backend/rf_model_optimized.joblib` and `backend/label_encoder.joblib`
- `backend/xgboost_unsw_model.joblib` and `backend/label_encoder1.joblib`
- `ml/data/processed/cicids2017_clean.csv` and `ml/data/processed/unsw_nb15_clean.csv`
- Secret environment files, captures, virtual environments, and sensor logs.
- New `ml/artifacts/*/model.joblib` files. Their aggregate `evaluation.json` reports are tracked.

A fresh clone needs the legacy runtime artifacts before starting the current Compose configuration. Reproducible benchmark/export commands for new candidate artifacts are provided below; they preserve the deployed legacy files.

## Reproducible model experiments

Both source CSV datasets are under `ml/data/raw`. The UNSW original training/testing files remain separate. The legacy `PreprocessData.py` output combines them for replay and must not be used to claim independent evaluation. New training commands read the original files directly.

Run from the repository root, using a **new output directory** for each run:

```bash
backend/venv/bin/python ml/train_flow_candidate.py --output ml/artifacts/my-flow-run
backend/venv/bin/python ml/improve_flow_candidate.py --output ml/artifacts/my-flow-comparison
backend/venv/bin/python ml/train_csv_benchmarks.py --dataset unsw-nb15 --output ml/artifacts/my-unsw-run
backend/venv/bin/python ml/train_csv_benchmarks.py --dataset cicids2017 --output ml/artifacts/my-cicids-run
```

Each run saves a fitted preprocessing/classifier pipeline and an `evaluation.json` with runtime versions, random seed, source/code checksums, feature schema, split provenance, confusion matrices, and per-class support/precision/recall/F1. Identifiers and target columns are excluded from features. Thresholds are selected using training-only validation at a declared 1% false-positive budget; the test set is never used to retune them. The budget may fail on held-out data, which is reported explicitly.

| Experiment | Evaluation scope | Attack recall at selected threshold | False-positive rate | Other result |
| --- | --- | --- | --- | --- |
| Four-feature flow candidate | 72,513 supported TCP/UDP/ICMP rows from the official UNSW holdout | 36.38% | 5.75% | All declared offline acceptance checks failed |
| Flow interactions comparison | Same 72,513 official UNSW benchmark rows; previously inspected | 44.52% | 6.39% | More detections and false alarms; all acceptance checks still fail |
| Full-feature UNSW CSV | All 82,332 official test records | 86.27% | 3.19% | Standard multiclass argmax accuracy: 68.52% |
| Full-feature CICIDS CSV | 24,773 rows from an internal grouped holdout of a per-class sample | 99.92% | 1.39% | Standard multiclass argmax accuracy: 99.04%; sample-specific |

These results measure different operating rules: binary attack thresholding and multiclass argmax accuracy must not be mixed. The CICIDS experiment retains at most 20,000 uniformly sampled finite rows per class to bound memory and preserve rare classes. Sampling changes class prevalence; its accuracy is not a population or independent day/session estimate. UNSW uses all original training rows for the full-feature experiment, partitioned into grouped fit/validation subsets before official holdout evaluation. Exact feature vectors are kept together within each internal split; novel-feature holdout results are reported separately. This does not rule out broader session or temporal leakage.

The minimal flow contract contains measured duration in seconds, transport, originator packet count, and responder packet count. It deliberately excludes byte-count substitutions, IPs, row IDs, labels, service names, and incompatible connection-state codes. Matching broad field meanings across Argus/UNSW and Zeek does not prove extractor equivalence. Missing values, unsupported transports, and incomplete capture evidence produce abstentions. Current live observations lack independent attack labels, so no live precision/recall is claimed.

The interaction experiment compares a fixed three-model roster using disjoint fit, model-selection, and threshold-calibration groups from the original training CSV. Threshold calibration happens after choosing the model, with no refitting afterward. The selection rule maximizes attack recall under an empirical 1% selection false-positive budget. Log packet balances, smoothed rates, direction shares, and zero-duration flags are calculated inside the exported pipeline from the same measured inputs; they add no new sensor information. The selected forest scored 17.80% selection recall versus 11.50% for the original forest on the same split. At independently calibrated thresholds, benchmark recall was 44.52% versus 25.21%, while false-positive rates rose from 4.74% to 6.39%. These are tradeoffs, not a production improvement. The earlier v1 result uses a different fit/validation split. The official test file has been inspected across experiments and is now a regression benchmark, not a fresh blind test. Full comparisons are in `ml/artifacts/zeek-flow-geometry-v1/evaluation.json`.

The live mapping is deliberately narrow:

| Training input | Zeek measurement | Runtime handling |
| --- | --- | --- |
| UNSW `dur` | `duration`, in seconds | Missing duration abstains; never fabricated as zero |
| UNSW `spkts` / `dpkts` | `orig_pkts` / `resp_pkts` | Preserve originator/responder direction and whole packet counts |
| UNSW `proto` | `proto` | TCP/UDP/ICMP only |
| No byte feature | `orig_bytes` / `resp_bytes` and `orig_ip_bytes` / `resp_ip_bytes` | Preserve payload and IP counts separately; no assumed UNSW equivalence |
| No model feature | `missed_bytes` | Missing/nonzero counter abstains; zero does not prove lossless capture |

Zeek defines [payload and IP byte counts separately](https://docs.zeek.org/en/v8.0.6/scripts/base/protocols/conn/main.zeek.html); the [UNSW authors describe a feature-generation pipeline using Argus, Bro-IDS, and custom algorithms](https://research.unsw.edu.au/projects/unsw-nb15-dataset). Similar column names alone do not establish compatible measurements. Integration tests run the locally installed Zeek on synthetic UDP exchanges and TCP handshakes with a retransmission, then verify the actual payload bytes, IP bytes, directional packet counts, and model inputs in both JSON and TSV logs. This verifies those fixtures, not all flow-boundary behavior or detection accuracy.

For local **shadow-only** observation, set `FLOW_MODEL_MODE=shadow` and `FLOW_MODEL_DIR` to the absolute candidate directory before starting the backend. Defaults remain disabled. For Compose, set `FLOW_MODEL_HOST_DIR` and add `-f compose.flow-model.yml` after the base and Zeek override files. The authenticated `/api/models/flow-candidate` endpoint exposes the loaded candidate's status and evaluation. Checksums, feature contract, and recorded library versions must match before loading the trusted artifact. Shadow scores are stored as nested telemetry and cannot set a live verdict, create an incident, or dispatch a notification. There is no active-production candidate mode.

For a saved Zeek log, run `ml/observe_flow_candidate.py --model-dir <candidate-directory> --conn-log <conn.log> --output <aggregate-report.json>` with the backend Python interpreter. The verified 94-flow live observation produced 93 candidate scores and one abstention for a missing duration. Those flows are unlabeled; the candidate's labels do not establish correctness or live accuracy. Aggregate counts are saved in `ml/artifacts/zeek-flow-v1/shadow-observation.json`, without endpoint addresses or individual flow identifiers.

The interaction candidate's observation of the same saved log also scored 93 flows and abstained once. It assigned three candidate attack labels; these are unverified observations, not confirmed threats or measured false positives. Its aggregate report is in `ml/artifacts/zeek-flow-geometry-v1/shadow-observation.json`. Custom preprocessing code must match its recorded checksum before the runtime loads the artifact. Invalid probability shape, range, finiteness, or normalization returns unavailable instead of a candidate verdict. Defaults and the deployed legacy models remain unchanged.

The newly trained full-feature CSV models are benchmark artifacts only. The existing Random Forest/XGBoost runtime models and Apple-style UI are preserved. New production model selection and live activation require separate validation.

## Branch and pull-request workflow

For a new Codex account or chat, open this same project folder and read [AGENTS.md](AGENTS.md) and [HANDOFF.md](HANDOFF.md) first. The handoff preserves the current engineering context, checkpoints, local-only prerequisites, verification limits, and the exact next task without depending on chat-history access.

All upgrades after `pre-improvements-2026-11-01` are on `codex/product-improvements`; `main` retains the pre-upgrade code. Repository instructions in `AGENTS.md` require a feature branch, validation, a checkpoint, and a PR against `main` before integration. New branches use `codex/`. Merge only after review and explicit user direction.

### Docker deployment

1. Copy `.env.example` to `.env`. Preserve any existing private configuration before replacing it.
2. Generate **different** random values for JWT_SECRET_KEY, POSTGRES_PASSWORD, and MONGO_PASSWORD. Use hex secrets so they can safely appear in connection URLs:

```bash
python3 -c 'import secrets; print(secrets.token_hex(32))'
```

3. Configure monitoring sources. Empty MONITORING_DATASETS disables collection; `cicids2017,unsw-nb15` enables both finite replays.
4. Validate and start:

```bash
docker compose config --quiet
docker compose up -d --build
docker compose ps
```

5. Open [NetShield AI locally](http://localhost:5173). The application uses same-origin API and WebSocket proxies. Databases and the backend are private to the Compose network; no database ports are published.
6. Provision an administrator explicitly:

```bash
docker compose exec backend python bootstrap_admin.py --email admin@example.com --username admin --name "SOC Administrator"
```

The command prompts for a password without printing it. It creates or promotes the specified account and invalidates that account's previous access tokens. Public registration only grants analyst access.

The frontend is bound to localhost. For remote access, configure a TLS reverse proxy and explicit CORS_ORIGINS. Use a single backend worker: the collector/broadcast coordinator is process-local. Multiple replicas require a shared worker/broker and shared rate limiter.

PostgreSQL and MongoDB use named volumes. Changing initialization passwords does not update credentials in existing volumes. Back up existing data and migrate accounts deliberately; do not delete volumes to fix authentication. The current Compose Mongo application account is the initialization administrator; provision a database-scoped account before production deployment.

### Direct local development

Configure DATABASE_URL, MONGO_URI (or legacy MONGO_URL), JWT_SECRET_KEY, and explicit CORS_ORIGINS in private `backend/.env` for local development. The local launcher below explicitly selects that file and normalizes the Mongo alias, so Docker-only hostnames in the root `.env` cannot override the local database connections. It binds to loopback and does not change either environment file. For deployments started directly through Uvicorn, settings still load root `.env` and then `backend/.env` without overriding existing environment variables.

```bash
python3 -m venv backend/.venv
backend/.venv/bin/pip install -r backend/requirements.txt
cd backend
.venv/bin/python run_local.py
```

In another terminal, from Frontend:

```bash
npm ci
npm run dev
```

Vite proxies /api and /ws to localhost:8000. VITE_API_BASE_URL is optional; if specified, it must point to the intended backend and its origin must be allowed. HTTPS pages derive wss:// automatically.

In **Network Traffic**, choosing a source changes the view. An administrator can use **Start dataset replay** / **Stop source** to control the collector independently of viewers. Stop/start resumes the next CSV row within the current API process; restarting the API resets replay position, while stable event IDs prevent duplicate saved records. The default remains no collection until explicitly configured or started. CSV replay is labeled separately from live traffic; source IPs absent from ML CSVs remain unavailable. CICIDS duration is converted from microseconds to seconds for display only; model input values are preserved, following [CICFlowMeter's export implementation](https://github.com/ahlashkari/CICFlowMeter/blob/master/src/main/java/cic/cs/unb/ca/jnetpcap/BasicFlow.java).

**Connect Zeek sensor** starts following an existing configured log; it does not start a privileged packet capture. Missing logs or classifier artifacts return an actionable error. Source control requires an administrator and records an account audit event. Forecasting and automatic firewall response remain explicitly unavailable.

**Model Performance** has its own benchmark selector, independent of the traffic view. It reads `/api/model-evaluations/{dataset}` from the reproduced full-feature reports, including macro precision/recall and argmax accuracy. Both benchmark exports use Random Forest; these reports are distinct from the legacy deployed RF/XGBoost models and do not measure live Zeek accuracy. Compose mounts aggregate reports at `EVALUATION_DIR=/evaluations`; local development uses `ml/artifacts` by default. The legacy metrics endpoint remains separate.

## Zeek sensor configuration

Capture traffic on a host/interface you administer. A Mac running Docker Desktop does not automatically expose its Wi-Fi traffic to a container. For network-wide visibility, deploy a sensor on a mirrored/SPAN port, TAP, or other authorized observation point.

Run Zeek on that sensor, writing to a dedicated log directory. For example, after choosing the actual capture interface and obtaining capture permissions:

```bash
mkdir -p sensor-logs
cd sensor-logs
# Substitute the actual authorized interface.
sudo zeek -i en0 /absolute/path/to/NetShield-ai/sensor/netshield.zeek
```

Standard Zeek TSV also works; JSON is not required. Set ZEEK_LOG_DIR to the **absolute directory**, not the individual file, and run:

```bash
docker compose -f docker-compose.yml -f compose.zeek.yml config --quiet
docker compose -f docker-compose.yml -f compose.zeek.yml up -d --build
```

For direct Python execution, set MONITORING_DATASETS=live_network, ZEEK_LOG_PATH to conn.log, and a unique SENSOR_ID. The reader starts at the beginning when there is no valid checkpoint; after restart it resumes from the last persisted complete line. It reads the new file from the beginning after rotation and drains the old descriptor first. Stable sensor/UID/event-time identifiers make replayed writes idempotent.

The supplied sensor policy enables JSON connection logs, `stats.log` every 10 seconds, and TCP-gap estimates in `capture_loss.log`. Both JSON and standard TSV are supported by the reader. The log directory must be readable by the backend runtime user.

Check the authenticated /api/network/status response for processed counts, last flow event time, malformed-line count, waiting/unavailable state, stale data, and future-clock detection. `sources.live_network.capture_health` contains per-peer capture counters and TCP-gap estimates, with separate freshness and error states. `pkts_dropped` is a local capture counter for the latest reporting interval; an absent field remains unmeasured. `percent_lost` is already a percentage, and is an estimate from TCP ACK gaps rather than a local NIC drop counter. An interval without TCP ACKs has insufficient evidence, even if Zeek logs a zero value. These meanings follow the [Zeek statistics schema](https://docs.zeek.org/en/v8.2.1/scripts/policy/misc/stats.zeek.html) and [capture-loss schema](https://docs.zeek.org/en/v8.2.1/scripts/policy/misc/capture-loss.zeek.html).

ZEEK_STALE_SECONDS defaults to 120. Current stats measurements keep a quiet sensor distinguishable from a stalled connection log; old or missing health measurements never imply lossless capture. Measurements and cursors are persisted together for health logs. On restart, the reader can drain an unread renamed log when its original inode is still available in the same directory; compressed/deleted rotations cannot be recovered automatically and produce an explicit possible-gap diagnostic. Keep uncompressed rotations until ingestion has caught up.

### Bounded capture verification

For a local 60-second observation on this Mac's `en0`, use a new/empty directory:

```bash
sudo /opt/homebrew/bin/python3 backend/capture_sensor.py \
  --interface en0 --duration 60 --zeek /opt/homebrew/bin/zeek \
  --output /tmp/netshield-live-check
```

The tool displays a capture message, stops automatically, waits for final connection records to flush, and writes `sensor-report.json` with aggregate flow/packet counts, capture telemetry, errors, and unread/incomplete-byte counts. Ctrl+C stops early and saves a partial report marked `interrupted=true` and `completed_requested_duration=false`. Each run needs a new/empty directory; existing logs are preserved. It never asks for or stores a password; macOS sudo handles authorization in your terminal. On other installations, substitute the actual Python, Zeek, and interface paths. Ordinary Zeek logs may contain sensitive metadata and stay in the local output directory; the JSON report omits endpoint addresses and packet payloads. No raw PCAP is written.

To observe an already-running sensor without capture privileges or database credentials:

```bash
python3 backend/sensor_audit.py --log-dir /absolute/path/to/logs \
  --duration 60 --output /tmp/netshield-sensor-report.json
```

This defaults to newly appended records; add `--from-start` to include existing history. Keep log ingestion timing separate from actual NIC capture capacity. Offline PCAP tests establish parser/count correctness, not zero packet loss on a live network.

## Detection and incident behavior

All operational API routes require a valid token. Admin permissions are required for account administration, settings, audit views, and model operations. Suspension is enforced on every authenticated request, including periodic WebSocket revalidation. Password changes invalidate existing tokens. Login throttling is bounded and process-local.

WebSockets authenticate in their first frame before receiving telemetry; long-lived credentials are not included in URLs. The frontend connects only after authentication, clears access on logout, and reconnects with backoff. A slow subscriber receives an explicit resynchronization signal and reloads durable incidents.

Feature lengths, names, target exclusion, supported datasets, numeric conversion, and finite values are checked. Invalid features return 422; offline/failed inference returns 503, never BENIGN. The legacy UNSW model expects 194 encoded columns; a compatibility adapter reconstructs its documented one-hot input schema. It is not a reproduced or independently validated training pipeline.

Each anomalous result has a canonical server incident ID, actual model confidence, model version, and severity based on attack type. Priority is a documented incident-severity heuristic, not a future attack probability. Incidents support assignment to active users, validated status values, actor-attributed notes/history, and authenticated CSV exports. Simulations can be included explicitly with include_simulated=true. Export limits are explicit rather than silently truncating records; CSV formula cells are escaped.

Optional SECURITY_WEBHOOK_URL enables high/critical incident delivery. HTTPS is required outside localhost. Delivery state and bounded retries are persisted. Simulations never notify; replay only notifies when NOTIFY_REPLAY=true. Delivery is at least once: a crash after remote delivery but before recording success can cause a duplicate. The incident ID is included as an idempotency key.

MFA, invitation delivery, automatic firewall response, runtime settings changes, and online retraining remain unavailable. Their controls retain the existing design but cannot claim successful execution. Saved benchmark scores are labeled as legacy results rather than production accuracy.

## Verification

From the repository root:

```bash
backend/.venv/bin/python -m unittest discover -s backend/tests -v
cd Frontend
npm run lint
npm run build
```

If using the existing local backend/venv, substitute that interpreter path. Tests use isolated SQLite, an in-memory Mongo substitute, controlled models, and synthetic traffic. They never use production databases. When Zeek is installed, an integration test creates a synthetic two-packet PCAP, runs the real Zeek executable offline in JSON and TSV modes, and verifies equivalent normalized flow data. No test packets are sent over the network.

The existing local model artifacts load and produce sample predictions, but emit scikit-learn/XGBoost serialization-version warnings. Re-export/retrain models in a pinned, reproduced environment before treating their results as production validated.

The completed 60-second live `en0` check processed 1,875 packets into 94 connection records (53 TCP, 41 UDP), with no local capture drops, unprocessed packets, TCP gap events, duplicate records, malformed lines, or unread log bytes reported. The raw connection packet counters account for 1,871 packets; these logs do not establish why four processed packets have no connection attribution, and that difference is not evidence of capture loss. Shutdown counts and interval statistics were reconciled independently. Aggregate evidence and source-log checksums are saved in `sensor/live-validation-2026-11-20.json`; private endpoint records remain outside Git.

Docker configuration was reviewed statically in this development environment; Docker itself was unavailable. Longer capture observations under load, real PostgreSQL/Mongo deployment, backup/restore, held-out ML evaluation, and cloud deployment remain to be validated. A successful one-minute local capture does not establish network-wide losslessness or production capacity.

## Next milestones

1. CSV benchmark/export reproduction and the first flow-model comparison are complete. The narrow flow candidates still fail their offline gates. Expand measured information only after verifying extraction semantics; preserve the current four-field baseline as a regression reference.
2. Validate a candidate using independent labeled Zeek traffic and a fresh evaluation protocol before enabling live attack verdicts. Saved unlabeled observations and previously inspected CSV benchmarks do not satisfy this milestone.
3. Complete live-interface sustained validation, retention enforcement, schema migrations, backup/restore verification, least-privilege database provisioning, and shared multi-instance coordination. Capture health ingestion is implemented; live capture capacity still needs measurement on the intended deployment.
4. Complete real invitations/MFA and controlled response integrations only with their full backend lifecycle.

The original audit is preserved in PROJECT_REVIEW.md. The pre-improvement recovery point is Git tag `pre-improvements-2026-11-01`.
