# Datasets

- `feature_schema.json` — generated on startup / train; lists feature names and labels.
- `demo_flows.csv` — optional seed features for fitting the RandomForest pipeline when
  you have no labeled real captures yet.

**Important:** Live dashboard metrics always come from real packet capture.
Demo CSV is only for training the offline model so `python -m backend.ai.train` works
out of the box. Prefer labeling real flows via `POST /api/training/sample`.
