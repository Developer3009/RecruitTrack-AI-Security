# RecruitTrack AI Security

A final-year capstone project demonstrating a secure recruitment workflow with PDF resume analysis, injection detection, dual-model isolation, deterministic policy controls, human approvals, and audit logging.

## Demo

1. Start PostgreSQL or use the default local SQLite database.
2. Start the backend:
   ```bash
   cd backend
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   uvicorn app.main:app --reload --port 8000
   ```
3. Start the frontend:
   ```bash
   cd frontend
   npm install
   npm run dev
   ```
4. Open `http://localhost:5173`.

Demo login:
- Email: `admin@recruittrack.local`
- Password: `admin123`

## Security Workflow

PDF upload -> PyMuPDF extraction -> detector -> strict Reader validation -> policy proposal -> human approval -> audited outcome.

The current detector is a documented keyword baseline suitable for a local MVP and demo. It must be replaced with the evaluated XLM-RoBERTa model before real use. Never upload identifiable applicant data to a hosted model or use the demo credentials in production.

## API Tests

```bash
cd backend
PYTHONPATH=. pytest -q
```

## Kaggle detector training

Open [the Kaggle training notebook](./notebooks/train_prompt_injection_detector.ipynb) in Kaggle. Add a Kaggle Secret named `HF_TOKEN` and enable notebook access; the notebook reads it through Kaggle's secret manager and never embeds or prints it. It downloads `deepset/prompt-injections` directly from Hugging Face, trains XLM-RoBERTa, evaluates on the dataset's official test split, and exports a model ZIP plus metrics manifest.

The public dataset is small and English-only; it is a baseline, not validated for multilingual resume screening or real hiring decisions. Verify the dataset card/license before use and expand evaluation with appropriately licensed, synthetic or consented multilingual examples.
