# SecReport AI V2

[Windows quick start in Arabic](README.ar.md) · [Backend contract](docs/Backend.md) · [Sample response body for report](docs/sample-report.json)

Run python setup_v2.py once after installing the dependencies. It creates a local backend credential if absent. Start python app.py and run python examples/backend.py from a second terminal for a local end-to-end demo. Add --live for synthetic Gemini evaluation. The authenticated POST /api/v2/analyze returns both a structured report and an offline Arabic dashboard. Inspect report.status even on HTTP 200. Set SERVICE_ONLY=1 for backend integration to disable the local demo routes described below. Keep the listener on loopback.

# SecReport AI

[العربية ودليل ويندوز](README.ar.md) · [Example input](examples/sample.json) · [Portfolio notes](docs/portfolio.md)

A local Flask dashboard for reviewing existing security reports. Group repeated findings, see how each group affects the score, and optionally request an Arabic summary from Gemini. The app makes no requests to the reported target.

![English dashboard with synthetic data](docs/english.png)

## Try it

Use Python 3.12. On Windows, extract the project and double-click `Start.cmd`. The first run creates a virtual environment, installs dependencies and copies the empty configuration template if needed. On Linux or macOS run these commands from the project folder.

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
cp -n .env.example .env
python app.py
```

Open http://127.0.0.1:5055. The example loads automatically. Try filtering for high severity, expanding a group and exporting JSON. The six synthetic findings form four groups. Two findings lack evidence. The score is 76 (C), calculated as 100 − 15 − 7 − 2 − 0. Export and print cover all groups even when the display is filtered.

## Optional Gemini integration

1. Obtain a key from [Google AI Studio](https://aistudio.google.com/apikey). Store it locally in `.env` as `GEMINI_API_KEY`. Keep it out of the browser, repository and report. Existing environment variables take precedence.
2. Restart the server. The default `GEMINI_MODEL=gemini-flash-latest` is an alias. Select a model available to your account with structured JSON output support if necessary. A configured key has yet to be verified until a call succeeds.
3. Preview the outgoing data. Excerpts are off by default. Without evidence the model must leave potential impact null. Send only authorized data. Google receives the displayed data plus fixed instructions and a schema. API quotas, terms and charges may apply.
4. For a single optional live check with built-in synthetic data, use `python check_gemini.py --live` in the virtual environment. This calls the Flask routes in-process. No running server is required.

## Input contract and scoring

Provide UTF-8 JSON with a text `scan_id`, a text `target`, and one flat array called `findings` or `alerts`. Each record requires a unique text `id`, a `type`, a `severity` and a `location`. Evidence is optional. See [preprocessing.py](preprocessing.py) for recognized aliases. Nested scanner exports require conversion. The request limit is 1 MiB including multipart overhead, with up to 200 rows. Text fields accept 512 characters and evidence accepts 8,192.

Grouping uses the canonical category and the original label after Unicode normalization, case folding and whitespace cleanup. Distinct labels can stay separate even if they share a category. Each group deducts its highest reported severity once.

| Severity | Critical | High | Medium | Low | Info |
| --- | ---: | ---: | ---: | ---: | ---: |
| Points deducted | 25 | 15 | 7 | 2 | 0 |

The score starts at 100 and stops at 0. A, B, C and D start at 90, 80, 70 and 60 respectively. Lower scores receive F. Empty input has no score. This heuristic depends on report coverage and labels. It cannot establish security, validate a finding or substitute for CVSS.

## How it works

- `app.py` serves the interface and JSON endpoints with Flask and Waitress. The service binds to loopback for single-user operation.
- `preprocessing.py` and `grouping.py` normalize records and compute the entire score locally.
- `llm_input.py` assigns per-report IDs like f1 in input order. The provider payload drops source IDs, raw labels, target, technology, parameter and location fields. Unrecognized categories appear as other. Optional excerpts are redacted for common patterns and capped at 500 characters per record. Free text can still contain confidential data.
- `gemini.py` sends one HTTPS generateContent request using the server-side key. `schemas.py` and `llm_output.py` check structure, coverage, group membership and evidence references before display. These checks cannot establish that a generated explanation is true. Treat all text as untrusted and review it manually.

## HTTP API

| Method and route | Purpose |
| --- | --- |
| GET /health | Local status, model name and key presence |
| GET /sample | Synthetic example |
| POST /preview | Local groups, score, proposed payload and preview ID |
| POST /analyze or /predict | Explicit Gemini call for the reviewed payload |

POST routes accept JSON or multipart with a JSON file under `file`. For the second request, repeat the same report and include `X-Report-Preview` with the returned `preview_id`. To opt into excerpts use `?excerpts=1` on both requests. The digest checks payload consistency. It does not authenticate callers. Gemini requests allow at most 15 groups, 36,000 serialized report bytes and two concurrent calls per process. A timeout or invalid response leaves the local result available.

## Tests and privacy

Run `python -m unittest discover -v` inside the virtual environment. The suite and GitHub Actions workflow use synthetic data and mocked provider calls. No API key is needed.

Keep this app on a trusted local computer. There is no account system or persistent report database. The browser and server process the original input in memory and the framework can spool uploads to temporary storage. JSON and PDF exports can contain labels, locations and model output. Check them before sharing. Only publish synthetic examples and screenshots. Keep private reports outside the repository.
