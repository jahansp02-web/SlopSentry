# SlopSentry
Spot suspicious AI-suggested packages before you install them.

**Live demo:** ADD_LINK  |  **Demo video:** ADD_LINK

![SlopSentry results](docs/2-results.png)

## The problem
AI assistants sometimes import packages that do not exist. An attacker can register that name and wait for someone to install it. This is called slopsquatting.

```mermaid
flowchart LR
 M[Code or manifest] --> G[Dependency graph] --> H[Registry, OSV and name checks] --> A[AST filter] --> L[Local LLM via Ollama] --> S[Ed25519 signed report]
```

## What it does
- Reads the code your AI wrote, or a requirements.txt, package.json or package-lock.json.
- Flags packages that are missing, brand new, look-alikes, or listed in the OSV advisory and malware database.
- Reads install scripts without running them. A local model reviews the risky ones.
- Signs each report so changes can be detected.
- Blocks a pip or npm install before it runs.

## Setup (Python 3.10 or later)
1. Install the one dependency: `pip install cryptography`
2. Optional, for the AI review: install [Ollama](https://ollama.com), then run `ollama pull llama3.2`
3. Check everything works: `python slopsentry.py doctor`

Without Ollama, scans still run and the report says the AI review was not done.

## Use
    python slopsentry.py scan requirements.txt
    python slopsentry.py scan generated_code.py
    python slopsentry.py guard pip install some-package
    python slopsentry.py verify audit.sig.json --pubkey <signer> --manifest requirements.txt

The web demo is `index.html`. Open it, or host it with GitHub Pages. It checks packages and shows a verdict for each one. It does not read install code.

## What the AI does, and its limits
A local Llama 3.2 model, run through Ollama, reviews install code (setup.py or NPM install scripts) that Python's AST module or a pattern check has flagged. It returns a verdict as JSON.
- It adds a second opinion only. Registry data, OSV and name checks work without it.
- A "malicious" verdict raises a package to Stop on its own. A "benign" verdict never lowers a score. A wrong "malicious" verdict can therefore cause a false Stop.
- A small local model can be wrong or be fooled by obfuscated code. It sees only the first 6,000 characters. The code is treated as untrusted data, but we have not tested resistance to prompt injection.
- Its accuracy has not been measured.
- If the model is unreachable, the report says "not checked" instead of reporting a pass.
- The web demo can ask the same local model for a short note on flagged packages. That note does not change the score.

## Evidence and limits
See [EVIDENCE.md](EVIDENCE.md). We measured false alarms from one rule on 300 real packages. This does not show how accurately SlopSentry detects malicious or hallucinated packages, and we have not measured that. Reproduce it with `python evaluation/run_eval.py`.

## Limits
- Exact pins and package-lock.json versions are honoured. Version ranges resolve to the latest release.
- Install-code review covers setup.py and NPM install scripts, not all runtime code.
- NPM look-alike checks use a short list. Download counts are best effort.
- An established package with a look-alike name shows as Review, not Stop, so an old look-alike that is not in OSV could slip through.
- A signature shows who made a report and that it is unchanged. It does not prove the code is safe.
- Source code is not uploaded, but package names go to PyPI, NPM and OSV.
- If a check cannot run, the scan is marked incomplete and `guard` refuses to install. Use `--force` to override.

## Team and credits
Built by ADD_NAME for SLAY HACKS 2026.
Data and tools: PyPI, NPM registry, [OSV](https://osv.dev), [top-pypi-packages](https://github.com/hugovk/top-pypi-packages), [Ollama](https://ollama.com) and Meta's Llama 3.2 (used under Meta's own license), and the Python `cryptography` library.

## License
MIT. See [LICENSE](LICENSE).

## Changelog
- v5: clearer interface states, README limits, license, link check.
- v4: look-alike names are less alarming for established packages, `doctor` setup check, evidence and screenshot tools.
- v3: scan the code your AI wrote, guard installs, paste code in the web demo.
- v2: pinned versions, lockfiles, OSV advisories, risk scores, parallel checks, tests.
- v1: dependency graph, look-alike and age checks, local AI review, signed report.
