# SlopSentry
Catches hallucinated, look-alike and brand-new dependencies, audits install code with a local LLM, and signs the report.

```mermaid
flowchart LR
 M[Manifest] --> G[Dependency graph] --> H[Registry and name checks] --> A[AST filter] --> L[Local LLM via Ollama] --> S[Ed25519 signed report]
```
## Run
    pip install cryptography
    ollama pull llama3.2
    python slopsentry.py scan requirements.txt
    python slopsentry.py verify audit.sig.json --pubkey <signer> --manifest requirements.txt
Web demo: open index.html, or host it with GitHub Pages.

## Limits
- Exact pins and package-lock.json versions are honoured; version ranges resolve to the latest.
- NPM look-alike checks use a short list. Download counts are best effort.
- Install-code review covers setup.py and NPM install scripts, not all runtime code.
- A signature shows who produced the report and that it is unchanged. It does not prove the code is safe.
- Source code is not uploaded, but package names go to PyPI or NPM.
