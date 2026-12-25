# PrivScope V3.1.1

Think before you share. Let PrivScope give you a second look.

**[Launch the live app](https://privscope.pages.dev)** · **Version 3.1.1**

**Developed by Muhammad Talha.**

A local-first privacy review app developed from the Google Skills Arcade Build-a-thon project. Its independent interface restores the dark V3 single-message experience and reuses the multi-document privacy engine.

## What it does
- Browser-local detection and conservative rewriting across 20 supported privacy categories.
- Optional Google Gemma 4 AI review through Cloudflare, following explicit consent to send the inspected masked draft.
- Multi-document privacy analysis, isolated or consistent aliases, manual marking, export, and integrity receipts.
- Supports English, Roman Urdu and Urdu patterns, including Unicode-normalized identifiers.

## Quick Review
Select an audience and enter a draft. The local detector identifies supported private patterns, assigns a conservative sharing-readiness estimate, lists recommendations without repeating detected values, and proposes a conservative natural rewrite alongside the exact masked draft. The offline rule-based engine covers 20 categories, multilingual and normalized Unicode patterns, contextual exposure flags, and cross-document correlation. It is not a trained local language model. Higher readiness means better suitability for human review; the estimate is **not** a probability or a guarantee.

## Advanced Review
A separate dark workspace supports up to 12 UTF-8 documents with manual marking, alias strategies, cross-document exposure links, export and integrity receipts. Here **higher exposure means worse**; this is a separate measure from sharing readiness.

## Run locally
Use Python 3.12 and Node.js 22+. Install requirements and serve the FastAPI application:
```sh
python -m pip install -r requirements.txt
python -m uvicorn privscope.app:app --host 127.0.0.1 --port 8080 --no-access-log
```
Open http://127.0.0.1:8080. The FastAPI edition retains its optional metadata-only Vertex reviewer in Advanced Review (disabled by default). It does not provide live prose rewriting.

To run the static web edition, use an HTTP server rooted in `web/dist`.
```sh
python -m http.server 8080 --directory web/dist
```
No API key or cloud account is required for local operations.

## Optional Cloudflare AI review
`web/functions/api` implements an optional Cloudflare Pages Functions endpoint using a Workers AI binding and Google Gemma 4. It receives only the exact user-inspected masked text, audience, and categories after explicit consent. The local result remains available on errors. Enable only after verifying the **Workers Free plan**, quota and applicable model/provider terms. The deployed Cloudflare release has been live-tested against fictional programming, LinkedIn, Roman Urdu and safe-content examples. Google Gemma 4 is an open model hosted by Cloudflare, not the Gemini Developer API. The free allocation is limited and may run out.

```mermaid
flowchart TD
  A[Draft in browser] --> B[Local detector and manual marks]
  B --> C[Local readiness and masked draft]
  C --> D[Human review and copy]
  C --> E[Explicit optional consent]
  E --> F[Masked draft + categories: Pages Function]
  F --> G[Gemma 4 Workers AI]
  G --> H[Schema and conservative fidelity checks]
  H --> I[Local value check and human review]
  H -->|Rejected or unavailable| D
```

See [QA_REPORT.md](QA_REPORT.md) for verified release tests and limitations. No draft storage or logging is intended; provider processing and operational metadata are governed by its terms. Detection may miss unmarked names, indirect clues and multilingual formats. The output is not proof of de-identification or legal compliance.

## Tests
```sh
node --test tests/*.test.mjs web/tests/*.test.mjs
python -m unittest discover -s tests
```
225 automated test executions pass (212 JavaScript and 13 Python), including distinct positive and safe-negative fixtures for all 20 categories. The original engine suite runs against both static builds. Automated provider tests use mock responses; live checks are documented separately.

## Cloudflare deployment
Create or reuse a Pages project on the free plan. Set project root to `web`, no build command, output folder `dist`, and configure a Workers AI binding named `AI`. Set `PRIVSCOPE_AI_ENABLED=1` only with the Workers Free account and the AI binding configured. Use the built `web/direct-upload` assets including `_worker.js` and `_routes.json` for Pages direct upload. The `web/direct-upload` folder contains the exact production assets deployed at [privscope.pages.dev](https://privscope.pages.dev). Previous deployments offer a rollback path.

- [Cloudflare free limits](https://developers.cloudflare.com/workers-ai/platform/pricing/)
- [Cloudflare data processing](https://developers.cloudflare.com/workers-ai/platform/data-usage/)

Original project: Google Skills Arcade Build-a-thon, Evaluator Path. The independent application does not depend on event cloud credentials or claim Google endorsement.

## License
PrivScope's original source code is licensed under the [MIT License](LICENSE). Bundled Roboto fonts retain their separate license notices.
