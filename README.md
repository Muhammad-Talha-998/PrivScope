# PrivScope

**Review private details before sharing text, code or logs.** PrivScope masks sensitive text in your browser and checks for repeated identifiers across up to 12 documents. You can review each change before exporting a copy.

This is the standalone edition of my Google Skills Arcade Build-a-thon project. The event demo shows a separate Flask evaluator that sends a fictional draft to Gemini for a readiness score and rewrite. This edition uses browser-side masking and an optional FastAPI reviewer. Its exposure score works in the opposite direction: **higher means more detected risk**.

## Try it locally

Use Python 3.12 in a virtual environment. From the repository root run

```sh
python -m pip install -r requirements.txt
python -m uvicorn privscope.app:app --host 127.0.0.1 --port 8080 --no-access-log
```

Open [localhost:8080](http://127.0.0.1:8080). No cloud account or API key is required for local review.

1. Inspect the fictional sample bundle. Notice how the same email links a support message to a log.
2. Choose **New review**, select the audience and paste the example below.
3. Run the review. Compare the masked preview with the original. Manually mark anything missed, then review each document before exporting.

```text
My name is Ayan Malik, a CS student. My student ID is GF-2026-1842.
Email: ayan@example.com
My C++ program crashes when the last row of a UTF-8 CSV is blank.
Removing that row fixes the crash. How can I handle empty rows?
```

The review should mask the name, student ID and email while keeping the troubleshooting question intact.

## How it works

```mermaid
flowchart TD
  A[Drafts in the browser] --> B[Pattern checks and manual marks]
  B --> C[Mask details and compare documents]
  C --> D[Review changes]
  D --> E[Copy or export]
  C --> F[Optional metadata with consent]
  F --> G[FastAPI policy checks]
  G --> H[Vertex AI review]
```

- **Local review** preserves surrounding text and uses aliases. Isolated aliases reduce links between files. Consistent aliases preserve relationships intentionally.
- **Optional AI** receives structural metadata such as categories, counts and aliases. The browser keeps original text and filenames local. Metadata can still reveal patterns. Inspect it before opting in.
- **Review limits** include unlabeled names, indirect clues, unusual formats and multilingual prose. A low score does not guarantee anonymity. Check exported files for retained details.
- **Integrity receipts** contain hashes of sanitized outputs. They help compare copies but cannot establish that every private detail was removed.

## Development

Use Node.js 22+ and the Python environment above.

```sh
node --test tests/core.test.mjs
python -m unittest discover -s tests
```

Browser engine tests cover span detection, aliases, masking and receipts. Python tests use controlled provider responses to check the API, policy rules and optional AI integration. They do not call live Gemini.

For an isolated Docker run

```sh
docker build -t privscope .
docker run --rm -p 127.0.0.1:8080:8080 privscope
```

## Optional cloud integration

Leave AI disabled for local use. For a private Vertex AI deployment, configure ENABLE_AI=1, GOOGLE_CLOUD_PROJECT, GOOGLE_CLOUD_LOCATION and VERTEX_MODEL on the server with an authorized runtime identity. Supply AI_ACCESS_CODE through a secret manager. Cloud usage may incur charges. Set provider quotas before enabling remote access. AI_MAX_MODEL_CALLS resets per process and is not a billing limit.

## Project background

Developed for the [Google Skills Arcade Build-a-thon](https://www.skills.google/course_templates/1968) and extended as a standalone privacy tool. The event service URL, verification material and personal cloud configuration are excluded.
