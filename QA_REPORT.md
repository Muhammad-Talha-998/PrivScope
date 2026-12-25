# PrivScope V3.1.1 — Release QA

**Public:** https://privscope.pages.dev
**Production package:** PrivScope-V3.1.1-Category-Audit.zip
**Verified:** 25 December 2026 (Pakistan time)

## Automated regression and category audit

- JavaScript: 212/212 passing executions (some baseline cases run on both builds).
- Python: 13/13 passing.
- 20/20 declared categories have independent positive detection and masking fixtures and safe-negative examples.
- Coverage includes English, Roman Urdu, Urdu, Unicode digits, obfuscated email, international identifiers, exact offsets, context, natural deletion-based rewrite, false positives, cross-document linkage, manual marking, receipts, payload limits and mocked provider guards.
- Standalone bundled worker rejects an unmasked API_TOKEN before calling AI.

## Current production verification

- Twelve downloaded public assets match the deployment byte-for-byte, including both HTML pages, both review engines, UI scripts, styles, logo and fonts.
- Live core version 1.1.1; AI status reports available, Google Gemma 4.
- Executed downloaded live local module: new credential, name, health and financial data masked; safe programming question retained.

- Actual live Gemma 4 returned HTTP 200 in 3.79 seconds; private fields removed, original programming question preserved.
- Actual live unmasked API_TOKEN fixture rejected with HTTP 422.

## Prior V3.1 browser verification

The previous V3.1 release was tested in-browser: English/Urdu natural review, contextual risk flags, exact masked preview, copy and paste, advanced three-document linking. V3.1.1 retains the identical UI and changes the detector and its bundled worker only. V3.1 live inference returned HTTP 200 in 3.27 seconds for a fictional name, record ID and financial fixture, preserving the debugging question.

## Limitations

Supported pattern detection and conservative rewriting are rule-based, not a trained offline LLM. Unknown/unlabelled data, indirect clues, new identifiers, contextual situations, provider quota and outages can still affect results. Review before sharing: tests are not a guarantee of perfect anonymization, fidelity or zero defects. Physical mobile-browser testing was not performed. No paid billing or domain purchase was activated.

# Prior V3 baseline QA (historical)

**Public:** https://privscope.pages.dev  
**Release:** PrivScope-V3-AI-Release.zip  
**Verified:** 25 December 2026 (Pakistan time)

## Automated regression tests

- JavaScript: 74/74 passing executions, including duplicate baseline detector suites against browser/server builds; 43 distinct JavaScript cases.
- Python: 12/12 passing.
- Includes detection spans, leading/ending identifiers, aliases, manual marking, cross-document links, receipt integrity, invalid input, schema validation, model-response guards, mock model errors, and Roman Urdu alias handling.

## Live verification

| Check | Result |
| --- | --- |
| Public HTTPS HTML, JS, CSS, font assets | Pass; downloaded content matches release; advanced page canonical redirect works |
| AI status | HTTP 200, available=true, Google Gemma 4 |
| Programming example | HTTP 200, 4.62 s; identifiers removed and C++/UTF-8 CSV issue and question preserved |
| LinkedIn example | HTTP 200, 8.06 s; private values removed and original factual status preserved |
| Roman Urdu example | Pass in actual browser; no sensitive values repeated; original question and language preserved |
| Safe programming text | HTTP 200, 3.86 s; unchanged, no unnecessary findings |
| Browser validation | Blank and oversized text rejected |
| Browser copy | AI rewrite copied and actually pasted; verified |
| Safe markup rendering | HTML-like user text shown as literal text |
| Advanced review | Three-document sample, three cross-document links, exposure 100 before and 0 after |
| Advanced review approval | Export disabled prior to approval, enabled after 3/3 reviewed |
| Download | Actual browser download event received |
| Live API boundary | Seven negative requests pass: missing consent, detected raw value, cross-origin, unknown field, invalid JSON, wrong content type, oversized input |
| Unknown API route | HTTP 404 |

## Limitations

This QA is not a guarantee of zero defects, perfect detection, or factual accuracy. New privacy patterns, contextual clues, unknown Unicode formats, provider quota or outages, and malicious requests can still affect results. The public site is desktop-browser tested; responsive CSS exists but a separate physical mobile-browser run was not performed. Free Workers AI quota is limited; local fallback remains available without AI. All actual inference tests used fictional masked fixtures. No paid plan or custom domain was enabled. 
