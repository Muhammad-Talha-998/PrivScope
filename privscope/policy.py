"""Deterministic metadata-only disclosure review, with no identity reconstruction."""
from __future__ import annotations
from collections import Counter
from .models import ExposureRequest, Assessment, Finding

CATEGORIES = {
    "credential": (30, "Credentials or authentication material", "Never share passwords, active access tokens or private keys. Rotate exposed credentials according to the owner's procedures."),
    "payment_card": (24, "Payment-card number", "Remove card numbers; use approved payment channels and a masked reference when needed."),
    "bank_account": (19, "Bank-account details", "Remove account or IBAN details unless the verified workflow explicitly requires them."),
    "national_id": (22, "Government identity number", "Remove the complete identifier; use a verified official channel when legally required."),
    "student_id": (12, "Student identifier", "Replace student identifiers with a task-local label."),
    "email": (10,"Email address","Replace personal or work email addresses with task-local labels."),
    "phone": (10,"Phone number","Remove phone numbers unless contact information is essential to the verified task."),
    "name": (8,"Name","Use a local pseudonym or role description and review unmarked names manually."),
    "address": (18,"Address","Remove street-level addresses or reduce detail to the permitted geographic level."),
    "ip_address": (8,"IP address","Use a documentation-range address or token when actual network topology is unnecessary."),
    "user_path": (10,"Personal filesystem path","Replace the account-specific path component while retaining relevant filename or code structure."),
    "date_of_birth": (14,"Date of birth","Remove exact dates of birth and prefer an age band only if necessary."),
    "location": (6,"Location","Use a coarse location only when the task requires it."),
    "organization": (6,"Organization","Remove specific affiliation unless needed for the task."),
    "transaction_id": (11,"Transaction or case reference","Remove transaction identifiers unless submitting to the authenticated support channel."),
    "record_id": (15,"Personal record identifier","Remove employee, patient, customer, insurance or other identifying record numbers."),
    "social_handle": (9,"Personal social profile","Remove the profile handle unless the intended audience needs it."),
    "network_id": (10,"Device or network identifier","Mask device addresses and identifiers unless essential for verified troubleshooting."),
    "health_information": (20,"Private health information","Share sensitive health details only with an appropriate recipient and when necessary."),
    "financial_information": (14,"Private financial information","Remove exact personal income, salary, debt or balance unless essential to the intended recipient."),
}
SECRET = {"credential","payment_card","national_id","bank_account","address","date_of_birth","health_information","record_id","financial_information"}
QUASI = {"name","location","organization","date_of_birth","address","student_id","user_path","social_handle","record_id"}
ORDER = {"critical":0,"high":1,"medium":2,"low":3,"info":4}

def finding(code, severity, title, signals, explanation, recommendation, docs=None):
    return Finding(id="R-"+code,severity=severity,title=title,
                   aliases=sorted(s.alias for s in signals),
                   documents=sorted(set(docs or []) | {d for s in signals for d in s.document_ids}),
                   explanation=explanation,recommendation=recommendation)

def analyze(req: ExposureRequest):
    signals=req.signals
    retained=[s for s in signals if s.disposition=="retained"]
    masked=[s for s in signals if s.disposition=="masked"]
    risky=req.recipient in {"public","external_ai"} or req.purpose=="public_post"
    findings=[]
    counts=Counter()
    for s in signals: counts[s.category]+=s.occurrences
    for cat in sorted(counts):
        subset=[s for s in signals if s.category==cat]
        remaining=[s for s in subset if s.disposition=="retained"]
        label, recommendation=CATEGORIES[cat][1:]
        severity=("critical" if cat=="credential" else "high" if cat in SECRET or risky else "medium") if remaining else "info"
        findings.append(finding("CATEGORY_"+cat.upper(),severity,label,subset,
            f"{counts[cat]} detected occurrence(s); {sum(s.occurrences for s in remaining)} retained in the proposed output.",
            recommendation))
    linked=[s for s in signals if len(s.document_ids)>1]
    residual=[s for s in linked if s.disposition=="retained" or req.link_mode=="consistent"]
    if linked:
        findings.append(finding("CROSS_DOCUMENT_REPEAT","high" if residual and risky else "medium" if residual else "info",
            "Repeated identity signals across documents",linked,
            f"{len(linked)} distinct value(s) repeat across documents; {len(residual)} could remain linkable through retained values or consistent aliases.",
            "Use document-isolated aliases unless the task explicitly needs cross-document correlation."))
    quasi=[s for s in signals if s.category in QUASI]
    quasi_retained=[s for s in retained if s.category in QUASI]
    qdocs={d for s in quasi for d in s.document_ids}
    qcats={s.category for s in quasi}
    rdocs={d for s in quasi_retained for d in s.document_ids}
    rcats={s.category for s in quasi_retained}
    if len(qcats)>=2 and len(qdocs)>=2:
        residual_combination=len(rcats)>=2 and len(rdocs)>=2
        findings.append(finding("COMBINED_CONTEXT","high" if residual_combination and risky else "medium" if residual_combination else "info",
            "Combined contextual identification risk",quasi,
            f"{len(qcats)} contextual categories span {len(qdocs)} documents. {len(rcats)} retained categories span {len(rdocs)} documents. Combined context can narrow identity; this is a heuristic, not a re-identification claim.",
            "Minimize combinations of affiliation, location, names and identifiers; manually assess who could link the documents."))
    unreviewed=[d.id for d in req.documents if not d.manual_review]
    if unreviewed:
        findings.append(finding("MANUAL_REVIEW_REQUIRED","medium","Manual review not confirmed",[],
            f"{len(unreviewed)} document(s) have not been marked as manually reviewed.",
            "Inspect the entire original and sanitized document for names, addresses, non-English text and unmatched secrets.",unreviewed))
    if not signals:
        findings.append(finding("NO_DETECTIONS","medium","No known patterns detected",[],
            "The supplied metadata contains no detected spans. Pattern checks do not establish that the contents are safe.",
            "Verify context and manually mark sensitive spans before sharing."))
    # Score is intentionally a monotonic, finite heuristic based on unique signals,
    # not calibrated breach probability. Keep linkability contributions separate.
    before=min(100,sum(CATEGORIES[s.category][0] for s in signals)+min(20,4*len(linked))+(8 if len(qcats)>=2 and len(qdocs)>=2 else 0))
    after=min(100,sum(CATEGORIES[s.category][0] for s in retained)+min(20,4*len(residual))+(8 if len(rcats)>=2 and len(rdocs)>=2 else 0))
    verdict="hold" if any(f.severity in {"critical","high"} for f in findings) else "review" if unreviewed or not signals or any(f.severity=="medium" for f in findings) else "ready_for_human_review"
    return Assessment(findings=sorted(findings,key=lambda f:(ORDER[f.severity],f.id)),category_counts=dict(sorted(counts.items())),
        before_index=before,after_index=after,total_occurrences=sum(s.occurrences for s in signals),
        masked_occurrences=sum(s.occurrences for s in masked),linked_aliases=len(linked),
        residual_linked_aliases=len(residual),reviewed_documents=len(req.documents)-len(unreviewed),verdict=verdict,
        limitations=[
            "Pattern detection and manual annotations are incomplete; no guarantee of anonymity or safe disclosure.",
            "Exposure index is a capped heuristic, not a calibrated probability or legal/compliance certification.",
            "Cross-document repetition indicates linkability, not a proven match to a person. Unseen context may also identify someone.",
            "The backend sees only category labels, aliases, disposition and aggregate metadata. It cannot inspect or validate original bytes.",
            "Sanitized text may retain unrecognized sensitive information; always inspect it before external sharing."
        ])
