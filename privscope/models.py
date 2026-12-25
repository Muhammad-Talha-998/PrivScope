from __future__ import annotations
from typing import Annotated, Literal
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

Category = Literal["credential","email","phone","payment_card","bank_account","national_id","student_id","name","address","ip_address","user_path","date_of_birth","location","organization","transaction_id","record_id","social_handle","network_id","health_information","financial_information"]
Purpose = Literal["public_post","ai_debugging","ai_document_review","support_request","academic_feedback"]
Recipient = Literal["public","external_ai","verified_support","trusted_collaborator"]
Alias = Annotated[str,StringConstraints(pattern=r"^[A-Z][A-Z_]{1,29}-[0-9]{3,5}$",max_length=40)]
DocID = Annotated[str,StringConstraints(pattern=r"^D(?:0[1-9]|1[0-2])$")]
RiskID = Annotated[str,StringConstraints(pattern=r"^R-[A-Z0-9_]{2,60}$")]
Severity = Literal["critical","high","medium","low","info"]

class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid",strict=True)

class Signal(Strict):
    alias: Alias
    category: Category
    document_ids: Annotated[list[DocID],Field(min_length=1,max_length=12)]
    occurrences: int = Field(ge=1,le=10000)
    disposition: Literal["masked","retained"]
    method: Literal["pattern","manual","mixed"]

    @model_validator(mode="after")
    def validate_refs(self):
        if len(set(self.document_ids)) != len(self.document_ids):
            raise ValueError("duplicate document references")
        if len(self.document_ids)>self.occurrences:
            raise ValueError("occurrences cannot be fewer than document references")
        if not self.alias.startswith(self.category.upper()+"-"):
            raise ValueError("alias must correspond to category")
        return self

class Document(Strict):
    id: DocID
    kind: Literal["text","code","log","data"]
    size_band: Literal["small","medium","large"]
    manual_review: bool = False

class ExposureRequest(Strict):
    purpose: Purpose
    recipient: Recipient
    documents: Annotated[list[Document],Field(min_length=1,max_length=12)]
    signals: Annotated[list[Signal],Field(max_length=500)]
    link_mode: Literal["isolated","consistent"] = "isolated"
    use_ai: bool = False
    consent: bool = False

    @model_validator(mode="after")
    def validate_bundle(self):
        ids={d.id for d in self.documents}
        if len(ids)!=len(self.documents): raise ValueError("duplicate document IDs")
        if len({s.alias for s in self.signals})!=len(self.signals): raise ValueError("duplicate aliases")
        if any(not set(s.document_ids)<=ids for s in self.signals): raise ValueError("unknown document reference")
        if self.use_ai and not self.consent: raise ValueError("explicit metadata consent required for AI review")
        return self

class Finding(Strict):
    id: RiskID
    severity: Severity
    title: str
    aliases: list[Alias]
    documents: list[DocID]
    explanation: str
    recommendation: str

class Action(Strict):
    finding_id: RiskID
    rationale: Annotated[str,StringConstraints(min_length=6,max_length=280)]

class AIReport(Strict):
    summary: Annotated[str,StringConstraints(min_length=8,max_length=180)]
    priorities: Annotated[list[Action],Field(max_length=6)]
    next_steps: Annotated[list[Annotated[str,StringConstraints(min_length=8,max_length=180)]],Field(min_length=1,max_length=5)]
    @model_validator(mode="after")
    def unique_actions(self):
        if len({p.finding_id for p in self.priorities})!=len(self.priorities):
            raise ValueError("duplicate priorities")
        return self

class Event(Strict):
    step: int
    type: Literal["start","model","tool","guard","retry","finish"]
    name: str
    detail: str

class Assessment(Strict):
    findings: list[Finding]
    category_counts: dict[str,int]
    before_index: int = Field(ge=0,le=100)
    after_index: int = Field(ge=0,le=100)
    total_occurrences: int
    masked_occurrences: int
    linked_aliases: int
    residual_linked_aliases: int
    reviewed_documents: int
    verdict: Literal["hold","review","ready_for_human_review"]
    limitations: list[str]
