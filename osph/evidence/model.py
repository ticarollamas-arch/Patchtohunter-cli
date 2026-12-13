"""Zero-speculation evidence model.

Every finding carries one of the mandatory states. Promotions are guarded:
a state can only be reached when the evidence it requires is attached
(executed test records, patch hashes, data-flow traces...). Agreement between
agents or AI models never satisfies a requirement by itself.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from enum import Enum

from ..core.util import new_id, now_iso


class State(str, Enum):
    UNVERIFIED = "UNVERIFIED"
    HYPOTHESIS = "HYPOTHESIS"
    STATIC_SUPPORTED = "STATIC_SUPPORTED"
    REPRODUCED = "REPRODUCED"
    SECURITY_IMPACT_CONFIRMED = "SECURITY_IMPACT_CONFIRMED"
    PATCH_CREATED = "PATCH_CREATED"
    PATCH_VALIDATED = "PATCH_VALIDATED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


STATE_PT = {
    "UNVERIFIED": "não verificado", "HYPOTHESIS": "hipótese", "STATIC_SUPPORTED": "sustentado por análise estática",
    "REPRODUCED": "reproduzido localmente", "SECURITY_IMPACT_CONFIRMED": "impacto de segurança confirmado",
    "PATCH_CREATED": "patch criado", "PATCH_VALIDATED": "patch validado",
    "FALSE_POSITIVE": "falso positivo", "INSUFFICIENT_EVIDENCE": "evidência insuficiente",
}
RANK = {s: i for i, s in enumerate(["FALSE_POSITIVE", "INSUFFICIENT_EVIDENCE", "UNVERIFIED", "HYPOTHESIS",
                                     "STATIC_SUPPORTED", "REPRODUCED", "SECURITY_IMPACT_CONFIRMED",
                                     "PATCH_CREATED", "PATCH_VALIDATED"])}
INSUFFICIENT = "EVIDÊNCIA INSUFICIENTE — VALIDAÇÃO NECESSÁRIA"


CATEGORY_WEIGHT = {
    "code-execution": 9, "command-injection": 9, "deserialization": 8, "file-inclusion": 9, "memory": 8,
    "format-string": 8, "path-traversal": 7, "sql-injection": 8, "ssrf": 7, "ssti": 7, "xxe": 6, "authorization": 7,
    "auth": 7, "ci": 6, "credentials": 5, "credential-exposure": 5, "race": 5, "tls": 5, "permissions": 5,
    "container": 5, "webview": 6, "reflection": 6, "xss": 4, "prototype-pollution": 4, "supply-chain": 5,
    "randomness": 4, "config": 2, "exception": 1,
}
NON_PRODUCTION = ("examples/", "example/", "docs/", "doc/", "samples/", "sample/", "scripts/", "benchmarks/",
                  "bench/", "demo/", "demos/", "contrib/", "tools/", "artwork/", ".github/", "workflows/",
                  "tests/", "test/", "fixtures/", "testdata/", ".gitlab/", "ci/")
_NON_PROD_FILES = {"lock.yaml", "lock.yml", "jenkinsfile", ".gitlab-ci.yml"}


def priority(f) -> tuple:
    """Order used to pick the item in focus: evidence state, production code, security weight, signal."""
    path = "/" + f.file.replace("\\", "/").lower()
    production = 0 if (any(f"/{d}" in path for d in NON_PRODUCTION)
                       or path.rsplit("/", 1)[-1] in _NON_PROD_FILES) else 1
    conf = {"high": 3, "medium": 2, "low": 1}.get(f.confidence, 0)
    ai = {"promissor": 2, "investigar": 1, "provavel_falso_positivo": -5, "por_design": -5}.get(
        (f.reviewer or {}).get("ai_triage", {}).get("verdict", ""), 0)
    return (RANK.get(f.state, 0), production, getattr(f, "score", 0), ai,
            CATEGORY_WEIGHT.get(f.category, 3), conf)


class EvidenceError(ValueError):
    """Raised when a promotion lacks the evidence it requires."""


@dataclass
class EvidenceRecord:
    kind: str                      # static_match | dataflow | log | test_run | patch | duplicate_search | ...
    summary: str
    executed: bool = False         # True only for things that actually ran on this machine
    data: dict = field(default_factory=dict)
    sha256: str = ""
    path: str = ""
    id: str = field(default_factory=lambda: new_id("E"))
    created: str = field(default_factory=now_iso)


@dataclass
class Finding:
    title: str
    category: str
    cwe: str
    file: str
    line: int
    snippet: str
    language: str = ""
    rule_id: str = ""
    state: str = State.HYPOTHESIS.value
    confidence: str = "low"        # low | medium | high (of the static signal, not of impact)
    security_area: str = ""
    function: str = ""
    flow: list = field(default_factory=list)      # [{"file","line","code","role"}]
    snippet_sha256: str = ""
    potential_impact: str = ""
    demonstrated_impact: str = INSUFFICIENT
    preconditions: list = field(default_factory=list)
    limitations: list = field(default_factory=list)
    severity: dict = field(default_factory=dict)  # see agents.severity
    evidence_ids: list = field(default_factory=list)
    history: list = field(default_factory=list)
    reviewer: dict = field(default_factory=dict)
    # OSPH 2.0 — método Luna: ranking explicável, contexto e plano de investigação
    score: int = 0
    score_reasons: list = field(default_factory=list)
    next_steps: list = field(default_factory=list)
    context: dict = field(default_factory=dict)
    discard_reason: str = ""
    investigation_plan: dict = field(default_factory=dict)
    id: str = field(default_factory=lambda: new_id("F"))

    # ---------------------------------------------------------------- transitions
    def transition(self, new: str, justification: str, evidence: list[EvidenceRecord] | None = None,
                   researcher_confirmed: bool = False, actor: str = "osph") -> None:
        new = State(new).value
        ev = evidence or []
        kinds = {e.kind for e in ev}
        executed = [e for e in ev if e.executed]
        if not justification.strip():
            raise EvidenceError("Toda transição exige justificativa.")
        if new == "STATIC_SUPPORTED" and not (self.flow or "dataflow" in kinds or "manual_review" in kinds):
            raise EvidenceError("STATIC_SUPPORTED exige fluxo fonte→sink ou revisão manual registrada.")
        if new == "REPRODUCED":
            fails = [e for e in executed if e.kind == "test_run" and e.data.get("phase") == "before"
                     and e.data.get("exit_code") not in (0, None)]
            if not fails:
                raise EvidenceError("REPRODUCED exige teste executado de verdade que FALHOU antes do patch.")
        if new == "SECURITY_IMPACT_CONFIRMED":
            if RANK.get(self.state, 0) < RANK["REPRODUCED"]:
                raise EvidenceError("Impacto só pode ser confirmado depois de REPRODUCED.")
            if not researcher_confirmed:
                raise EvidenceError("Confirmação de impacto exige decisão explícita da pesquisadora.")
        if new == "PATCH_CREATED" and "patch" not in kinds:
            raise EvidenceError("PATCH_CREATED exige o arquivo de patch registrado (hash).")
        if new == "PATCH_VALIDATED":
            before = [e for e in executed if e.kind == "test_run" and e.data.get("phase") == "before"]
            after = [e for e in executed if e.kind == "test_run" and e.data.get("phase") == "after"]
            if not (before and after and before[-1].data.get("exit_code") not in (0, None)
                    and after[-1].data.get("exit_code") == 0):
                raise EvidenceError("PATCH_VALIDATED exige BEFORE=FAIL e AFTER=PASS executados.")
        self.history.append({"from": self.state, "to": new, "justification": justification,
                             "evidence": [e.id for e in ev], "actor": actor, "ts": now_iso()})
        for e in ev:
            if e.id not in self.evidence_ids:
                self.evidence_ids.append(e.id)
        self.state = new

    def downgrade(self, new: str, justification: str, actor: str = "reviewer") -> None:
        """Lowering confidence never needs new evidence, only a reason."""
        new = State(new).value
        self.history.append({"from": self.state, "to": new, "justification": justification,
                             "evidence": [], "actor": actor, "ts": now_iso()})
        self.state = new

    def reached(self, state: str) -> bool:
        """True only if the finding actually passed through `state` (history), and has not been
        downgraded to FALSE_POSITIVE / INSUFFICIENT_EVIDENCE afterwards."""
        if self.state in ("FALSE_POSITIVE", "INSUFFICIENT_EVIDENCE", "UNVERIFIED", "HYPOTHESIS"):
            return self.state == state
        return self.state == state or any(h.get("to") == state for h in self.history)

    def ref(self) -> str:
        return f"{self.file}:{self.line}"


@dataclass
class Investigation:
    project: str
    target: str
    session_id: str = ""
    source_type: str = ""
    id: str = field(default_factory=lambda: new_id("I"))
    created: str = field(default_factory=now_iso)
    state: str = "open"
    project_info: dict = field(default_factory=dict)
    scope: dict = field(default_factory=dict)
    program: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)
    evidence: list = field(default_factory=list)
    logs: list = field(default_factory=list)
    tests: dict = field(default_factory=dict)
    patch: dict = field(default_factory=dict)
    duplicates: dict = field(default_factory=dict)
    review: dict = field(default_factory=dict)
    steps_done: list = field(default_factory=list)
    files_analyzed: list = field(default_factory=list)
    limitations: list = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    discarded: list = field(default_factory=list)   # descartes com arquivo:linha e motivo
    poc_runs: list = field(default_factory=list)    # execuções locais reais (ou NOT RUN)
    focus: str = ""                 # finding id currently in focus

    # ---------------------------------------------------------------- helpers
    def add_evidence(self, rec: EvidenceRecord) -> EvidenceRecord:
        self.evidence.append(rec)
        return rec

    def evidence_by_ids(self, ids: list[str]) -> list[EvidenceRecord]:
        s = set(ids)
        return [e for e in self.evidence if e.id in s]

    def finding(self, fid: str | None = None) -> Finding | None:
        fid = fid or self.focus
        for f in self.findings:
            if f.id == fid:
                return f
        return self.top_finding()

    def top_finding(self) -> Finding | None:
        live = [f for f in self.findings if f.state not in ("FALSE_POSITIVE",)]
        if not live:
            return None
        return sorted(live, key=priority, reverse=True)[0]

    def mark_step(self, step: str) -> None:
        if step not in self.steps_done:
            self.steps_done.append(step)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Investigation":
        d = dict(d)
        findings = [Finding(**{k: v for k, v in f.items() if k in Finding.__dataclass_fields__})
                    for f in d.pop("findings", [])]
        evidence = [EvidenceRecord(**{k: v for k, v in e.items()
                                      if k in EvidenceRecord.__dataclass_fields__})
                    for e in d.pop("evidence", [])]
        inv = cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})
        inv.findings, inv.evidence = findings, evidence
        return inv

    def save(self, db) -> None:
        db.execute("INSERT OR REPLACE INTO investigations VALUES (?,?,?,?,?,?,?,?)",
                   (self.id, self.session_id, self.project, self.target, self.created, now_iso(),
                    self.state, json.dumps(self.to_dict(), ensure_ascii=False, default=str)))
        for f in self.findings:
            db.execute("INSERT OR REPLACE INTO findings VALUES (?,?,?,?)",
                       (f.id, self.id, f.state, json.dumps(asdict(f), ensure_ascii=False, default=str)))

    @classmethod
    def load(cls, db, inv_id: str) -> "Investigation | None":
        r = db.query("SELECT data_json FROM investigations WHERE id=?", (inv_id,))
        return cls.from_dict(json.loads(r[0]["data_json"])) if r else None
