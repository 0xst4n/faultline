"""Core Pydantic v2 domain models, CVSS 3.1 calculator, and stable hashing utilities."""

from __future__ import annotations

import hashlib
import math
from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


class SinkCategory(str, Enum):
    SQL_INJECTION = "sql_injection"
    COMMAND_EXECUTION = "command_execution"
    CODE_EVAL = "code_eval"
    SSRF_OUTBOUND = "ssrf_outbound"
    PATH_FILE_ACCESS = "path_file_access"
    DESERIALIZATION = "deserialization"
    TEMPLATE_INJECTION = "template_injection"
    XSS_DOM_SINK = "xss_dom_sink"
    XML_XXE = "xml_xxe"
    CRYPTO_AUTH = "crypto_auth"
    UNSAFE_MEMORY = "unsafe_memory"
    EXPRESSION_QUERY = "expression_query"
    OPEN_REDIRECT = "open_redirect"

    @property
    def label(self) -> str:
        return {
            self.SQL_INJECTION: "SQL / Query Execution",
            self.COMMAND_EXECUTION: "OS Command / Process Execution",
            self.CODE_EVAL: "Dynamic Code Evaluation",
            self.SSRF_OUTBOUND: "Outbound Network / SSRF",
            self.PATH_FILE_ACCESS: "Filesystem / Path Operation",
            self.DESERIALIZATION: "Deserialization / Unmarshaling",
            self.TEMPLATE_INJECTION: "Template Rendering / SSTI",
            self.XSS_DOM_SINK: "HTML / DOM Raw Sink (XSS)",
            self.XML_XXE: "XML / XSLT / XXE Parser",
            self.CRYPTO_AUTH: "Cryptography / Token / Auth Primitive",
            self.UNSAFE_MEMORY: "Unsafe Memory / Pointer Operation",
            self.EXPRESSION_QUERY: "User Expression / Filter / Regex Eval",
            self.OPEN_REDIRECT: "HTTP Redirect / Return-URL (Open Redirect)",
        }[self]

    @property
    def base_risk(self) -> int:
        return {
            self.COMMAND_EXECUTION: 100,
            self.CODE_EVAL: 98,
            self.DESERIALIZATION: 95,
            self.SQL_INJECTION: 92,
            self.TEMPLATE_INJECTION: 88,
            self.UNSAFE_MEMORY: 86,
            self.SSRF_OUTBOUND: 82,
            self.PATH_FILE_ACCESS: 80,
            self.XML_XXE: 78,
            self.EXPRESSION_QUERY: 76,
            self.CRYPTO_AUTH: 72,
            self.XSS_DOM_SINK: 70,
            self.OPEN_REDIRECT: 62,
        }[self]

    @property
    def cwe_hint(self) -> str:
        return {
            self.SQL_INJECTION: "CWE-89",
            self.COMMAND_EXECUTION: "CWE-78",
            self.CODE_EVAL: "CWE-94",
            self.SSRF_OUTBOUND: "CWE-918",
            self.PATH_FILE_ACCESS: "CWE-22",
            self.DESERIALIZATION: "CWE-502",
            self.TEMPLATE_INJECTION: "CWE-1336",
            self.XSS_DOM_SINK: "CWE-79",
            self.XML_XXE: "CWE-611",
            self.CRYPTO_AUTH: "CWE-327",
            self.UNSAFE_MEMORY: "CWE-119",
            self.EXPRESSION_QUERY: "CWE-917",
            self.OPEN_REDIRECT: "CWE-601",
        }[self]


class Symbol(BaseModel):
    id: int
    name: str
    qualified: str
    kind: str = "function"
    file: str
    start_line: int
    end_line: int
    signature: str = ""
    params: list[str] = Field(default_factory=list)
    is_entry_candidate: bool = False
    route_hint: Optional[str] = None
    decorators: list[str] = Field(default_factory=list)


class SinkSite(BaseModel):
    id: str
    category: SinkCategory
    file: str
    line: int
    symbol_id: Optional[int] = None
    symbol_name: str = ""
    callee: str = ""
    snippet: str = ""
    risk_score: int = 70
    tainted_params: list[str] = Field(default_factory=list)
    constant_only: bool = False


class GuardSite(BaseModel):
    file: str
    line: int
    symbol_id: Optional[int] = None
    kind: str  # auth | sanitize | csrf | rate_limit
    snippet: str = ""


class RouteMiddlewareRow(BaseModel):
    file: str
    line: int
    handler: str
    route: str
    methods: list[str] = Field(default_factory=list)
    middleware_or_decorators: list[str] = Field(default_factory=list)
    has_auth_guard: bool = False
    has_csrf_guard: bool = False


class BackwardPath(BaseModel):
    symbol_ids: list[int] = Field(default_factory=list)
    reaches_entry: bool = False
    entry_hint: Optional[str] = None
    guards_along_path: list[str] = Field(default_factory=list)


class SinkDossier(BaseModel):
    id: str
    title: str
    primary_category: SinkCategory
    risk_score: int
    sinks: list[SinkSite] = Field(default_factory=list)
    paths: list[BackwardPath] = Field(default_factory=list)
    involved_symbols: list[int] = Field(default_factory=list)
    involved_files: list[str] = Field(default_factory=list)


class CustomSinkSpec(BaseModel):
    symbol_or_pattern: str = ""
    category: str = "expression_query"
    reason: str = ""


class AuditTargets(BaseModel):
    auth_and_session: list[str] = Field(default_factory=list)
    public_and_cached_routes: list[str] = Field(default_factory=list)
    data_layer: list[str] = Field(default_factory=list)
    external_and_execution: list[str] = Field(default_factory=list)
    client_and_render: list[str] = Field(default_factory=list)
    infra_and_config: list[str] = Field(default_factory=list)


class HelperContract(BaseModel):
    symbol: str = ""
    file: str = ""
    line: int = 1
    guarantees: str = ""
    non_guarantees: str = ""


class HelperContractCatalog(BaseModel):
    contracts: list[HelperContract] = Field(default_factory=list)


class ThreatModel(BaseModel):
    markdown: str = ""
    system_summary: str = ""
    tenancy_model: str = "unknown"  # single_tenant | multi_tenant | unknown
    trusted_parties: list[str] = Field(default_factory=list)
    untrusted_parties: list[str] = Field(default_factory=list)
    auth_mechanisms: list[str] = Field(default_factory=list)
    high_value_assets: list[str] = Field(default_factory=list)
    out_of_scope: list[str] = Field(default_factory=list)
    custom_sinks: list[CustomSinkSpec] = Field(default_factory=list)
    custom_entry_patterns: list[str] = Field(default_factory=list)
    transport_packages: list[str] = Field(default_factory=list)
    persistence_packages: list[str] = Field(default_factory=list)
    audit_targets: AuditTargets = Field(default_factory=AuditTargets)
    helper_contracts: list[HelperContract] = Field(default_factory=list)


class SecurityInvariant(BaseModel):
    id: str = ""
    category: str = "other"
    statement: str = ""
    expected_control: str = ""
    scope_files: list[str] = Field(default_factory=list)
    reference_impl: str = ""
    severity_if_violated: str = "high"


class InvariantCatalog(BaseModel):
    invariants: list[SecurityInvariant] = Field(default_factory=list)


class CodeLocation(BaseModel):
    file: str = ""
    start_line: int = 1
    end_line: int = 1
    role: str = ""
    snippet: str = ""


class CandidateFinding(BaseModel):
    id: str = ""
    engine: str = ""  # sink_first | invariant | static_sec_iac | variant_sweep
    source_id: str = ""
    title: str = ""
    cwe: str = ""
    severity: str = "medium"
    confidence: str = "medium"
    file: str = ""
    line: int = 1
    summary: str = ""
    attack_path: list[str] = Field(default_factory=list)
    exploit_hypothesis: str = ""
    locations: list[CodeLocation] = Field(default_factory=list)

    def files(self) -> list[str]:
        s = set()
        if self.file:
            s.add(self.file)
        for loc in self.locations:
            if loc.file:
                s.add(loc.file)
        return sorted(s)


class ProsecutorBrief(BaseModel):
    exploitable: bool = False
    attacker_profile: str = ""
    entry_point: str = ""
    concrete_payload: str = ""
    step_by_step_trace: list[str] = Field(default_factory=list)
    guard_bypasses: list[str] = Field(default_factory=list)
    impact: str = ""
    poc_script_or_request: str = ""


class DefenderBrief(BaseModel):
    refuted: bool = False
    blocking_guards: list[str] = Field(default_factory=list)
    refute_citations: list[str] = Field(default_factory=list)
    path_infeasibility: str = ""
    framework_mitigations: str = ""
    remaining_risk: str = ""


class CourtVerdict(BaseModel):
    finding_id: str = ""
    verdict: str = "conditional"  # proven | likely | conditional | primitive | refuted | out_of_scope
    severity: str = "medium"
    cvss_vector: str = ""
    cvss_score: float = 0.0
    rationale: str = ""
    preconditions: str = ""
    refute_cite: str = ""
    poc_reproduction: str = ""
    remediation: str = ""
    prosecutor: Optional[ProsecutorBrief] = None
    defender: Optional[DefenderBrief] = None


class AttackChain(BaseModel):
    id: str = ""
    title: str = ""
    combined_severity: str = "high"
    finding_ids: list[str] = Field(default_factory=list)
    attacker_start: str = ""
    final_impact: str = ""
    steps: list[str] = Field(default_factory=list)
    combined_poc: str = ""


class BlackboardFact(BaseModel):
    kind: str = ""  # sanitizer | auth_middleware | trust_boundary | primitive | framework_fact
    key: str = ""
    detail: str = ""
    citation: str = ""


def severity_rank(s: str) -> int:
    return {
        "critical": 4,
        "high": 3,
        "medium": 2,
        "moderate": 2,
        "low": 1,
    }.get((s or "").strip().lower(), 0)


def short_hash(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8", errors="replace")
    return hashlib.sha256(data).hexdigest()[:16]


def stable_finding_id(file: str, line: int, cwe: str, title: str) -> str:
    bucket = max(0, line) // 10
    norm_file = file.replace("\\", "/")
    norm_cwe = (cwe or "").strip().upper()
    key = f"{norm_file}:{bucket}:{norm_cwe or title.lower()}"
    return f"FL-{short_hash(key)[:10].upper()}"


def cvss_base_score(vector: str) -> float:
    """Calculate CVSS v3.1 base score from a standard vector string."""
    v = (vector or "").strip()
    if v.startswith("CVSS:3.1/"):
        rest = v[len("CVSS:3.1/") :]
    elif v.startswith("CVSS:3.0/"):
        rest = v[len("CVSS:3.0/") :]
    else:
        return 0.0

    parts: dict[str, str] = {}
    for seg in rest.split("/"):
        if ":" not in seg:
            return 0.0
        k, val = seg.split(":", 1)
        parts[k] = val

    av_map = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
    ac_map = {"L": 0.77, "H": 0.44}
    ui_map = {"N": 0.85, "R": 0.62}
    cia_map = {"N": 0.0, "L": 0.22, "H": 0.56}

    try:
        av = av_map[parts["AV"]]
        ac = ac_map[parts["AC"]]
        ui = ui_map[parts["UI"]]
        scope_changed = {"U": False, "C": True}[parts["S"]]
        pr = {
            ("N", False): 0.85,
            ("N", True): 0.85,
            ("L", False): 0.62,
            ("L", True): 0.68,
            ("H", False): 0.27,
            ("H", True): 0.50,
        }[(parts["PR"], scope_changed)]
        c = cia_map[parts["C"]]
        i = cia_map[parts["I"]]
        a = cia_map[parts["A"]]
    except KeyError:
        return 0.0

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if not scope_changed:
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    if impact <= 0.0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    raw = (impact + exploitability) if not scope_changed else 1.08 * (impact + exploitability)
    raw = min(raw, 10.0)
    return min(10.0, math.ceil(raw * 10.0 - 1e-6) / 10.0)
