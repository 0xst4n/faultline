"""Tree-sitter AST Knowledge Graph, 12-Category Sink Detector, Argument-Aware Taint Filter,
Framework Route×Middleware Matrix Extractor, Security Guard Detector, IRIS Custom Sinks,
and Deterministic Secrets/IaC Scanner."""

from __future__ import annotations

import posixpath
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

from .index import RepoIndex
from .models import (
    CandidateFinding,
    CodeLocation,
    CustomSinkSpec,
    GuardSite,
    RouteMiddlewareRow,
    SinkCategory,
    SinkSite,
    Symbol,
    short_hash,
    stable_finding_id,
)

try:
    import tree_sitter as _ts
    from tree_sitter_language_pack import get_language as _ts_get_language

    def _ts_get_parser(lang: str):
        return _ts.Parser(_ts_get_language(lang))
except Exception:
    _ts_get_parser = None


FUNCTION_NODES = {
    "function_item",
    "function_definition",
    "function_declaration",
    "function_expression",
    "func_literal",
    "method_definition",
    "method_declaration",
    "arrow_function",
    "method",
    "singleton_method",
    "constructor_declaration",
}

CALLBACK_ENTRY_METHODS = {
    "get",
    "post",
    "put",
    "delete",
    "patch",
    "options",
    "all",
    "any",
    "handle",
    "handlefunc",
    "route",
    "on",
    "once",
    "subscribe",
}

CLASS_NODES = {
    "class_definition",
    "class_declaration",
    "struct_item",
    "impl_item",
    "interface_declaration",
    "class",
}

CALL_NODES = {
    "call_expression",
    "call",
    "method_invocation",
    "invocation_expression",
    "function_call_expression",
    "member_call_expression",
    "scoped_call_expression",
    "macro_invocation",
}

ROUTE_RE = re.compile(
    r"""(?i)(?:@(?:app|router|bp|blueprint|api|get|post|put|delete|patch|route|requestmapping|getmapping|postmapping|putmapping|deletemapping|httpget|httppost)\s*\([^)]*\)|#\[(?:get|post|put|delete|patch|route)\s*\([^)]*\)|(?:HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH)\s*\(\s*["']([^"']+)["'])"""
)

SINK_RULES: list[tuple[SinkCategory, str, re.Pattern[str]]] = [
    (
        SinkCategory.COMMAND_EXECUTION,
        "os_command",
        re.compile(r"(?i)\b(?:subprocess\.(?:Popen|run|call|check_output|check_call)|os\.(?:system|popen|exec\w*)|Command::new|exec\.Command|child_process\.(?:exec|execSync|spawn|spawnSync)|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|shell_exec|passthru|proc_open|system\s*\()"),
    ),
    (
        SinkCategory.CODE_EVAL,
        "code_eval",
        re.compile(r"(?i)(?:(?<!\.)(?<!->)(?<!::)\b(?:eval|exec)\s*\(|\b(?:new\s+Function\s*\(|vm\.runIn|compile\s*\([^)]*exec|__import__\s*\(|importlib\.import_module|ScriptEngine|GroovyShell|create_function\s*\())"),
    ),
    (
        SinkCategory.SQL_INJECTION,
        "sql_query",
        re.compile(r"(?i)(?:\.(?:execute|executemany|executescript|raw|query|queryRow|queryContext|execContext|createQuery|createNativeQuery|prepareStatement|OrderBy|GroupBy|Having|RawSQL|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(|\b(?:sq|squirrel|gorm)\.Expr\s*\(|(?:SELECT|INSERT|UPDATE|DELETE)\s+.*(?:\+|%s|\$\{|\{|\.format\())"),
    ),
    (
        SinkCategory.DESERIALIZATION,
        "deserialization",
        re.compile(r"(?i)\b(?:pickle\.loads?|cPickle\.loads?|yaml\.(?:load|unsafe_load)\s*\(|marshal\.loads?|shelve\.open|ObjectInputStream|readObject\s*\(|BinaryFormatter|unserialize\s*\(|node-serialize|gob\.NewDecoder|jsonpickle\.decode)"),
    ),
    (
        SinkCategory.TEMPLATE_INJECTION,
        "template_render",
        re.compile(r"(?i)\b(?:render_template_string|jinja2\.Template|Environment\s*\([^)]*autoescape\s*=\s*False|Template\s*\([^)]*\)\.render|Handlebars\.compile|ejs\.render|pug\.render|Velocity\.evaluate|template\.HTML\s*\()"),
    ),
    (
        SinkCategory.SSRF_OUTBOUND,
        "outbound_http",
        re.compile(r"(?i)\b(?:requests\.(?:get|post|put|delete|head|request)|urllib\.request\.urlopen|httpx\.(?:get|post|request|AsyncClient)|aiohttp\.ClientSession|http\.(?:Get|Post|NewRequest)|reqwest::(?:get|Client)|fetch\s*\(|axios\.(?:get|post|request)|curl_exec|HttpClient|WebClient|playwright|puppeteer)"),
    ),
    (
        SinkCategory.PATH_FILE_ACCESS,
        "file_path_op",
        re.compile(r"(?i)\b(?:send_file|send_from_directory|http\.Serve(?:File|Content)|res\.sendFile|os\.path\.join|filepath\.Join|path\.join|path\.resolve|fs\.(?:readFile|writeFile|createReadStream|unlink|rm|open)|std::fs::(?:read|write|File::open|remove_file)|ioutil\.Read(?:File|All)|io\.ReadAll|os\.(?:Open|ReadFile|WriteFile|Create)|file_get_contents|file_put_contents|include_once|require_once|ZipFile\.extractall|tarfile\.open|image\.New(?:RGBA|NRGBA))"),
    ),
    (
        SinkCategory.XSS_DOM_SINK,
        "raw_html_dom",
        re.compile(r"(?i)(?:dangerouslySetInnerHTML|\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\(|v-html\s*=|mark_safe\s*\(|\|\s*safe\b|bypassSecurityTrustHtml|res\.send\s*\(\s*[`'\" ]<)"),
    ),
    (
        SinkCategory.XML_XXE,
        "xml_parser",
        re.compile(r"(?i)\b(?:etree\.(?:parse|fromstring|XML)|xml\.dom\.minidom|lxml\.etree|DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|simplexml_load_string|DOMDocument|xslt)"),
    ),
    (
        SinkCategory.EXPRESSION_QUERY,
        "expr_eval",
        re.compile(r"(?i)\b(?:xpath\s*\(|jq\.|jsonpath|jmespath|cel\.|ognl|spel|SpelExpressionParser|mvel|RegExp\s*\(|re\.compile\s*\()"),
    ),
    (
        SinkCategory.CRYPTO_AUTH,
        "crypto_auth",
        re.compile(r"(?i)\b(?:jwt\.(?:decode|verify)|hashlib\.(?:md5|sha1)|math\.random|Math\.random|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false|danger_accept_invalid_certs|hmac\.compare_digest|bcrypt|argon2|pbkdf2)"),
    ),
    (
        SinkCategory.UNSAFE_MEMORY,
        "unsafe_memory",
        re.compile(r"(?:\bunsafe\s*\{|\b(?:strcpy|strcat|sprintf|vsprintf|gets|memcpy|memmove|scanf|sscanf)\s*\(|std::mem::transmute|from_raw_parts)"),
    ),
    (
        SinkCategory.OPEN_REDIRECT,
        "http_redirect",
        re.compile(r"(?i)(?:(?:response|res|resp|http|flask|shortcuts)\s*(?:\.|->)\s*redirect\s*\(|\b(?:http\.Redirect|HttpResponseRedirect|RedirectResponse|sendRedirect|redirect_to)\s*\(|withHeader\s*\(\s*['\"]Location['\"]|\bheader\s*\(\s*['\"]Location:)"),
    ),
]

GUARD_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "auth",
        re.compile(r"(?i)\b(?:login_required|require_auth|require_admin|require_role|require_permission|authenticate|authorize|is_authenticated|current_user|check_permission|has_role|@PreAuthorize|@Secured|Require(?:Auth|Admin|Client|Elevated\w*|User|Session|Token|Login|Role|Permission)|AuthMiddleware|verify_token|jwt_required|Depends\s*\(\s*get_current)\b"),
    ),
    (
        "sanitize",
        re.compile(r"(?i)\b(?:DOMPurify|bleach\.clean|html\.escape|escapeHtml|sanitize|shlex\.quote|escapeshellarg|secure_filename|filepath\.Clean|canonicalize|starts_with\s*\()\b"),
    ),
    (
        "csrf",
        re.compile(r"(?i)\b(?:csrf_protect|verify_csrf|SameSite|X-CSRF-Token|csurf|CSRFProtect|CrossOriginProtection)\b"),
    ),
    (
        "rate_limit",
        re.compile(r"(?i)\b(?:rate_limit|RateLimiter|throttle|limiter\.limit)\b"),
    ),
]

STATIC_SEC_IAC_RULES: list[tuple[str, str, str, str, Optional[str], re.Pattern[str]]] = [
    ("SEC-PRIVKEY", "Hardcoded Private Key Material", "CWE-798", "critical", None,
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("SEC-AWS", "Hardcoded AWS Access Key ID", "CWE-798", "high", None,
     re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("SEC-TOKEN", "Hardcoded Cloud / VCS / AI API Token", "CWE-798", "high", None,
     re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}|sk-[A-Za-z0-9]{32,}|xox[baprs]-[A-Za-z0-9-]{20,}|AIza[0-9A-Za-z\-_]{35})\b")),
    ("IAC-PRIV", "Privileged Container / Host Namespace Exposure", "CWE-250", "high", "docker",
     re.compile(r"(?i)(?:privileged\s*:\s*true|network_mode\s*:\s*host|pid\s*:\s*host|--privileged\b|/var/run/docker\.sock)")),
    ("IAC-CURLSH", "Unverified Remote Script Piped to Shell", "CWE-494", "medium", None,
     re.compile(r"(?i)(?:curl|wget)\s+[^\n|]+\|\s*(?:sh|bash)\b")),
    ("IAC-CORS", "Wildcard CORS with Credentials Enabled", "CWE-942", "high", None,
     re.compile(r"""(?i)(?:Access-Control-Allow-Origin[^\n]*\*[^\n]*Access-Control-Allow-Credentials|allow_origins\s*=\s*\[\s*["']\*["']\s*\].*allow_credentials\s*=\s*True)""")),
]


def is_doc_file(path: str) -> bool:
    low = path.lower()
    return low.endswith((".md", ".markdown", ".txt", ".rst", ".adoc", ".license")) or low == "license"


_SERVER_ONLY_SINK_CATS = {
    SinkCategory.SQL_INJECTION,
    SinkCategory.COMMAND_EXECUTION,
    SinkCategory.SSRF_OUTBOUND,
    SinkCategory.PATH_FILE_ACCESS,
    SinkCategory.DESERIALIZATION,
    SinkCategory.XML_XXE,
    SinkCategory.UNSAFE_MEMORY,
    SinkCategory.OPEN_REDIRECT,
}


def is_lock_or_manifest_file(path: str) -> bool:
    """Return True for dependency lockfiles, manifests, and pure data config files that are never executable code sinks."""
    low = path.lower()
    base = low.rsplit("/", 1)[-1]
    return (
        low.endswith((".lock", ".lockb", ".sum", ".mod", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg"))
        or base.endswith(("-lock.yaml", "-lock.yml", "-lock.json"))
    )


def is_browser_frontend_file(path: str) -> bool:
    """Return True for client-side browser UI files where server-only sink classes (SSRF, SQLi, FS) do not apply."""
    low = path.lower()
    if low.endswith((".vue", ".svelte", ".jsx", ".tsx")):
        return True
    wrapped = f"/{low}"
    if any(seg in wrapped for seg in ("/server/", "/backend/", "/cmd/", "/pkg/", "/internal/")):
        return False
    return any(
        seg in wrapped
        for seg in ("/frontend/", "/web/", "/client/", "/ui/", "/src/components/", "/src/views/", "/src/stores/", "/src/mixins/", "/public/js/", "/assets/js/", "/static/js/")
    )


def parse_sink_category(s: str) -> SinkCategory:
    m = {
        "sql": SinkCategory.SQL_INJECTION,
        "sqli": SinkCategory.SQL_INJECTION,
        "sql_injection": SinkCategory.SQL_INJECTION,
        "command": SinkCategory.COMMAND_EXECUTION,
        "cmd": SinkCategory.COMMAND_EXECUTION,
        "exec": SinkCategory.COMMAND_EXECUTION,
        "command_execution": SinkCategory.COMMAND_EXECUTION,
        "eval": SinkCategory.CODE_EVAL,
        "code": SinkCategory.CODE_EVAL,
        "code_eval": SinkCategory.CODE_EVAL,
        "ssrf": SinkCategory.SSRF_OUTBOUND,
        "http": SinkCategory.SSRF_OUTBOUND,
        "outbound": SinkCategory.SSRF_OUTBOUND,
        "ssrf_outbound": SinkCategory.SSRF_OUTBOUND,
        "path": SinkCategory.PATH_FILE_ACCESS,
        "file": SinkCategory.PATH_FILE_ACCESS,
        "fs": SinkCategory.PATH_FILE_ACCESS,
        "path_file_access": SinkCategory.PATH_FILE_ACCESS,
        "deser": SinkCategory.DESERIALIZATION,
        "deserialize": SinkCategory.DESERIALIZATION,
        "deserialization": SinkCategory.DESERIALIZATION,
        "template": SinkCategory.TEMPLATE_INJECTION,
        "ssti": SinkCategory.TEMPLATE_INJECTION,
        "template_injection": SinkCategory.TEMPLATE_INJECTION,
        "xss": SinkCategory.XSS_DOM_SINK,
        "dom": SinkCategory.XSS_DOM_SINK,
        "html": SinkCategory.XSS_DOM_SINK,
        "xss_dom_sink": SinkCategory.XSS_DOM_SINK,
        "xml": SinkCategory.XML_XXE,
        "xxe": SinkCategory.XML_XXE,
        "xml_xxe": SinkCategory.XML_XXE,
        "crypto": SinkCategory.CRYPTO_AUTH,
        "auth": SinkCategory.CRYPTO_AUTH,
        "crypto_auth": SinkCategory.CRYPTO_AUTH,
        "redirect": SinkCategory.OPEN_REDIRECT,
        "open_redirect": SinkCategory.OPEN_REDIRECT,
        "memory": SinkCategory.UNSAFE_MEMORY,
        "unsafe": SinkCategory.UNSAFE_MEMORY,
        "unsafe_memory": SinkCategory.UNSAFE_MEMORY,
    }
    return m.get((s or "").strip().lower(), SinkCategory.EXPRESSION_QUERY)


def _is_pure_literal_call(line: str) -> bool:
    """Argument-aware pre-LLM taint filter: returns True when a sink call only takes
    plain string/numeric/boolean literals with no variables, concatenation, or interpolation."""
    idx = line.find("(")
    ridx = line.rfind(")")
    if idx == -1 or ridx <= idx:
        return False
    args = line[idx + 1 : ridx].strip()
    if not args:
        return True
    # Dynamic interpolation or concatenation is NOT constant
    if any(tok in args for tok in ("+", "${", "%s", ".format(", "f\"", "f'", "`")):
        return False
    # Check if every comma-separated arg is a simple quoted string, number, bool, or keyword=literal
    for part in args.split(","):
        p = part.strip()
        if "=" in p and not p.startswith(("'", '"')):
            p = p.split("=", 1)[1].strip()
        if not p:
            continue
        if re.fullmatch(r"""(?:"[^"{}$%]*"|'[^'{}$%]*'|\d+(?:\.\d+)?|True|False|true|false|None|null)""", p):
            continue
        return False
    return True


@dataclass
class KnowledgeGraph:
    symbols: list[Symbol] = field(default_factory=list)
    symbols_by_name: dict[str, list[int]] = field(default_factory=lambda: defaultdict(list))
    symbols_by_file: dict[str, list[int]] = field(default_factory=lambda: defaultdict(list))
    raw_calls: list[set[str]] = field(default_factory=list)
    callees: list[list[int]] = field(default_factory=list)
    callers: list[list[int]] = field(default_factory=list)
    references: dict[str, list[tuple[str, int]]] = field(default_factory=lambda: defaultdict(list))
    sinks: list[SinkSite] = field(default_factory=list)
    guards: list[GuardSite] = field(default_factory=list)
    route_matrix: list[RouteMiddlewareRow] = field(default_factory=list)
    file_imports: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    filtered_constant_sinks: int = 0

    @classmethod
    def build(cls, index: RepoIndex) -> "KnowledgeGraph":
        kg = cls()
        parsers: dict[str, object] = {}
        dir_files: dict[str, list[str]] = defaultdict(list)
        for fe in index.files:
            d = posixpath.dirname(fe.path)
            if d:
                dir_files[d].append(fe.path)

        for fe in index.files:
            text = index.read_text(fe.path)
            lines = text.splitlines()

            if _ts_get_parser is not None and fe.lang != "other":
                parser = parsers.get(fe.lang)
                if parser is None:
                    try:
                        parser = _ts_get_parser(fe.lang)
                        parsers[fe.lang] = parser
                    except Exception:
                        parser = False
                        parsers[fe.lang] = parser
                if parser:
                    try:
                        tree = parser.parse(text.encode("utf-8", errors="replace"))
                        _extract_ast(kg, fe.path, text.encode("utf-8", errors="replace"), lines, tree.root_node)
                    except Exception:
                        pass

            if not is_doc_file(fe.path):
                kg.file_imports[fe.path] = _resolve_local_imports(index, dir_files, fe.path, text)
                if not is_lock_or_manifest_file(fe.path):
                    _scan_sinks_and_guards(kg, fe.path, lines)

        kg._resolve_call_graph()
        kg._build_route_matrix(index)
        return kg

    def symbol_at(self, file: str, line: int) -> Optional[int]:
        ids = self.symbols_by_file.get(file)
        if not ids:
            return None
        matches = [sid for sid in ids if self.symbols[sid].start_line <= line <= self.symbols[sid].end_line]
        if not matches:
            return None
        return min(matches, key=lambda sid: self.symbols[sid].end_line - self.symbols[sid].start_line)

    def label(self, sym_id: int) -> str:
        s = self.symbols[sym_id]
        route = f" [ENTRY: {s.route_hint}]" if s.route_hint else ""
        return f"{s.qualified} ({s.file}:{s.start_line}-{s.end_line}){route}"

    def _resolve_call_graph(self) -> None:
        n = len(self.symbols)
        self.callees = [[] for _ in range(n)]
        self.callers = [[] for _ in range(n)]
        # Build reverse-import map so base classes / dispatchers can resolve methods in subclasses that import them
        reverse_imports: dict[str, set[str]] = defaultdict(set)
        for src, targets in self.file_imports.items():
            for dst in targets:
                reverse_imports[dst].add(src)

        for caller_id in range(n):
            caller_file = self.symbols[caller_id].file
            imported = self.file_imports.get(caller_file, set())
            importers = reverse_imports.get(caller_file, set())
            resolved: set[int] = set()
            for cname in self.raw_calls[caller_id]:
                cands = self.symbols_by_name.get(cname, [])
                same = [i for i in cands if i != caller_id and self.symbols[i].file == caller_file]
                if same:
                    resolved.update(same)
                    continue
                if imported:
                    imp_hits = [i for i in cands if i != caller_id and self.symbols[i].file in imported]
                    if imp_hits:
                        resolved.update(imp_hits[:12])
                        continue
                if len(cands) <= 6:
                    resolved.update(i for i in cands if i != caller_id)
                elif importers:
                    sub_hits = [i for i in cands if i != caller_id and self.symbols[i].file in importers]
                    if sub_hits:
                        resolved.update(sub_hits[:12])
            for target in sorted(resolved):
                self.callees[caller_id].append(target)
                self.callers[target].append(caller_id)

    def _build_route_matrix(self, index: RepoIndex) -> None:
        """Build a framework-aware Route × Middleware matrix for Invariant-First hunting.

        Combines:
        1. Decorator/annotation-based entry symbols (FastAPI, Flask, Spring, Axum, etc.)
        2. Imperative route registrations (Go Gin/Echo/Chi/net/http, Express/Hono, Rails, etc.)
           including group prefix and group `.Use(...)` middleware tracking.
        """
        auth_re = GUARD_RULES[0][1]
        csrf_re = GUARD_RULES[2][1]
        seen_routes: set[tuple[str, int, str]] = set()

        for s in self.symbols:
            if not s.is_entry_candidate:
                continue
            body_preview = ""
            try:
                body_preview = index.numbered_lines(s.file, s.start_line, min(s.end_line, s.start_line + 30))
            except Exception:
                pass
            combined = "\n".join(s.decorators) + "\n" + s.signature + "\n" + body_preview
            methods = sorted(set(re.findall(r"\b(GET|POST|PUT|DELETE|PATCH|OPTIONS)\b", combined, re.I)))
            methods = [m.upper() for m in methods] or ["ANY"]
            route_str = s.route_hint or s.qualified
            key = (s.file, s.start_line, route_str)
            seen_routes.add(key)
            self.route_matrix.append(
                RouteMiddlewareRow(
                    file=s.file,
                    line=s.start_line,
                    handler=s.qualified,
                    route=route_str,
                    methods=methods,
                    middleware_or_decorators=s.decorators,
                    has_auth_guard=bool(auth_re.search(combined)),
                    has_csrf_guard=bool(csrf_re.search(combined)),
                )
            )

        # Imperative route registration extraction (Go Gin/Echo/Chi/net/http, Express/Koa/Hono, etc.)
        group_re = re.compile(
            r"""(?P<var>[A-Za-z_]\w*)\s*:?=\s*(?P<parent>[A-Za-z_]\w*)\.(?:Group|Route)\s*\(\s*["'](?P<prefix>[^"']*)["'](?P<rest>[^)]*)\)"""
        )
        use_re = re.compile(r"""(?P<var>[A-Za-z_]\w*)\.Use\s*\((?P<mw>.+)\)""")
        imp_route_re = re.compile(
            r"""(?<!axios)(?<!http)(?<!client)(?<!requests)(?<!session)\b(?P<var>[A-Za-z_]\w*)\.(?P<method>GET|POST|PUT|DELETE|PATCH|OPTIONS|Any|Handle|HandleFunc|Get|Post|Put|Delete|Patch|get|post|put|delete|patch)\s*\(\s*["'](?P<path>/[^"']*|)["'](?:\s*,\s*(?P<args>[^)\n]+))?"""
        )
        router_var_re = re.compile(
            r"(?i)^(?:app|router|r|g|e|mux|srv|server|api|bp|route\w*|group\w*|sub\w*|v\d+|public|private|admin|auth\w*|user\w*|client\w*|plugin\w*|msg\w*|message\w*|elevated\w*|optional\w*|protected\w*|internal\w*|webhook\w*)$"
        )
        non_prod_re = re.compile(r"(?i)(?:^|/)(?:examples?|testing|mocks?|fixtures?|testdata)/")

        for fe in index.files:
            if fe.lang in ("other", "json", "yaml", "toml") or is_doc_file(fe.path):
                continue
            if non_prod_re.search(fe.path):
                continue
            lines = index.read_text(fe.path).splitlines()
            group_prefix: dict[str, str] = {}
            group_mw: dict[str, list[str]] = {}
            for lineno, raw_line in enumerate(lines, 1):
                line = raw_line.strip()
                if not line or line.startswith(("//", "#", "/*", "*")):
                    continue
                gm = group_re.search(line)
                if gm:
                    var = gm.group("var")
                    parent = gm.group("parent")
                    prefix = (group_prefix.get(parent, "").rstrip("/") + "/" + gm.group("prefix").lstrip("/")).rstrip("/") or "/"
                    group_prefix[var] = prefix
                    mws = list(group_mw.get(parent, []))
                    rest = gm.group("rest").strip().lstrip(",").strip()
                    if rest:
                        mws.append(rest[:100])
                    group_mw[var] = mws
                    continue
                um = use_re.search(line)
                if um:
                    var = um.group("var")
                    group_mw.setdefault(var, []).append(um.group("mw").strip()[:100])
                    continue
                rm = imp_route_re.search(line)
                if rm:
                    var = rm.group("var")
                    raw_method = rm.group("method")
                    raw_path = rm.group("path")
                    # Avoid matching Python dict.get("/") or similar non-router receivers on lowercase methods
                    if raw_method.islower() and var not in group_prefix and var not in group_mw and not router_var_re.match(var):
                        continue
                    # Empty path is only valid on a known group prefix (e.g. userGroup.POST("", h.Create))
                    if not raw_path and var not in group_prefix:
                        continue
                    method = raw_method.upper()
                    if method in ("ANY", "HANDLE", "HANDLEFUNC"):
                        method = "ANY"
                    base_p = group_prefix.get(var, "")
                    full_path = (base_p.rstrip("/") + "/" + raw_path.lstrip("/")) if base_p else raw_path
                    full_path = full_path.rstrip("/") or "/"
                    if not full_path.startswith("/"):
                        full_path = "/" + full_path
                    args_str = (rm.group("args") or "").strip()
                    parts = [p.strip() for p in args_str.split(",") if p.strip()]
                    handler_name = parts[-1][:80] if parts else f"{fe.path}:{lineno}"
                    inline_mw = parts[:-1]
                    all_mw = list(group_mw.get(var, [])) + inline_mw
                    combined_mw = " ".join(all_mw) + " " + line
                    key = (fe.path, lineno, f"{method} {full_path}")
                    if key in seen_routes:
                        continue
                    seen_routes.add(key)
                    self.route_matrix.append(
                        RouteMiddlewareRow(
                            file=fe.path,
                            line=lineno,
                            handler=handler_name,
                            route=full_path,
                            methods=[method],
                            middleware_or_decorators=all_mw[:8],
                            has_auth_guard=bool(auth_re.search(combined_mw)),
                            has_csrf_guard=bool(csrf_re.search(combined_mw)),
                        )
                    )
                    # Connect referenced handler symbol as an entry candidate for Stage 1 backward slicing
                    leaf = re.split(r"[.(]", handler_name.strip().rstrip(")"))[-1].strip()
                    if leaf and leaf in self.symbols_by_name and len(self.symbols_by_name[leaf]) <= 3:
                        for sid in self.symbols_by_name[leaf]:
                            sym = self.symbols[sid]
                            if not sym.is_entry_candidate:
                                sym.is_entry_candidate = True
                                sym.route_hint = f"{method} {full_path}"

    def inject_custom_sinks(self, index: RepoIndex, specs: list[CustomSinkSpec]) -> int:
        """IRIS-style neuro-symbolic feedback: inject LLM-inferred custom sink wrappers."""
        added = 0
        existing = {(s.file, s.line) for s in self.sinks}
        for spec in specs:
            pat = spec.symbol_or_pattern.strip()
            if len(pat) < 3:
                continue
            cat = parse_sink_category(spec.category)
            short = re.split(r"[.:/]", pat)[-1]
            hits = list(self.references.get(short, []))
            if not hits:
                for fe in index.files:
                    if is_doc_file(fe.path) or is_lock_or_manifest_file(fe.path):
                        continue
                    if cat in _SERVER_ONLY_SINK_CATS and is_browser_frontend_file(fe.path):
                        continue
                    for idx, line in enumerate(index.read_text(fe.path).splitlines(), 1):
                        if pat in line:
                            hits.append((fe.path, idx))
                            if len(hits) >= 40:
                                break
                    if len(hits) >= 40:
                        break
            for file, line in hits:
                if is_doc_file(file) or is_lock_or_manifest_file(file) or (file, line) in existing:
                    continue
                if cat in _SERVER_ONLY_SINK_CATS and is_browser_frontend_file(file):
                    continue
                existing.add((file, line))
                lines = index.read_text(file).splitlines()
                snippet = lines[line - 1].strip()[:180] if 0 < line <= len(lines) else pat
                sym_id = self.symbol_at(file, line)
                sym_name = self.symbols[sym_id].qualified if sym_id is not None else f"<module:{file}>"
                self.sinks.append(
                    SinkSite(
                        id=f"CSNK-{short_hash(f'{file}:{line}:{pat}')[:8]}",
                        category=cat,
                        file=file,
                        line=line,
                        symbol_id=sym_id,
                        symbol_name=sym_name,
                        callee=f"custom:{pat}",
                        snippet=snippet,
                        risk_score=cat.base_risk + 10,
                    )
                )
                added += 1
        return added

    def inject_custom_entries(self, index: RepoIndex, patterns: list[str]) -> int:
        """Generalized IRIS feedback: dynamically promote LLM-discovered non-HTTP / framework-specific
        entry points (WebSockets, RPC, GraphQL, event listeners, custom controllers) into AST entries
        and the Route × Middleware matrix without hardcoded framework keywords."""
        added = 0
        existing_routes = {(r.file, r.line) for r in self.route_matrix}
        auth_re = GUARD_RULES[0][1]
        csrf_re = GUARD_RULES[2][1]

        for raw_pat in patterns:
            pat = (raw_pat or "").strip()
            if len(pat) < 3:
                continue
            pat_hits = 0
            for fe in index.files:
                if fe.lang == "other" or is_doc_file(fe.path) or is_lock_or_manifest_file(fe.path) or is_browser_frontend_file(fe.path):
                    continue
                lines = index.read_text(fe.path).splitlines()
                file_syms = [self.symbols[sid] for sid in self.symbols_by_file.get(fe.path, [])]
                for idx, line in enumerate(lines, 1):
                    if pat not in line:
                        continue
                    trimmed = line.strip()
                    if not trimmed or trimmed.startswith(("//", "#", "/*", "*")):
                        continue
                    # Attach to enclosing symbol, or to the method/function immediately below a decorator
                    sym_id = self.symbol_at(fe.path, idx)
                    if sym_id is None:
                        near = [s for s in file_syms if idx <= s.start_line <= idx + 6]
                        if near:
                            sym_id = min(near, key=lambda s: s.start_line).id
                    if sym_id is not None:
                        sym = self.symbols[sym_id]
                        if not sym.is_entry_candidate:
                            sym.is_entry_candidate = True
                            sym.route_hint = sym.route_hint or f"iris:{pat}"
                            added += 1
                        key = (fe.path, sym.start_line)
                        if key not in existing_routes:
                            existing_routes.add(key)
                            body = "\n".join(lines[max(0, sym.start_line - 5) : min(len(lines), sym.end_line)])
                            self.route_matrix.append(
                                RouteMiddlewareRow(
                                    file=fe.path,
                                    line=sym.start_line,
                                    handler=sym.qualified,
                                    route=trimmed[:100],
                                    methods=["EVENT"],
                                    middleware_or_decorators=list(sym.decorators) or [trimmed[:80]],
                                    has_auth_guard=bool(auth_re.search(body)),
                                    has_csrf_guard=bool(csrf_re.search(body)),
                                )
                            )
                    else:
                        key = (fe.path, idx)
                        if key not in existing_routes:
                            existing_routes.add(key)
                            body = "\n".join(lines[max(0, idx - 2) : min(len(lines), idx + 25)])
                            self.route_matrix.append(
                                RouteMiddlewareRow(
                                    file=fe.path,
                                    line=idx,
                                    handler=f"{fe.path.rsplit('/', 1)[-1]}:{idx}",
                                    route=trimmed[:100],
                                    methods=["EVENT"],
                                    middleware_or_decorators=[trimmed[:80]],
                                    has_auth_guard=bool(auth_re.search(body)),
                                    has_csrf_guard=bool(csrf_re.search(body)),
                                )
                            )
                            added += 1
                    pat_hits += 1
                    if pat_hits >= 80:
                        break
                if pat_hits >= 80:
                    break
        return added


def _node_text(node, src_bytes: bytes) -> str:
    return src_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _extract_name(node, src_bytes: bytes) -> Optional[str]:
    n = node.child_by_field_name("name")
    if n is not None:
        t = _node_text(n, src_bytes).strip()
        if t:
            return t
    decl = node.child_by_field_name("declarator")
    if decl is not None:
        inner = decl.child_by_field_name("declarator")
        if inner is not None:
            t = _node_text(inner, src_bytes).strip()
            if t:
                return t
        t = _node_text(decl, src_bytes).strip()
        if t and len(t) < 80:
            return t.split("(", 1)[0].strip()
    return None


def _extract_params(sig: str) -> list[str]:
    m = re.search(r"\(([^)]*)\)", sig)
    if not m:
        return []
    params = []
    for raw in m.group(1).split(","):
        tok = raw.strip().split("=")[0].split(":")[0].strip().lstrip("*&")
        tok = tok.split()[-1] if tok else ""
        if tok and tok not in ("self", "cls", "this") and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tok):
            params.append(tok)
    return params


def _detect_entry_hint(
    name: str,
    decorators: list[str],
    sig: str,
    prev_text: str,
    cur_cls: Optional[str] = None,
) -> tuple[bool, Optional[str]]:
    combined = "\n".join(decorators) + "\n" + prev_text + "\n" + sig
    m = ROUTE_RE.search(combined)
    if m:
        return True, m.group(0)[:80]
    low = name.lower()
    if (
        low in ("main", "servehttp", "do_get", "do_post", "doget", "dopost")
        or low.startswith(("handle_", "api_", "route_", "serve_"))
        or low.endswith(("_handler", "handler"))
    ):
        return True, f"handler:{name}"
    # Convention-based MVC / RPC controller methods (PHP, Rails, Spring, ASP.NET, NestJS)
    if (
        cur_cls
        and cur_cls.lower().endswith(("controller", "procedure", "resource", "endpoint"))
        and not name.startswith("_")
        and not re.match(r"^\s*(?:private|protected)\b", sig)
    ):
        return True, f"mvc:{cur_cls}.{name}"
    return False, None


def _synthetic_callback_entry(node, src_bytes: bytes) -> Optional[tuple[str, str]]:
    """Synthesize a named entry symbol for anonymous route/event handler callbacks
    (e.g. `router.get('/path', async (req, res) => ...)` or `socket.on('evt', ...)`)."""
    if node.end_point[0] - node.start_point[0] < 1:
        return None
    parent = getattr(node, "parent", None)
    if parent is None:
        return None
    if parent.type in ("arguments", "argument_list", "parenthesized_expression"):
        call_node = getattr(parent, "parent", None)
    else:
        call_node = parent
    if call_node is None or call_node.type not in CALL_NODES:
        return None

    fn_node = (
        call_node.child_by_field_name("function")
        or call_node.child_by_field_name("method")
        or call_node.child_by_field_name("name")
        or (call_node.children[0] if call_node.children else None)
    )
    if fn_node is None:
        return None
    raw_fn = _node_text(fn_node, src_bytes).strip()
    if not raw_fn or len(raw_fn) > 120:
        return None
    # Skip obvious outbound HTTP clients (axios.get, http.get, client.post, etc.)
    low_fn = raw_fn.lower()
    if any(low_fn.startswith(p) for p in ("axios.", "http.", "https.", "fetch.", "requests.", "client.", "got.", "superagent.")):
        return None
    leaf = re.split(r"[.:>\s]", raw_fn)[-1].lower()
    if leaf not in CALLBACK_ENTRY_METHODS:
        return None

    # Find first quoted string literal argument (route path or event name)
    call_head = _node_text(call_node, src_bytes)[:240]
    m = re.search(r"""\(\s*["'`]([^"'`\n]{1,100})["'`]""", call_head)
    if not m:
        return None
    arg = m.group(1).strip()
    if not arg:
        return None
    # For HTTP verb methods, require a path-like string starting with '/'
    if leaf in ("get", "post", "put", "delete", "patch", "options", "all", "any", "route") and not arg.startswith("/"):
        return None
    slug = re.sub(r"[^A-Za-z0-9_]+", "_", arg).strip("_")[:48] or "root"
    hint_kind = "EVENT" if leaf in ("on", "once", "subscribe") else leaf.upper()
    return f"{leaf}_{slug}", f"{hint_kind} {arg}"


def _extract_ast(kg: KnowledgeGraph, file: str, src_bytes: bytes, lines: list[str], root) -> None:
    stack: list[tuple[object, Optional[int], Optional[str]]] = [(root, None, None)]
    while stack:
        node, cur_sym, cur_cls = stack.pop()
        kind = node.type

        if kind in CLASS_NODES:
            cname = _extract_name(node, src_bytes)
            if not cname:
                tnode = node.child_by_field_name("type")
                if tnode is not None:
                    cname = _node_text(tnode, src_bytes).strip()
            if cname:
                cur_cls = cname

        if kind in FUNCTION_NODES:
            name = _extract_name(node, src_bytes)
            synth_hint: Optional[str] = None
            if not name and kind in ("arrow_function", "function_expression", "func_literal"):
                synth = _synthetic_callback_entry(node, src_bytes)
                if synth:
                    name, synth_hint = synth
            if name:
                start_line = node.start_point[0] + 1
                end_line = node.end_point[0] + 1
                qualified = f"{cur_cls}.{name}" if (cur_cls and not synth_hint) else name
                sig = lines[start_line - 1].strip()[:160] if 0 < start_line <= len(lines) else ""
                prev_slice = lines[max(0, start_line - 5) : max(0, start_line - 1)]
                decorators = [l.strip()[:120] for l in prev_slice if l.strip().startswith(("@", "#[", "["))]
                if synth_hint:
                    is_entry, route_hint = True, synth_hint
                else:
                    is_entry, route_hint = _detect_entry_hint(name, decorators, sig, "\n".join(prev_slice), cur_cls=cur_cls)
                sym_id = len(kg.symbols)
                kg.symbols.append(
                    Symbol(
                        id=sym_id,
                        name=name,
                        qualified=qualified,
                        kind="handler" if synth_hint else ("method" if cur_cls else "function"),
                        file=file,
                        start_line=start_line,
                        end_line=end_line,
                        signature=sig,
                        params=_extract_params(sig),
                        is_entry_candidate=is_entry,
                        route_hint=route_hint,
                        decorators=decorators,
                    )
                )
                kg.raw_calls.append(set())
                kg.symbols_by_name[name].append(sym_id)
                if qualified != name:
                    kg.symbols_by_name[qualified].append(sym_id)
                kg.symbols_by_file[file].append(sym_id)
                cur_sym = sym_id
        elif kind in CALL_NODES:
            fn_node = (
                node.child_by_field_name("function")
                or node.child_by_field_name("method")
                or node.child_by_field_name("name")
                or (node.children[0] if node.children else None)
            )
            if fn_node is not None:
                raw = _node_text(fn_node, src_bytes).strip()
                if 0 < len(raw) <= 160:
                    short = re.split(r"[.:>\s]", raw)[-1].rstrip("!")
                    if len(short) >= 2 and re.fullmatch(r"[A-Za-z0-9_]+", short):
                        if cur_sym is not None:
                            kg.raw_calls[cur_sym].add(short)
                            # Preserve qualified `Class.method` or `this.method` -> `CurClass.method` edges
                            if "." in raw:
                                recv = raw.rsplit(".", 1)[0].split()[-1]
                                if recv in ("this", "self", "cls") and cur_cls:
                                    kg.raw_calls[cur_sym].add(f"{cur_cls}.{short}")
                                elif re.fullmatch(r"[A-Z][A-Za-z0-9_]*", recv):
                                    kg.raw_calls[cur_sym].add(f"{recv}.{short}")
                        refs = kg.references[short]
                        if len(refs) < 200:
                            refs.append((file, node.start_point[0] + 1))

        for ch in reversed(node.children):
            stack.append((ch, cur_sym, cur_cls))


_LOCAL_JS_IMPORT_RE = re.compile(
    r"""(?:require\s*\(\s*["'](\.[^"'\n]+)["']\s*\)|from\s+["'](\.[^"'\n]+)["'])"""
)
_PY_IMPORT_RE = re.compile(
    r"""^\s*(?:from\s+(\.+[A-Za-z0-9_.]*|[A-Za-z_][A-Za-z0-9_.]*)\s+import\b|import\s+([A-Za-z_][A-Za-z0-9_.]*))""",
    re.M,
)
_GO_IMPORT_RE = re.compile(r"""^\s*(?:[A-Za-z_]\w*\s+)?"([^"\n]+/[^"\n]+)"\s*$""", re.M)


def _resolve_local_imports(
    index: RepoIndex,
    dir_files: dict[str, list[str]],
    file_path: str,
    text: str,
) -> set[str]:
    """Deterministically resolve intra-repo imports (JS/TS relative, Python module, Go package dir)."""
    targets: set[str] = set()
    cur_dir = posixpath.dirname(file_path)
    low = file_path.lower()

    if low.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue")):
        for m in _LOCAL_JS_IMPORT_RE.finditer(text[:30_000]):
            spec = m.group(1) or m.group(2)
            if not spec:
                continue
            base = posixpath.normpath(posixpath.join(cur_dir, spec)) if cur_dir else posixpath.normpath(spec)
            for cand in (
                base,
                f"{base}.js",
                f"{base}.ts",
                f"{base}.mjs",
                f"{base}.cjs",
                f"{base}.jsx",
                f"{base}.tsx",
                f"{base}/index.js",
                f"{base}/index.ts",
            ):
                if cand != file_path and index.get(cand) is not None:
                    targets.add(cand)
                    break
    elif low.endswith(".py"):
        for m in _PY_IMPORT_RE.finditer(text[:30_000]):
            mod = m.group(1) or m.group(2)
            if not mod:
                continue
            if mod.startswith("."):
                dots = len(mod) - len(mod.lstrip("."))
                rel = mod.lstrip(".").replace(".", "/")
                base_dir = cur_dir
                for _ in range(max(0, dots - 1)):
                    base_dir = posixpath.dirname(base_dir)
                base = posixpath.normpath(posixpath.join(base_dir, rel)) if rel else base_dir
            else:
                base = mod.replace(".", "/")
            for cand in (f"{base}.py", f"{base}/__init__.py"):
                if cand != file_path and index.get(cand) is not None:
                    targets.add(cand)
                    break
    elif low.endswith(".go"):
        for m in _GO_IMPORT_RE.finditer(text[:15_000]):
            pkg_path = m.group(1)
            parts = pkg_path.split("/")
            # Match trailing repo directory suffixes (e.g. "github.com/org/repo/server/auth" -> "server/auth")
            for k in range(1, min(len(parts), 5) + 1):
                suffix = "/".join(parts[-k:])
                if suffix in dir_files:
                    for f in dir_files[suffix]:
                        if f != file_path and f.endswith(".go"):
                            targets.add(f)
                    break
    return targets


_INPUT_SOURCE_RE = re.compile(
    r"""(?:\b(?:req|request)\.(?:query|body|params|headers|cookies|args|form|json|data|GET|POST|get\s*\()|\b(?:ctx|c)\.(?:Query|Param|PostForm|GetHeader|ShouldBind|BindJSON)\b|\br\.(?:URL|Header|FormValue|PathValue)\b|\b(?:process\.env|os\.environ)\b|\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b|->request->(?:get\w+|getValues|getJson|getUri)\s*\(|\bsession_get\s*\()"""
)
_ASSIGN_RE = re.compile(
    r"""^(?:(?:const|let|var|final|auto)\s+)?(?P<lhs>\{[^}=]{1,120}\}|\[[^\]=]{1,120}\]|\$?[A-Za-z_][A-Za-z0-9_]*(?:\s*,\s*\$?[A-Za-z_][A-Za-z0-9_]*)*)\s*:?=\s*(?P<rhs>.+)$"""
)
_SAFE_STATIC_REDIRECT_RE = re.compile(
    r"""(?i)(?:redirect|withHeader|header)\s*\(\s*(?:['"][^'"]*['"]|\$this->helper->url->to\s*\(|url_for\s*\(|reverse\s*\(|route\s*\(|path\s*\(|['"]Location['"]\s*,\s*['"][^'"]*['"])"""
)


def _is_safe_static_redirect(line: str) -> bool:
    """Drop redirects targeting only compile-time string literals or internal route-builder helpers."""
    if _is_pure_literal_call(line):
        return True
    if _SAFE_STATIC_REDIRECT_RE.search(line):
        # Keep if the line also concatenates a dynamic variable or interpolates input
        if not re.search(r"""(?:\.\s*\$|\+\s*[A-Za-z_$]|\$\{|\$_(?:GET|POST|REQUEST))""", line):
            return True
    return False
_MUTATE_RE = re.compile(
    r"""^(?P<var>[A-Za-z_][A-Za-z0-9_]*)\.(?:push|append|extend|unshift|insert|add|set|concat)\s*\((?P<args>.+)\)"""
)
_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")


def _compute_symbol_taint_map(sym: Symbol, lines: list[str]) -> dict[int, set[str]]:
    """Lightweight intra-procedural def-use taint propagation from parameters and HTTP input sources
    through local assignments, destructuring, and collection mutations."""
    tainted: set[str] = set(sym.params)
    by_line: dict[int, set[str]] = {}
    lo = max(1, sym.start_line)
    hi = min(len(lines), sym.end_line)

    for ln in range(lo, hi + 1):
        trimmed = lines[ln - 1].strip()
        by_line[ln] = set(tainted)
        if not trimmed or trimmed.startswith(("//", "#", "/*", "*")):
            continue
        am = _ASSIGN_RE.match(trimmed)
        if am:
            rhs = am.group("rhs")
            rhs_idents = set(_IDENT_RE.findall(rhs))
            if (rhs_idents & tainted) or _INPUT_SOURCE_RE.search(rhs):
                for v in _IDENT_RE.findall(am.group("lhs")):
                    if v not in ("const", "let", "var", "_", "err", "error", "ok"):
                        tainted.add(v)
                by_line[ln] = set(tainted)
            continue
        mm = _MUTATE_RE.match(trimmed)
        if mm:
            arg_idents = set(_IDENT_RE.findall(mm.group("args")))
            if (arg_idents & tainted) or _INPUT_SOURCE_RE.search(mm.group("args")):
                tainted.add(mm.group("var"))
                by_line[ln] = set(tainted)
    return by_line


def _scan_sinks_and_guards(kg: KnowledgeGraph, file: str, lines: list[str]) -> None:
    taint_cache: dict[int, dict[int, set[str]]] = {}
    for idx, raw_line in enumerate(lines, 1):
        trimmed = raw_line.strip()
        if not trimmed or trimmed.startswith(("//", "#", "/*", "*")):
            continue

        for gkind, gre in GUARD_RULES:
            if gre.search(trimmed):
                kg.guards.append(
                    GuardSite(
                        file=file,
                        line=idx,
                        symbol_id=kg.symbol_at(file, idx),
                        kind=gkind,
                        snippet=trimmed[:140],
                    )
                )
                break

        frontend_file = is_browser_frontend_file(file)
        for cat, label, sre in SINK_RULES:
            if frontend_file and cat in _SERVER_ONLY_SINK_CATS:
                continue
            m = sre.search(trimmed)
            if not m:
                continue
            # Argument-aware pre-LLM taint filter: drop pure compile-time constant calls
            if cat == SinkCategory.OPEN_REDIRECT and _is_safe_static_redirect(trimmed):
                kg.filtered_constant_sinks += 1
                break
            if cat in (
                SinkCategory.SQL_INJECTION,
                SinkCategory.COMMAND_EXECUTION,
                SinkCategory.SSRF_OUTBOUND,
                SinkCategory.PATH_FILE_ACCESS,
                SinkCategory.CODE_EVAL,
            ) and _is_pure_literal_call(trimmed):
                kg.filtered_constant_sinks += 1
                break

            sym_id = kg.symbol_at(file, idx)
            sym_name = kg.symbols[sym_id].qualified if sym_id is not None else f"<module:{file}>"
            tainted_params: list[str] = []
            if sym_id is not None:
                tmap = taint_cache.get(sym_id)
                if tmap is None:
                    tmap = _compute_symbol_taint_map(kg.symbols[sym_id], lines)
                    taint_cache[sym_id] = tmap
                active_tainted = tmap.get(idx, set(kg.symbols[sym_id].params))
                line_idents = set(_IDENT_RE.findall(trimmed))
                tainted_params = sorted(active_tainted & line_idents)

            kg.sinks.append(
                SinkSite(
                    id=f"SINK-{short_hash(f'{file}:{idx}:{label}')[:8]}",
                    category=cat,
                    file=file,
                    line=idx,
                    symbol_id=sym_id,
                    symbol_name=sym_name,
                    callee=m.group(0)[:60],
                    snippet=trimmed[:180],
                    risk_score=cat.base_risk + (12 if tainted_params else 0),
                    tainted_params=tainted_params,
                )
            )
            break


def scan_secrets_and_iac(index: RepoIndex) -> list[CandidateFinding]:
    """Deterministic built-in scanner for hardcoded secrets & IaC/Container/CORS misconfigs."""
    findings: list[CandidateFinding] = []
    for fe in index.files:
        low = fe.path.lower()
        if is_doc_file(fe.path) or "example" in low:
            continue
        for idx, raw_line in enumerate(index.read_text(fe.path).splitlines(), 1):
            trimmed = raw_line.strip()
            if not trimmed or len(trimmed) > 600:
                continue
            for rid, title, cwe, sev, fhint, rx in STATIC_SEC_IAC_RULES:
                if fhint and fhint not in low and not low.endswith((".yml", ".yaml")):
                    continue
                if rx.search(trimmed):
                    snippet = trimmed[:160]
                    fid = stable_finding_id(fe.path, idx, cwe, title)
                    findings.append(
                        CandidateFinding(
                            id=fid,
                            engine="static_sec_iac",
                            source_id=rid,
                            title=title,
                            cwe=cwe,
                            severity=sev,
                            confidence="high",
                            file=fe.path,
                            line=idx,
                            summary=f"Deterministic rule {rid} matched at {fe.path}:{idx}",
                            attack_path=[f"Static exposure at {fe.path}:{idx}"],
                            exploit_hypothesis=f"Verify whether `{snippet}` is a live secret or production misconfiguration.",
                            locations=[
                                CodeLocation(
                                    file=fe.path,
                                    start_line=idx,
                                    end_line=idx,
                                    role="sink",
                                    snippet=snippet,
                                )
                            ],
                        )
                    )
                    break
    return findings
