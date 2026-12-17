"""Static rules per language. A match is a HYPOTHESIS with file:line evidence —
never a confirmed vulnerability. Rules carry the security area being examined
(trust boundaries, authz, memory safety, TOCTOU, containers...)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

AREAS = {
    "trust_boundary": "Fronteiras de confiança", "access_control": "Controle de acesso",
    "authentication": "Autenticação", "authorization": "Autorização", "memory_safety": "Segurança de memória",
    "input_validation": "Validação de entradas", "user_isolation": "Isolamento entre usuários",
    "namespace_isolation": "Isolamento entre namespaces", "credentials": "Gerenciamento de credenciais",
    "race_condition": "Condições de corrida", "toctou": "TOCTOU", "file_integrity": "Integridade de arquivos",
    "container_security": "Segurança de containers", "exception_handling": "Tratamento de exceções",
    "insecure_config": "Configurações inseguras", "logic": "Problemas de lógica",
}


@dataclass
class Rule:
    id: str
    langs: tuple
    pattern: str
    title: str
    cwe: str
    category: str
    area: str
    confidence: str = "low"
    impact: str = ""
    exclude: str = ""
    preconditions: tuple = ("Entrada não confiável alcança o ponto indicado (precisa ser provado)",
                            "O caminho de código é alcançável na configuração real")
    rx: re.Pattern = field(init=False, repr=False)
    ex: re.Pattern | None = field(init=False, repr=False)

    def __post_init__(self):
        self.rx = re.compile(self.pattern)
        self.ex = re.compile(self.exclude) if self.exclude else None


ALL = ("*",)
PY, GO, RS, C, CPP = ("Python",), ("Go",), ("Rust",), ("C", "C++"), ("C++",)
JAVA, JS, CS, KT, SW, RB, PHP = ("Java",), ("JavaScript", "TypeScript"), ("C#",), ("Kotlin",), ("Swift",), \
    ("Ruby",), ("PHP",)

RULES: list[Rule] = [
    # ---------------------------------------------------------------- Python
    Rule("py.eval", PY, r"(?<![\w.])(eval|exec)\s*\(", "Execução dinâmica de código (eval/exec)", "CWE-95",
         "code-execution", "input_validation", "low", "Execução de código se entrada controlada alcançar eval/exec.",
         exclude=r"literal_eval|#\s*nosec"),
    Rule("py.shell", PY, r"(os\.system|os\.popen|subprocess\.\w+\(.*shell\s*=\s*True|commands\.getoutput)",
         "Execução de comando via shell", "CWE-78", "command-injection", "trust_boundary", "low",
         "Injeção de comando se dados controlados forem interpolados."),
    Rule("py.pickle", PY, r"\b(pickle|cPickle|dill|marshal|shelve)\.(loads?|open)\s*\(",
         "Desserialização insegura", "CWE-502", "deserialization", "trust_boundary", "medium",
         "Execução de código ao desserializar dados controlados."),
    Rule("py.yaml", PY, r"\byaml\.(load|load_all)\s*\(", "yaml.load sem SafeLoader", "CWE-502",
         "deserialization", "trust_boundary", "medium", "Construção de objetos arbitrários.",
         exclude=r"SafeLoader|CSafeLoader|safe_load"),
    Rule("py.torch", PY, r"\btorch\.load\s*\(", "torch.load sem weights_only=True", "CWE-502", "deserialization",
         "trust_boundary", "low", "Desserialização via pickle de modelos não confiáveis.",
         exclude=r"weights_only\s*=\s*True"),
    Rule("py.sql", PY, r"\.(execute|executemany|raw)\s*\(\s*(f[\"']|[\"'].*[\"']\s*(%|\+|\.format))",
         "SQL construído com formatação de string", "CWE-89", "sql-injection", "input_validation", "medium",
         "Injeção de SQL se dados controlados chegarem à consulta."),
    Rule("py.tls", PY, r"verify\s*=\s*False|ssl\._create_unverified_context|CERT_NONE",
         "Verificação TLS desativada", "CWE-295", "tls", "insecure_config", "medium",
         "Interceptação/MITM em clientes que trafegam dados sensíveis."),
    Rule("py.tempfile", PY, r"\btempfile\.mktemp\s*\(", "tempfile.mktemp (condição de corrida)", "CWE-377",
         "race", "toctou", "medium", "Corrida na criação de arquivo temporário."),
    Rule("py.random", PY, r"\brandom\.(random|randint|choice|getrandbits|randrange)\s*\(.*(token|secret|password|nonce|key|otp)",
         "Aleatoriedade não criptográfica para segredo", "CWE-338", "randomness", "credentials", "medium",
         "Tokens previsíveis."),
    Rule("py.bare_except", PY, r"^\s*except\s*:\s*(pass)?\s*$", "except genérico que oculta erros", "CWE-396",
         "exception", "exception_handling", "low", "Falhas de segurança silenciadas (impacto geralmente baixo)."),
    Rule("py.chmod", PY, r"os\.chmod\s*\(.*0o?777|os\.umask\s*\(\s*0\s*\)", "Permissões amplas em arquivo",
         "CWE-732", "permissions", "file_integrity", "medium", "Arquivo gravável por outros usuários."),
    Rule("py.ssti", PY, r"render_template_string\s*\(", "render_template_string (SSTI potencial)", "CWE-1336",
         "ssti", "input_validation", "low", "Injeção de template se a string vier do usuário."),
    Rule("py.debug", PY, r"\.run\(.*debug\s*=\s*True|DEBUG\s*=\s*True", "Modo debug habilitado", "CWE-489",
         "config", "insecure_config", "low", "Console de debug/stack traces expostos."),
    # ---------------------------------------------------------------- Go
    Rule("go.exec_shell", GO, r"exec\.Command(Context)?\(\s*(ctx,\s*)?\"(sh|bash|/bin/sh|/bin/bash)\"\s*,\s*\"-c\"",
         "exec.Command com shell -c", "CWE-78", "command-injection", "trust_boundary", "medium",
         "Injeção de comando se o argumento for controlado."),
    Rule("go.tls", GO, r"InsecureSkipVerify\s*:\s*true", "TLS InsecureSkipVerify", "CWE-295", "tls",
         "insecure_config", "medium", "MITM em conexões que deveriam ser autenticadas."),
    Rule("go.perm", GO, r"(os\.(MkdirAll|Mkdir|WriteFile|OpenFile|Chmod)\(.*0o?(777|666|776|766))",
         "Permissões amplas em arquivo/diretório", "CWE-732", "permissions", "file_integrity", "medium",
         "Arquivo ou diretório gravável por outros usuários/containers."),
    Rule("go.join", GO, r"filepath\.Join\([^)]*\b(name|path|file|req|input|user|header|param|target|subPath|sub_path)\w*",
         "filepath.Join com componente possivelmente controlado", "CWE-22", "path-traversal", "namespace_isolation",
         "low", "Escape de diretório (../ ou symlink) se o componente não for validado.",
         exclude=r"securejoin|SecureJoin"),
    Rule("go.unsafe", GO, r"\bunsafe\.(Pointer|Slice|String)\b", "Uso de unsafe", "CWE-787", "memory",
         "memory_safety", "low", "Corrupção de memória se tamanhos/offsets forem incorretos."),
    Rule("go.rand", GO, r"\"math/rand\"", "math/rand importado (verificar uso para segredos)", "CWE-338",
         "randomness", "credentials", "low", "Previsibilidade se usado para tokens/nonces."),
    Rule("go.sql", GO, r"\.(Query|Exec|QueryRow)(Context)?\([^)]*fmt\.Sprintf", "SQL com fmt.Sprintf", "CWE-89",
         "sql-injection", "input_validation", "medium", "Injeção de SQL."),
    Rule("go.credlog", GO, r"(klog|log|logrus|zap\.\w+)\.\w*(Info|Error|Warn|Debug|Print)\w*\(.*\b(token|password|secret|credential|bearer)\w*",
         "Possível credencial registrada em log", "CWE-532", "credential-exposure", "credentials", "low",
         "Vazamento de segredo em logs acessíveis a outros papéis."),
    Rule("go.errignored", GO, r"_\s*=\s*\w+\.(Close|Chmod|Chown|Remove|RemoveAll|Setuid|Setgid)\(",
         "Erro de operação sensível ignorado", "CWE-252", "exception", "exception_handling", "low",
         "Estado inseguro se a operação falhar silenciosamente."),
    # ---------------------------------------------------------------- Rust
    Rule("rs.unsafe", RS, r"\bunsafe\s*\{", "Bloco unsafe", "CWE-119", "memory", "memory_safety", "low",
         "Corrupção de memória se invariantes não forem mantidas."),
    Rule("rs.transmute", RS, r"mem::transmute", "mem::transmute", "CWE-843", "memory", "memory_safety", "medium",
         "Confusão de tipos."),
    Rule("rs.shell", RS, r"Command::new\(\s*\"(sh|bash)\"\s*\)", "Command::new com shell", "CWE-78",
         "command-injection", "trust_boundary", "low", "Injeção de comando."),
    Rule("rs.tls", RS, r"danger_accept_invalid_certs\(\s*true|dangerous\(\)", "Validação TLS desativada", "CWE-295",
         "tls", "insecure_config", "medium", "MITM."),
    # ---------------------------------------------------------------- C / C++
    Rule("c.unsafe_str", C, r"\b(strcpy|strcat|sprintf|vsprintf|gets|stpcpy)\s*\(", "Função de string sem limite",
         "CWE-120", "memory", "memory_safety", "medium", "Estouro de buffer se o tamanho não for controlado."),
    Rule("c.scanf", C, r"\b(scanf|sscanf|fscanf)\s*\([^)]*\"%s", "scanf com %s sem largura", "CWE-120", "memory",
         "memory_safety", "medium", "Estouro de buffer."),
    Rule("c.memcpy", C, r"\b(memcpy|memmove)\s*\([^,]+,[^,]+,\s*[a-z_]\w*\s*\)", "memcpy com tamanho variável",
         "CWE-787", "memory", "memory_safety", "low", "Escrita fora dos limites se o tamanho vier da entrada."),
    Rule("c.alloc_mul", C, r"\b(malloc|alloca)\s*\([^)]*\*[^)]*\)", "Alocação com multiplicação (overflow inteiro)",
         "CWE-190", "memory", "memory_safety", "low", "Overflow inteiro levando a buffer pequeno.",
         exclude=r"sizeof\s*\(\s*\w+\s*\)\s*\)\s*;?\s*$"),
    Rule("c.system", C, r"\b(system|popen)\s*\(", "system()/popen()", "CWE-78", "command-injection",
         "trust_boundary", "low", "Injeção de comando."),
    Rule("c.fmt", C, r"\b(printf|fprintf\s*\(\s*\w+\s*,|syslog\s*\(\s*\w+\s*,)\s*\(?\s*[a-z_]\w*\s*\)",
         "Format string não literal", "CWE-134", "format-string", "memory_safety", "medium",
         "Leitura/escrita arbitrária via format string."),
    Rule("c.toctou", C, r"\baccess\s*\(", "access() antes de abrir (TOCTOU clássico)", "CWE-367", "race",
         "toctou", "low", "Troca do arquivo entre verificação e uso."),
    # ---------------------------------------------------------------- Java / Kotlin
    Rule("java.exec", JAVA + KT, r"Runtime\.getRuntime\(\)\.exec\(|new ProcessBuilder\(", "Execução de processo",
         "CWE-78", "command-injection", "trust_boundary", "low", "Injeção de comando."),
    Rule("java.deser", JAVA + KT, r"new ObjectInputStream\(|\.readObject\(\)|XMLDecoder\(",
         "Desserialização Java", "CWE-502", "deserialization", "trust_boundary", "medium",
         "RCE via cadeias de gadgets."),
    Rule("java.xxe", JAVA + KT, r"(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.newInstance\(\)",
         "Parser XML sem proteção explícita contra XXE", "CWE-611", "xxe", "input_validation", "low",
         "XXE se entidades externas não forem desabilitadas."),
    Rule("java.sql", JAVA + KT, r"(createStatement\(\)|\.execute(Query|Update)?\()\s*.*\+\s*\w+",
         "SQL concatenado", "CWE-89", "sql-injection", "input_validation", "low", "Injeção de SQL."),
    Rule("java.trustall", JAVA + KT, r"X509TrustManager|ALLOW_ALL_HOSTNAME_VERIFIER|setHostnameVerifier\(\s*\(",
         "TrustManager/HostnameVerifier customizado", "CWE-295", "tls", "insecure_config", "low", "MITM."),
    Rule("kt.webview", KT + JAVA, r"addJavascriptInterface\(|setAllowUniversalAccessFromFileURLs\(\s*true",
         "WebView com ponte JS/acesso universal", "CWE-749", "webview", "trust_boundary", "medium",
         "Conteúdo web chamando código nativo."),
    # ---------------------------------------------------------------- JS / TS
    Rule("js.eval", JS, r"(?<![\w.])(eval|Function)\s*\(|setTimeout\(\s*[\"'`]", "eval/new Function", "CWE-95",
         "code-execution", "input_validation", "low", "Execução de código."),
    Rule("js.exec", JS, r"child_process|\bexecSync\s*\(|\bexec\s*\(\s*`", "child_process exec", "CWE-78",
         "command-injection", "trust_boundary", "low", "Injeção de comando."),
    Rule("js.html", JS, r"\.innerHTML\s*=|dangerouslySetInnerHTML|document\.write\(", "Inserção de HTML bruto",
         "CWE-79", "xss", "input_validation", "low", "XSS se o conteúdo for controlado."),
    Rule("js.proto", JS, r"__proto__|\[\s*['\"]constructor['\"]\s*\]|Object\.assign\(\s*\{\}\s*,\s*(req|body|input)",
         "Possível prototype pollution", "CWE-1321", "prototype-pollution", "input_validation", "low",
         "Alteração do protótipo global."),
    Rule("js.path", JS, r"(sendFile|readFile|createReadStream|readFileSync)\s*\(.*(req\.|params|query|body)",
         "Arquivo lido com caminho vindo da requisição", "CWE-22", "path-traversal", "input_validation", "medium",
         "Leitura de arquivos arbitrários."),
    Rule("js.tls", JS, r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED", "TLS desativado",
         "CWE-295", "tls", "insecure_config", "medium", "MITM."),
    Rule("js.jwt", JS, r"algorithms\s*:\s*\[\s*['\"]none['\"]|jwt\.decode\(", "JWT sem verificação de assinatura",
         "CWE-347", "auth", "authentication", "low", "Falsificação de token."),
    # ---------------------------------------------------------------- C#
    Rule("cs.deser", CS, r"BinaryFormatter|NetDataContractSerializer|LosFormatter|TypeNameHandling\.(All|Auto)",
         "Desserialização insegura .NET", "CWE-502", "deserialization", "trust_boundary", "medium", "RCE."),
    Rule("cs.proc", CS, r"Process\.Start\(", "Process.Start", "CWE-78", "command-injection", "trust_boundary", "low",
         "Injeção de comando."),
    Rule("cs.sql", CS, r"new SqlCommand\(\s*[\"$].*\+|SqlCommand\(\s*\$\"", "SQL concatenado", "CWE-89",
         "sql-injection", "input_validation", "low", "Injeção de SQL."),
    # ---------------------------------------------------------------- Swift
    Rule("sw.unarchive", SW, r"NSKeyedUnarchiver\.unarchiveObject\(|unarchiveTopLevelObjectWithData",
         "Desserialização insegura (NSKeyedUnarchiver)", "CWE-502", "deserialization", "trust_boundary", "medium",
         "Instanciação de objetos arbitrários."),
    Rule("sw.ats", SW + ("XML",), r"NSAllowsArbitraryLoads", "ATS desativado", "CWE-319", "tls",
         "insecure_config", "low", "Tráfego sem TLS."),
    # ---------------------------------------------------------------- Ruby
    Rule("rb.eval", RB, r"(?<![\w.])(eval|instance_eval|class_eval)\s*[\(\s]", "eval em Ruby", "CWE-95",
         "code-execution", "input_validation", "low", "Execução de código."),
    Rule("rb.shell", RB, r"(system|exec|spawn|IO\.popen)\s*\(?\s*[\"'].*#\{|`[^`]*#\{", "Shell com interpolação",
         "CWE-78", "command-injection", "trust_boundary", "medium", "Injeção de comando."),
    Rule("rb.deser", RB, r"Marshal\.load|YAML\.load\(|YAML\.unsafe_load", "Desserialização insegura", "CWE-502",
         "deserialization", "trust_boundary", "medium", "RCE.", exclude=r"safe_load"),
    Rule("rb.send", RB, r"\.(send|public_send)\(\s*params", "send com parâmetro do usuário", "CWE-470",
         "reflection", "authorization", "medium", "Chamada de métodos arbitrários."),
    # ---------------------------------------------------------------- PHP
    Rule("php.exec", PHP, r"\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\(.*\$_(GET|POST|REQUEST|COOKIE)",
         "Comando com entrada HTTP direta", "CWE-78", "command-injection", "trust_boundary", "high",
         "Injeção de comando."),
    Rule("php.unser", PHP, r"\bunserialize\s*\(", "unserialize", "CWE-502", "deserialization", "trust_boundary",
         "low", "Object injection."),
    Rule("php.include", PHP, r"\b(include|require)(_once)?\s*\(?\s*\$_(GET|POST|REQUEST)", "include com entrada HTTP",
         "CWE-98", "file-inclusion", "input_validation", "high", "Inclusão de arquivo/RCE."),
    Rule("php.sql", PHP, r"(mysqli_query|->query)\s*\(.*\$_(GET|POST|REQUEST)", "SQL com entrada HTTP direta",
         "CWE-89", "sql-injection", "input_validation", "high", "Injeção de SQL."),
    Rule("php.eval", PHP, r"(?<![\w>])eval\s*\(", "eval em PHP", "CWE-95", "code-execution", "input_validation",
         "low", "Execução de código."),
    # ---------------------------------------------------------------- credentials (all languages)
    Rule("any.hardcoded", ALL, r"(?i)\b(password|passwd|api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token)\b\s*[:=]\s*[\"'][^\"'\s]{10,}[\"']",
         "Possível credencial embutida no código", "CWE-798", "credentials", "credentials", "low",
         "Credencial exposta (nunca utilizar credenciais encontradas).",
         exclude=r"(?i)example|dummy|changeme|placeholder|xxxx|<|\$\{|os\.environ|getenv|test"),
    Rule("any.privkey", ALL, r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", "Chave privada no repositório",
         "CWE-321", "credentials", "credentials", "medium", "Chave privada exposta."),
    # ---------------------------------------------------------------- containers / k8s / CI
    Rule("k8s.privileged", ("YAML", "JSON"), r"privileged\s*:\s*true", "Container privilegiado", "CWE-250",
         "container", "container_security", "medium", "Escape para o host."),
    Rule("k8s.escalation", ("YAML", "JSON"), r"allowPrivilegeEscalation\s*:\s*true", "allowPrivilegeEscalation",
         "CWE-269", "container", "container_security", "low", "Escalada de privilégio no container."),
    Rule("k8s.hostns", ("YAML", "JSON"), r"host(Network|PID|IPC)\s*:\s*true", "Namespace do host compartilhado",
         "CWE-653", "container", "namespace_isolation", "medium", "Quebra do isolamento entre namespaces."),
    Rule("k8s.hostpath", ("YAML", "JSON"), r"\bhostPath\s*:", "Volume hostPath", "CWE-668", "container",
         "container_security", "low", "Acesso ao sistema de arquivos do host."),
    Rule("k8s.caps", ("YAML", "JSON"), r"(SYS_ADMIN|NET_ADMIN|SYS_PTRACE|ALL)\s*[\"']?\s*$", "Capability perigosa",
         "CWE-250", "container", "container_security", "low", "Ampliação de privilégio do container."),
    Rule("docker.root", ("Dockerfile",), r"^\s*USER\s+(root|0)\s*$", "Container executa como root", "CWE-250",
         "container", "container_security", "low", "Maior impacto em caso de comprometimento."),
    Rule("docker.curlsh", ("Dockerfile", "Shell"), r"(curl|wget)[^|]*\|\s*(sh|bash)", "Download executado direto",
         "CWE-494", "supply-chain", "file_integrity", "medium", "Integridade de artefatos não verificada."),
    Rule("gha.prt", ("YAML",), r"pull_request_target", "Workflow pull_request_target (verificar checkout do PR)",
         "CWE-829", "ci", "trust_boundary", "low", "Execução de código de PR com segredos do repositório."),
    Rule("gha.inject", ("YAML",), r"run:.*\$\{\{\s*github\.event\.(issue|pull_request|comment|review|head_commit)\.[\w.]*(title|body|message|name|ref)",
         "Injeção em script de workflow", "CWE-78", "ci", "trust_boundary", "medium",
         "Execução de comandos via título/corpo controlado por terceiros."),
]

# languages that get rules from these groups
def rules_for(lang: str) -> list[Rule]:
    return [r for r in RULES if "*" in r.langs or lang in r.langs]
