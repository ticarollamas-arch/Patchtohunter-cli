"""Severity agent: separates potential vs demonstrated impact and uses the
classification scale of the matching program. No automatic equivalence between
platforms is assumed; the official severity is always 'not assigned' until the
program says otherwise."""
from __future__ import annotations

from ..evidence.model import INSUFFICIENT, RANK

SCALES = {
    "google-patch-rewards": "Google: avaliação do painel do Patch Rewards (sem escala fixa pública por patch)",
    "google-oss-vrp": "Google Bug Hunters: prioridade/severidade definidas pelo Google (ex.: P0–P4/S0–S4)",
    "chrome-vrp": "Chromium: Critical / High / Medium / Low",
    "kubernetes-h1": "Kubernetes: CVSS (Critical / High / Medium / Low)",
    "mozilla-client": "Mozilla: sec-critical / sec-high / sec-moderate / sec-low",
    "microsoft-oss": "Microsoft: Critical / Important / Moderate / Low",
    "meta": "Meta: avaliação própria por impacto",
    "github": "GitHub: Critical / High / Medium / Low",
    "apache": "Apache: Critical / Important / Moderate / Low",
}
POTENTIAL = {
    "code-execution": "Critical/High", "command-injection": "Critical/High", "deserialization": "High",
    "path-traversal": "High/Medium", "sql-injection": "High", "ssrf": "High/Medium", "ssti": "High",
    "memory": "High", "format-string": "High", "file-inclusion": "Critical/High", "xxe": "High/Medium",
    "credentials": "Medium/High", "credential-exposure": "Medium", "tls": "Medium", "race": "Medium",
    "permissions": "Medium", "container": "Medium", "ci": "High/Medium", "supply-chain": "Medium",
    "authorization": "High", "auth": "High", "webview": "High/Medium", "reflection": "High/Medium",
    "xss": "Medium", "prototype-pollution": "Medium", "randomness": "Medium", "exception": "Low",
    "config": "Low", "functional": "N/A",
}
MOZ = {"Critical": "sec-critical", "High": "sec-high", "Medium": "sec-moderate", "Low": "sec-low"}
MS = {"Critical": "Critical", "High": "Important", "Medium": "Moderate", "Low": "Low"}


def assess(finding, program_key: str = "") -> dict:
    pot = POTENTIAL.get(finding.category, "Medium")
    first = pot.split("/")[0]
    if program_key == "mozilla-client":
        pot_prog = "/".join(MOZ.get(x, x) for x in pot.split("/"))
    elif program_key in ("microsoft-oss", "apache"):
        pot_prog = "/".join(MS.get(x, x) for x in pot.split("/"))
    else:
        pot_prog = pot
    if finding.reached("SECURITY_IMPACT_CONFIRMED"):
        suggested = f"{pot_prog} (impacto confirmado pela pesquisadora)"
        likelihood = "depende das pré-condições documentadas"
    elif finding.reached("REPRODUCED"):
        suggested = f"{pot_prog} — comportamento reproduzido localmente; impacto real ainda não confirmado"
        likelihood = "reproduzível em ambiente controlado"
    elif finding.state == "STATIC_SUPPORTED":
        suggested = f"potencial {pot_prog} SE confirmado — hoje: hipótese sustentada por fluxo estático"
        likelihood = "desconhecida (alcançabilidade externa não provada)"
    else:
        suggested = f"não atribuível com segurança (hipótese); potencial {pot_prog} se confirmado"
        likelihood = "desconhecida"
    demonstrated = finding.demonstrated_impact
    if finding.reached("REPRODUCED") and demonstrated == INSUFFICIENT:
        demonstrated = ("Comportamento incorreto reproduzido com dados sintéticos em teste local "
                        "(ver TEST_BEFORE). Impacto em implantação real não demonstrado.")
    return {
        "scale": SCALES.get(program_key, "Genérica: Critical / High / Medium / Low (CVSS-like)"),
        "potential_impact": finding.potential_impact or "não descrito",
        "demonstrated_impact": demonstrated,
        "prerequisites": finding.preconditions or ["Entrada controlada alcança o sink (a provar)"],
        "limitations": finding.limitations or ["Análise local; configuração de implantação não avaliada"],
        "likelihood": likelihood,
        "suggested_severity": suggested,
        "official_severity": "NÃO ATRIBUÍDA (somente o programa/mantenedores atribuem)",
        "first_level": first,
    }
