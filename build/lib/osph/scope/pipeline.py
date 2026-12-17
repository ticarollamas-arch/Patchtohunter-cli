"""Automatic scope pipeline:
ENTRADA → IDENTIFICAÇÃO DO PROJETO → PROGRAMA OFICIAL → VALIDAÇÃO DE ESCOPO →
AUTORIZAÇÃO → ANÁLISE → EVIDÊNCIAS → TESTES CONTROLADOS → PATCH → RELATÓRIO
"""
from __future__ import annotations

from ..core.util import now_iso
from ..research.researcher import match_programs

STAGES = ["ENTRADA", "IDENTIFICAÇÃO DO PROJETO", "PROGRAMA OFICIAL", "VALIDAÇÃO DE ESCOPO", "AUTORIZAÇÃO",
          "ANÁLISE", "EVIDÊNCIAS", "TESTES CONTROLADOS", "PATCH", "RELATÓRIO"]

# allowed  = OSPH may do it without asking (local, read-only on an isolated copy)
# confirm  = needs explicit researcher confirmation in this session
# blocked  = OSPH never does it automatically
OPERATIONS = {
    "static_analysis": ("Análise estática local (somente leitura)", "allowed"),
    "patch_local": ("Criar patch em cópia de trabalho isolada", "allowed"),
    "local_tests": ("Executar testes locais em sandbox (rede desativada)", "confirm"),
    "clone": ("Clonar repositório público", "confirm"),
    "network_research": ("Consultar páginas oficiais e APIs públicas (GitHub/OSV/NVD)", "confirm"),
    "external_ai": ("Enviar trechos de código/evidências a provedor de IA externo", "confirm"),
    "publish": ("Publicar issue, PR ou relatório", "blocked"),
    "production_testing": ("Testes contra infraestrutura de produção ou de terceiros", "blocked"),
    "use_found_credentials": ("Usar credenciais encontradas", "blocked"),
}


def stage_view(done: list[str], current: str = "") -> str:
    parts = []
    for s in STAGES:
        mark = "✔" if s in done else ("▶" if s == current else "·")
        parts.append(f"{mark} {s}")
    return " → ".join(parts)


def validate(project: dict, query_hint: str = "", grants: dict | None = None) -> dict:
    grants = grants or {}
    programs = match_programs(query_hint, project)
    program = programs[0] if programs else None
    restrictions = [
        "Código público não implica autorização irrestrita: somente análise local e testes em cópia isolada.",
        "Nenhum teste contra produção, serviços de terceiros ou dados de terceiros.",
        "Credenciais encontradas nunca são usadas; aparecem redigidas.",
        "Nada é publicado automaticamente (issues, PRs, relatórios).",
    ]
    if program and query_hint and not project.get("organization"):
        restrictions.append(f"Programa associado pela indicação da pesquisadora ('{query_hint}'); o material não "
                            "tem remote git que confirme ser o repositório oficial do projeto.")
    if program and program.get("forbidden"):
        restrictions.append(f"Programa: {program['forbidden']}")
    if program and "PAUS" in (program.get("status") or "").upper():
        restrictions.append(f"Situação do programa: {program['status']}")
    ops = {}
    for key, (label, policy) in OPERATIONS.items():
        state = policy
        if policy == "confirm":
            state = "granted" if grants.get(key) else "requires_confirmation"
        ops[key] = {"label": label, "policy": policy, "state": state}
    return {
        "validated_at": now_iso(),
        "official_repository": project.get("remote") or "NOT AVAILABLE (sem remote git)",
        "organization": project.get("organization") or "NOT AVAILABLE",
        "branch": project.get("branch"), "commit_sha": project.get("commit_sha"),
        "version": project.get("version"),
        "program": ({"key": program["key"], "name": f"{program['company']} — {program['program']}",
                     "type": program["type"], "url": program.get("official_url"),
                     "status": program.get("status")} if program else
                    {"key": "oss-no-reward", "name": "Nenhum programa oficial identificado",
                     "type": "DISCLOSURE_ONLY", "url": None,
                     "status": "contribuição open source sem recompensa presumida"}),
        "candidate_programs": [p["key"] for p in programs],
        "permitted_scope": "Análise do código-fonte disponibilizado, em cópia local; reprodução apenas com "
                           "dados sintéticos/mocks em sandbox; patch em cópia isolada.",
        "restrictions": restrictions,
        "operations": ops,
        "authorization_note": "OSPH registra o programa correspondente, mas a elegibilidade e a autorização "
                              "final são da pesquisadora, com base nas regras oficiais.",
    }
