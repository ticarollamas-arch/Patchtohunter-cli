"""Natural-language intent understanding for informal Brazilian Portuguese (and
some English). Deterministic rules first (work offline); the conversational agent
may ask a model only for open-ended chat. Users never need to memorise modes."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .util import norm

MODES = {
    "greet": "CHAT", "thanks": "CHAT", "help": "CHAT", "chat": "CHAT", "bye": "CHAT",
    "research_programs": "RESEARCH", "choose_project": "SCOPE", "scope": "SCOPE",
    "analyze": "REPOSITORY", "static": "STATIC", "log_incoming": "LOG", "log": "LOG",
    "rootcause": "ROOTCAUSE", "regression": "POC", "develop_patch": "PATCH", "validate": "VALIDATE",
    "validate_patch": "VALIDATE", "duplicate_check": "DUPLICATE", "report": "REPORT", "review": "REVIEW",
    "reproduce_hypothesis": "POC",
    "auto": "AUTO", "impact": "VALIDATE",
}


@dataclass
class Intent:
    name: str
    text: str
    entities: dict = field(default_factory=dict)

    @property
    def mode(self) -> str:
        return MODES.get(self.name, "CHAT")


R = lambda p: re.compile(p)  # noqa: E731
RULES: list[tuple[str, re.Pattern]] = [
    ("confirm_yes", R(r"^(sim|s|pode|ok|okay|claro|isso|yes|y|manda ver|autorizo|confirmo|bora|vai)[.! ]*$")),
    ("confirm_no", R(r"^(nao|n|no|negativo|cancela|deixa|melhor nao)[.! ]*$")),
    ("affirm", R(r"^(exatamente|isso( mesmo| ai)?|pode (fazer|por|botar|seguir|comecar|mandar|ser)( tudo| isso)?|"
                  r"faz(e|er)? (tudo|isso)|faca (tudo|isso)|manda( ver| bala)?|pode por tudo|tudo|quero tudo|"
                  r"(sim|ok),? (pode|faz|quero|manda).*|por favor|perfeito|beleza|bora)[.! ]*$")),
    ("report", R(r"^(?=.*\brelatori)(?=.*\b(ger|cri|fa[zc]|escrev|mont|prepar|export|coloc|salv|bot|poe|por|quero|"
                 r"preciso|mand|junt)\w*)")),
    ("impact", R(r"(demonstr|prov|mostr|comprov)\w* (o |a )?(impacto|exploracao|exploit)|qual (e )?o impacto")),
    ("pause", R(r"^/?(pausa|pause|pausar|para um pouco|espera( ai)?|segura( ai)?|da um tempo)\b")),
    ("resume", R(r"^(/resume|pode continuar|continua|continue|continuar|retoma|retomar|segue|seguir|pode seguir|"
                 r"prossiga|prosseguir|volta (a|pra) (analise|pesquisa)|bora continuar|manda bala)\b")),
    ("stop", R(r"^(/stop|para tudo|cancela (a )?(tarefa|analise|pesquisa)|interromp|aborta|stop)\b")),
    ("greet", R(r"^(oi+|ola|ola+|oie|bom dia|boa tarde|boa noite|hey|e ai|eai|hello|hi|salve)\b[\w ,!?.]{0,30}$")),
    ("thanks", R(r"\b(obrigad[oa]|valeu|vlw|thanks|brigad[oa])\b")),
    ("bye", R(r"^(tchau|ate mais|ate logo|falou|bye|sair)\b")),
    ("help", R(r"^(/help|ajuda|help|o que (voce|vc) (faz|sabe fazer|pode fazer)|como (funciona|usar|te uso))")),
    ("grant", R(r"\b(autorizo|pode (executar|rodar|usar|consultar|clonar|enviar)|libero|permito)\b")),
    ("confirm_impact", R(r"\bconfirmo (o )?impacto\b")),
    ("false_positive", R(r"\b(falso positivo|false positive)\b")),
    ("q_progress", R(r"(quanto (ja )?(foi|da analise|falta|concluiu)|progresso|porcentagem|percentual|quanto ja)")),
    ("q_current_file", R(r"(qual|que) arquivo|analisando agora|onde (voce|vc) (esta|ta)|em que (parte|etapa)")),
    ("q_rootcause", R(r"causa raiz|qual (foi|e) a causa|por ?que (isso )?acontece|origem do (problema|bug)")),
    ("q_severity", R(r"severidade|quao grave|e grave|gravidade|criticidade|e critic")),
    ("q_fix_exists", R(r"(existe|tem|ha|ja tem) (uma |alguma )?(correcao|patch|fix|solucao)")),
    ("q_evidence", R(r"(quais|que|tem) (as )?(evidencias|provas)|evidencias (voce|vc) (tem|possui)")),
    ("duplicate_check", R(r"(pesquis|verific|procur|checa|busca)\w* (se )?(.{0,20})?(duplicat|ja foi reportad|ja reportaram)")),
    ("q_duplicate", R(r"duplicat|ja foi reportad|alguem ja reportou|ja reportaram")),
    ("q_findings", R(r"(o que|oq|que) (voce |vc )?(encontrou|achou)|achou (algo|alguma)|resultados?\b|achados|"
                     r"quais (vulnerabilidades|problemas)|encontrou (algo|alguma)")),
    ("status", R(r"^/?status\b|como (esta|ta) (a )?(analise|pesquisa|tarefa)|^como (esta|ta)\??$")),
    ("log_incoming", R(r"(vou|vo|deixa eu) (te )?(mandar|enviar|colar|passar) (o |um |os )?logs?|segue o log|"
                       r"vou te mandar")),
    ("research_programs", R(r"(pesquis|procur|busc|encontr|list|quais|que|mostra|me (fala|diz)).{0,40}"
                            r"(empresas?|programas?|recompens|bounty|patch rewards?|pagam|paga(m)? por)")),
    ("choose_project", R(r"(quero|vamos|bora|gostaria de|preciso) (trabalhar|pesquisar|focar|mexer|investigar|atuar)"
                         r" (com|no|na|em|o|a)\s+(?P<proj>[\w .\-/]+)")),
    ("validate_patch", R(r"(valid|test)\w* (esse|este|o|meu) (patch|diff)")),
    ("develop_patch", R(r"(desenvolv|cri|ger|faz|faca|escrev|prepar|propo|implement)\w* (a |uma |o |um )?"
                        r"(correcao|patch|fix|conserto)|(corrig|corrij)\w* (isso|esse|este|a vulnerabilidade|o problema|o bug|o item)")),
    # 2.1: "plano de PoC reproduzível" numa instrução de análise NÃO é pedido de
    # patch/regressão. Só vira regression com verbo de criar/rodar explicitamente.
    ("regression", R(r"(cria|gera|faz|roda|executa|escreve)\w* (o |a |um |uma )?(teste de regressao|poc)\b|"
                     r"reproduz (isso|o bug|a vulnerabilidade|o problema)\b")),
    ("validate", R(r"(valid|confer|checa)\w* (as )?(evidencias|testes|o patch|a correcao)|roda(r)? os testes")),
    ("report", R(r"(ger|cri|faz|faca|escrev|mont|prepar|export)\w* (o |um |a )?(relatorio|report|documentacao)")),
    ("triage", R(r"triag|(segunda|outra) opiniao da ia|(ia|muse|modelo) (avali|revis|analis)|usa (a )?ia")),
    ("review", R(r"revis(ao|a|e) independente|segunda opiniao|revisa(r)? (as )?evidencias|revisor")),
    ("rootcause", R(r"(identific|ache|encontr|descobr)\w* (a )?causa raiz")),
    ("analyze", R(r"\b(analis|audit|examin|escane|investig|revis|olha|verific|inspecion|clon)\w*\b")),
]



def parse_reproduce_refs(text: str) -> dict:
    """Referências estáveis a hipóteses exibidas: Hipótese 1/2/3, H1, arquivo:linha."""
    t = norm(text)
    slots: list[int] = []
    for m in re.finditer(r"\b(?:hipoteses?|h)\s*[-#]?\s*(\d{1,2})\b", t):
        n = int(m.group(1))
        if 1 <= n <= 20 and n not in slots:
            slots.append(n)
    # "hipóteses 2 e 3" / "hipoteses 2, 3 e 4": números seguintes na mesma frase
    for m in re.finditer(r"\bhipoteses\s+((?:\d{1,2}\s*(?:,|e|and)\s*)+\d{1,2})\b", t):
        for n in (int(x) for x in re.findall(r"\d{1,2}", m.group(1))):
            if 1 <= n <= 20 and n not in slots:
                slots.append(n)
    file_refs = []
    for m in re.finditer(r"([\w./\\-]+\.[A-Za-z0-9]{1,8}):(\d{1,7})\b", text):
        ref = {"file": m.group(1).replace("\\", "/"), "line": int(m.group(2))}
        if ref not in file_refs:
            file_refs.append(ref)
    all_displayed = bool(re.search(
        r"\b(as|essas|todas as|todas|nas|das)\s+(tres|3|hipoteses)\b|"
        r"\bhipoteses\s+(exibidas|ranqueadas|acima|anteriores)\b|"
        r"\bmesmo julgamento nas hipoteses\b", t))
    return {"slots": slots, "file_refs": file_refs, "all_displayed": all_displayed}


def _is_reproduce_request(t: str, refs: dict) -> bool:
    """Pedido imperativo de reproduzir/executar/testar hipótese (2.2).

    Prioridade máxima sobre listar achados/chat/tutorial. NÃO dispara para
    pergunta teórica ("como reproduzir?"), nem para "plano de PoC" dentro de
    instrução assertiva de hunt, nem para pedido explícito de patch.
    """
    if re.search(r"^\s*(como|o que|qual|quais|por ?que)\b[^.]{0,60}\b(reproduz|poc|testa)", t):
        return False
    explicit_patch = bool(re.search(
        r"(desenvolv|cri|ger|faz|faca|implement|aplica)\w*\s+(a\s+|uma\s+|o\s+|um\s+)?"
        r"(correcao|patch|fix)\b|corrig(e|ir|a)\s+(isso|esse|este|o item|a vulnerabilidade)", t))
    if explicit_patch and not re.search(r"\b(reproduz|executa|roda|testa)\w*\b", t):
        return False
    # plano de PoC (sem verbo de execução) é instrução de hunt, não execução
    plan_only = bool(re.search(r"plano de poc|plano de reproducao", t)) and not re.search(
        r"\b(executa|execute|roda|rode|reproduz|reproduza|testa|teste agora)\b", t)
    if plan_only:
        return False
    verb = bool(re.search(
        r"\b(reproduz|reproduza|reproduzir|executa|execute|executar|roda|rode|rodar|"
        r"testa|teste|testar|prova|prove|comprova|valida|confirma|derruba)\w*\b", t))
    target = bool(refs["slots"] or refs["file_refs"] or refs["all_displayed"] or re.search(
        r"\b(hipoteses?|poc|prova de conceito|achados?|itens?)\b", t))
    strong = bool(re.search(
        r"nao me da tutorial|sem tutorial|executa voce|voce agora|veredito unico|"
        r"descartado ou reproduced|log real|exit code|copia isolada", t))
    return bool((verb and target) or (strong and target))


HOT_AREA_SYNONYMS = [
    ("safe_join/path traversal", r"safe_join|path traversal|send_from_directory|secure_filename"),
    ("debugger", r"debugger|debuggedapplication"),
    ("multipart parser", r"multipart"),
    ("cookie/sessão", r"cookie|sessao|session"),
    ("proxy fix", r"proxy ?fix|x_forwarded|forwarded"),
    ("redirect/header", r"redirect|header"),
    ("auth/autorização", r"\bauth\b|autoriza|autentica|permission|permiss"),
    ("parser/desserialização", r"parser|desserial|deserial|unmarshal"),
]


def parse_hunt_constraints(text: str) -> dict:
    """Restrições de uma instrução assertiva de hunt (2.1), texto já normalizável."""
    t = norm(text)
    max_h = None
    m = re.search(r"(?:maximo|max|ate|traz|traga|mostra|lista)\s+(?:de\s+)?(\d{1,2})\s+hipotes", t) or \
        re.search(r"(\d{1,2})\s+hipoteses?\s+(?:ranqueadas?|no maximo)", t)
    if m:
        max_h = max(1, min(20, int(m.group(1))))
    areas = [name for name, rx in HOT_AREA_SYNONYMS if re.search(rx, t)]
    exclusions = [w for w in (".github", "workflow", "teste", "exemplo", "documentacao",
                              "fixture", "ci") if w in t and re.search(
        r"(ignora|ignorar|exclui|excluir|sem|fora|nao (olha|analisa|inclui))[^.]{0,60}" + re.escape(w), t)]
    production_only = bool(re.search(
        r"(so|só|apenas|somente)\s+(codigo\s+de\s+)?producao|codigo de producao", t)) or bool(exclusions)
    include_nonprod = bool(re.search(
        r"(inclui|incluir|analisa tambem|olha tambem)[^.]{0,40}(workflow|teste|exemplo|\.github)", t))
    return {"max_hypotheses": max_h, "hot_areas": areas, "exclusions": exclusions,
            "production_only": production_only and not include_nonprod,
            "include_nonproduction": include_nonprod,
            "assertive": bool(re.search(r"assertiv|areas? quentes?|seja assertiva", t))}


def _is_assertive_hunt(t: str, c: dict) -> bool:
    """Nova análise filtrada — nunca patch do achado anterior (falha werkzeug 2.0)."""
    hunt_verb = bool(re.search(r"\b(analis|audit|hunt|cac|investig|examin|escane|procura|busca)\w*", t))
    constrained = bool(c["assertive"] or c["hot_areas"] or c["max_hypotheses"]
                       or c["production_only"] or c["exclusions"])
    explicit_patch = bool(re.search(
        r"(desenvolv|cri|ger|faz|faca|implement|aplica)\w*\s+(a\s+|uma\s+|o\s+|um\s+)?"
        r"(correcao|patch|fix)\b|corrig(e|ir|a)\s+(isso|esse|este|o item|a vulnerabilidade)", t))
    return hunt_verb and constrained and not explicit_patch


def detect(text: str) -> Intent:
    t = norm(text)
    if not t:
        return Intent("chat", text)
    if t.startswith("/"):
        cmd = t.split()[0]
        mapping = {"/pause": "pause", "/resume": "resume", "/stop": "stop", "/status": "status",
                   "/help": "help", "/tasks": "tasks", "/checkpoint": "checkpoint"}
        if cmd in mapping:
            return Intent(mapping[cmd], text)
    refs = parse_reproduce_refs(text)
    if _is_reproduce_request(t, refs):
        return Intent("reproduce_hypothesis", text, {"reproduce_refs": refs})
    constraints = parse_hunt_constraints(text)
    if _is_assertive_hunt(t, constraints):
        return Intent("analyze", text, {"constraints": constraints, "assertive_hunt": True})
    for name, rx in RULES:
        m = rx.search(t)
        if m:
            ent = {k: v.strip() for k, v in m.groupdict().items() if v}
            if "proj" in ent:   # recover original capitalisation
                mm = re.search(re.escape(ent["proj"]).replace("\\ ", r"\s+"), text, re.I)
                ent["proj"] = mm.group(0) if mm else ent["proj"]
            if name == "grant":
                ent["what"] = [k for k, rx2 in (
                    ("local_tests", r"test|execut|rodar"), ("network_research", r"rede|internet|pesquisa online|consult|online|sites?"),
                    ("external_ai", r"\bia\b|modelo|provedor|enviar"), ("clone", r"clon")) if re.search(rx2, t)]
            if name == "false_positive":
                fid = re.search(r"\b(f[0-9a-f]{12})\b", t)
                if fid:
                    ent["finding"] = fid.group(1).upper()
            if name == "analyze" and (constraints["hot_areas"] or constraints["max_hypotheses"]
                                      or constraints["production_only"]):
                ent["constraints"] = constraints
            return Intent(name, text, ent)
    if len(t.split()) >= 3 and re.search(r"\?$", text.strip()):
        return Intent("chat", text)
    return Intent("chat", text)
