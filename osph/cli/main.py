"""`osph` command line. `osph` alone opens the conversational interface."""
from __future__ import annotations

import argparse
import getpass
import json
import sys

from .. import __version__
from ..core.config import Config
from ..core.db import DB


def cmd_chat(a):
    from .repl import run
    return run(a.session if hasattr(a, "session") else None)


def cmd_resume(a):
    from ..sessions.manager import list_sessions
    from .repl import run
    sid = a.session_id
    if not sid:
        rows = list_sessions(DB(), 1)
        if not rows:
            print("Nenhuma sessão salva.")
            return 1
        sid = rows[0]["id"]
    return run(sid, resume=True)


def cmd_sessions(a):
    from ..sessions.manager import list_sessions
    db = DB()
    rows = list_sessions(db, a.limit)
    if not rows:
        print("Nenhuma sessão salva.")
    for r in rows:
        tasks = db.query("SELECT state FROM tasks WHERE session_id=? ORDER BY updated DESC LIMIT 1", (r["id"],))
        st = tasks[0]["state"] if tasks else "-"
        print(f"{r['id']}  {r['updated'][:16]}  {r['n']:>4} msgs  tarefa:{st:<8}  {r['title']}")
    return 0


def cmd_version(a):
    print(f"OpenSource Patch Hunter {__version__} — CyberHuntLab · Ana Caroline Lamas")
    return 0


def cmd_health(a):
    from ..providers.client import AIClient
    from ..security.sandbox import detect_backend
    cfg = Config()
    ai = AIClient(cfg, DB())
    print(f"OSPH {__version__} · python {sys.version.split()[0]} · sandbox: {detect_backend()}")
    import shutil
    for tool in ("git", "patch", "pdftotext", "tesseract", "go", "node", "cargo"):
        print(f"  {tool:<10} {'ok' if shutil.which(tool) else 'ausente'}")
    rows = ai.health()
    for h in rows:
        print(f"  {h['provider']:<12} {h.get('key', ''):<9} {h['status']} "
              f"{str(h.get('latency_ms', '')) + 'ms' if h.get('latency_ms') else ''} {h.get('note', '')}")
    return 0


def cmd_config(a):
    from ..providers.client import PROVIDERS
    cfg = Config()
    if a.action == "show":
        safe = json.loads(json.dumps(cfg.data, default=str))
        print(json.dumps(safe, indent=2, ensure_ascii=False))
        print("\nChaves configuradas (nunca exibidas):")
        for name, meta in PROVIDERS.items():
            n = len(cfg.keys_for(name, meta.get("env"), meta.get("env_aliases", ())))
            if n:
                print(f"  {name}: {n} chave(s)")
        return 0
    if a.action == "set":
        val: object = a.value
        if a.value in ("true", "false"):
            val = a.value == "true"
        else:
            try:
                val = json.loads(a.value)
            except (ValueError, TypeError):
                val = a.value
        cfg.set(a.key, val)
        cfg.save()
        print(f"✓ {a.key} = {val!r}")
        return 0
    if a.action == "add-key":
        from ..providers.client import canonical_provider
        a.key = canonical_provider(a.key)
        if a.key not in PROVIDERS:
            print(f"Provedor desconhecido. Opções: {', '.join(PROVIDERS)}")
            return 1
        key = getpass.getpass(f"Chave de {a.key} (oculta): ").strip()
        if key:
            cfg.add_key(a.key, key)
            print(f"✓ chave adicionada a {a.key} (arquivo {cfg.secrets_path}, permissão 600)")
        return 0
    if a.action == "remove-keys":
        print(f"{cfg.remove_keys(a.key)} chave(s) removida(s) de {a.key}")
        return 0
    if a.action == "model":
        from ..providers.client import canonical_provider
        a.key = canonical_provider(a.key)
        cfg.provider_cfg(a.key)["model"] = a.value
        cfg.save()
        print(f"✓ modelo de {a.key}: {a.value}")
        return 0
    if a.action == "local":
        pc = cfg.provider_cfg("local")
        pc["enabled"] = True
        if a.key:                       # osph config local MODELO [BASE_URL]
            pc["model"] = a.key
        if a.value:
            pc["base_url"] = a.value
        cfg.save()
        print("✓ provedor local habilitado (OpenAI-compatível; ex.: Ollama em http://127.0.0.1:11434/v1)")
        return 0
    if a.action == "wizard":
        print("Configuração do OSPH — Enter mantém o valor atual.")
        for name in cfg.get("providers.priority"):
            if name == "local":
                continue
            if input(f"Adicionar chave para {name}? [s/N] ").strip().lower() == "s":
                k = getpass.getpass("  chave (oculta): ").strip()
                if k:
                    cfg.add_key(name, k)
                m = input("  modelo (vazio = automático): ").strip()
                if m:
                    cfg.provider_cfg(name)["model"] = m
        es = input(f"Envio de código a IA externa (ask/allow/deny) [{cfg.get('osph.external_send')}]: ").strip()
        if es in ("ask", "allow", "deny"):
            cfg.set("osph.external_send", es)
        cfg.save()
        print("✓ configuração salva.")
        return 0
    return 1


def cmd_serve(a):
    from ..web.server import serve
    return serve(a.host, a.port)


def cmd_keys(a):
    from .keys import detect_keys
    detect_keys()
    return 0


def cmd_analyze(a):
    """Non-interactive analysis (scripts/CI). Confirmations follow the flags given."""
    from ..agents.orchestrator import Engine, NullUI
    ui = NullUI(auto_confirm=False)
    e = Engine(ui=ui)
    if a.allow_tests:
        e.session.grants["local_tests"] = "cli-flag"
    if a.allow_network:
        e.session.grants["network_research"] = "cli-flag"
        e.session.grants["clone"] = "cli-flag"
    e.session.save()
    t = e.start_analysis(a.target)
    if not t:
        print("\n".join(ui.out))
        return 1
    e.tasks.wait_state(t, ("done", "failed", "stopped"), timeout=a.timeout)
    if a.patch and t.state == "done" and e.inv and e.inv.findings:
        e.on_develop_patch(None)
        t2 = e.tasks.latest()
        e.tasks.wait_state(t2, ("done", "failed", "stopped"), timeout=a.timeout)
        t = t2
    print(e.summary(t))
    return 0 if t.state == "done" else 1


def cmd_method(a):
    from ..method import LUNA_METHOD, training_prompt
    print(LUNA_METHOD)
    print()
    print(training_prompt())
    return 0


def cmd_benchmark(a):
    """Benchmark sintético local/autorizado: positivos P1/P2 e negativos."""
    import json as _json
    from ..benchmark import render_benchmark, run_benchmark
    result = run_benchmark()
    print(_json.dumps(result, ensure_ascii=False, indent=2) if a.json
          else render_benchmark(result))
    m = result["metrics"]
    return 0 if m["false_positives"] == 0 and m["false_negatives"] == 0 else 1


def cmd_feedback(a):
    from ..method import record_feedback
    rec = record_feedback(a.verdict, category=a.category, area=a.area,
                          rule_id=a.rule, file=a.file, note=a.note,
                          pattern=getattr(a, "pattern", ""))
    print(f"✓ feedback de treino registrado localmente: {rec['verdict']} "
          f"{rec['category']}/{rec['area']} (sem segredos, só na sua máquina)")
    return 0


def cmd_hunt(a):
    """Offline, sem executar código: áreas quentes -> contexto -> ranking -> relatório."""
    from pathlib import Path
    from ..analysis import engine as static_engine
    from ..analysis.project import identify
    from ..evidence.model import Investigation
    from ..method import enrich_context, noise_findings, scan_hot_areas, top_hypotheses, verdict as send_verdict
    from ..reports import writer
    root = Path(a.target).expanduser().resolve()
    if not root.exists():
        print(f"Alvo não existe: {root}")
        return 1
    inv = Investigation(project=root.name, target=str(root))
    if root.is_dir():
        inv.project_info = identify(root)
        inv.project = inv.project_info.get("name") or root.name
    db = DB()
    stats = static_engine.scan(root, inv, db, limits={})
    if root.is_dir():
        enrich_context(root, inv)
        scan_hot_areas(root, inv)
    inv.stats["deep_analysis"] = {"status": "NOT RUN",
        "note": "análise profunda IA NÃO EXECUTADA no hunt offline; use o chat com provedor "
                "autorizado para pacotes de evidência + citação validada"}
    ranked = top_hypotheses(inv, 3)
    inv.save(db)
    d = writer.write_all(inv, db)
    v = send_verdict(inv, ranked[0] if ranked else None)
    print(f"OSPH 2.3 hunt (offline, sem executar código) — {inv.project}")
    print(f"Arquivos analisados: {stats['files_analyzed']} · hipóteses fortes (produção): {len(ranked)} · "
          f"descartados/ruído com motivo: {len(inv.discarded) + len(noise_findings(inv))}")
    print("Análise profunda IA: NÃO EXECUTADA (hunt offline, sem fingir)")
    if not ranked:
        print("Nenhuma hipótese forte em código de produção.")
        for h in (inv.stats.get("hot_area_review") or [])[:8]:
            print(f"- área {h['area']}: {h['verdict']}" + (f" — {h['discard_reason']}" if h.get("discard_reason") else ""))
    for i, f in enumerate(ranked, 1):
        print(f"{i}. [{f.score}/100] {f.title} — {f.ref()} ({f.cwe}) {f.state}")
        print(f"   motivos: {'; '.join(f.score_reasons[:4])}")
        print(f"   próximo: {(f.next_steps or ['-'])[0]}")
    print(f"\nVeredito: {v['decision']}" + (f" — {'; '.join(v['blockers'])}" if v["blockers"] else ""))
    print(f"Relatórios TXT/Markdown: {d}")
    return 0


def cmd_poc(a):
    """PoC SOMENTE local/autorizada, sandbox sem rede, logs reais hasheados."""
    from pathlib import Path
    from ..analysis.project import identify
    from ..evidence.model import Finding, Investigation
    from ..method import run_poc, verdict as send_verdict
    from ..reports import writer
    if not a.allow_exec or not a.authorized_lab:
        print("NOT RUN: PoC exige --allow-exec E --authorized-lab (lab próprio/autorizado). "
              "Nada foi executado.")
        return 2
    cmd = list(a.command or [])
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("NOT RUN: informe o comando local após -- (ex.: -- python3 -m unittest discover -v)")
        return 2
    cwd = Path(a.cwd).expanduser().resolve()
    inv = Investigation(project=cwd.name, target=str(cwd))
    if cwd.is_dir():
        inv.project_info = identify(cwd)
        inv.project = inv.project_info.get("name") or cwd.name
    f = Finding(title=a.title, category=a.category, cwe=a.cwe, file=a.file,
                line=a.line, snippet="", language=a.language, function=a.function)
    inv.findings.append(f)
    inv.focus = f.id
    rec = run_poc(inv, f, cmd, cwd, phase=a.phase, expected_marker=a.marker, timeout=a.timeout)
    db = DB()
    inv.save(db)
    d = writer.write_all(inv, db)
    v = send_verdict(inv, f)
    print(f"PoC local [{rec['phase']}]: {rec['status']} exit={rec['exit_code']}")
    print(f"cmd: {rec['cmd_str']}\ncwd: {rec['cwd']}\ncommit: {rec['commit_sha'] or 'NÃO DISPONÍVEL'}")
    print(f"log_sha256: {rec['log_sha256']} · estado do achado: {f.state}")
    if rec.get("stdout"):
        print("--- stdout (real) ---\n" + rec["stdout"][-3000:])
    if rec.get("stderr"):
        print("--- stderr (real) ---\n" + rec["stderr"][-3000:])
    print(f"Veredito: {v['decision']}" + (f" — {'; '.join(v['blockers'])}" if v["blockers"] else ""))
    print(f"Relatórios TXT/Markdown + POC_LOG: {d}")
    return 0 if rec["status"] != "NOT RUN" else 2


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="osph", description="OpenSource Patch Hunter — CyberHuntLab")
    ap.add_argument("--version", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    c = sub.add_parser("chat", help="interface conversacional (padrão)")
    c.add_argument("--session", default=None)
    c.set_defaults(fn=cmd_chat)
    r = sub.add_parser("resume", help="retomar a última sessão/tarefa (ou uma específica)")
    r.add_argument("session_id", nargs="?")
    r.set_defaults(fn=cmd_resume)
    s = sub.add_parser("sessions", help="listar sessões")
    s.add_argument("--limit", type=int, default=20)
    s.set_defaults(fn=cmd_sessions)
    sub.add_parser("version", help="versão").set_defaults(fn=cmd_version)
    sub.add_parser("health", help="saúde de provedores e ferramentas").set_defaults(fn=cmd_health)
    cf = sub.add_parser("config", help="configuração e chaves")
    cf.add_argument("action", choices=["show", "set", "add-key", "remove-keys", "model", "local", "wizard"])
    cf.add_argument("key", nargs="?", default="")
    cf.add_argument("value", nargs="?", default="")
    cf.set_defaults(fn=cmd_config)
    w = sub.add_parser("serve", help="interface web local (127.0.0.1)")
    w.add_argument("--host", default="127.0.0.1")
    w.add_argument("--port", type=int, default=8765)
    w.set_defaults(fn=cmd_serve)
    sub.add_parser("keys", help="descobrir a sequência de uma tecla (ex.: Fn+P)").set_defaults(fn=cmd_keys)
    an = sub.add_parser("analyze", help="análise não interativa (scripts)")
    an.add_argument("target")
    an.add_argument("--allow-tests", action="store_true")
    an.add_argument("--allow-network", action="store_true")
    an.add_argument("--patch", action="store_true")
    an.add_argument("--timeout", type=int, default=3600)
    an.set_defaults(fn=cmd_analyze)
    sub.add_parser("method", help="método Luna + memória de treino").set_defaults(fn=cmd_method)
    be = sub.add_parser("benchmark", help="benchmark sintético local: positivos P1/P2 e negativos")
    be.add_argument("--json", action="store_true")
    be.set_defaults(fn=cmd_benchmark)
    hu = sub.add_parser("hunt", help="caça offline: áreas quentes, contexto, ranking, relatório (sem executar)")
    hu.add_argument("target")
    hu.set_defaults(fn=cmd_hunt)
    po = sub.add_parser("poc", help="PoC local autorizada no sandbox (logs reais, rede desligada)")
    po.add_argument("--cwd", default=".")
    po.add_argument("--phase", choices=["before", "after"], default="before")
    po.add_argument("--marker", default="", help="texto que precisa aparecer na saída real")
    po.add_argument("--timeout", type=int, default=300)
    po.add_argument("--allow-exec", action="store_true")
    po.add_argument("--authorized-lab", action="store_true")
    po.add_argument("--title", default="Hipótese em reprodução local")
    po.add_argument("--category", default="path-traversal")
    po.add_argument("--cwe", default="CWE-22")
    po.add_argument("--file", default="app.py")
    po.add_argument("--line", type=int, default=1)
    po.add_argument("--language", default="")
    po.add_argument("--function", default="")
    po.add_argument("command", nargs=argparse.REMAINDER)
    po.set_defaults(fn=cmd_poc)
    fb = sub.add_parser("feedback", help="treinar a ferramenta com acerto/erro da pesquisadora")
    fb.add_argument("verdict", choices=["acerto", "erro", "falso_positivo", "duplicado",
                                        "documentado", "medio", "sem_impacto", "confirmado",
                                        "por_design"])
    fb.add_argument("--category", default="")
    fb.add_argument("--area", default="")
    fb.add_argument("--rule", default="")
    fb.add_argument("--file", default="")
    fb.add_argument("--note", default="")
    fb.add_argument("--pattern", default="")
    fb.set_defaults(fn=cmd_feedback)
    a = ap.parse_args(argv)
    if a.version:
        return cmd_version(a)
    if not a.cmd:
        return cmd_chat(argparse.Namespace(session=None))
    return a.fn(a) or 0


if __name__ == "__main__":
    sys.exit(main())
