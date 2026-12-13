# Arquitetura — OSPH 2.3

## Referência ao ChatToGitBounty

O repositório público `ticarollamas-arch/chattogitbounty` foi clonado **somente leitura** (permissões de escrita
removidas) para estudar a interface: Rich + prompt_toolkit, banner em painel com barra em gradiente, prompt
`⬡ [modo] ›`, barras de comando (`/provider`, `/model`, `/sessions`, `/resume`, `/status`, `/stop`), linhas de
ferramenta, confirmações e sessões. O OSPH reaproveita esses **conceitos** com código próprio e identidade própria
(verde-esmeralda → ciano → violeta, logo hexagonal com marca de patch, prompt `⬢ [modo] ›`). Nenhum arquivo do
ChatToGitBounty foi copiado ou alterado. A versão anterior do OSPH (ZIP enviado) serviu de base para o exemplo
sintético, a ideia do extrator de ZIP seguro e do validador de patch antes/depois — o projeto original ficou intacto.

## Camadas

```
cli/ (terminal)   web/ (127.0.0.1)
        │               │
        └──── agents/orchestrator.Engine ──── core/intent (PT-BR) · sessions/ · core/tasks (pausa/checkpoint)
                    │
   agents/specialists: multimodal · arquitetura · pesquisador · escopo · estática · causa raiz · severidade
                       evidências · revisor independente · duplicatas · logs · segurança operacional
                    │
   analysis/ (engine, rules, pyflow, logs, project) · research/ (registry, researcher, duplicates, http)
   scope/pipeline · regression/ (generator, runner) · patches/ (workspace, autofix, engine) · reports/writer
   evidence/model (estados + transições protegidas) · providers/client (12 provedores + local)
   method.py (hotspots, contexto, fluxo multi-linguagem, promessa-vs-código, ranking,
              revisor investigativo, PoC local, veredito NÃO ENVIAR, treino/feedback)
   reproduce.py (2.3: referência estável, chamadores qualificados, semântica de
                 controle/finalidade, fallback AST sem pytest, adversarial estruturado)
   security/ (sandbox, guards, redact) · core/ (config, db SQLite, paths, util)
```

O agente conversacional é o próprio `Engine`: intenção determinística primeiro (funciona offline), modelo de IA só
para conversa aberta, sempre com o estado real como "fonte da verdade" no prompt de sistema.

## Tarefas pausáveis (`core/tasks.py`)

* `TaskControl.request_pause()` marca a pausa; o worker bloqueia no próximo `safe_point()` (chamado após cada
  arquivo e entre etapas), salva checkpoint e só então o estado vira `paused`. Antes disso o estado é `pausing`.
* Processos filhos registrados (testes no sandbox, git) recebem SIGSTOP no grupo de processos; o tempo suspenso não
  conta para o timeout; SIGCONT na retomada.
* Checkpoint = JSON em `checkpoints/<task>.json` + linha em SQLite (etapa, cursor `scan_done`, parâmetros). Ganchos
  salvam a investigação junto. `Engine.resume_from_checkpoint()` reconstrói a tarefa num processo novo.

## Pipeline (`agents/orchestrator._pipeline`)

`intake → identify → program → scope → static → rootcause → severity → review → [duplicates] → [patch] → report`,
cada etapa marcada no mapa ENTRADA → … → RELATÓRIO. Pedidos posteriores ("desenvolva a correção", "pesquisa
duplicata", "gere o relatório") viram tarefas de acompanhamento sobre a mesma investigação.

## Motor estático (`analysis/engine.py`)

Caminhada com áreas quentes primeiro (ordem estável, cursor de checkpoint preservado), um arquivo por vez,
SHA-256 por arquivo no índice SQLite, regras por linguagem, TOCTOU, fluxo Python (`pyflow.py`), fluxo heurístico
intra-arquivo Go/JS/TS/Rust/Java/C/C++ e promessa-vs-código (`method.py`), contexto função/chamadores/testes
vizinhos com busca limitada e descarte registrado com motivo. Não é call graph completo.

## Patches (`patches/engine.py`)

1. cópia isolada (`git clone --shared` se o repo estiver limpo; senão cópia de diretório);
2. teste gerado no framework nativo com teste de sanidade (impede PASS falso por assinatura errada);
3. BEFORE no sandbox → `REPRODUCED` só se o teste de segurança falhar e o de sanidade passar;
4. correção determinística (`autofix.py`) ou diff sugerido por IA (aplicado com `git apply`, nunca confiado);
5. diff unificado (`SECURITY_FIX.patch`, aplicável com `git apply -p1`), AFTER, suíte nativa;
6. hash dos arquivos originais antes/depois para provar que nada foi alterado.

## Dados

SQLite (`osph.sqlite3`): `sessions, messages, investigations, findings, tasks, checkpoints, file_index, audit,
program_cache, ai_usage`. Tudo que sai para disco/IA passa por `security/redact.py`.
