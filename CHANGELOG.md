# Changelog

## 2.3.2 — 2026-12-13
- NVIDIA Nemotron como triagem gratuita: provedor `nvidia` (alias `nemotron`),
  padrão oficial `nvidia/nemotron-3-ultra-550b-a55b`, prioridade padrão antes
  do Muse pago, custo US$ 0 no orçamento, failover preservado, chave por
  `NVIDIA_API_KEY` ou `osph config add-key nvidia`. Testes mockados; nenhuma
  chamada real. (Varredura profunda 2.4 segue pausada.)

## 2.3.1 — 2026-12-13
- Meta Muse (Model API) completo: provedor `meta` (alias `muse`), padrão
  `muse-spark-1.3` sem chamada de rede para escolher modelo, `muse-wonder-1.0`
  via `/model`, chave por `MODEL_API_KEY`/`META_MODEL_API_KEY` ou
  `osph config add-key meta`, custo do Wonder tabelado para orçamento mensal,
  teto `providers.max_tokens_per_call` e failover preservado. Testes mockados;
  nenhuma chamada real. (Não é a varredura profunda 2.4, que segue pausada.)

## 2.3.0 — 2026-12-12

Aproximação do método Luna sem prometer equivalência nem inventar achado.
Correção da falha real no Werkzeug: H1 `make_ssl_devcert` e H3
`FileMultiDict.add_file` ficaram INCONCLUSIVO por `ModuleNotFoundError`
no pytest vizinho, embora sejam por design; H2 `FileStorage.save` já era
descartado por harness.

- Classificação semântica de controle/finalidade: docstring, nome, módulo
  test/dev/debug/serving, chamadores e contrato (`secure_filename`, dst da
  aplicação, base_path do desenvolvedor) distinguem remoto de
  aplicação/desenvolvedor/teste, com citações validadas. Remoto provado
  cancela o descarte por design.
- Fallback de harness semântico AST próprio quando pytest/dependência
  falta; falha de suíte registrada separada do veredito de segurança.
- Chamadores qualificados por import/alias/método/receiver; definição
  rotulada à parte; produção separada de suporte a teste e testes.
- Raciocínio adversarial estruturado por hipótese: contrato/promessa,
  source, guard, sink, controle, impacto, duplicata, evidência faltante e
  decisão enviar/não enviar. IA profunda continua só com citação validada.
- Aprendizado local dos descartes por design (devcert, test builder, save
  dst) no ranking/prompt, sem esconder variante remota.
- Testes exatos H1/H2/H3 (`tests/test_v23_semantic.py`), variante remota
  REPRODUCED e citação falsa rejeitada.
- Benchmark sintético local `osph benchmark` (`docs/BENCHMARK_2.3.md`):
  4/4 positivos estilo P1/P2 detectados e reproduzidos, 7/7 negativos
  descartados, 0 falsos positivos e 0 falsos negativos no benchmark.
  O benchmark expôs e corrigiu zip-slip (`member.filename` como fonte
  remota) e promessa-vs-código grudada na definição da função seguinte.
  Sintético conhecido não promete P1 em projeto real.

## 2.2.0 — 2026-12-12

Correção da falha real no Werkzeug (reprodução pedida virou tutorial/listagem
e a H3 exibida foi trocada):

- Intenção reproduzir/executar/testar hipótese tem prioridade máxima sobre
  listar achados/chat/tutorial; pergunta teórica e "plano de PoC" em hunt
  assertiva não executam; patch só com pedido explícito de correção.
- Hipóteses exibidas (H1/H2/H3) são congeladas na sessão/relatório:
  reproduzir "hipótese 3" ou `serving.py:745` nunca troca o item porque o
  ranking mudou. Slot inexistente = INCONCLUSIVO/NOT RUN, sem substituição.
- Para cada hipótese: função inteira, chamadores, testes vizinhos, guards e
  quem controla o caminho, com citação validada no código local.
- Execução real em cópia isolada/sandbox sem rede: harness sintético com
  marcador temporário próprio (sem /etc/passwd, sem deletar arquivo real,
  sem alvo externo) ou teste vizinho existente; comando, cwd, timestamps,
  stdout/stderr, exit code e hash do log registrados. Sem harness seguro:
  NOT RUN com motivo específico, nunca execução fingida.
- Veredito único por hipótese: DESCARTADO (guard/por design/controle da
  aplicação), REPRODUCED (só com log real + controle não confiável ou
  contrato de confinamento quebrado) ou INCONCLUSIVO. Comportamento do sink
  com controle da aplicação não vira vulnerabilidade. NÃO ENVIAR mantido
  sem duplicata/impacto. Artefatos `REPRODUCTION.txt/json`.
- Cópias isoladas sequenciais ganharam nome único (colisão no mesmo segundo).
- Testes de regressão do transcript (`tests/test_v22_reproduce.py`).

## 2.1.0 — 2026-12-12

Correção da falha real no pallets/werkzeug (lock.yaml score 100; assertiva virou patch):

- Filtro de produção no ranking principal; CI/workflow/teste/exemplo/docs/fixture/scripts
  vão para descartados/ruído com motivo, teto de score 15, nunca topo.
- Score com teto por evidência; sem dupla contagem de área sinônima; CWE/categoria
  genéricos não inflam; promessa-vs-código exige promessa de segurança + divergência real.
- Triagem IA por design/documentado/sem impacto rebaixa forte (teto 20) e sai do topo.
- Parser de intenção: instrução assertiva com restrições = nova análise filtrada
  (máximo N, áreas quentes, exclusões), nunca patch do achado anterior.
- Leitura profunda das áreas quentes nomeadas com descarte por área.
- Análise profunda IA: pacotes de evidência, citação validada localmente, alucinação
  rejeitada, revisor adversarial; offline declara NÃO EXECUTADA.
- Erro de provedor sanitizado com failover tentado; relatório topo até N ou nenhuma forte.
- Testes de regressão da falha (`tests/test_v21_werkzeug.py`, provedor mockado).

## 2.0.0 — 2026-12-12

Método Luna embutido, corrigindo os pontos fracos auditados (só dizia "não achei/hipótese"):

- Áreas quentes/fronteira de confiança primeiro; issue-first offline (`issues.json` local).
- Contexto antes de descartar: função inteira, comentários/promessas, chamadores, testes vizinhos;
  descarte registrado com arquivo:linha e motivo (`DISCARDED.txt`).
- Fluxo heurístico intra-arquivo Go/JS/TS/Rust/Java/C/C++ + promessa-vs-código (padrão KMSv2).
- Hipóteses ranqueadas no topo do relatório, score explicável, próximo passo e evidência faltante.
- Revisor investigativo: plano confirmar/derrubar e perguntas; rebaixa só com motivo.
- `osph poc`: PoC local/autorizada em cópia isolada, sandbox sem rede, logs reais com hash,
  comando/cwd/commit/exit/timestamps; REPRODUCED só com falha real antes do patch.
- Veredito **NÃO ENVIAR** com bloqueios; relatórios TXT + Markdown reproduzíveis.
- Memória de treino local (`osph feedback`) + exemplos ouro/descartes no ranking e no prompt.
- Novos comandos: `osph hunt`, `osph poc`, `osph feedback`, `osph method`. CLI/web existentes mantidas.

## 1.0.0 — 2026-12-12

Reescrita completa como agente conversacional, a partir da especificação "Desenvolvimento Oficial — OSPH 1.0".

- Novo: agente conversacional em PT-BR (intenção sem comandos rígidos), modos automáticos, streaming.
- Novo: tarefas pausáveis de verdade (Ctrl+P / F8 / `/pause`), conversa durante a pausa, retomada por checkpoint
  inclusive após reiniciar (`osph resume`).
- Novo: pesquisador de programas oficiais com catálogo verificado em 2026-12-12 e verificação ao vivo.
- Novo: pipeline de escopo, revisor independente, agente de severidade por escala do programa, duplicatas
  (git, GitHub, GHSA, OSV, NVD), multimodal (PDF, OCR, modelos com visão), 12 provedores de IA + modelo local.
- Novo: geração de teste de regressão nativo, BEFORE/AFTER no sandbox com rede desligada, patch mínimo, diff,
  compatibilidade, commit message e descrição de PR.
- Novo: relatórios `SECURITY_REPORT_EN.txt` / `SECURITY_REPORT_PT_BR.txt` e artefatos só das atividades realizadas.
- Novo: interface de terminal no estilo ChatToGitBounty com identidade própria; interface web local opcional.
- Reaproveitado da versão anterior do OSPH (ZIP enviado): exemplo sintético `examples/synthetic_vuln`, a ideia do
  extrator de ZIP seguro e do validador de patch antes/depois. A versão anterior não foi alterada.
