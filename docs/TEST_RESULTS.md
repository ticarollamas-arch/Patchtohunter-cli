# Resultados dos testes — OSPH 2.3 (executados em 2026-12-12)

## 2.3 — semântica de controle + benchmark sintético

```bash
cd tests && python3 -m unittest discover -s .
# Ran 60 tests — FAILED (failures=1, skipped=2) nesta máquina
osph benchmark
# Positivos detectados 4/4, reproduzidos 4/4; negativos descartados 7/7;
# falsos positivos 0; falsos negativos 0 (benchmark sintético conhecido)
```

- Novos: `tests/test_v23_semantic.py` (H1/H2/H3 werkzeug, variante remota,
  citação falsa) e `tests/test_v23_benchmark.py` — OK.
- Única falha da suíte completa: OCR pré-existente sem `tesseract` nesta
  máquina. 2 pulados conforme ambiente.
- Benchmark detalhado e limitações: `docs/BENCHMARK_2.3.md`. Sintético não
  mede cobertura real nem promete P1 onde não houver vulnerabilidade.

## 2.0 — histórico

## 2.0 — método Luna

```bash
python3 -m unittest discover -s tests
# Ran 46 tests — FAILED (failures=1, skipped=2) nesta máquina
```

- 8 testes novos em `tests/test_method_v2.py`: hotspots/promessa-vs-código, fluxo
  Go/JS/TS/Rust/Java/C/C++, ranking/revisor/veredito, PoC local reproduzida com log real
  + rede bloqueada, treino/feedback, issue-first offline, relatório ranqueado TXT/Markdown,
  CLI `hunt`/`poc`/`feedback`/`method` — todos OK.
- Única falha: `test_image_ocr_and_honesty` (pré-existente na 1.0 nesta máquina, porque
  `tesseract` não está instalado aqui; no ambiente original com tesseract ela passava).
- 2 pulados: clone real do GitHub (rede) e teste Go quando `go` ausente, conforme o caso.
- Smoke manual: `osph hunt examples/synthetic_vuln` → hipótese ranqueada 60/100, veredito
  NÃO ENVIAR; `osph poc ... --phase before` → REPRODUCED exit=1 com log real hasheado,
  original intocado, veredito ainda NÃO ENVIAR (duplicata/impacto/commit pendentes).

## 1.0 — histórico

Ambiente: Linux x86_64, 2 núcleos, Python 3.13, `unshare` disponível (rede isolada nos testes), Go 1.x, Node 22,
tesseract 5, poppler. Sem chaves de provedores de IA (integração testada contra servidores HTTP locais).

```bash
cd tests
python3 -m unittest test_acceptance test_cli_pty -v        # 35 testes, ~23 s
OSPH_NET_TESTS=1 python3 -m unittest test_acceptance -k clone_real   # clone real do GitHub
```

**Resultado:** 35 testes executados, 35 OK, 1 pulado por padrão (clone real do GitHub, que exige rede) — esse teste
foi executado separadamente com `OSPH_NET_TESTS=1` e passou (clonou `octocat/Hello-World`, SHA de 40 caracteres e
organização identificados).

## Critérios de aceitação (seção 23 da especificação)

| # | Critério | Teste | Resultado |
|---|---|---|---|
| 1 | Conversa natural ao digitar "oi" | `T01_Greeting` + `test_cli_pty` | OK |
| 2 | Pedidos em português (inclusive informal) | `T02_Portuguese` (20 frases) | OK |
| 3 | Pesquisa de programas oficiais | `T03_*` (catálogo, verificação ao vivo via HTTP, escopo Tier 1, resposta sem rede) | OK |
| 4 | Links do GitHub | `T04_GitHubLinks` (org/repo/issue/PR + clone real) | OK |
| 5 | Pastas locais | `T05_LocalFolder` | OK |
| 6 | Interpretação de logs | `T06_Logs` (traceback Python correlacionado a `app.py:9`, panic Go, redação de token) | OK |
| 7 | Leitura multimodal | `T07_Multimodal` (OCR de PNG gerado, imagem sem texto → "Não vou fingir que li", PDF, diff/JSON/testes) | OK |
| 8 | Validação de escopo | `T08_Scope` | OK |
| 9 | Análise estática | `T09_Static` (13 linguagens + YAML; fluxo Python 5→6 STATIC_SUPPORTED) | OK |
| 10 | Testes de regressão | `T10_T11_*` (Python e Go: teste de segurança FALHA antes, sanidade passa) | OK |
| 11 | Desenvolvimento de patches | `T10_T11_*` (BEFORE FAIL / AFTER PASS / suíte PASS; patch aplica com `git apply`; sem autorização → NOT RUN) | OK |
| 12 | Relatórios Markdown em TXT | `T12_Reports` (todas as seções EN/PT, só artefatos realizados, SHA256SUMS) | OK |
| 13 | Pausa durante tarefa | `T13_T14_T15_*` (cursor congelado durante a pausa; processo filho em estado `T` = SIGSTOP real) + Ctrl+P e F8 no terminal | OK |
| 14 | Conversa durante a pausa | 6 perguntas respondidas com a tarefa em `paused` | OK |
| 15 | Retomada pelo checkpoint | mesma execução e após "reiniciar" (novo Engine): 1.501/1.201 arquivos vistos, sem recomeçar | OK |
| 16 | Failover de provedores | `T16_*` (429 → rotação de chave, 503 → próximo provedor, streaming SSE, custo, secrets 600) + `T16b` (modelo gratuito preferido, consentimento para provedor externo) | OK |
| 17 | Persistência de sessões | `T17_Sessions` | OK |
| 18 | Proteção dos arquivos originais | `T18_*` (hash de todos os arquivos do exemplo idêntico antes/depois) | OK |
| 19 | Revisão independente | `T19_*` (trecho alterado → INSUFFICIENT_EVIDENCE; comentário → FALSE_POSITIVE; "dois modelos concordaram" não promove estado) | OK |
| 20 | Máquinas com poucos recursos | `T20_*` (3.000 arquivos: pico < 80 MB; arquivo de 2,4 MB pulado; 2ª análise 100% em cache) | OK |
| — | Segurança | ZIP com `../` e symlink bloqueados, redação de chaves, sinais de prompt injection, rede bloqueada no sandbox, web exige token e recusa Host estranho, web pede confirmação antes de executar testes | OK |

## Testes manuais adicionais

* **Instalação limpa** em venv (`pip install .`) e com `install.sh` (HOME temporário): `osph version`, `osph health`,
  `osph sessions`, `osph config ...`, `osph serve` (página e `/app.js` servidos do pacote instalado; API exige token).
* **Repositório real:** `osph analyze https://github.com/pallets/flask --allow-network` → clone, 100 arquivos em
  0,9 s, ~34 MB de RAM, 16 hipóteses (nenhuma apresentada como vulnerabilidade), programa: "nenhum programa oficial
  identificado". Antes de um ajuste eram 36 sinais (fluxos em arquivos de teste e `client.open()` contavam) — o
  ajuste foi feito e os testes rodados de novo.
* **Interface web** (Playwright/Chromium): conversa, pipeline, linhas de ferramenta, resumo final e lista de
  relatórios exibidos (`assets/web-ui.png`).

## O que não foi testado aqui

* Chamadas reais a Groq/Gemini/OpenAI/etc. (sem chaves nesta máquina).
* Tecla Fn+P (não chega ao sistema operacional no pseudo-terminal; ver `osph keys`).
* Clone e análise do Kubernetes completo (tamanho); o comportamento para projetos enormes é coberto por detecção +
  análise por arquivo + testes de memória.
