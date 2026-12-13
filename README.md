# OpenSource Patch Hunter (OSPH) 2.3

<p align="center"><img src="assets/banner.png" alt="OpenSource Patch Hunter 2.3 — CyberHuntLab" width="900"></p>

**Criadora:** Ana Caroline Lamas · **Marca:** CyberHuntLab
**Categoria:** Open Source Security Research, Application Security, Security Engineering e Patch Rewards.

O OSPH é um agente de terminal que conversa em português, no mesmo jeito de operar do ChatToGitBounty, mas é
especializado em **projetos open source**: encontra o programa oficial correspondente, valida o escopo, analisa o
código, interpreta logs, chega à causa raiz, cria **teste de regressão + patch mínimo** numa cópia isolada, valida
com a metodologia **BEFORE PATCH: FAIL · AFTER PATCH: PASS · REGRESSION SUITE: resultado observado** e gera os
relatórios reproduzíveis em `.txt` e `.md` (PT-BR e EN), com veredito, ranking e logs reais ou NOT RUN.

É um projeto independente: o ChatToGitBounty continua sendo a sua ferramenta de bug bounty e não foi alterado.


## Instalação (Kali / Debian / Ubuntu / VPS, 4 GB de RAM)

```bash
unzip OpenSource-Patch-Hunter-2.3.zip && cd opensource-patch-hunter
./install.sh                 # cria ~/.local/share/osph-venv e o comando `osph` em ~/.local/bin
# ou, manualmente:
python3 -m venv ~/.venvs/osph && ~/.venvs/osph/bin/pip install . && ~/.venvs/osph/bin/osph
```

Requisitos: Python ≥ 3.11 e `git`. Opcionais (detectados automaticamente): `patch`, `unshare`/`bwrap` (rede
desligada nos testes), `pdftotext` (PDF), `tesseract` (OCR de imagens), `go`/`cargo`/`node` para testes nessas
linguagens. `osph health` mostra o que está disponível.

## Novidades 2.3 — semântica de controle, sem inconclusivo por dependência

Correção da falha real no Werkzeug: `make_ssl_devcert` e
`FileMultiDict.add_file` ficaram INCONCLUSIVO porque o pytest vizinho falhou
por dependência ausente, embora ambos sejam por design.

- Classificação semântica de finalidade/controle: docstring, nome, módulo
  test/dev/debug/serving, chamadores e contrato documentado distinguem
  atacante remoto de aplicação/desenvolvedor/teste, com citações validadas.
  Fonte remota provada sempre vence o padrão por design.
- Fallback de harness próprio (AST local, sem importar/explorar o alvo)
  quando pytest/dependência de teste falta; falha de suíte fica registrada
  separada do veredito de segurança.
- Chamadores qualificados (import/alias/método/receiver), definição rotulada
  à parte, produção separada de suporte a teste e testes.
- Raciocínio adversarial estruturado por hipótese e aprendizado local dos
  descartes por design (devcert, test builder, save dst), reduzindo ruído
  futuro sem esconder variante com controle remoto real.

- Benchmark sintético local `osph benchmark`: positivos estilo P1/P2
  (path traversal remoto, zip-slip/parser, auth bypass promessa-vs-código,
  desserialização) e negativos por design/duplicado/documentado/sem impacto,
  com métricas honestas em `docs/BENCHMARK_2.3.md`.

## Novidades 2.2 — reproduzir executa, não dá tutorial

Correção da falha real no Werkzeug: pedir reprodução devolvia listagem e
trocava a hipótese exibida.

- Falar **"executa você agora, reproduz as hipóteses 1, 2 e 3, veredito único
  DESCARTADO ou REPRODUCED"** executa de verdade em cópia isolada (sandbox
  sem rede, marcador sintético próprio), mostrando função inteira,
  chamadores, guards, quem controla o caminho, comando/log/exit code/hash
  e veredito por hipótese. Sem harness seguro: **NOT RUN** com motivo.
- Hipóteses exibidas ficam congeladas: H3 nunca vira outro item porque o
  ranking mudou. `REPRODUCED` só com log real + controle não confiável (ou
  confinamento quebrado); sink com controle da aplicação é DESCARTADO por
  design. **NÃO ENVIAR** continua sem duplicata/impacto provados.

## Novidades 2.1 — verdade antes de topo bonito

Correção da falha real no Werkzeug (2026-12-12), onde workflow de CI virou item
principal com score 100 e instrução assertiva virou patch do item antigo:

- **Só produção no topo:** `.github`/workflows/CI, testes, exemplos, docs, fixtures e
  scripts de manutenção vão para descartados/ruído com motivo, nunca score alto.
- **Score com teto por evidência:** promessa isolada sem fluxo source→sink ≤40;
  fora de produção ≤15; triagem IA por design/documentado ≤20 e fora do topo;
  sinônimos de área quente contam uma vez; CWE/categoria genéricos não inflam.
- **Promessa-vs-código exigente:** exige promessa de segurança real + divergência
  real (estende/renova/ignora a fronteira), não comentário com permite/continua.
- **Instrução assertiva = nova análise filtrada** (máximo N, áreas quentes e
  exclusões respeitados), nunca patch. Patch só com pedido explícito.
- **Análise profunda IA:** pacotes de evidência de área quente (função, chamadores,
  testes vizinhos) vão ao provedor autorizado; hipótese só entra com citação
  arquivo/linha/trecho validada no código local; citação falsa é rejeitada;
  revisor adversarial tenta derrubar; por design rebaixa. Offline declara
  **análise profunda IA NÃO EXECUTADA**, sem fingir. Nenhuma hipótese forte é
  resultado verdadeiro possível — a ferramenta não promete achar vulnerabilidade.

## Uso em 1 minuto

```bash
osph                      # abre a conversa (o mesmo que `osph chat`)
osph config add-key nvidia # Nemotron grátis p/ triagem: chave em build.nvidia.com (prototipagem)
osph config add-key meta  # Muse da Meta p/ análise pesada: conta/pagamento/chave em dev.meta.ai (uso pago)
osph config add-key groq  # opcional: chave fica em ~/.opensourcepatchhunter/secrets.toml (chmod 600)
osph config local qwen2.5-coder   # opcional: modelo local (Ollama), sem enviar nada para fora
osph health               # provedores e ferramentas
osph sessions             # sessões salvas
osph resume               # retoma a última sessão/tarefa a partir do checkpoint
osph serve                # interface web local em 127.0.0.1 (opcional)
osph analyze PASTA --allow-tests --patch   # modo não interativo (scripts)
osph hunt PASTA                            # offline, áreas quentes→contexto→ranking→relatório
osph method                                # método Luna + memória de treino
osph poc --cwd LAB --phase before --allow-exec --authorized-lab -- python3 -m unittest discover -v
osph feedback duplicado --category xss --note "já tinha PR"   # treina o ranking localmente
```

Na conversa você fala normalmente: *"analisa essa pasta ~/src/projeto"*, *"vou te mandar o log"*, *"desenvolva a
correção"*, *"pesquisa se é duplicata"*, *"gere o relatório completo"*. Durante uma tarefa, **Ctrl+P** ou **F8**
(ou `/pause`) pausam; enquanto pausado você pode perguntar *"o que você encontrou?"*, *"qual arquivo você está
analisando?"* etc.; *"pode continuar"* retoma do checkpoint.

### Interface web local (opcional, `osph serve`)

![Interface web do OSPH](assets/web-ui.png)

Manual completo: [`docs/MANUAL_PT_BR.md`](docs/MANUAL_PT_BR.md) · Arquitetura: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) ·
Limitações: [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) · Resultados dos testes: [`docs/TEST_RESULTS.md`](docs/TEST_RESULTS.md)

## O que está implementado (e testado)

| Área | Implementação |
|---|---|
| Conversa natural | intenção em PT-BR informal, sem comandos rígidos; modos (CHAT, RESEARCH, SCOPE, REPOSITORY, STATIC, LOG, ROOTCAUSE, POC, PATCH, VALIDATE, DUPLICATE, REPORT, REVIEW, AUTO) escolhidos sozinhos |
| Pausar / conversar / continuar | pausa cooperativa real (ponto seguro + SIGSTOP/SIGCONT em processos filhos), checkpoint em disco, retomada sem recomeçar, inclusive depois de fechar o terminal |
| Pesquisador de programas | catálogo oficial verificado em 2026-12-12 + verificação ao vivo das páginas oficiais (quando autorizada), tipos Bug Bounty / Patch Rewards / Vulnerability Rewards / sem recompensa, checagem do escopo Tier 1 do Patch Rewards |
| Escopo | pipeline ENTRADA → … → RELATÓRIO, registro de repo, organização, branch, SHA, versão, programa, operações permitidas/bloqueadas |
| Análise de código | 13 linguagens + YAML/Dockerfile/GitHub Actions; fluxo fonte→sink em Python (AST) e heurística intra-arquivo Go/JS/TS/Rust/Java/C/C++; promessa-vs-código; contexto função/chamadores/testes; TOCTOU em Go/Python; incremental com cache SQLite; arquivo a arquivo |
| Logs e multimodal | stack traces Python/Go/Java/Node/Rust/ASan correlacionados ao código; PDF, imagens (OCR local ou modelo multimodal), JSON, diff, resultados de teste; nunca finge ter lido |
| Regressão e patch | teste no framework nativo (unittest/pytest, `go test`), BEFORE/AFTER reais no sandbox, correção determinística ou sugerida por IA (sempre validada por teste), diff, compatibilidade, commit message, descrição de PR |
| Zero especulação | 9 estados obrigatórios com transições protegidas por evidência executada; revisor que investiga (plano confirmar/derrubar) e só rebaixa com motivo |
| Método Luna | regra do programa → fronteira de confiança/área quente → issue-first offline → promessa vs código → source→sink → impacto → teste no harness → patch mínimo → antes/depois; hipóteses ranqueadas no topo com score explicável e próximo passo |
| PoC reproduzível | `osph poc` só local/autorizada, cópia isolada do lab, sandbox sem rede, allowlist de testes, comando/cwd/commit/stdout/stderr/exit/timestamps/hash; REPRODUCED só com falha real registrada |
| Veredito de reputação | relatório abre com **NÃO ENVIAR** e bloqueios enquanto faltar PoC real, duplicata checada, impacto demonstrado ou commit; nada é enviado automaticamente |
| Treino | exemplos ouro (KMSv2 promessa-vs-código, image-pull credencial/isolamento), descartes (duplicado/médio/documentado) e `osph feedback` local afetando ranking/prompt |
| Duplicatas | histórico git local + GitHub Issues/PRs + GHSA + OSV + NVD, comparando arquivo/função/CWE/sink |
| Relatórios | `SECURITY_REPORT_EN.txt` / `SECURITY_REPORT_PT_BR.txt` com todas as seções pedidas e só os artefatos das atividades realizadas, `SHA256SUMS.txt`, trilha de auditoria |
| Triagem por IA | com provedor configurado (ex.: Muse Spark da Meta), o modelo dá segunda opinião em cada hipótese e reordena a lista — sem nunca promover estado de evidência |
| IA multiprovedor | NVIDIA Nemotron (triagem gratuita de prototipagem, prioridade padrão), Meta Model API (Muse, análise pesada paga), Gemini, Groq, OpenRouter, Cerebras, SambaNova, Mistral, DeepSeek, OpenAI, Anthropic, Hugging Face, GitHub Models + modelo local; várias chaves, prioridade, failover, rotação em 429, custo, streaming, saúde |
| Segurança operacional | sandbox com rede desligada, rlimits, timeouts, ZIP seguro, redação de segredos, separação dado/instrução, confirmação de operações sensíveis, nada publicado automaticamente |

## Estrutura

```
opensource-patch-hunter/
  osph/  core/ agents/ providers/ multimodal/ research/ scope/ analysis/ evidence/
         regression/ patches/ reports/ security/ sessions/ checkpoints/ tools/ cli/ web/
  tests/ docs/ configs/ examples/ assets/ README.md pyproject.toml install.sh
```

Dados de execução ficam em `~/.opensourcepatchhunter/` (`projects/ sessions/ checkpoints/ cache/ reports/
workspaces/`), ou em `$OSPH_HOME`.

Licença MIT — Ana Caroline Lamas / CyberHuntLab.
