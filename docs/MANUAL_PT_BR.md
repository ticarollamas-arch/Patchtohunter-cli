# Manual de utilização — OpenSource Patch Hunter 2.3

## 0. Novidades 2.3 — controle semântico e fallback sem pytest

- `make_ssl_devcert` (base_path do desenvolvedor), `FileMultiDict.add_file`
  (builder de teste) e `FileStorage.save(dst)` (destino da aplicação) são
  descartados por design com citações, quando não há fonte remota provada.
- Se o teste vizinho falhar por `ModuleNotFoundError`/dependência, a falha
  de suíte é registrada separada e um harness semântico próprio (AST local)
  decide a finalidade; isso não vira INCONCLUSIVO automaticamente.
- A saída separa definição, imports, chamadores de produção, suporte a
  teste e testes vizinhos, e traz raciocínio adversarial estruturado.
- Padrões descartados viram memória de treino local; variante com controle
  remoto real continua investigável e pode ser REPRODUCED.

- `osph benchmark` roda o benchmark sintético local/autorizado e mostra
  detectados/reproduzidos/descartados, falsos positivos e falsos negativos.
  Resultado sintético não promete P1 em projeto real.

## 0.1 Novidades 2.2 — reproduzir hipótese executa de verdade

Depois de uma análise, peça na conversa, por exemplo:

```text
Executa você agora em cópia isolada: reproduz a hipótese 1 (serving.py:587),
mostra função inteira, chamadores, guard e quem controla o caminho, roda
teste local real com comando, log e exit code, veredito único DESCARTADO
ou REPRODUCED. Faz o mesmo nas hipóteses 2 e 3.
```

- A ferramenta **executa** (não dá tutorial nem só lista achados): harness
  sintético local com marcador temporário próprio, sandbox sem rede, ou
  teste vizinho existente. Sem harness seguro, declara **NOT RUN** com o
  motivo exato.
- H1/H2/H3 são as hipóteses **exibidas** e ficam congeladas na sessão;
  reproduzir nunca troca o item porque o ranking mudou.
- Veredito por hipótese: **DESCARTADO** (guard/por design/controle da
  aplicação), **REPRODUCED** (só log real + controle não confiável ou
  confinamento quebrado) ou **INCONCLUSIVO**. Envio continua **NÃO ENVIAR**
  sem duplicata checada e impacto demonstrado. Resultados em
  `REPRODUCTION.txt/json` no relatório.

## 0.2 Novidades 2.1 — produção no topo, assertiva não vira patch, análise profunda

- Ranking principal só com código de produção; CI/workflow/teste/exemplo/docs/fixture
  ficam em `DISCARDED.txt` com motivo e score ≤15.
- Score com teto: promessa isolada ≤40, sem fluxo ≤55, IA por design/documentado ≤20
  e fora do topo; áreas sinônimas contam uma vez.
- Falar "seja assertiva, só produção, ignora .github, áreas quentes safe_join/debugger/
  multipart/cookie/proxy fix/redirect, máximo 3 hipóteses" inicia **nova análise
  filtrada** com essas restrições. Patch só quando você pedir correção explicitamente.
- Com provedor autorizado, a análise profunda envia pacotes de evidência numerados,
  valida cada citação no código local, rejeita alucinação e passa revisor adversarial.
  Sem provedor/offline, o relatório diz análise profunda IA NÃO EXECUTADA.
- "Nenhuma hipótese forte em produção" é resposta válida e verdadeira.

## 0.2 Novidades 2.0 — método Luna, ranking e PoC reproduzível

```bash
osph method                 # imprime o método + exemplos ouro/descartes
osph hunt ~/src/projeto     # offline: áreas quentes primeiro, contexto, hipóteses ranqueadas, relatório
# PoC só no seu lab autorizado, cópia isolada, rede desligada, log real hasheado:
osph poc --cwd ~/lab/projeto --phase before --allow-exec --authorized-lab \
  --title "Hipótese X" --file pkg/auth/kms.go --line 123 \
  -- python3 -m unittest discover -v
# depois do patch mínimo, no mesmo lab:
osph poc --cwd ~/lab/projeto --phase after --allow-exec --authorized-lab \
  -- python3 -m unittest discover -v
osph feedback acerto --category authorization --note "promessa vs código confirmou"
osph feedback duplicado --category xss --note "já tinha PR público"
```

Regras que protegem sua reputação: hipótese nunca vira confirmado por texto de IA;
`REPRODUCED` só com execução local real que falhou antes do patch; o relatório abre com
**NÃO ENVIAR** enquanto faltar PoC real, duplicata checada, impacto demonstrado ou commit.
Issue-first offline: se existir `issues.json` ou `.osph/issues.json` no repo, issues de
segurança sem PR são investigadas primeiro; sem esse arquivo, fica registrado NOT RUN e
nenhuma rede é usada. Fluxo Go/JS/TS/Rust/Java/C/C++ é heurística intra-arquivo
documentada, não call graph completo.

## 1. Primeira execução

```bash
osph
```

O banner mostra o **provedor** (só aparece "conectado" depois de uma resposta real ou de `/health`), o **modelo**,
a **sessão** e o **estado** (inclusive se existe tarefa interrompida para retomar). Sem chave de IA o OSPH funciona
no modo local: análise, logs, patches, testes e relatórios não dependem de IA.

### Configurar IA (opcional)

**Muse da Meta (cérebro recomendado):** você paga o uso direto à Meta; nenhuma chave vem embutida.
1. Crie a conta de desenvolvedora em https://dev.meta.ai e cadastre a forma de pagamento lá.
2. Gere uma chave de API no painel. Nunca cole a chave em chat, issue ou código.
3. Rode `osph config add-key meta` (prompt oculto; `osph config add-key muse` também funciona)
   ou exporte no Kali: `export MODEL_API_KEY='sua-chave-aqui'` (`META_MODEL_API_KEY` também é aceito).
O OSPH usa `https://api.meta.ai/v1/chat/completions` (OpenAI-compatível, Bearer).
Modelo padrão: `muse-spark-1.3` (rápido/barato, dia a dia). Para análise complexa:
`osph config model meta muse-wonder-1.0` ou `/model muse-wonder-1.0` no chat;
`/models` lista os modelos da sua conta; `/provider meta` fixa o provedor.
Custo por uso: Wonder custa US$ 4,00 por 1M de tokens de entrada, US$ 0,20 por 1M
em cache e US$ 20,00 por 1M de saída; confira o preço do Spark e o saldo em dev.meta.ai.
Controles: orçamento mensal `osph config set providers.monthly_budget_usd 10` (bloqueia
ao atingir; custo do Wonder já vem tabelado, Spark só conta se você definir
`price_in_per_mtok`/`price_out_per_mtok`), teto de saída por chamada
`providers.max_tokens_per_call` (padrão 1800) e failover automático para o próximo
provedor configurado se o Muse falhar. Com IA configurada, cada análise ganha a
etapa **triagem por IA**: o modelo lê o código de cada hipótese e opina *promissor / investigar / provável falso
positivo / por design*. A opinião reordena a lista e aparece em "o que você encontrou?", mas **nunca** muda o estado
de evidência. Pedido manual: "faz a triagem com a IA".

```bash
### NVIDIA Nemotron — triagem gratuita (provedor `nvidia`, alias `nemotron`)

Estratégia de custo: **Nemotron grátis para triagem/teste; Muse Spark/Wonder
pago só para análise pesada.** A página oficial
https://build.nvidia.com/nvidia/nemotron-3-ultra-550b-a55b oferece endpoint
gratuito de prototipagem, OpenAI-compatível em
`https://integrate.api.nvidia.com/v1/chat/completions`, com
`Authorization: Bearer $NVIDIA_API_KEY`. Modelo padrão:
`nvidia/nemotron-3-ultra-550b-a55b`; alternativa leve:
`osph config model nvidia nvidia/nemotron-3.5-lightning-30b-a3b`.

1. Crie conta em https://build.nvidia.com, abra o modelo e gere a chave
   gratuita. Nunca cole a chave em chat, issue ou código.
2. `osph config add-key nvidia` (prompt oculto, secrets chmod 600) ou
   `export NVIDIA_API_KEY='sua-chave'`.
3. Prioridade padrão já coloca `nvidia` primeiro e `meta` (Muse) depois,
   com failover preservado. Conta antiga com prioridade salva: ajuste com
   `osph config set providers.priority '["nvidia","meta","groq"]'`.
4. Custo registrado do Nemotron padrão é US$ 0 no orçamento mensal
   (prototipagem gratuita); teto `providers.max_tokens_per_call` continua
   valendo. Limites honestos: gratuito é para prototipagem/teste, com
   limites/disponibilidade da NVIDIA que podem mudar; não é produção
   ilimitada. Se limitar (429), o failover segue para o próximo provedor.

```bash
osph config add-key groq          # pede a chave sem mostrar; pode repetir para ter várias chaves
osph config add-key gemini
osph config model groq NOME-DO-MODELO   # opcional; vazio = escolha automática (prefere modelos "free")
osph config local qwen2.5-coder   # modelo local via Ollama (http://127.0.0.1:11434/v1), nada sai da máquina
osph config set osph.external_send ask      # ask | allow | deny  (envio de código à IA externa)
osph config set providers.priority '["groq","gemini","local"]'
osph health
```

Chaves também podem vir de variáveis de ambiente (separadas por vírgula): `GROQ_API_KEY`, `GEMINI_API_KEY`,
`MODEL_API_KEY` (Meta/Muse), `OPENROUTER_API_KEY`, `NVIDIA_API_KEY`, `CEREBRAS_API_KEY`, `SAMBANOVA_API_KEY`, `MISTRAL_API_KEY`,
`DEEPSEEK_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `HF_TOKEN`, `GITHUB_MODELS_TOKEN`.
A URL de cada provedor pode ser trocada em `config.toml` (`[providers.groq] base_url = "..."`).

Custos: defina `price_in_per_mtok` / `price_out_per_mtok` por provedor e `providers.monthly_budget_usd`; o OSPH
registra o uso em SQLite e bloqueia chamadas quando o orçamento do mês acaba. `/usage` mostra o consumo da sessão.

## 2. Conversando

Não é preciso decorar comandos. Exemplos reais:

| Você diz | O que acontece |
|---|---|
| `oi` | "Olá, Ana! Como posso ajudar? …" |
| `pesquisa empresas que recompensam correções de segurança em projetos open source` | modo RESEARCH: catálogo oficial + verificação ao vivo (se você autorizar), com links, regras, escopo, recompensa, divulgação, política de IA e data da verificação |
| `quero trabalhar com Kubernetes` | modo SCOPE: mostra programas relacionados e pede o repositório/pasta/material |
| `analisa essa pasta ~/src/projeto` ou `analisa https://github.com/org/repo` | modo AUTO: identificação → programa → escopo → análise → causa raiz → severidade → revisão → relatório |
| `vou te mandar o log` | aguarda o log (cole várias linhas ou passe o caminho do arquivo) |
| `analisa essa imagem ~/print.png` / `lê esse pdf ~/relatorio.pdf` | leitura multimodal; diz como leu (OCR, pdftotext, modelo multimodal) ou que não conseguiu |
| `desenvolva a correção` | teste de regressão → BEFORE → patch mínimo → AFTER → suíte |
| `pesquisa se é duplicata` | git local + GitHub Issues/PRs + GHSA + OSV + NVD |
| `gere o relatório completo` | relatórios PT-BR/EN em `.txt` + artefatos |
| `autorizo testes locais` / `autorizo pesquisa online` / `autorizo enviar para a IA` | registra a autorização só para a sessão |
| `confirmo o impacto: …` | só depois de REPRODUCED; registra decisão sua |
| `isso é falso positivo` | marca o item em foco como FALSE_POSITIVE |

Colar um stack trace, um diff ou saída de testes direto na conversa também funciona: o OSPH identifica o tipo.
Para colar algo grande use `/paste` e termine com uma linha `FIM`.

## 3. Pausar, conversar e continuar

Durante uma tarefa aparece uma linha de progresso (`[5/9] static · arquivo · 37%`).

* **Ctrl+P** ou **F8** (ou `/pause`, ou Ctrl+C) → o OSPH para de agendar trabalho, suspende processos filhos
  (testes, git) com SIGSTOP, salva o checkpoint e só então diz:
  *"Pesquisa pausada. Seu progresso foi salvo. Precisa de alguma coisa, Ana?"*
  Se ainda estiver terminando o arquivo atual, ele diz "Pausando… aguardando ponto seguro" — nunca finge pausa.
* Pausado, pergunte à vontade: *O que você encontrou? Qual foi a causa raiz? Qual arquivo você está analisando?
  Qual é a severidade? Existe uma correção? Quais evidências você possui? Isso pode ser uma duplicata? Quanto da
  análise já foi concluído?*
* *"Pode continuar"* (ou `/resume`) → retoma exatamente do checkpoint (o cursor de arquivos é preservado).
* Fechou o terminal? `osph resume` reabre a última sessão e continua a tarefa de onde parou.
* `/stop` encerra com segurança preservando checkpoint e evidências. `/checkpoint` força um checkpoint.
  `/status` e `/tasks` mostram o estado real.

**Sobre FN + P:** a tecla Fn é tratada pelo firmware do teclado e normalmente não chega ao sistema operacional.
Rode `osph keys`, pressione Fn+P: se aparecer alguma sequência, copie para `[keys] extra_sequences` no
`~/.opensourcepatchhunter/config.toml`. Se nada aparecer, use Ctrl+P ou F8 (são os atalhos configurados por padrão).

## 4. Comandos com barra

`/pause /resume /stop /status /checkpoint /tasks /help` · `/provider [nome]` · `/model [nome]` · `/models` ·
`/health` · `/usage` · `/sessions` · `/new` · `/config [revoke]` · `/paste` · `/clear` · `/quit`

## 5. Autorizações (o que o OSPH faz sozinho e o que pergunta)

| Operação | Política |
|---|---|
| Análise estática local, patch em cópia isolada | automática |
| Executar testes no sandbox (rede desligada) | pergunta |
| Clonar repositório | pergunta |
| Consultar páginas oficiais / GitHub / OSV / NVD | pergunta (ou `osph.network_research = allow`) |
| Enviar conversa/código a IA **externa** | pergunta (ou `osph.external_send`); modelo local não precisa |
| Publicar issue/PR/relatório, testar produção, usar credenciais encontradas | **nunca** |

## 6. Estados de evidência (Protocolo Zero Especulação)

`UNVERIFIED` → `HYPOTHESIS` → `STATIC_SUPPORTED` → `REPRODUCED` → `SECURITY_IMPACT_CONFIRMED` →
`PATCH_CREATED` → `PATCH_VALIDATED`, além de `FALSE_POSITIVE` e `INSUFFICIENT_EVIDENCE`.

* `STATIC_SUPPORTED` exige fluxo fonte→sink rastreado (ou revisão manual registrada).
* `REPRODUCED` exige teste **executado** que falhou antes do patch (e teste de sanidade passando).
* `SECURITY_IMPACT_CONFIRMED` exige `REPRODUCED` **e** confirmação explícita sua.
* `PATCH_VALIDATED` exige BEFORE=FAIL e AFTER=PASS executados.
* Concordância entre agentes ou modelos nunca promove estado. O revisor independente relê o código e rebaixa
  itens cujo trecho mudou, que são comentários, ou que dizem "reproduzido" sem execução registrada.
* Severidade: separa impacto potencial × demonstrado, pré-requisitos, limitações, probabilidade, severidade sugerida
  (na escala do programa) e severidade oficial (sempre "não atribuída" até o programa decidir).

## 7. Relatórios e artefatos

`~/.opensourcepatchhunter/reports/<projeto>/<investigação>/`:

`SECURITY_REPORT_EN.txt`, `SECURITY_REPORT_PT_BR.txt` (Markdown em .txt, 26 seções + pesquisadora/organização),
`ROOT_CAUSE.txt`, `SECURITY_IMPACT.txt`, `REGRESSION_POC.txt`, `SECURITY_FIX.patch`, `TEST_BEFORE.txt`,
`TEST_AFTER.txt`, `TEST_RESULTS.json`, `EVIDENCE.json`, `EVIDENCE_REDACTED.txt`, `DUPLICATE_CHECK.txt`,
`SCOPE_VALIDATION.json`, `PATCH_REWARDS_REVIEW.txt`, `PR_DESCRIPTION.txt`, `COMMIT_MESSAGE.txt`,
`SHA256SUMS.txt`, `AUDIT_TRAIL.json` — **somente** os das atividades realizadas (ex.: sem testes executados, não
existe `TEST_BEFORE.txt`).

## 8. Fluxo recomendado (metodologia Kubernetes)

1. `quero trabalhar com <projeto>` → confira o programa e as regras.
2. `analisa <repo>` → leia `ROOT_CAUSE.txt` e as hipóteses; marque falsos positivos.
3. `desenvolva a correção` → confira `TEST_BEFORE.txt` (FAIL) e `TEST_AFTER.txt` (PASS).
4. `pesquisa se é duplicata` → leia `DUPLICATE_CHECK.txt`.
5. `gere o relatório completo` → revise, ajuste e **você** submete pelo canal oficial (privado primeiro, se o
   programa exigir). No Patch Rewards do Google, lembre do link do patch aceito upstream.

## 9. Interface web (opcional)

`osph serve` → abra o endereço impresso (contém um token que muda a cada execução). Só escuta em 127.0.0.1,
recusa Host estranho (DNS rebinding), aceita upload de arquivo (até 50 MB), tem botões e atalhos Ctrl+P/F8 para
pausar e mostra os relatórios gerados.

## 10. Máquinas com poucos recursos

* Arquivos são lidos um por vez; nada do repositório inteiro fica na memória (Flask inteiro: 0,9 s e ~34 MB).
* Cache incremental em SQLite: reanálise só processa arquivos alterados.
* Arquivos acima de `limits.max_file_bytes` (1 MB) são pulados; no máximo 3.000 sinais ficam guardados.
* Projetos enormes (Chromium, Firefox, Kubernetes) são detectados: a análise segue arquivo a arquivo, a compilação
  completa não é tentada e isso fica registrado nas limitações. Foque um componente: `analisa ~/k8s/pkg/kubelet`.
* Limites do sandbox em `[limits]`: `cpu_seconds`, `memory_mb`, `disk_mb`, `test_timeout_s`, `max_procs`.

## 11. Solução de problemas

* "sandbox: none" em `osph health` → instale `bubblewrap` ou habilite user namespaces
  (`sudo sysctl kernel.unprivileged_userns_clone=1`); sem isso os testes rodam com rlimits mas **sem** isolar a rede,
  e o relatório registra `network_isolated: false`.
* Testes Go sem rede: o sandbox usa `GOPROXY=off`; baixe as dependências antes (`go mod download`) fora do OSPH.
* OCR em português: `sudo apt install tesseract-ocr-por`.
* Provedor "não verificado": rode `/health`; erros de chave aparecem como "chave #N" (a chave nunca é exibida).
