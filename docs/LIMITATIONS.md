# Limitações conhecidas (registradas explicitamente)

0. **2.3 aproxima do método, não promete equivalência nem vulnerabilidade.**
   A classificação semântica é heurística sobre nome/docstring/módulo/
   chamadores/contrato; sem fonte remota ela descarta padrões por design
   conhecidos, mas controle desconhecido continua INCONCLUSIVO e fonte
   remota provada cancela o descarte. O fallback AST prova finalidade/
   contrato, não exploração; REPRODUCED continua exigindo log de escape +
   controle não confiável ou confinamento quebrado. Aprendizado é memória
   local de ranking/prompt, não fine-tuning.

0.1. **2.2 reproduz hipóteses, não promete vulnerabilidade.** O harness de
   reprodução cobre padrões Python de path traversal/confinamento
   (join base+filename, safe_join/send_from_directory, FileStorage.save,
   sink direto em parâmetro) e teste vizinho existente; fora disso declara
   NOT RUN/INCONCLUSIVO com motivo, sem fingir. Comportamento do sink com
   controle da aplicação/desenvolvedor é descartado por design; controle
   desconhecido não promove a REPRODUCED. Busca de chamadores é limitada
   (não é call graph completo) e a classificação de controle é heurística
   sobre chamadores/fluxo registrados.

0.2. **2.1 não promete encontrar vulnerabilidade.** Análise profunda IA só propõe hipótese
   com citação validada localmente e revisor adversarial; citação falsa é rejeitada e
   "nenhuma hipótese forte" é resultado verdadeiro. Score é priorização com tetos,
   não probabilidade. Pacotes de evidência são limitados (área quente, função/chamadores/
   testes vizinhos), sem call graph completo.

1. **ChatToGitBounty local:** o projeto não veio no ZIP; a referência foi o repositório público no GitHub, clonado
   somente leitura. Se a sua cópia local tiver diferenças não publicadas, elas não foram consideradas.
2. **FN + P:** a tecla Fn geralmente não chega ao sistema operacional. Ctrl+P e F8 funcionam; `osph keys` permite
   mapear Fn+P se o seu teclado emitir alguma sequência.
3. **Fluxo completo só em Python (AST).** Go/JS/TS/Rust/Java/C/C++ ganharam na 2.0 heurística
   intra-arquivo source→sink (atribuições simples na mesma função) + promessa-vs-código + contexto
   (função inteira, chamadores limitados, testes vizinhos). Isso NÃO é call graph inter-procedural,
   não resolve alias/ponteiro/reflexão e pode gerar falso positivo/negativo. Tree-sitter não é usado
   (4 GB de RAM). Score/ranking é priorização explicável, não probabilidade de vulnerabilidade.
4. **Geração automática de testes de regressão:** Python (path traversal, injeção de comando, eval/exec, pickle) e
   Go (path traversal com assinatura `func(base, name string) ([]byte|string, error)`). Fora disso o OSPH entrega
   template e marca BEFORE/AFTER como NOT RUN — ou usa IA, se autorizada, sempre validando por execução.
5. **Correções determinísticas:** confinamento de caminho em Python, `yaml.safe_load`, `verify=True`, permissões
   0777/0666 em Go. Demais classes dependem de IA (opcional) ou da pesquisadora.
6. **Sandbox é de nível de sistema operacional** (namespaces de rede + rlimits + ambiente mínimo + cópia isolada),
   não uma VM. Código desconhecido de origem não confiável deve rodar em VM descartável. Sem `unshare`/`bwrap`
   funcionais a rede não é isolada e isso fica registrado em cada resultado (`network_isolated: false`).
7. **Limite de memória (RLIMIT_AS)** não é aplicado a Go/Node/Java/Cargo/.NET (esses runtimes reservam muito espaço
   de endereço); o relatório indica quando o limite não foi aplicado.
8. **Pesquisa ao vivo de programas** extrai trechos das páginas oficiais (escopo, recompensa, IA, divulgação,
   sinais de pausa); páginas montadas só por JavaScript podem vir vazias — nesse caso o OSPH diz que não verificou.
   O catálogo base foi verificado em 2026-12-12 e inclui avisos encontrados nessa data (pausa de relatórios de
   produto no Google OSS VRP desde out/2026; programa web da Mozilla pausado até o 1º tri/2027; IBB pausado desde
   27/03/2026). Esses status mudam: reverifique antes de submeter.
9. **Pesquisa de duplicatas** depende das APIs públicas (limites de taxa sem `GITHUB_TOKEN`). NVD pode demorar;
   falhas aparecem como "fonte não executada". Reportes privados nunca podem ser descartados.
10. **Provedores de IA:** a integração foi testada contra servidores HTTP locais que imitam as APIs (OpenAI-compatível
    com streaming SSE, erros 429/503, rotação de chaves). Não houve chamada real a nenhum provedor nesta máquina
    (sem chaves). As URLs base são configuráveis porque os provedores mudam.
11. **Muse (Meta):** a Meta Model API é paga por uso (a usuária paga direto à Meta; Wonder US$ 4/1M entrada, US$ 0,20/1M cache, US$ 20/1M saída); confirme em
    dev.meta.ai se a sua conta/região tem acesso. A versão local (Muse Glimmer, 30B, arquivo Q4 de ~17 GB) não roda
    numa máquina de 4 GB de RAM. A triagem por IA é opinião: pode errar nos dois sentidos e nunca substitui teste.
12. **Visão computacional:** imagens são lidas por OCR local (tesseract) ou por modelo multimodal autorizado. Se o
    modelo não aceitar imagem, o OSPH informa.
13. **Compilação de projetos enormes** (Chromium/Firefox/Kubernetes) não é tentada em máquina de 4 GB; a análise é por
    arquivo e o limite fica registrado no relatório.
14. **Interface web** usa a biblioteca padrão (não FastAPI) para não exigir dependências extras; streaming na web é
    por long-polling de eventos.
15. **Windows** não foi alvo (pausa por SIGSTOP e sandbox dependem de Linux). Funciona em Kali/Debian/Ubuntu/VPS.

16. **PoC 2.0 é só local/autorizada:** allowlist de executáveis de teste, sem shell, sem URL, rede desligada
    no sandbox, cópia isolada do lab (limite de 20 mil arquivos). Não prova alcançabilidade externa nem
    impacto sozinha; impacto confirmado continua exigindo decisão explícita da pesquisadora após REPRODUCED.
17. **Issue-first offline** depende de `issues.json`/`.osph/issues.json` local; sem rede autorizada ele não
    consulta GitHub e registra NOT RUN. Duplicata privada nunca pode ser descartada.
18. **Treino/feedback** é memória local simples (JSONL) que ajusta ranking/prompt; não é fine-tuning do
    modelo e não transforma padrão em confirmação.
