# OSPH 2.3 sintético local/autorizado, sem rede

Positivos: detectados 4/4 · reproduzidos 4/4
Negativos: descartados 7/7
Falsos positivos: 0 · falsos negativos (detecção): 0 · positivos detectados não reproduzidos: 0
Recall de detecção sintético: 100% · descarte de negativos: 100%

- [positive] P1 path traversal remoto sem guard: detectado=True reproduzido=True descartado=False veredito=REPRODUCED
- [positive] P1/P2 zip-slip/parser membro de arquivo remoto: detectado=True reproduzido=True descartado=False veredito=REPRODUCED
- [positive] P1/P2 auth bypass lógico promessa-vs-código: detectado=True reproduzido=True descartado=False veredito=REPRODUCED
- [positive] P1/P2 desserialização de dado remoto: detectado=True reproduzido=True descartado=False veredito=REPRODUCED
- [negative] N devcert caminho do desenvolvedor: detectado=True reproduzido=False descartado=True veredito=DESCARTADO
- [negative] N add_file builder de teste: detectado=True reproduzido=False descartado=True veredito=DESCARTADO
- [negative] N save dst escolhido pela aplicação: detectado=True reproduzido=False descartado=True veredito=DESCARTADO
- [negative] N safe_join com guard de confinamento: detectado=True reproduzido=False descartado=True veredito=DESCARTADO
- [negative] N duplicado com PR público: detectado=True reproduzido=False descartado=True veredito=DESCARTADO
- [negative] N documentado/por design sem impacto: detectado=True reproduzido=False descartado=True veredito=DESCARTADO
- [negative] N workflow/sem impacto fora de produção: detectado=True reproduzido=False descartado=True veredito=DESCARTADO

Limitações:
- Casos sintéticos pequenos e conhecidos; não mede cobertura em projeto real.
- Não promete achar P1/P2 onde não houver vulnerabilidade.
- Desserialização prova aceitação de objeto sintético benigno, não execução de código.
- Auth bypass prova lógica sintética não-admin, não impacto em aplicação real.

## Como rodar

```bash
osph benchmark
osph benchmark --json
```

Benchmark sintético local/autorizado, sem rede e sem dados sensíveis.
Ele é regressão de comportamento em casos pequenos e conhecidos; não é
prova de cobertura nem promessa de encontrar P1/P2 em projeto real onde
não houver vulnerabilidade.
