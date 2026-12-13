# Exemplo sintético — path traversal

Vulnerabilidade **sintética e intencional** apenas para demonstrar/testar o OSPH. Não é código de produção.

- `app.py` vulnerável: junta entrada do usuário sem confinamento.
- `test_app.py` regressão: espera `ValueError` em `../secret.txt`.
- `fix.patch` correção mínima: resolve caminho e exige ficar dentro da base.

```bash
osph hunt examples/synthetic_vuln
osph poc --cwd examples/synthetic_vuln --phase before --allow-exec --authorized-lab \
  --title "Path traversal sintético" --file app.py --line 9 \
  -- python3 -m unittest discover -v
# Esperado: BEFORE REPRODUCED (teste falha de verdade, log real hasheado);
# veredito continua NÃO ENVIAR até duplicata/impacto/commit serem completados.
```
