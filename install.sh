#!/usr/bin/env bash
# Instalador do OpenSource Patch Hunter (Kali / Debian / Ubuntu / VPS).
# Cria um ambiente virtual isolado e o comando `osph` em ~/.local/bin. Não usa sudo.
set -euo pipefail
cd "$(dirname "$0")"

PY="${PYTHON:-python3}"
"$PY" - <<'EOF' || { echo "Python >= 3.11 é necessário."; exit 1; }
import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)
EOF

VENV="${OSPH_VENV:-$HOME/.local/share/osph-venv}"
echo "→ ambiente virtual: $VENV"
"$PY" -m venv "$VENV"
"$VENV/bin/pip" install -q --upgrade pip
"$VENV/bin/pip" install -q .
mkdir -p "$HOME/.local/bin"
ln -sf "$VENV/bin/osph" "$HOME/.local/bin/osph"
echo "✓ instalado: $HOME/.local/bin/osph"
case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) echo "  adicione ao PATH:  export PATH=\"\$HOME/.local/bin:\$PATH\"";; esac

echo
echo "Ferramentas opcionais (recomendadas):"
for t in git patch unshare bwrap pdftotext tesseract; do
  if command -v "$t" >/dev/null 2>&1; then echo "  ✓ $t"; else echo "  · $t (ausente)"; fi
done
echo "  Kali/Debian: sudo apt install git patch bubblewrap poppler-utils tesseract-ocr tesseract-ocr-por"
echo
echo "Próximo passo:  osph    (ou: osph config add-key groq  /  osph config local <modelo-ollama>)"
