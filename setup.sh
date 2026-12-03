#!/usr/bin/env bash
# Blockchain Audit AF — setup automatico, idempotente.
#
# Installa solo ciò che serve e prepara l'ambiente:
#   - Python venv + framework (sempre)
#   - Foundry   -> dinamico EVM (fork, PoC)
#   - Rust      -> dinamico Solana/NEAR (runtime SVM, fork locale)
#   - .env      -> da .env.example
#
# Uso:
#   ./setup.sh                 # installa tutto il possibile (consigliato)
#   ./setup.sh --minimal       # solo Python + statica (nessun tool esterno)
#   ./setup.sh --no-evm        # salta Foundry
#   ./setup.sh --no-solana     # salta Rust
#   ./setup.sh --with-heimdall # aggiunge il decompilatore heimdall (percorso B, build cargo)
#
# Non interrompe tutto se un'installazione opzionale fallisce (es. rete bloccata):
# segnala e prosegue.

set -uo pipefail

WANT_EVM=1
WANT_SOLANA=1
WANT_HEIMDALL=0

for arg in "$@"; do
  case "$arg" in
    --minimal)       WANT_EVM=0; WANT_SOLANA=0 ;;
    --no-evm)        WANT_EVM=0 ;;
    --no-solana)     WANT_SOLANA=0 ;;
    --with-heimdall) WANT_HEIMDALL=1 ;;
    -h|--help)       sed -n '2,21p' "$0"; exit 0 ;;
    *) echo "opzione sconosciuta: $arg"; exit 1 ;;
  esac
done

b() { printf "\033[1;34m[baaf]\033[0m %s\n" "$*"; }
ok() { printf "\033[1;32m[ok]\033[0m %s\n" "$*"; }
warn() { printf "\033[1;33m[attenzione]\033[0m %s\n" "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }

cd "$(dirname "$0")"

# ---------------------------------------------------------------- Python
b "Controllo Python (>= 3.10)..."
if ! have python3; then
  warn "python3 non trovato: installalo (>=3.10) e rilancia."; exit 1
fi
PYV=$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')
b "Python $PYV trovato."

b "Creo l'ambiente virtuale (.venv) e installo il framework..."
[ -d .venv ] || python3 -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate
python -m pip install -q --upgrade pip
if python -m pip install -q -e ".[static,dev]"; then
  ok "Framework installato (con Slither e strumenti di test)."
else
  warn "Installazione di Slither/dev fallita; provo il minimo."
  python -m pip install -q -e . && ok "Framework installato (minimo)." || { warn "pip install fallito."; exit 1; }
fi

# Dipendenze del fast path scout (pacchetto in "Chain Scraping/")
if [ -f "Chain Scraping/requirements.txt" ]; then
  if python -m pip install -q -r "Chain Scraping/requirements.txt"; then
    ok "Dipendenze scout installate (fast path)."
  else
    warn "Dipendenze scout: installazione parziale (fast path potrebbe non partire)."
  fi
fi

# ---------------------------------------------------------------- .env
if [ ! -f .env ]; then
  cp .env.example .env
  ok "Creato .env da .env.example (compila le chiavi che ti servono)."
else
  b ".env già presente, lo lascio com'è."
fi

# ---------------------------------------------------------------- Foundry (EVM)
if [ "$WANT_EVM" = 1 ]; then
  export PATH="$HOME/.foundry/bin:$PATH"
  if have forge; then
    ok "Foundry già presente ($(forge --version 2>/dev/null | head -1))."
  else
    b "Installo Foundry (dinamico EVM)..."
    # 1) via ufficiale (foundryup)
    if curl -fsSL https://foundry.paradigm.xyz | bash >/dev/null 2>&1 && have foundryup; then
      foundryup >/dev/null 2>&1 && have forge && ok "Foundry installato (foundryup)."
    fi
    # 2) fallback: tarball di release da GitHub (dove foundryup/attestation sono bloccati)
    if ! have forge; then
      warn "foundryup non disponibile; provo il tarball di release da GitHub..."
      case "$(uname -m)" in
        x86_64)        FARCH=amd64 ;;
        aarch64|arm64) FARCH=arm64 ;;
        *)             FARCH=amd64 ;;
      esac
      FURL="https://github.com/foundry-rs/foundry/releases/download/stable/foundry_stable_linux_${FARCH}.tar.gz"
      mkdir -p "$HOME/.foundry/bin"
      if curl -fsSL -o /tmp/foundry.tgz "$FURL" \
         && tar -xzf /tmp/foundry.tgz -C "$HOME/.foundry/bin" forge cast anvil chisel 2>/dev/null; then
        chmod +x "$HOME/.foundry/bin/"forge "$HOME/.foundry/bin/"cast "$HOME/.foundry/bin/"anvil 2>/dev/null
        have forge && ok "Foundry installato (tarball GitHub)." || warn "Estrazione Foundry non riuscita."
      else
        warn "Installazione Foundry fallita (rete?). Manuale: https://getfoundry.sh"
      fi
      rm -f /tmp/foundry.tgz
    fi
  fi
else
  b "Salto Foundry (--no-evm/--minimal): niente dinamico EVM."
fi

# ---------------------------------------------------------------- Rust (Solana/NEAR)
if [ "$WANT_SOLANA" = 1 ]; then
  if have cargo; then
    ok "Rust/cargo già presente ($(cargo --version 2>/dev/null))."
  else
    b "Installo Rust (dinamico Solana/NEAR)..."
    if curl -fsSL https://sh.rustup.rs | sh -s -- -y >/dev/null 2>&1; then
      # shellcheck disable=SC1091
      source "$HOME/.cargo/env" 2>/dev/null || export PATH="$HOME/.cargo/bin:$PATH"
      have cargo && ok "Rust installato." || warn "Apri una nuova shell per avere 'cargo' nel PATH."
    else
      warn "Installazione Rust fallita (rete?). Manuale: https://rustup.rs"
    fi
  fi
else
  b "Salto Rust (--no-solana/--minimal): niente dinamico Solana/NEAR."
fi

# ---------------------------------------------------------------- Percorso B (bytecode)
# evmole (recupero ABI dal bytecode) e' gia' nei requirements scout: lo verifichiamo.
if python -c "import evmole" >/dev/null 2>&1; then
  ok "evmole presente: analisi dei contratti NON verificati abilitata (percorso B)."
else
  warn "evmole assente: il percorso B ripiega sull'estrazione grezza dei selettori."
fi
# heimdall (decompilatore) e' OPZIONALE: migliora solo la leggibilita' per la LLM.
if [ "$WANT_HEIMDALL" = 1 ]; then
  export PATH="$HOME/.cargo/bin:$PATH"
  if have heimdall; then
    ok "heimdall già presente."
  elif have cargo; then
    b "Installo heimdall (decompilatore, build cargo: può richiedere qualche minuto)..."
    if cargo install --quiet --git https://github.com/Jon-Becker/heimdall-rs heimdall >/dev/null 2>&1 \
       && have heimdall; then
      ok "heimdall installato (decompilazione del percorso B attiva)."
    else
      warn "Installazione heimdall fallita; il percorso B funziona comunque senza decompilazione."
    fi
  else
    warn "heimdall richiede cargo (Rust): installalo o rilancia senza --minimal/--no-solana."
  fi
fi

# ---------------------------------------------------------------- Riepilogo
echo
b "================= RIEPILOGO ================="
printf "  Python     : %s\n" "$(python3 -V 2>&1)"
printf "  Framework  : installato nel venv (.venv)\n"
printf "  Slither    : %s\n" "$(have slither && slither --version 2>/dev/null | head -1 || echo 'assente (statica EVM comunque via pattern)')"
printf "  Foundry    : %s\n" "$(have forge && forge --version 2>/dev/null | head -1 || echo 'assente -> niente dinamico EVM')"
printf "  Rust/cargo : %s\n" "$(have cargo && cargo --version 2>/dev/null || echo 'assente -> niente dinamico Solana/NEAR')"
echo
b "Prossimi passi:"
echo "  1) source .venv/bin/activate        # attiva l'ambiente in questa shell"
echo "  2) (opzionale) compila .env con ANTHROPIC_API_KEY / RPC / ETHERSCAN_API_KEY"
echo "  3) prova subito (zero config):"
echo "       baaf scan examples/vulnerable/UnprotectedVault.sol --static-only"
echo "  4) contratto reale on-chain:"
echo "       baaf analyze 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2 --chain ethereum"
ok "Setup completato."
