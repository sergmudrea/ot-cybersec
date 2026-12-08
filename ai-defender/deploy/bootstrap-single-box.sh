#!/usr/bin/env bash
# bootstrap-single-box.sh — one command to bring the AI Defender up on ONE Linux/WSL/
# macOS box (a farm node, a VM, the M600). Idempotent; read-only toward OT.
#
# It: checks deps -> builds the pipeline -> runs triage on the samples -> checks for a
# local model (Ollama) and runs the advisor glue if one is available. It installs
# nothing and touches no OT device. Re-run it safely.
#
#   curl/clone the repo, then:  bash ai-defender/deploy/bootstrap-single-box.sh
set -uo pipefail

say(){ printf '\n\033[1m== %s ==\033[0m\n' "$*"; }
ok(){ printf '  \033[32mok\033[0m  %s\n' "$*"; }
miss(){ printf '  \033[33m--\033[0m  %s\n' "$*"; }

say "1. Dependencies"
need_missing=0
for c in git cargo jq curl; do
  if command -v "$c" >/dev/null 2>&1; then ok "$c: $(command -v "$c")"; else miss "$c NOT found"; need_missing=1; fi
done
if [ "$need_missing" = 1 ]; then
  echo "    install the missing tools and re-run (rust: https://rustup.rs ; jq/curl via your package manager)" >&2
fi

# Locate repo root (this script lives in ai-defender/deploy/).
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
PROTO="$REPO/ai-defender/prototype"
if [ ! -f "$PROTO/Cargo.toml" ]; then
  echo "could not find the prototype at $PROTO — run this from inside a clone of the repo" >&2
  exit 1
fi
ok "repo: $REPO"

say "2. Build the pipeline"
if command -v cargo >/dev/null 2>&1; then
  ( cd "$PROTO" && cargo build 2>&1 | tail -3 )
  BIN="$PROTO/target/debug/ot-defender"
  [ -x "$BIN" ] && ok "built $BIN" || { echo "build failed" >&2; exit 1; }
else
  echo "cargo missing — cannot build; install Rust and re-run" >&2
  exit 1
fi

say "3. Run triage on the samples"
"$BIN" triage "$PROTO/samples/suricata-eve.jsonl" "$PROTO/samples/zeek-notice.jsonl" \
  > /tmp/otc-candidates.json 2>/tmp/otc-triage.err
sed -n '1p' /tmp/otc-triage.err
N=$(jq 'length' /tmp/otc-candidates.json 2>/dev/null || echo "?")
ok "triage produced $N candidate incident(s) -> /tmp/otc-candidates.json"

say "4. Local model (the brain)"
OLLAMA_URL="${OLLAMA_URL:-http://localhost:11434}"
if curl -sf "$OLLAMA_URL/api/tags" >/dev/null 2>&1; then
  MODELS="$(curl -s "$OLLAMA_URL/api/tags" | jq -r '.models[].name' 2>/dev/null | tr '\n' ' ')"
  ok "Ollama up at $OLLAMA_URL; models: ${MODELS:-<none pulled>}"
  if [ -n "${MODELS// /}" ]; then
    FIRST="$(curl -s "$OLLAMA_URL/api/tags" | jq -r '.models[0].name')"
    echo "    running advisor glue with model: ${OT_ADVISOR_MODEL:-$FIRST}"
    OT_ADVISOR_MODEL="${OT_ADVISOR_MODEL:-$FIRST}" \
      "$HERE/run-advisor-ollama.sh" "$PROTO/samples/suricata-eve.jsonl" "$PROTO/samples/zeek-notice.jsonl" \
      | sed -n '1,40p'
  else
    miss "no model pulled — run e.g.:  ollama pull llama3.1:8b"
  fi
else
  miss "no local model found at $OLLAMA_URL"
  echo "    install Ollama (https://ollama.com), then:  ollama pull llama3.1:8b"
  echo "    the pipeline (triage) works without it; the advisor assessment needs it."
fi

say "Done"
echo "Next: feed real Zeek/Suricata JSON to 'triage', wire the approval queue, enable"
echo "the escalation timer (deploy/systemd/), and see docs/deployment.md for the farm."
