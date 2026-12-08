# bootstrap-windows.ps1 — bring the AI Defender up on a Windows box (PowerShell).
# Standalone: drop this file in a folder and run it. It clones the repo, builds a
# native ot-defender.exe with your local Rust, runs triage on the samples, and checks
# for a local Ollama model. Installs nothing silently; read-only toward OT.
#
# Run:  powershell -ExecutionPolicy Bypass -File .\bootstrap-windows.ps1
$ErrorActionPreference = "Stop"
function Say($m){ Write-Host "`n== $m ==" -ForegroundColor Cyan }
function Ok($m){ Write-Host "  ok  $m" -ForegroundColor Green }
function Miss($m){ Write-Host "  --  $m" -ForegroundColor Yellow }

Say "1. Dependencies"
foreach ($c in @("git","cargo")) {
  if (Get-Command $c -ErrorAction SilentlyContinue) { Ok "$c found" }
  else {
    Miss "$c NOT found"
    if ($c -eq "cargo") { Write-Host "    install Rust: https://rustup.rs  (run rustup-init.exe, then reopen the shell)" }
    if ($c -eq "git")   { Write-Host "    install Git:  https://git-scm.com/download/win" }
  }
}
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { Write-Host "`nInstall Rust and re-run." -ForegroundColor Yellow; exit 1 }

Say "2. Get the repo"
$root = $PSScriptRoot
$repo = Join-Path $root "ot-cybersec"
if (Test-Path (Join-Path $repo "ai-defender\prototype\Cargo.toml")) {
  Ok "repo already here: $repo"
} else {
  & git clone https://github.com/sergmudrea/ot-cybersec.git $repo
  Ok "cloned: $repo"
}
$proto = Join-Path $repo "ai-defender\prototype"

Say "3. Build native ot-defender.exe"
Push-Location $proto
& cargo build
Pop-Location
$bin = Join-Path $proto "target\debug\ot-defender.exe"
if (Test-Path $bin) { Ok "built $bin" } else { Write-Host "build failed" -ForegroundColor Red; exit 1 }

Say "4. Run triage on the samples"
$s1 = Join-Path $proto "samples\suricata-eve.jsonl"
$s2 = Join-Path $proto "samples\zeek-notice.jsonl"
$out = Join-Path $root "otc-candidates.json"
& $bin triage $s1 $s2 | Out-File -Encoding utf8 $out
Ok "triage output -> $out"

Say "5. Local model (the brain)"
$ollama = $env:OLLAMA_URL; if (-not $ollama) { $ollama = "http://localhost:11434" }
try {
  $tags = Invoke-RestMethod -Uri "$ollama/api/tags" -TimeoutSec 3
  $models = ($tags.models | ForEach-Object { $_.name }) -join ", "
  if ($models) { Ok "Ollama up; models: $models" }
  else { Miss "Ollama up but no model pulled — run:  ollama pull llama3.1:8b" }
} catch {
  Miss "no local model at $ollama"
  Write-Host "    install Ollama (https://ollama.com), then:  ollama pull llama3.1:8b"
  Write-Host "    triage works without it; the advisor assessment needs it."
}

Say "Done"
Write-Host "Next: feed real Zeek/Suricata JSON to '$bin triage ...', wire the approval"
Write-Host "queue, and see ai-defender\..\docs\deployment.md for the farm."
