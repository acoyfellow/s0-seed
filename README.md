# s0-seed

Fused System 0 stack (`<100 KB`, zero GPU, zero `node:` imports):

1. **100 KB Seed:** `53 KB` `s0-voice` + `17,032 B` INT8 `warden_gen1.bin` + `<2 KB` distilled S0 skills (`$0` LLM calls on hit).
2. **Airgap WAF 2.0:** Stateful 32-byte `h[32]` recurrent taint neural firewall running in `<2 ms` in Cloudflare Workers (`POST /waf/inspect`) and locally via `s0-hook`.
3. **Zero-App OS:** Compiles headless iOS accessibility flows (`ios-fleet` / `hand-ios-ax`) into Airgap-guarded `<=2 KB` skills.

## Endpoints
- `GET /` — Interactive Seed + Airgap WAF 2.0 + Zero-App OS cockpit
- `POST /waf/inspect` — Stateful INT8 neural WAF (`HTTP 403` on `BLOCK_EXFIL` / `BLOCK_DESTRUCTIVE`)
- `POST /seed/distill` & `POST /seed/run` — Compile and execute `<=2 KB` S0 skills
- `POST /zeroapp/compile` — Compile headless iOS accessibility flows into guarded skills
- `GET /seed/bundle.json` · `GET /status.json` · `GET /llms.txt` · `POST /mcp`

## Verify locally
```bash
bash proof/gate.sh
```
