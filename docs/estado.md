# Estado Actual — Cerberus

**Actualizado:** 2026-12-28
**Rama activa:** `fix/go-audit-ci` (desde `main` en `dcf327e`)

## Qué está hecho y verificado hoy
- Se corrigieron las dos causas que bloqueaban `CI/audit` en los PR de Dependabot:
  - **Go (`alerter-go/go.mod`, `.github/workflows/ci.yml`, `requirements.txt`):** se subió `go 1.26.10` → `go 1.26.12` (corrige `GO-2026-6859`, `GO-2026-7049`, `GO-2026-7051`, `GO-2026-7052` en `net/http`) y ambos jobs de CI usan `go-version: '1.26.x'` con `check-latest: true`.
  - **Rust (`search-rust/Cargo.lock`, sin tocar `Cargo.toml`):** se actualizó `serde_json` (`1.0.154` → `1.0.157`, corrige `RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`, `RUSTSEC-2026-0659`) y `serde`/`serde_core`/`serde_derive` (`1.0.229` → `1.0.230`, quita avisos `yanked`).
- **Verificación real en la PC (todo en verde):**
  - `go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...` en `alerter-go` (Go `1.26.12`): `No vulnerabilities found.`
  - `cargo audit` en `search-rust`: salida 0, 0 vulnerabilidades y 0 warnings.
  - `./cerberus.sh check && make test`: salida 0 (schema, C11, Go, Rust, builds release y E2E + launcher).
- Se crearon `docs/decisiones.md` y este `docs/estado.md`.

## Qué falta
- Juan revisa, pasa `fix/go-audit-ci` a `main` y sube (`git push`).
- Al entrar en `main`:
  - **PR #14** (`serde 1.0.230`) y **PR #15** (`serde_json 1.0.157`) quedan cubiertos y Dependabot los cierra solos.
  - **PR #12** (`modernc.org/sqlite 1.61.0 -> 1.64.0`) y **PR #13** (`rusqlite 0.41.1 -> 0.44.0`) vuelven a correr CI y deberían pasar `audit` en verde.

## Próximo paso exacto
Juan mergea `fix/go-audit-ci` en `main` y hace `git push`, y verifica en GitHub que `CI/audit` pase en los PR #12 y #13.
