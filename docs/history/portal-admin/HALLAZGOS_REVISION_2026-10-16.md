# Hallazgos pendientes de revalidar — 2026-10-16

- [ ] **No es un repositorio git**: sin control de versiones durante la refactorización.
- [ ] Exige Node >=24.21 (`package.json` engines); el Node global de la máquina es 18.16.

Verificado: `node scripts/check-contract.mjs ../auth-server` → 68 endpoints y 4 contratos de sesión
coinciden. Tokens solo en memoria; `sessionStorage` solo guarda la transacción PKCE.
