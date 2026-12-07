## Qué cambia y por qué

<!-- Dos o tres frases. Enlaza el hilo, el plan o la decisión si los hay. -->

## Cómo se ha probado

- [ ] `ruff check . && ruff format --check .`
- [ ] `pytest` (cobertura ≥ 90 %)
- [ ] `mypy src/hawksift`
- [ ] E2E en VM (`scripts/e2e_vm.sh`), si toca firewall, CLI o empaquetado

## Impacto en la detección

<!-- ¿Cambia qué se detecta, qué se envía al LLM o qué se bloquea? Si hay cifras del banco
de pruebas, solo agregadas (antes → después). Si no aplica, «Ninguno». -->

## Checklist

- [ ] Entrada en `CHANGELOG.md` si cambia algo visible (incompatibles en «⚠️ Cambios incompatibles»)
- [ ] `CLAUDE.md`, una skill o `docs/decisions.md` actualizados si se aprendió o decidió algo
- [ ] Sin secretos, claves ni logs reales sin anonimizar en el diff
