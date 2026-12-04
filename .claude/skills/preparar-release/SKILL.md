---
name: preparar-release
description: Preparar una versión nueva de AI SOC Log Analyzer (número de versión, CHANGELOG, README y comprobaciones) hasta dejar el PR listo; no etiqueta ni publica.
---

# Preparar una versión

Se usa cuando Juan pide «preparar la 0.X.Y» o cerrar una versión del roadmap. Termina en un
PR listo para revisar. **No** crea el tag, ni la release de GitHub, ni publica nada: eso lo
hace Juan tras el merge.

## Pasos

1. **Decidir el número** con versionado semántico mientras estemos en 0.x:
   - Cambio incompatible (flag eliminado, valor por defecto que cambia comportamiento,
     formato de BD) → sube el minor (0.2.x → 0.3.0).
   - Solo funcionalidades compatibles → minor; solo correcciones → patch.
   - Si dudas, pregunta antes de seguir: el número es decisión de Juan.
2. **Versión en un solo sitio:** `version = "…"` en `pyproject.toml`. Busca con
   `grep -rn '0\.[0-9]\.[0-9]' tests/ src/ README.md Dockerfile` cualquier otra referencia
   (por ejemplo `tests/test_packaging.py` comprueba la versión) y actualízala.
3. **CHANGELOG.md** (Keep a Changelog, en español):
   - Pasa lo acumulado a `## [0.X.Y]`, con las secciones en este orden y solo las que
     tengan entradas: «⚠️ Cambios incompatibles», «Seguridad», «Añadido», «Cambiado»,
     «Corregido», «Eliminado».
   - Cada incompatible lleva instrucciones de migración con un bloque «Antes / Ahora».
   - Repasa `git log --oneline <última versión>..HEAD` y comprueba que todo lo visible para
     el usuario tiene entrada.
4. **README:** ejemplos de uso, flags y requisitos coherentes con `python -m ai_soc.cli
   --help`. Si hay cifras del banco de pruebas, que sean las de esta versión.
5. **Comprobaciones** (lo mismo que la CI):
   ```bash
   ruff check . && ruff format --check .
   pytest
   mypy src/ai_soc
   pip-audit -r requirements.txt
   docker build -t ai-soc:release . && docker run --rm ai-soc:release --help
   ```
   Si tocó firewall, CLI o empaquetado, pide a Juan la E2E en VM (skill `prueba-e2e-vm`).
6. **PR** `chore: preparar 0.X.Y` con la plantilla, y en la descripción los pasos que
   quedan para Juan tras el merge:
   ```bash
   git tag -a v0.X.Y -m "v0.X.Y" && git push origin v0.X.Y
   ```

## Errores que ya se cometieron

- Olvidar actualizar el test de versión en `tests/test_packaging.py`.
- Cambiar un valor por defecto (`--min-severity`) sin marcarlo como incompatible.
