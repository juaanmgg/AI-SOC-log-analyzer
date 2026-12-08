# CLAUDE.md — HawkSift

Analista con IA para servidores expuestos a Internet: lee logs (auth/access), agrupa lo
sospechoso, lo clasifica con un LLM (Groq hoy; local con Ollama en el roadmap) y un fallback
heurístico, y puede bloquear IPs (UFW / netsh) con rollback automático. Rumbo de producto:
trabajar **encima** de fail2ban y CrowdSec, no competir con ellos (ver `docs/decisions.md`).
Paquete Python en `src/hawksift`, punto de entrada único el comando `hawksift`
(`python -m hawksift.cli`). Hasta la 0.3.0 se llamaba `ai_soc` / AI SOC Log Analyzer.
La arquitectura está en `ARCHITECTURE.md`; léelo antes de tocar varias capas.

Reglas de ingeniería (capas, seguridad, estilo), compartidas con otros asistentes:
@.github/copilot-instructions.md

## Principios que no se negocian

- Los logs del usuario pueden no salir nunca de su máquina: todo lo que envíe datos fuera
  (LLM remoto, GeoIP) es opcional y se sanea antes.
- La IA nunca bloquea por su cuenta: el bloqueo es opt-in y lo gobiernan umbrales que
  controla el usuario (`--min-severity`, whitelist).
- Cada decisión lleva explicación y evidencia; la clave de Groq (`GROQ_API_KEY` o
  `--groq-key`) nunca aparece en logs.

## Comandos

```bash
pip install -e ".[dev]"        # entorno de desarrollo
ruff check . && ruff format --check .
pytest                         # incluye cobertura; falla por debajo del 90 %
mypy src/hawksift              # modo strict
pip-audit -r requirements.txt
scripts/e2e_vm.sh              # E2E real en VM Multipass; solo en el Mac de Juan (skill prueba-e2e-vm)
pwsh scripts/e2e_wsl.ps1       # el mismo E2E en Windows, en la distro WSL2 desechable hawksift-e2e
```

En el PC Windows de Juan (equipo principal desde 2026-12-08) Python no está en el PATH: usa
`.\.venv\Scripts\python.exe -m pytest` (y lo mismo para ruff y mypy).

No bajes el umbral de cobertura ni añadas `# type: ignore` o `noqa` para salir del paso. Si
cambias CLI, Dockerfile o empaquetado, la CI también construye la imagen y comprueba que
`--help` muestra `--db` y `--min-severity`.

## Tests

- Cada comportamiento nuevo o bug corregido lleva su test; para un bug, primero el test que
  lo reproduce.
- Los tests no llaman a ufw, netsh, Groq ni a la red real: usa dobles/monkeypatch como en
  `tests/test_llm.py`, `test_rollback.py` o `test_monitor.py`.
- `tests/test_repo_hygiene.py` vigila `.gitignore` y el badge real de CI del README: si
  cambias esos ficheros, ejecútalo.

## Cómo trabajar

- Una tarea = una rama = un PR. Ramas `feat/`, `fix/`, `test/`, `docs/`, `ci/` (o la que
  asigne la sesión); nunca commits directos a `main`.
- Tarea grande o con decisión de producto (flag nuevo, cambio de comportamiento por
  defecto, integración nueva): primero un plan corto con opciones y una recomendación.
  Tarea pequeña (bug, texto, test): directa.
- Commits pequeños, Conventional Commits en español
  (`fix: analizar la ventana también cuando no llegan líneas nuevas`).
- El email del repo ya está configurado en local (noreply de GitHub): no cambies
  `user.name` ni `user.email`.
- Puedes hacer push de la rama y abrir el PR contra `main` con la plantilla, pero **no
  fusiones**: los merges los hace Juan, siempre con "Create a merge commit". Sin
  force-push a ramas compartidas.
- Todo cambio visible para el usuario va al `CHANGELOG.md` (Keep a Changelog, en español).
  Los incompatibles van en "⚠️ Cambios incompatibles", con instrucciones de migración.

## Trabajar en el Mac de Juan (Remote Control)

- Instalar o descargar software (brew, modelos de LLM) exige el «sí» de Juan escrito en el
  hilo; la elección en una tarjeta no basta para los permisos del Mac. Pídelo así desde el
  principio.
- El Mac tiene 8 GB de RAM: un modelo local de 8B no carga en LM Studio; usa 3–4B.

## Definición de hecho

Una tarea está hecha cuando:

1. ruff, pytest y mypy pasan en local (lo mismo que la CI en 3.10–3.12).
2. `CHANGELOG.md` está actualizado si cambia algo visible.
3. El PR está abierto con la plantilla rellena.
4. Si aprendiste algo o Juan te corrigió, está apuntado: en este fichero, en una skill o en
   `docs/decisions.md`. Si hay que decir algo a Claude dos veces, falta una línea en algún
   fichero.

## Dónde está el detalle

- Decisiones ya tomadas y su porqué: `docs/decisions.md`. **No las reabras sin preguntar.**
- Publicar una versión: skill `preparar-release` (`.claude/skills/`).
- Prueba E2E en VM: skill `prueba-e2e-vm`.

## Riesgos conocidos

- Una señal entre `block_ip` y `registrar_amenaza` puede dejar una regla UFW sin fila en la
  BD. Prioridad baja; posible reconciliación al arrancar. No lo arregles de paso: avisa.

## Informe final

Termina cada tarea con un informe breve: rama y commits; qué cambió y por qué; los comandos
de verificación ejecutados y su resultado; y dudas, riesgos o decisiones que debe revisar
Juan.
