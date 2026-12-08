# Registro de decisiones

Qué se decidió, cuándo y por qué, para no volver a discutirlo. La entrada más reciente va
arriba. Para cambiar una decisión se añade una entrada nueva que la sustituye; no se borra
la antigua.

| Cuándo | Decisión | Por qué |
| --- | --- | --- |
| 2026-12-08 | v0.4: las IPs de una campaña distribuida se tratan como cualquier amenaza (se bloquean solo con `--auto-block` y si llegan a `--min-severity`). | Elección de Juan («A»): coherente con el resto y medible en el banco. El bloqueo sigue siendo opt-in. |
| 2026-12-08 | v0.4: la memoria de la ventana larga vive en RAM con límites (50 000 IPs, 20 muestras por IP); si HawkSift se reinicia, empieza de cero. | Elección de Juan («A»): simple y suficiente; SQLite añadiría migraciones. Revisar si en uso real los reinicios hacen perder ataques. |
| 2026-12-08 | v0.4: la correlación larga solo cuenta fallos de autenticación SSH; una IP que entra con éxito no es miembro de una campaña; la nota al LLM solo lleva recuentos, nunca usuarios ni texto del log. | Los 404 web espaciados son ruido normal; un admin que se equivoca una vez no debe caer en una campaña; lo que controla el atacante no puede ir fuera de `<untrusted_evidence>`. |
| 2026-12-08 | El intervalo de análisis por defecto es min(10 s, media ventana). | Con un intervalo fijo de 10 s, `--window-seconds` < 10 no analizaba nada. |
| 2026-12-07 | El proyecto se llama **HawkSift** (paquete y comando `hawksift`). Corte limpio, sin alias `ai_soc`. | Nombre libre en PyPI, npm, GitHub, Docker Hub y .com/.dev/.io tras descartar LogWarden, LogHound y Gatekeep por choques. Sin alias, en línea con «sin fachadas legacy»: aún no hay usuarios en PyPI. |
| 2026-12-07 | `--llm groq` sigue usando `GroqThreatDetector` (langchain); los demás proveedores usan `OpenAICompatibleDetector` (httpx). Pasar Groq al adaptador nuevo y quitar `langchain-groq` se decide en la v0.4, con cifras de los dos. | No cambiar el comportamiento por defecto en la misma versión que añade el banco para medirlo. |
| 2026-12-07 | El prompt del adaptador compatible solo describe el formato de respuesta; no incluye pistas sobre los escenarios del banco (usuario despistado, enlaces rotos). | Ajustar el prompt al banco inflaría las cifras sin mejorar la herramienta. Los cambios de prompt se miden en la v0.4. |
| 2026-12-07 | `evaluate` cuenta los fallos del LLM: en esos ciclos decide el heurístico y la cifra no es solo del LLM. | Que un Ollama caído no pase por una evaluación del modelo. |
| 2026-12-07 | `evaluate` mide reproduciendo los logs por el pipeline real con `--auto-block` simulado: una IP cuenta como detectada si se habría bloqueado. El baseline de la CI es el del motor heurístico (sin red ni claves). | Medir lo que el usuario vive de verdad, no una pieza aislada; y que la CI sea determinista. |
| 2026-12-07 | La CLI usa subcomandos (`watch`, `generate` y, en la v0.3, `evaluate`); sin subcomando sigue vigilando con `--log` como antes. | Escala a comandos nuevos sin romper a nadie. Plan v0.3 aprobado por Juan. |
| 2026-12-07 | Un único adaptador LLM compatible con la API de OpenAI (httpx, esquema JSON) cubre Groq, Ollama, OpenRouter, LM Studio, vLLM y similares; `evaluate` compara varios modelos a la vez. Groq sigue por defecto en la v0.3. | Juan quiere poder usar varios modelos y que el recomendado lo elijan las cifras, no la costumbre. |
| 2026-12-07 | El banco de pruebas mide por IP (por incidente cuando existan) y la CI falla si alguna cifra empeora respecto al baseline. | Medir ya con lo que hay; una métrica que no falla no la mira nadie. |
| 2026-12-07 | El generador sintético solo usa rangos de documentación (RFC 5737 y RFC 3849) e incluye trampas de falsos positivos etiquetadas como legítimas. | Nada del repo apunta a máquinas reales, y los falsos positivos son lo que hace perder la confianza en la herramienta. |
| 2026-12-04 | El producto trabaja **encima** de fail2ban y CrowdSec (incidentes, explicación, lo que sus reglas no ven), no compite con ellos en bloquear. | Ellos ya bloquean bien, gratis y con comunidad; el hueco es explicar y detectar lo que las reglas fijas no ven. Brief de producto del 2026-12-04. |
| 2026-12-04 | Antes de cambiar la detección, se mide: banco de pruebas sintético en el repo, datasets públicos etiquetados (AIT-LDS v2, Loghub OpenSSH) y un honeypot nuevo. | Sin cifras, cada cambio en el análisis es a ojo. El honeypot anterior ya no está activo. |
| 2026-12-04 | Los datasets con licencia no comercial (AIT-LDS v2, CC BY-NC-SA 4.0) solo se usan para evaluar; nunca se copian al repo ni a la imagen. | Mantener el proyecto MIT y la puerta abierta a un plan de pago. |
| Rama `test/e2e-vm` | `WindowMonitor` analiza la ventana también en inactividad (`tailer.on_idle`). | Una ráfaga seguida de silencio tiene que analizarse. |
| Rama `test/e2e-vm` | `GracefulShutdown` hereda de `BaseException`; no se captura `BaseException` de forma genérica. | Un SIGTERM durante la llamada al LLM no debe tratarse como fallo del LLM. |
| 0.2.0 (PR #3) | Sin fachadas legacy: nada de `soc_agent.py` ni de `hawksift.compat`. | Un solo punto de entrada (`python -m hawksift.cli`) y menos código que mantener. |
| 0.2.0 (PR #3) | `--min-severity` vale `Media` por defecto (cambio incompatible documentado en el CHANGELOG). | Las amenazas `Baja` generaban bloqueos de poco valor. |
| 0.2.0 (PR #3) | La whitelist (IPs y CIDR) se aplica **antes** de enviar nada al LLM. | Privacidad y coste: lo que está exento no sale de la máquina. |
| Lote 1 (PR #2) | `CandidateSelector` no reenvía al LLM IPs con bloqueo vigente o en cooldown. | Evita llamadas repetidas y bloqueos duplicados. |
| Lote 1 (PR #2) | UFW inserta las reglas con prepend. Con IPv6 la regla queda como primera regla v6, no como `[1]`, y es correcto. | Que el bloqueo tenga prioridad sobre reglas `allow` previas. |
| Desde el inicio | El bloqueo automático es opt-in y la clave de Groq nunca se registra en logs. | Seguridad por defecto: la herramienta no debe poder cortar el acceso legítimo sin que el usuario lo pida. |
