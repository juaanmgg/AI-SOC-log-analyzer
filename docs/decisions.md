# Registro de decisiones

Qué se decidió, cuándo y por qué, para no volver a discutirlo. La entrada más reciente va
arriba. Para cambiar una decisión se añade una entrada nueva que la sustituye; no se borra
la antigua.

| Cuándo | Decisión | Por qué |
| --- | --- | --- |
| 2026-12-04 | El producto trabaja **encima** de fail2ban y CrowdSec (incidentes, explicación, lo que sus reglas no ven), no compite con ellos en bloquear. | Ellos ya bloquean bien, gratis y con comunidad; el hueco es explicar y detectar lo que las reglas fijas no ven. Brief de producto del 2026-12-04. |
| 2026-12-04 | Antes de cambiar la detección, se mide: banco de pruebas sintético en el repo, datasets públicos etiquetados (AIT-LDS v2, Loghub OpenSSH) y un honeypot nuevo. | Sin cifras, cada cambio en el análisis es a ojo. El honeypot anterior ya no está activo. |
| 2026-12-04 | Los datasets con licencia no comercial (AIT-LDS v2, CC BY-NC-SA 4.0) solo se usan para evaluar; nunca se copian al repo ni a la imagen. | Mantener el proyecto MIT y la puerta abierta a un plan de pago. |
| Rama `test/e2e-vm` | `WindowMonitor` analiza la ventana también en inactividad (`tailer.on_idle`). | Una ráfaga seguida de silencio tiene que analizarse. |
| Rama `test/e2e-vm` | `GracefulShutdown` hereda de `BaseException`; no se captura `BaseException` de forma genérica. | Un SIGTERM durante la llamada al LLM no debe tratarse como fallo del LLM. |
| 0.2.0 (PR #3) | Sin fachadas legacy: nada de `soc_agent.py` ni de `ai_soc.compat`. | Un solo punto de entrada (`python -m ai_soc.cli`) y menos código que mantener. |
| 0.2.0 (PR #3) | `--min-severity` vale `Media` por defecto (cambio incompatible documentado en el CHANGELOG). | Las amenazas `Baja` generaban bloqueos de poco valor. |
| 0.2.0 (PR #3) | La whitelist (IPs y CIDR) se aplica **antes** de enviar nada al LLM. | Privacidad y coste: lo que está exento no sale de la máquina. |
| Lote 1 (PR #2) | `CandidateSelector` no reenvía al LLM IPs con bloqueo vigente o en cooldown. | Evita llamadas repetidas y bloqueos duplicados. |
| Lote 1 (PR #2) | UFW inserta las reglas con prepend. Con IPv6 la regla queda como primera regla v6, no como `[1]`, y es correcto. | Que el bloqueo tenga prioridad sobre reglas `allow` previas. |
| Desde el inicio | El bloqueo automático es opt-in y la clave de Groq nunca se registra en logs. | Seguridad por defecto: la herramienta no debe poder cortar el acceso legítimo sin que el usuario lo pida. |
