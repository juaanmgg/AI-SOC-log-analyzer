# Arquitectura

El analizador mantiene un pipeline secuencial y separa el dominio de los efectos
externos. El punto de entrada es `python -m hawksift.cli` (`src/hawksift/cli.py`).

```mermaid
flowchart LR
    Logs[LogTailer] --> Analyzer[SOCAnalyzer]
    Analyzer --> Sanitizer[LogSanitizer]
    Analyzer --> LLM[GroqThreatDetector]
    Analyzer --> Fallback[HeuristicFallbackAnalyzer]
    Analyzer --> Domain[Modelos de dominio]
    Analyzer --> Firewall[FirewallAdapter]
    Analyzer --> Database[DatabaseManager]
    Analyzer --> GeoIP[HTTPXGeoIPAdapter]
    Firewall --> UFW[UfwAdapter]
    Firewall --> Netsh[NetshAdapter]
    Rollback[RollbackWorker] --> Database
    Rollback --> Firewall
```

Árbol modular relevante:

```text
src/hawksift/
├── cli.py
├── providers.py
├── bench/{generator,evaluation}.py
├── domain/models.py
├── adapters/
│   ├── database.py
│   ├── geo.py
│   ├── llm.py
│   ├── openai_compat.py
│   └── firewall/{base,ufw,netsh}.py
├── common/logging.py
└── services/
    ├── analyzer.py
    ├── candidates.py
    ├── collector.py
    ├── correlation.py
    ├── cycle.py
    ├── heuristic.py
    ├── monitor.py
    ├── rollback.py
    ├── sanitizer.py
    ├── tailer.py
    └── whitelist.py
```

## Capas

- **Dominio** (`src/hawksift/domain`): contratos y validación de amenazas; no
  conoce infraestructura.
- **Adaptadores** (`src/hawksift/adapters`): SQLite y comandos de firewall,
  aislando efectos externos.
- **Servicios** (`src/hawksift/services`): `SOCAnalyzer` coordina la
  sanitización (`LogSanitizer`), la detección estructurada
  (`GroqThreatDetector`) y `HeuristicFallbackAnalyzer`; `LogTailer` y
  `RollbackWorker` aíslan los bucles de I/O y rollback. `WindowMonitor`
  mantiene la ventana deslizante y dispara el análisis también en inactividad, `collector`
  agrupa las líneas sospechosas por IP origen (IPv4/IPv6), `CandidateSelector`
  evita reenviar IPs con bloqueo vigente o en cooldown y `Whitelist` resuelve
  IPs y rangos CIDR exentos. `LongTermCorrelator` observa todas las líneas durante horas
  (fuerza bruta lenta por IP, campañas distribuidas por usuario SSH) y
  `run_analysis_cycle` (`cycle.py`) une sus hallazgos a los de la ventana corta, con
  una nota de contexto por IP; la vigilancia y el banco usan ese mismo ciclo.
- **GeoIP** (`src/hawksift/adapters/geo.py`): `HTTPXGeoIPAdapter` usa HTTPS,
  timeout, reintentos y caché con TTL.
- **Banco de pruebas** (`src/hawksift/bench`): `generator` crea escenarios sintéticos
  etiquetados y reproducibles; `evaluation` los reproduce por el pipeline real (reloj
  simulado, firewall que solo anota, SQLite temporal, GeoIP sin red) y calcula las métricas.
- **Puertos** (`src/hawksift/domain/ports.py`): `ThreatDetector` es el contrato de cualquier
  LLM; `SOCAnalyzer` acepta `None` para usar solo el motor heurístico.
- **Proveedores LLM**: `GroqThreatDetector` (`adapters/llm.py`, langchain) y
  `OpenAICompatibleDetector` (`adapters/openai_compat.py`, httpx) cumplen `ThreatDetector`.
  `providers.py` traduce `--llm proveedor[:modelo]` en uno de ellos.
- **CLI** (`src/hawksift/cli.py`): compone los adaptadores y servicios y ejecuta
  el bucle de vigilancia.

## Contratos de datos

- `ThreatItem`: `ip` es una dirección IP válida, `tipo` es texto y `severidad`
  pertenece a `Baja`, `Media`, `Alta` o `Crítica`.
- `ThreatReport`: contiene una lista de `ThreatItem` bajo `amenazas`.
- `DatabaseRecord`: representa una amenaza persistida con `id` opcional,
  expiración, estado activo y los mismos datos de clasificación.
- `FirewallAdapter.block_ip` y `unblock_ip` devuelven `True` solo si el comando
  del sistema termina correctamente.
