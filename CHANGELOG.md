# Changelog

Todos los cambios relevantes del proyecto se documentan en este archivo.
El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el
proyecto usa [versionado semántico](https://semver.org/lang/es/).

## [0.2.0]

### ⚠️ Cambios incompatibles

- **Se elimina `soc_agent.py`** y el módulo `ai_soc.compat`. El único punto de entrada es
  `python -m ai_soc.cli` (los argumentos son los mismos):

  ```bash
  # Antes
  python soc_agent.py --log /var/log/auth.log
  # Ahora
  python -m ai_soc.cli --log /var/log/auth.log
  ```

- Se elimina `ai_soc.services.analyzer.normalize_threats`, que solo usaba la fachada legacy.
- `langchain-core` y `requests` dejan de ser dependencias directas.

### Seguridad

- El analizador solo actúa sobre IPs presentes en la evidencia recolectada: una IP propuesta
  por el LLM o por el fallback heurístico que no aparezca en los logs se descarta, para que
  una prompt injection no pueda provocar bloqueos arbitrarios.
- La whitelist admite IPs y rangos CIDR, compara direcciones normalizadas e incluye siempre
  `127.0.0.0/8` y `::1`.
- UFW bloquea con `ufw prepend deny`, para que la regla quede por delante de reglas `allow`
  previas (por ejemplo `allow 22/tcp`).

### Añadido

- Recolector de logs con IPv4 e IPv6 que reconoce los 403/404 de los access logs de
  Apache y Nginx.
- Opción `--cooldown-seconds`: las IPs con un bloqueo vigente o enviadas recientemente al
  analizador no se reenvían al LLM.
- Opción `--db` para elegir la ruta de la base de datos SQLite. El ejemplo de Docker monta
  un directorio de datos para que persistan los archivos `-wal` y `-shm`.
- Opción `--min-severity` (por defecto `Media`): las amenazas por debajo de ese umbral no
  se bloquean.
- `whitelist.example.txt`.

### Corregido

- `LogTailer` tolera bytes no UTF-8 y no pierde líneas tras una rotación ni un truncado.
- La imagen Docker instala el paquete y arranca con `python -m ai_soc.cli`.
