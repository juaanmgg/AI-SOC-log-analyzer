# Changelog

Todos los cambios relevantes del proyecto se documentan en este archivo.
El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el
proyecto usa [versionado semántico](https://semver.org/lang/es/).

## [Sin publicar]

### ⚠️ Cambios incompatibles

- **El proyecto pasa a llamarse HawkSift.** El paquete Python es `hawksift` (antes
  `ai_soc`), la distribución es `hawksift` (antes `ai-soc-log-analyzer`) y hay un comando
  `hawksift` además de `python -m hawksift.cli`. No hay alias para el nombre antiguo:

  ```bash
  # Antes
  python -m ai_soc.cli --log /var/log/auth.log
  # Ahora
  hawksift --log /var/log/auth.log      # o: python -m hawksift.cli --log ...
  ```

  Si lo instalaste con `pip install -e .`, desinstala el antiguo y reinstala:
  `pip uninstall -y ai-soc-log-analyzer && pip install -e .`. Si importabas el paquete,
  cambia `ai_soc` por `hawksift`. La imagen Docker de ejemplo pasa a llamarse `hawksift`;
  sus argumentos no cambian. La base de datos y la whitelist siguen siendo compatibles.

### Añadido

- Detección de **fuerza bruta lenta** y de **campañas distribuidas**. Además de la ventana
  corta, HawkSift cuenta en memoria los fallos de autenticación SSH durante horas: una IP
  con muchos fallos espaciados, o muchas IPs que fallan contra el mismo usuario, pasan al
  analizador con una nota de contexto hecha solo de recuentos. Flags nuevos en la
  vigilancia y en `evaluate`: `--long-window-hours` (6), `--slow-threshold` (10) y
  `--campaign-min-ips` (10). En el banco (semilla 42, motor heurístico) el recall pasa
  del 9 % al 100 % sin falsos positivos nuevos.
- `scripts/e2e_wsl.ps1`: la prueba E2E con UFW real en Windows, en una distro WSL2
  desechable (`hawksift-e2e`), con los mismos casos que `scripts/e2e_vm.sh`.

### Cambiado

- La detección de ataques lentos y distribuidos está activa por defecto: con
  `--auto-block`, HawkSift puede bloquear IPs que en la 0.3 no llegaban al umbral de la
  ventana (por ejemplo, una IP con un solo intento dentro de una campaña). Siguen
  aplicándose la whitelist y `--min-severity`. Para volver al comportamiento anterior,
  sube los umbrales: `--slow-threshold 100000 --campaign-min-ips 100000`.
- El LLM recibe bloques `<hawksift_context>` con esas notas, fuera de la evidencia no
  confiable, y el prompt de sistema explica que son fiables.

### Corregido

- En Windows, vigilar un log (`hawksift --log ...`) ya no impide que el programa que lo escribe
  lo rote o lo borre: HawkSift lo abre compartiendo el permiso de borrado y detecta la
  rotación igual que en Linux.
- Con `--window-seconds` por debajo de 10 no se analizaba nada: el análisis iba cada
  10 s fijos y las líneas ya habían salido de la ventana. Ahora se analiza cada 10 s o
  cada media ventana, lo que sea menor.
- El repositorio de GitHub pasa a ser `juaanmgg/hawksift` (GitHub redirige el nombre
  antiguo). Si tienes un clon, actualiza el remoto:
  `git remote set-url origin https://github.com/juaanmgg/hawksift.git`.

## [0.3.0]

### Añadido

- Banco de pruebas: el subcomando `generate` crea un `auth.log` y un `access.log` sintéticos
  y reproducibles (misma semilla, mismos ficheros) con sus etiquetas en `labels.jsonl`.
  Incluye tráfico normal, dos trampas de falsos positivos (usuario que se equivoca varias
  veces y visitante con enlaces rotos), fuerza bruta rápida y lenta, ataque distribuido y
  escaneo web. Solo usa direcciones de documentación.

  ```bash
  python -m hawksift.cli generate --out bench-data --seed 42 --hours 6
  ```

- Subcomando `evaluate`: reproduce un conjunto etiquetado por el mismo pipeline que la
  vigilancia (con reloj simulado, sin firewall ni red) y da precisión, recall, falsos
  positivos y su detalle por escenario. Con `--baseline` devuelve código 1 si alguna cifra
  empeora; la CI lo ejecuta en cada PR contra `bench/baseline.json`.

  ```bash
  python -m hawksift.cli evaluate --seed 42 --baseline bench/baseline.json
  ```

- Opción `--llm proveedor[:modelo]` en la vigilancia y en `evaluate`: `groq` (por
  defecto, como hasta ahora), `ollama`, `lmstudio`, `openrouter`, `custom` (cualquier
  servidor compatible con OpenAI en `--llm-url`) o `heuristic` (sin LLM). Con `ollama` o
  `lmstudio` en local, los logs no salen de la máquina. Nuevas opciones `--llm-url`,
  `--llm-key` (o `LLM_API_KEY`) y `--llm-timeout`.
- `evaluate` acepta varios `--llm` y añade una tabla comparativa, e informa de los fallos
  del LLM (ciclos en los que decidió el motor heurístico).

  ```bash
  python -m hawksift.cli evaluate --llm heuristic --llm ollama:qwen3.5:9b --llm groq
  ```

- La vigilancia también se puede invocar como `python -m hawksift.cli watch --log ...`; sin
  subcomando funciona igual que antes.

### Cambiado

- `GROQ_API_KEY` solo es obligatoria con `--llm groq` (el valor por defecto); con
  `--llm heuristic` o un proveedor local no hace falta.

## [0.2.0]

### ⚠️ Cambios incompatibles

- **Se elimina `soc_agent.py`** y el módulo `hawksift.compat`. El único punto de entrada es
  `python -m hawksift.cli` (los argumentos son los mismos):

  ```bash
  # Antes
  python soc_agent.py --log /var/log/auth.log
  # Ahora
  python -m hawksift.cli --log /var/log/auth.log
  ```

- Se elimina `hawksift.services.analyzer.normalize_threats`, que solo usaba la fachada legacy.
- `langchain-core` y `requests` dejan de ser dependencias directas.
- **Nuevo umbral por defecto `--min-severity Media`:** las amenazas de severidad `Baja`, que
  antes se bloqueaban, ahora se registran como ignoradas. Para recuperar el comportamiento
  anterior usa `--min-severity Baja`.

#### Migración de la base de datos en Docker

Si montabas `threat_intel.db` como archivo (`-v "$(pwd)/threat_intel.db:/app/threat_intel.db"`),
muévela a un directorio de datos y monta ese directorio. Así persisten también los archivos
`-wal` y `-shm` de SQLite:

```bash
mkdir -p data
mv threat_intel.db data/   # y threat_intel.db-wal / -shm si existen
docker run ... -v "$(pwd)/data:/app/data" hawksift ... --db /app/data/threat_intel.db
```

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
- Opción `--min-severity` para fijar la severidad mínima que se bloquea (ver "Cambios
  incompatibles" para su valor por defecto).
- `whitelist.example.txt`.

### Corregido

- Un ataque que llegaba de golpe y seguido de silencio no se analizaba nunca: el análisis
  periódico solo se disparaba al llegar una línea nueva. Ahora también se dispara en
  inactividad (detectado con la prueba E2E en VM).
- Un SIGTERM recibido mientras se consultaba al LLM se trataba como fallo del LLM y el
  proceso seguía en marcha: `GracefulShutdown` hereda ahora de `BaseException`.
- Un fallo puntual en un ciclo de análisis (SQLite bloqueada, GeoIP, firewall...) detenía el
  proceso. Ahora se registra, la vigilancia continúa y las IPs afectadas se reintentan.
- Un fallo puntual en el rollback detenía su hilo sin avisar y las IPs expiradas seguían
  bloqueadas hasta reiniciar. Ahora se registra y se reintenta en la siguiente pasada.
- Con `--json-logs` los errores se registraban sin su causa: ahora incluyen el traceback en
  el campo `exception`.
- `LogTailer` tolera bytes no UTF-8 y no pierde líneas tras una rotación ni un truncado.
- La imagen Docker instala el paquete y arranca con `python -m hawksift.cli`.
