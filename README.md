<div align="center">

# HawkSift

</div>

<div align="center">

![Python Version](https://img.shields.io/badge/python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green?style=for-the-badge)
[![CI](https://github.com/juaanmgg/hawksift/actions/workflows/ci.yml/badge.svg)](https://github.com/juaanmgg/hawksift/actions/workflows/ci.yml)
![Architecture](https://img.shields.io/badge/architecture-sequential%20pipeline-orange?style=for-the-badge)

</div>

Analizador de logs para un SOC que detecta patrones sospechosos, consulta un LLM para clasificar amenazas y ejecuta respuestas de firewall con rollback automático por TTL.

---

## Arquitectura

El proyecto utiliza un pipeline secuencial explícito, no una arquitectura multiagente:

```mermaid
flowchart LR
    A[Archivo de logs] --> B[Recolectar y agrupar por IP]
    B --> C[Filtrar por umbral]
    C --> D[Analizar con Groq<br/>openai/gpt-oss-20b]
    D --> E[Validar whitelist]
    E --> F[Bloquear IP]
    F --> G[(SQLite)]
    G --> H[Rollback al expirar TTL]
```

La separación entre recolección, análisis y ejecución mantiene el flujo fácil de probar sin introducir agentes autónomos ni una capa de orquestación innecesaria.

---

## Características

- Monitorización de logs tipo syslog, SSH, Apache y Nginx (incluidos 403/404 de los
  access logs), con IPv4 e IPv6.
- Clasificación estructurada mediante Groq y `openai/gpt-oss-20b`.
- Bloqueo con `netsh` en Windows o `ufw` en Linux.
- Whitelist para evitar bloqueos accidentales.
- Persistencia de amenazas y expiración en SQLite.
- Hilo de rollback que elimina automáticamente los bloqueos expirados.
- Detección de fuerza bruta lenta y de campañas distribuidas entre muchas IPs, con una
  ventana larga además de la corta.
- Despliegue posible en una máquina virtual de Azure como honeypot.

> **Demostración:** Base de datos SQLite tras un despliegue como honeypot en Azure capturando ataques reales.
>
> ![Captura de ataques reales en Azure](threat_intel_screenshot.png)

---

## Requisitos

- Python 3.10 o superior.
- Un analizador: una clave `GROQ_API_KEY` (opción por defecto), un servidor local
  compatible con OpenAI como [Ollama](https://ollama.com) o LM Studio, u otro proveedor
  (ver [Elegir el LLM](#elegir-el-llm)). Con `--llm heuristic` no hace falta ninguno.
- Permisos suficientes para modificar el firewall.

---

## Instalación local

```bash
git clone https://github.com/juaanmgg/hawksift.git
cd hawksift
python -m venv venv
source venv/bin/activate  # En Windows: venv\Scripts\activate
pip install -e ".[dev]"
```

Configura la clave:

```bash
export GROQ_API_KEY="TU_API_KEY"
# PowerShell:
# $env:GROQ_API_KEY = "TU_API_KEY"
```

Añade las IP o rangos CIDR protegidos a `whitelist.txt`, uno por línea (por ejemplo
`192.168.1.1` o `10.0.0.0/8`). Las líneas vacías y los comentarios con `#` se ignoran
y las entradas inválidas generan un aviso. `127.0.0.0/8` y `::1` están siempre incluidos.
Las IPs de la whitelist se descartan antes de consultar al LLM, para no gastar cuota, y el
analizador las vuelve a comprobar antes de actuar.

---

## Uso

```bash
python -m hawksift.cli \
  --log /var/log/auth.log \
  --threshold 3 \
  --window-seconds 60 \
  --ban-time 12 \
  --whitelist whitelist.txt
```

Por seguridad, el programa funciona en modo simulación por defecto. Para permitir
modificaciones del firewall hay que añadir explícitamente `--auto-block`:

```bash
python -m hawksift.cli --log /var/log/auth.log --auto-block
```

`--dry-run` fuerza la simulación y evita tanto el firewall como las consultas de geolocalización.

> **Nota sobre UFW:** los bloqueos se crean con `ufw prepend deny from <IP> to any`, de modo
> que quedan por delante de reglas `allow` previas (por ejemplo `allow 22/tcp`), que de otro
> modo tendrían prioridad y anularían el bloqueo. `prepend` funciona con IPv4 e IPv6 y
> requiere UFW 0.36 o superior. El rollback usa `ufw delete deny from <IP> to any`, que
> elimina esa misma regla.

Argumentos:

- `--log`: ruta del archivo de log que se monitoriza.
- `--threshold`: número mínimo de eventos por IP antes de consultar el LLM (por defecto: `3`).
- `--window-seconds`: ventana temporal en la que se cuentan los eventos (por defecto: `60`).
- `--cooldown-seconds`: tiempo durante el que una IP ya enviada al analizador no se
  vuelve a enviar, útil en modo simulado o `--dry-run` (por defecto: igual a `--window-seconds`).
  Las IPs con un bloqueo vigente en la base de datos tampoco se reenvían.
- `--long-window-hours`: horas que recuerda la correlación de ataques lentos y
  distribuidos (por defecto: `6`).
- `--slow-threshold`: fallos de autenticación SSH de una misma IP dentro de esa ventana
  para tratarla como ataque lento (por defecto: `10`).
- `--campaign-min-ips`: IPs distintas que fallan contra el mismo usuario SSH dentro de esa
  ventana para tratarlas como campaña distribuida (por defecto: `10`).
- `--ban-time`: duración del bloqueo en horas (por defecto: `24`).
- `--whitelist`: archivo de IPs exentas (por defecto: `whitelist.txt`).
- `--db`: ruta de la base de datos SQLite (por defecto: `threat_intel.db`).
- `--llm`: analizador, como `proveedor[:modelo]` (por defecto: `groq`). Ver
  [Elegir el LLM](#elegir-el-llm).
- `--groq-key`: clave Groq; si no se proporciona, se usa `GROQ_API_KEY`. Solo hace falta
  con `--llm groq`.
- `--llm-url`, `--llm-key`, `--llm-timeout`: URL base, clave (o `LLM_API_KEY`) y espera en
  segundos para los proveedores compatibles con OpenAI.
- `--min-severity`: severidad mínima para bloquear: `Baja`, `Media`, `Alta` o `Crítica`
  (por defecto: `Media`). Las amenazas por debajo se registran como ignoradas.
- `--auto-block`: permite aplicar bloqueos reales; está desactivado por defecto.
- `--dry-run`: muestra las acciones sin ejecutarlas.
- `--json-logs`: emite los registros en formato JSON estructurado.

### Ataques lentos y distribuidos

La ventana de `--window-seconds` no ve una IP que prueba una contraseña cada pocos
minutos, ni cuarenta IPs que prueban una o dos cada una. Para eso HawkSift lleva además
una cuenta larga, en memoria, de los fallos de autenticación SSH:

- **Ataque lento:** una IP con `--slow-threshold` fallos o más en `--long-window-hours`.
- **Campaña distribuida:** un usuario contra el que fallan `--campaign-min-ips` IPs
  distintas o más; todas pasan al analizador. No cuentan las IPs que han entrado con éxito
  en esa ventana (un administrador que se equivoca una vez) ni las que empezaron a fallar
  hace menos de `--window-seconds`.

Esas IPs pasan por los mismos filtros (whitelist, bloqueo vigente, `--min-severity`) y
solo se bloquean con `--auto-block`. El LLM recibe, junto a sus líneas, una nota de
HawkSift hecha solo de recuentos («14 fallos en 5,8 h», «23 IPs distintas»), nunca con
texto que controle el atacante. Una IP no se vuelve a proponer hasta pasada la ventana
larga. Si HawkSift se reinicia, las cuentas empiezan de cero.

El punto de entrada es el comando `hawksift` (equivale a `python -m hawksift.cli`).
Hasta la 0.3.0 el paquete se llamaba `ai_soc`. Desde la versión 0.2.0 ya no existe
`soc_agent.py` (consulta el [CHANGELOG](CHANGELOG.md)).

### Elegir el LLM

`--llm proveedor[:modelo]` elige quién clasifica la evidencia. Si el LLM falla, decide el
motor heurístico, como siempre.

| `--llm` | Qué usa | ¿Salen los logs de la máquina? |
| --- | --- | --- |
| `groq` (por defecto) o `groq:<modelo>` | Groq; modelo por defecto `openai/gpt-oss-20b` | Sí, saneados |
| `ollama:<modelo>` | Ollama en `http://localhost:11434/v1` | No |
| `lmstudio:<modelo>` | LM Studio en `http://localhost:1234/v1` | No |
| `openrouter:<modelo>` | OpenRouter (`OPENROUTER_API_KEY` o `--llm-key`) | Sí, saneados |
| `custom:<modelo>` | Cualquier servidor compatible con OpenAI en `--llm-url` (vLLM, llama.cpp…) | Depende de la URL |
| `heuristic` | Solo el motor heurístico, sin LLM | No |

```bash
ollama pull qwen3:8b
python -m hawksift.cli --log /var/log/auth.log --llm ollama:qwen3:8b
```

No hace falta una máquina potente. Niveles según el hardware, con las cifras del
[banco de pruebas](#evaluar-la-detección) (semilla 42):

| Nivel | `--llm` | Memoria (RAM o VRAM) | Precisión | Recall | Falsos positivos |
| --- | --- | --- | --- | --- | --- |
| Sin LLM | `heuristic` | Ninguna | 93,9 % | 100 % | 3 |
| Mínimo | `ollama:phi4-mini` | ~3 GB, funciona sin GPU | 95,8 % | 100 % | 2 |
| Recomendado | `ollama:qwen3:8b` | ~6 GB, mejor con GPU | 97,9 % | 100 % | 1 |

Con `phi4-mini` en CPU (i7-13700H, sin GPU) cada respuesta tarda unos 7 s; en un VPS con
2 vCPU será bastante más lento, pero el análisis no bloquea la vigilancia. `qwen3:8b`
razona antes de responder y tarda unos 15 s por llamada incluso en una RTX 4070. Si
prefieres no bloquear nunca a alguien legítimo aunque se escapen ataques,
`ollama:llama3.2:3b` (~2,6 GB) no dio ningún falso positivo, con un recall del 91 %.

Todos los proveedores salvo `groq` usan el mismo adaptador: `POST /chat/completions` con
`response_format` de esquema JSON, y la respuesta se valida con Pydantic. Si la URL no es
de esta máquina, se avisa en el log de que la evidencia saldrá hacia ella.

---

## Docker

Construye la imagen:

```bash
docker build -t hawksift .
```

La imagen instala el paquete (`pip install .`) y su punto de entrada es
`python -m hawksift.cli`, así que los argumentos de `docker run` se pasan directamente a la CLI.

Prepara la whitelist y un directorio para los datos. Se monta un **directorio** y no el
archivo de la base de datos, porque SQLite en modo WAL crea junto a ella los archivos
`-wal` y `-shm`, que también deben persistir:

```bash
cp whitelist.example.txt whitelist.txt   # edítalo con tus IPs y rangos
mkdir -p data
```

Ejecuta el analizador pasando la clave sin incluirla en la imagen:

```bash
docker run --cap-drop=ALL --cap-add=NET_ADMIN --network host \
  -e GROQ_API_KEY="TU_API_KEY" \
  -v /var/log/auth.log:/app/auth.log:ro \
  -v "$(pwd)/whitelist.txt:/app/whitelist.txt:ro" \
  -v "$(pwd)/data:/app/data" \
  hawksift --log /app/auth.log --whitelist /app/whitelist.txt --db /app/data/threat_intel.db
```

Comprueba la imagen con `docker run --rm hawksift --help`.

---

## Desarrollo y pruebas

```bash
ruff check .
ruff format --check .
pytest
mypy src/hawksift
pip-audit -r requirements.txt
```

La suite exige una cobertura mínima del 90%. Las pruebas mockean el LLM, la
geolocalización y los comandos de firewall; no necesitan una API key ni
modificar el firewall real.

La arquitectura modular y los contratos de datos se describen en
[ARCHITECTURE.md](ARCHITECTURE.md).

La CLI modular admite logging estructurado:

```bash
python -m hawksift.cli --log /var/log/auth.log --json-logs --dry-run
```

## Banco de pruebas

`generate` crea logs sintéticos etiquetados para medir la detección sin tocar un servidor
real. Con la misma semilla produce los mismos ficheros:

```bash
python -m hawksift.cli generate --out bench-data --seed 42 --hours 6
```

Escribe `auth.log`, `access.log`, `labels.jsonl` (una línea por IP: escenario, si es
maliciosa y el tipo esperado) y `meta.json`. Escenarios: tráfico SSH y web normal, usuario
que falla varias contraseñas antes de entrar, visitante con enlaces rotos, fuerza bruta
rápida y lenta, ataque distribuido y escaneo web.

### Evaluar la detección

`evaluate` reproduce un conjunto por el mismo pipeline que la vigilancia, con un reloj
simulado y sin tocar el firewall ni la red, y compara lo que se habría bloqueado con las
etiquetas:

```bash
python -m hawksift.cli evaluate --seed 42                 # genera el conjunto en memoria
python -m hawksift.cli evaluate --dataset bench-data      # o usa uno escrito con generate
python -m hawksift.cli evaluate --llm groq                # evalúa el LLM (necesita GROQ_API_KEY)
python -m hawksift.cli evaluate --llm heuristic --llm ollama:qwen3.5:9b --llm groq
```

Con varios `--llm` se evalúan todos sobre el mismo conjunto y se añade una tabla
comparativa. La columna de fallos cuenta los ciclos en los que el LLM no respondió bien y
decidió el motor heurístico: si no es cero, esas cifras no son solo del LLM.

Cifras con el motor heurístico (semilla 42, 6 h, 80 IPs de las que 46 son maliciosas),
antes y después de la correlación larga de la v0.4:

| Escenario | Tipo | IPs | Señaladas en la 0.3 | Señaladas en la 0.4 |
| --- | --- | --- | --- | --- |
| Fuerza bruta rápida | maliciosa | 2 | 2 | 2 |
| Escaneo web | maliciosa | 2 | 2 | 2 |
| Fuerza bruta lenta | maliciosa | 2 | 0 | 2 |
| Ataque distribuido | maliciosa | 40 | 0 | 40 |
| Usuario que se equivoca de contraseña | legítima | 2 | 2 | 2 |
| Visitante con enlaces rotos | legítima | 1 | 1 | 1 |
| SSH y web normales | legítima | 31 | 0 | 0 |

El recall pasa del 9 % al 100 % y la precisión del 57 % al 94 %, con los mismos 3 falsos
positivos (las dos trampas de la ventana corta, que el heurístico no sabe distinguir).
Con las semillas 1 a 6 el resultado es el mismo: recall del 100 % y ningún falso
positivo nuevo.

Con un LLM local sobre el mismo conjunto:

| Analizador | Precisión | Recall | F1 | Falsos positivos | Llamadas al LLM | Fallos |
| --- | --- | --- | --- | --- | --- | --- |
| `heuristic` (0.3) | 57,1 % | 8,7 % | 15,1 % | 3 | 0 | 0 |
| `lmstudio:qwen3-4b-instruct-2507-mlx` (0.3, MacBook Air 8 GB) | 100 % | 8,7 % | 16,0 % | 0 | 11 | 0 |
| `heuristic` (0.4) | 93,9 % | 100 % | 96,8 % | 3 | 0 | 0 |
| `ollama:qwen3:4b-instruct` (0.4, RTX 4070) | 95,5 % | 91,3 % | 93,3 % | 2 | 31 | 6 |
| `ollama:qwen3:8b` (0.4, RTX 4070) | 97,9 % | 100 % | 98,9 % | 1 | 31 | 0 |
| `ollama:phi4-mini` (0.4, RTX 4070) | 95,8 % | 100 % | 97,9 % | 2 | 30 | 0 |
| `ollama:phi4-mini` (0.4, solo CPU) | 95,8 % | 100 % | 97,9 % | 2 | 31 | 0 |
| `ollama:qwen3.5:4b` (0.4, RTX 4070) | 95,8 % | 100 % | 97,9 % | 2 | 30 | 1 |
| `ollama:gemma3:4b` (0.4, RTX 4070) | 95,7 % | 97,8 % | 96,8 % | 2 | 30 | 0 |
| `ollama:llama3.2:3b` (0.4, RTX 4070) | 100 % | 91,3 % | 95,5 % | 0 | 32 | 0 |
| `ollama:gemma3:1b` (0.4, RTX 4070) | 94,6 % | 76,1 % | 84,3 % | 2 | 31 | 0 |
| `ollama:qwen2.5:3b` (0.4, RTX 4070) | 100 % | 13,0 % | 23,1 % | 0 | 34 | 0 |

En la 0.3 el LLM quitaba los falsos positivos pero no veía los ataques lentos ni los
distribuidos, porque no le llegaban. En la 0.4 le llegan, con una nota de contexto que le
permite juzgar IPs con solo una o dos líneas. El modelo de 4B escribía mal la IP en 6 de
31 respuestas (`203.0._113.207`), que el adaptador rechaza y en las que decide el
heurístico. Qwen3 8B no falla ninguna, detecta todos los ataques y deja un solo falso
positivo (uno de los dos usuarios que se equivocan de contraseña). Tarda unos 15 s por
llamada porque razona antes de responder; el banco completo, unos 7 minutos.

Los modelos de 3–4B sin razonamiento hacen el banco en menos de un minuto con GPU
(`phi4-mini` en unos 3,5 minutos solo con CPU) y quedan cerca: `phi4-mini` detecta todo
con un falso positivo más que el 8B. `qwen3.5:4b` saca lo mismo pero tarda 16 minutos
porque razona. `qwen2.5:3b` casi nunca marca nada. Con 80 IPs, una diferencia de un falso
positivo está dentro del ruido: lo que más sube el recall es la correlación larga, no el
tamaño del modelo. Las cifras de un mismo modelo pueden variar algo entre GPU y CPU
(`llama3.2:3b` bajó al 82,6 % de recall en CPU).

La CI ejecuta `evaluate --baseline bench/baseline.json` y falla si alguna cifra empeora. Si
un cambio las mejora, actualiza el baseline en el mismo PR para que el diff lo muestre:

```bash
python -m hawksift.cli evaluate --seed 42 --write-baseline bench/baseline.json
```

## Prueba E2E en VM

`scripts/e2e_vm.sh` prueba el analizador contra un UFW real en una VM Ubuntu 24.04 con
[Multipass](https://multipass.run/). Lanza la VM `aisoc-e2e` (o reutiliza la existente),
monta el repo, instala el paquete en un venv, activa UFW permitiendo antes OpenSSH y
ejecuta, como root, `python -m hawksift.cli --auto-block` con `GROQ_API_KEY=invalid` (para
forzar el fallback heurístico) sobre un `auth.log` sintético:

```bash
scripts/e2e_vm.sh            # deja la VM para inspeccionarla: multipass shell aisoc-e2e
scripts/e2e_vm.sh --destroy  # la borra al terminar
```

Comprueba `ufw prepend` con IPv4 e IPv6, el bloqueo de un ataque SSH (regla en `[1]` y fila
en la BD), la whitelist, que un usuario SSH con "from 10.0.0.1" no provoque un bloqueo
de esa IP, la tolerancia a bytes no UTF-8, el rollback por expiración y la salida con
código 0 ante SIGTERM. Imprime PASS/FAIL por caso y sale con código distinto de 0 si
alguno falla. Modifica el firewall de la VM: no lo ejecutes contra una máquina que no sea
desechable.

En Windows, `scripts/e2e_wsl.ps1` ejecuta los mismos casos en una distro WSL2 propia
(`hawksift-e2e`, Ubuntu 24.04), separada de las que ya tengas, y la reutiliza en las
siguientes ejecuciones:

```powershell
pwsh scripts/e2e_wsl.ps1            # la conserva: wsl -d hawksift-e2e
pwsh scripts/e2e_wsl.ps1 -Destroy   # la borra al terminar (wsl --unregister)
```

## Controles de seguridad implementados

- Las respuestas del LLM se validan antes de poder generar una acción.
- Solo se actúa sobre IPs presentes en la evidencia recolectada: una IP propuesta
  por el LLM o por el fallback que no aparezca en los logs se descarta y se registra.
- Los logs se sanitizan, agregan y delimitan como evidencia no confiable antes de
  enviarse al LLM; las instrucciones encontradas en ellos se ignoran.
- La inferencia usa `ThreatReport` estructurado y activa un fallback heurístico
  local ante errores transitorios, cuotas excedidas o indisponibilidad del LLM.
- Las IP se comprueban con `ipaddress`, no solo mediante expresiones regulares.
- Los comandos del firewall se ejecutan sin `shell=True`.
- Una IP con un bloqueo vigente no se desbloquea por la expiración de un registro antiguo.

Este proyecto es educativo. Antes de conectarlo a un entorno especializado, se recomienda
probarlo en una máquina aislada y revisar manualmente las reglas generadas por el firewall.
