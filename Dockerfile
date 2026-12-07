FROM python:3.10-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

# Ejecutar con --cap-drop=ALL --cap-add=NET_ADMIN para aplicar mínimo privilegio.
# Instalar UFW para el firewall de Linux
RUN apt-get update && apt-get install -y ufw iproute2 && rm -rf /var/lib/apt/lists/*

# El proyecto usa layout src/: se instala como paquete para que hawksift sea importable.
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir .

ENTRYPOINT ["python", "-m", "hawksift.cli"]
