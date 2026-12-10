FROM python:3.10-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

# Run with --cap-drop=ALL --cap-add=NET_ADMIN for least privilege.
# Install UFW for the Linux firewall
RUN apt-get update && apt-get install -y ufw iproute2 && rm -rf /var/lib/apt/lists/*

# The project uses a src/ layout: install it as a package so hawksift is importable.
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir .

ENTRYPOINT ["python", "-m", "hawksift.cli"]
