FROM python:3.12-slim

# PYTHONUNBUFFERED : les print() apparaissent tout de suite dans "docker compose logs".
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

# Utilisateur sans privilèges. /app/state (offset + heartbeat) lui appartient,
# pour que le volume nommé monté à cet endroit hérite de ces droits.
RUN useradd --system --uid 10001 --no-create-home miel \
    && mkdir -p /app/state \
    && chown miel:miel /app/state

COPY app/ ./app/

USER miel
CMD ["python", "-m", "app"]
