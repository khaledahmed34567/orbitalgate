# One image for both roles: the target app (Render, compose) and the lab runner.
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    ORBITALGATE_MODE=hardened \
    ORBITALGATE_PROVIDER=none

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# The target app is stateless: documents, audit chain and secrets live in
# memory or in object storage, never on the container filesystem.
EXPOSE 8000

CMD ["sh", "-c", "uvicorn lab.target_app.app:create_app --factory --host 0.0.0.0 --port ${PORT:-8000}"]
