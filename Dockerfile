# Multi-arch base image: runs natively on arm64 (Apple Silicon) and amd64.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY src ./src
COPY wordpress-plugin ./wordpress-plugin
# Run from source (src layout): the app finds wordpress-plugin/ next to src/.
ENV PYTHONPATH=/app/src
# data/ exists in the image so that a volume mounted there belongs to the app's user.
RUN useradd --system --uid 10001 patchwarden && mkdir data && chown -R patchwarden /app
USER patchwarden

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"
CMD ["python", "-m", "patchwarden", "--host", "0.0.0.0", "--port", "8000"]
