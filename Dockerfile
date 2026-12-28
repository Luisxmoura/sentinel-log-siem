FROM python:3.13-slim

WORKDIR /app

RUN groupadd -r sentinel && useradd -r -g sentinel -d /app -s /sbin/nologin sentinel

COPY sentinel_siem ./sentinel_siem
COPY samples ./samples
COPY main.py ./main.py

RUN mkdir -p /data && chown -R sentinel:sentinel /app /data

USER sentinel

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=3)" || exit 1

CMD ["python", "main.py", "serve", "--host", "0.0.0.0", "--port", "8080", "--db", "/data/sentinel.db", "--seed"]
