FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir flask psycopg2-binary \
    && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin appuser

COPY --chown=10001:10001 app.py .

USER 10001:10001

EXPOSE 8080

CMD ["python", "app.py"]
