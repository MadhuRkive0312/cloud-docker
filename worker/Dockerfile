FROM python:3.12-slim

WORKDIR /worker

RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin workeruser

COPY --chown=10001:10001 worker.py .

USER 10001:10001

CMD ["python", "worker.py"]
