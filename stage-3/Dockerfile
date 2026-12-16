FROM python:3.12.12-slim-bookworm
WORKDIR /app
COPY domain.py service.py versions.py dependencies.py history.py ./
COPY dashboard/ ./dashboard/
RUN mkdir /data
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    EXPOSURE_DB=/data/exposure.sqlite3 \
    PORT=8080
CMD ["python", "service.py"]
