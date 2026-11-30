# FIXED Dockerfile for the "after" demo.
# - current, supported Python/Debian base, with OS security updates applied
# - pip removed after install (its bundled libraries carry their own CVEs)
# - runs as a non-root user
FROM python:3.13-slim

RUN apt-get update \
 && apt-get upgrade -y \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
 && python -m pip uninstall -y pip

COPY app/ ./app/

RUN useradd --create-home --uid 10001 appuser
USER appuser

EXPOSE 5000
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "app.app:app"]
