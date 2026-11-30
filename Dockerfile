# INTENTIONALLY VULNERABLE base image for the "before" demo:
# Python 3.8 and Debian "buster" are both end-of-life, so Trivy finds many
# OS-level CVEs. The fixed Dockerfile is in demo/fixed/.
FROM python:3.8-slim-buster

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ ./app/

EXPOSE 5000
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "app.app:app"]
