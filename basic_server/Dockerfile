FROM python:3.11-slim AS base

# Prevent Python from writing pyc files and buffering stdout/err
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Expose service port
# EXPOSE 8000
EXPOSE 5560

# Use gunicorn with Uvicorn worker for production readiness
CMD ["gunicorn", "-k", "uvicorn.workers.UvicornWorker", "main:app", "--workers", "2", "--bind", "0.0.0.0:5560", "--log-level", "info"]