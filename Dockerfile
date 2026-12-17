# Use the project's documented Python version.
FROM python:3.11-slim

# Keep runtime output visible in Docker logs and avoid bytecode clutter.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# Set the application working directory.
WORKDIR /app

# Install the project's pinned dependencies.
COPY requirements.txt ./
RUN python -m pip install --upgrade pip \
    && python -m pip install -r requirements.txt

# Copy the application modules and the narrowly scoped Docker restart proxy.
# Secrets, databases, logs, Git metadata and tests are not copied into the image.
COPY app.py dashboard.py investigation_graph.py remediation_graph.py docker_restart_proxy.py ./

# Document the application ports; the restart proxy remains internal to its Docker network.
EXPOSE 8000 8501

# Start FastAPI by default; Compose overrides this for the dashboard and proxy.
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
