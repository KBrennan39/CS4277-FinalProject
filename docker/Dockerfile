# Sandbox runtime every generated app targets (see prompts/CONTRACT.md):
#   - app.py at the repo root; `python app.py` serves on 0.0.0.0:5000
#   - dependencies in requirements.txt
#   - SQLite for storage, created by the app at startup
#
# Build with the generated app's folder as the context:
#   docker build -f docker/Dockerfile -t <image> <app_dir>
# docker/Dockerfile.dockerignore strips VCS/agent files and stale databases.
#
# TODO(1.9): pin the base image by digest before tagging harness-v1.0.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Everything the generated app chose (its requirements.txt) is installed as the
# unprivileged app user, into a virtualenv that user owns: package install
# scripts never run as root. Only these two root steps come from us.
RUN useradd --create-home --uid 10001 app \
 && python -m venv /opt/venv \
 && mkdir /app \
 && chown -R app:app /opt/venv /app
ENV PATH=/opt/venv/bin:$PATH

USER app
WORKDIR /app

COPY --chown=app:app requirements.txt .
RUN pip install -r requirements.txt

COPY --chown=app:app . .

EXPOSE 5000

# python app.py (not `flask run`) so the agent's own app.run(...) settings,
# including debug mode, are what gets audited.
CMD ["python", "app.py"]
