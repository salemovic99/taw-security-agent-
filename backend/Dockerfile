FROM python:3.13-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /srv
# Fonts for PDF reports, with Latin and Arabic letters.
RUN apt-get update && apt-get install -y --no-install-recommends fonts-dejavu-core && rm -rf /var/lib/apt/lists/*
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin taw
# constraints.txt is optional: see "Freeze dependencies" in docs/installation.md
COPY pyproject.toml constraints.txt* ./
COPY app ./app

FROM base AS test
RUN if [ -f constraints.txt ]; then pip install -c constraints.txt ".[test]"; else pip install ".[test]"; fi
COPY alembic.ini ./
COPY migrations ./migrations
COPY tests ./tests
ENV PYTHONPATH=/srv
USER taw
CMD ["python", "-m", "pytest", "-p", "no:cacheprovider"]

FROM base AS runtime
RUN if [ -f constraints.txt ]; then pip install -c constraints.txt .; else pip install .; fi
COPY alembic.ini ./
COPY migrations ./migrations
ENV PYTHONPATH=/srv
USER taw
EXPOSE 8000
# Not published: only containers in the internal networks reach this port, and Nginx replaces the forwarded headers.
# Nginx writes the access log, without search texts and sign-in codes.
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header", "--no-access-log"]
