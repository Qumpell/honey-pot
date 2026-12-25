FROM python:3.12.16-slim-bookworm AS base

# The fixed IDs are what ./data has to belong to on a Linux host.
RUN groupadd -g 10001 honey && useradd -u 10001 -g honey -M -s /usr/sbin/nologin honey
WORKDIR /app

# Prebuilt wheels only, so that no compiler is needed.
COPY requirements.txt .
RUN pip install --no-cache-dir --only-binary=:all: -r requirements.txt

FROM base AS test
# Keeps __pycache__ out of the files that the final stage copies from here.
ENV PYTHONDONTWRITEBYTECODE=1
COPY requirements-dev.txt .
RUN pip install --no-cache-dir --only-binary=:all: -r requirements-dev.txt
COPY . .
RUN python check.py

FROM base
# Copying from the test stage makes BuildKit run it, so a failed check fails the build.
COPY --from=test /app/main.py /app/schema.sql ./
COPY --from=test /app/app ./app
# The code stays owned by root. data/ is the only directory that the app can write to.
RUN install -d -o honey -g honey -m 700 /app/data

# SQLite needs somewhere for temporary files, and the container filesystem is read-only.
ENV PYTHONDONTWRITEBYTECODE=1 SQLITE_TMPDIR=/app/data

USER honey
EXPOSE 2222 2223

CMD ["python", "main.py"]