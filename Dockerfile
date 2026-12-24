FROM python:3.12-slim-bookworm AS base

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc python3-dev libffi-dev \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd -r honey && useradd -r -g honey honey
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

FROM base AS test
# Keeps __pycache__ out of the files that the final stage copies from here.
ENV PYTHONDONTWRITEBYTECODE=1
COPY requirements-dev.txt .
RUN pip install --no-cache-dir -r requirements-dev.txt
COPY . .
RUN python check.py

FROM base
# Copying from the test stage makes BuildKit run it, so a failed check fails the build.
COPY --from=test /app/main.py /app/schema.sql ./
COPY --from=test /app/app ./app
RUN chown -R honey:honey /app

USER honey
EXPOSE 2222 2223

CMD ["python", "main.py"]