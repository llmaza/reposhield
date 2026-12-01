# CPU-only RepoShield image: library + CLI + unit tests (GLiNER/LLM spans are produced on a GPU host and
# passed in via --gliner-spans; the CPU detector works without them).
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY tests ./tests
COPY demo ./demo
RUN pip install --no-cache-dir -e ".[dev]"

# sanity check at build time: unit/integration tests must pass
RUN pytest -q tests

ENTRYPOINT ["reposhield"]
CMD ["--help"]
