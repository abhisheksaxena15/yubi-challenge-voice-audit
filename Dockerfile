# Pinned base image: reproducible build. The project is standard-library only, so there is nothing to
# resolve at build time (no pip, no network access needed after the base image is pulled).
FROM python:3.12.7-slim-bookworm
ENV PYTHONUTF8=1 PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app/src
WORKDIR /app
COPY pyproject.toml README.md SUBMISSION.md ./
COPY src ./src
COPY tests ./tests
EXPOSE 8000
VOLUME ["/app/out"]
# Runs: (1) invariant test suite, (2) 100,000-call streaming audit, (3) report + dashboard generation.
CMD ["python", "-m", "voiceaudit"]
