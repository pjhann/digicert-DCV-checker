FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml constraints.txt README.md ./
COPY src ./src
RUN pip install --no-cache-dir -c constraints.txt .

RUN useradd --create-home app && mkdir -p /app/logs /app/data && chown app /app/logs /app/data
USER app

EXPOSE 8000
CMD ["gunicorn", "--workers", "1", "--threads", "4", "--bind", "0.0.0.0:8000", "dcv_checker.web:create_app()"]
