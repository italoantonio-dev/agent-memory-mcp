FROM python:3.12.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY requirements.txt ./requirements.txt
RUN pip install --no-cache-dir --requirement requirements.txt
COPY src ./src
RUN useradd --system --uid 10001 --create-home memory && chown -R 10001:10001 /app
USER 10001:10001
ENV PYTHONPATH=/app/src HOST=0.0.0.0 PORT=8000
EXPOSE 8000
CMD ["python", "-m", "itavem_memory.server"]
