FROM python:3.14-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends tesseract-ocr && rm -rf /var/lib/apt/lists/*
COPY requirements.lock.txt .
RUN pip install --no-cache-dir -r requirements.lock.txt
ARG INSTALL_MODEL_DEPS=false
COPY requirements-model.txt .
RUN if [ "$INSTALL_MODEL_DEPS" = "true" ]; then \
    pip install --no-cache-dir --index-url https://download.pytorch.org/whl/cpu 'torch>=2.2' && \
    pip install --no-cache-dir -r requirements-model.txt; \
    fi
RUN useradd --create-home --uid 10001 appuser && mkdir -p /app/private_uploads && chown appuser:appuser /app/private_uploads
COPY --chown=appuser:appuser app ./app
USER appuser
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
