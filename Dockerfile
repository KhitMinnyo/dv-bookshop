FROM python:3.12-slim
WORKDIR /app

# The official Debian package is multi-architecture and keeps the ping lab
# available on both linux/amd64 and linux/arm64.
RUN apt-get update \
    && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py learning.py ./
COPY templates ./templates
COPY static ./static
RUN useradd --create-home lab && mkdir -p /data /app/static/uploads && chown -R lab:lab /data /app/static/uploads
USER lab
ENV BOOKSHOP_DATA_DIR=/data BOOKSHOP_DEBUG=0 BOOKSHOP_HOST=0.0.0.0 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
EXPOSE 5005
CMD ["python", "app.py"]
