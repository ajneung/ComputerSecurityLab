FROM python:3.13-slim
RUN pip install --no-cache-dir flask==3.1.0 && apt-get update \
    && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*
COPY app.py /app/app.py
WORKDIR /app
CMD ["python", "app.py"]
