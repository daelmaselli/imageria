FROM python:3.14.10-slim
LABEL org.opencontainers.image.source="https://github.com/daelmaselli/imageria"
COPY --from=aquasec/trivy:0.77.0 /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=docker:29.10.1-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker:29.10.1-cli /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates skopeo && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY web ./web
COPY schema ./schema
COPY locale ./locale
COPY core ./core
COPY api ./api
COPY dashboard ./dashboard
COPY app.py ./
CMD ["python", "-u", "app.py"]
