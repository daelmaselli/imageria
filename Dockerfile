FROM python:3.14.10-slim
ARG IMAGERIA_VERSION=0.0.0-dev
ARG IMAGERIA_REVISION=unknown
ARG IMAGERIA_DIRTY=unknown
LABEL org.opencontainers.image.source="https://github.com/daelmaselli/imageria" \
      org.opencontainers.image.version="${IMAGERIA_VERSION}" \
      org.opencontainers.image.revision="${IMAGERIA_REVISION}"
ENV IMAGERIA_VERSION="${IMAGERIA_VERSION}" \
    IMAGERIA_REVISION="${IMAGERIA_REVISION}" \
    IMAGERIA_DIRTY="${IMAGERIA_DIRTY}"
COPY --from=aquasec/trivy:0.77.0 /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=docker:29.10.1-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker:29.10.1-cli /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends git ca-certificates skopeo tzdata && rm -rf /var/lib/apt/lists/*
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
