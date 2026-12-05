FROM python:3.13-slim
COPY --from=aquasec/trivy:0.76.2 /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=docker:27-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker:27-cli /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates skopeo && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY openapi.json dashboard.html dashboard_actions.js dashboard_projects.js dashboard_node.js dashboard_boot.js ./
COPY locale ./locale
COPY app.py http_transport.py dashboard_transport.py api.py dashboard.py dashboard_controller.py dashboard_i18n.py dashboard_node.py dashboard_publication.py core_operations.py core_configuration.py core_storage.py core_views.py core_analysis.py core_sources.py core_scanning.py core_credentials.py core_renovate.py core_node_status.py core_publication.py core_build.py core_trials.py core_workers.py node_inventory.py base_inspection.py compose_renovate.py ./
CMD ["python", "-u", "app.py"]
