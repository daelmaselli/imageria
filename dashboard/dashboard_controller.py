"""Prepare server-rendered dashboard views from application services."""
import yaml

from api import api
from dashboard import dashboard
from dashboard import dashboard_node


def render_node(context, active):
    response = api.list_stacks(context.db, ("__node__", "inventory") in active, include_details=True)
    run, items = dashboard_node.inventory_view(response)
    return dashboard_node.render_node(active, run, items, context.csrf_token)


def render(context, message="", watch_check=False):
    try:
        with context.LOCK:
            raw = context.read_config()
        projects = context.validate(raw)["projects"]
        config_error = ""
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raw = context.CONFIG.read_text(encoding="utf-8") if context.CONFIG.exists() else ""
        projects, config_error = [], str(exc)
    response = api.list_projects(projects, context.db)
    results = dashboard.project_results_view(response)
    # The renderer consumes the same sanitized project configuration as an
    # independent API client; source paths and credentials stay in the core.
    projects = []
    for item in response["projects"]:
        config = item["configuration"]
        project = {"name": item["name"], "source": {"type": config["source_type"]},
                   "candidate_configuration_changed": config["candidate_configuration_changed"]}
        if config["image"] is not None:
            project["image"] = config["image"]
        if config["build_configured"]:
            project["build"] = {}
        if config["publication_destination"] is not None:
            project["publish"] = {"image": config["publication_destination"]}
        projects.append(project)
    with context.ACTIVE_LOCK:
        active = set(context.ACTIVE)
    view = (raw, projects, config_error, *results, active, context.csrf_token,
            context.render_node, context.compare_findings)
    return dashboard.render(view, message, watch_check)
