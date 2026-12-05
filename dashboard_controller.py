"""Prepare server-rendered dashboard views from application services."""
import yaml

import api
import dashboard
import dashboard_node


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
    results = dashboard.project_results_view(api.list_projects(projects, context.db))
    with context.ACTIVE_LOCK:
        active = set(context.ACTIVE)
    view = (raw, projects, config_error, *results, active, context.csrf_token,
            context.render_node, context.compare_findings, context.build_spec_hash)
    return dashboard.render(view, message, watch_check)
