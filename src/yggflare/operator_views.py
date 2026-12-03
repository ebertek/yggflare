"""Explicit read-only operator views over the same query layer as MCP."""

import json
from urllib.parse import urlencode

from presentation_text import html_text as escape
from presentation_text import visible_text

# Fixed dispatch; never use user input to select arbitrary Python methods.
VIEWS = {
    "services": {
        "list": ("Docker services", "list_docker_services", "query"),
        "show": ("Exact service", "get_docker_service", "identifier"),
        "drift": ("Compose review findings", "get_compose_drift", ""),
        "retirement-plan": (
            "Saved retirement review",
            "get_service_retirement",
            "service",
        ),
        "dependencies": (
            "Declared dependencies",
            "get_service_dependencies",
            "identifier",
        ),
        "ingress": ("Ingress evidence", "get_ingress_path", "hostname"),
        "assurance": (
            "Cross-source ingress evidence",
            "get_ingress_evidence",
            "hostname",
        ),
    },
    "topology": {
        "networks": ("Network relationships", "get_network_topology", ""),
    },
    "assurance": {
        "audit": ("Cloudflare audit findings", "get_cloudflare_audit", "hostname"),
        "dns": ("Cloudflare DNS", "get_cloudflare_dns", "hostname"),
        "access": ("Cloudflare Access", "get_cloudflare_access", "hostname"),
        "tunnel": ("Cloudflare Tunnel", "get_cloudflare_tunnel", "hostname"),
    },
    "traefik": {
        "status": ("Traefik collection status", "get_traefik_status", ""),
        "routes": ("Traefik routers", "list_traefik_routes", "query"),
        "services": ("Traefik backend services", "list_traefik_services", "query"),
        "middlewares": ("Traefik middlewares", "list_traefik_middlewares", "query"),
    },
    "unifi": {
        "status": ("UniFi collection status", "get_unifi_status", ""),
        "ipv6-status": ("IPv6 DNS assurance", "get_unifi_ipv6_status", ""),
        "devices": ("Adopted devices", "list_unifi_devices", "query"),
        "clients": ("Connected clients", "list_unifi_clients", "query"),
        "networks": ("Networks and VLANs", "list_unifi_networks", "query"),
        "dns": ("DNS policies", "list_unifi_dns_policies", "query"),
    },
    "komodo": {
        "status": ("Komodo collection status", "get_komodo_status", ""),
        "servers": ("Komodo servers", "list_komodo_servers", "query"),
        "stacks": ("Komodo stacks and revisions", "list_komodo_stacks", "query"),
        "services": ("Komodo stack services", "list_komodo_services", "query"),
        "deployments": (
            "Komodo standalone deployments",
            "list_komodo_deployments",
            "query",
        ),
    },
    "kuma": {
        "status": ("Kuma collection status", "get_kuma_status", ""),
        "monitors": ("Kuma exported monitors", "list_kuma_monitors", "query"),
        "coverage": (
            "Candidate monitoring coverage",
            "get_monitoring_coverage",
            "query",
        ),
        "devices": (
            "Candidate device monitoring coverage",
            "get_monitoring_coverage",
            "query",
        ),
    },
    "probes": {
        "status": ("Probe collection status", "get_probe_status", ""),
        "results": ("Independent probe results", "list_probe_results", "query"),
    },
    "findings": {
        "history": ("Finding lifecycle", "list_finding_history", "query"),
        "transitions": ("Finding transitions", "list_finding_transitions", "query"),
    },
    "operations": {
        "health": ("Controller health", "get_yggflare_health", ""),
        "evidence": ("Source evidence quality", "get_evidence_overview", ""),
        "discovery": ("Discovery coverage", "get_discovery_status", ""),
        "jobs": ("Scheduled jobs", "get_job_status", ""),
        "history": ("Job history", "get_job_history", "job"),
        "backup": ("Backup evidence", "get_backup_status", ""),
        "notifications": ("Notification evidence", "get_notification_status", ""),
    },
}
UNPAGED = {
    "get_yggflare_health",
    "get_evidence_overview",
    "get_discovery_status",
    "get_job_status",
    "get_backup_status",
    "get_notification_status",
    "get_traefik_status",
    "get_unifi_status",
    "get_unifi_ipv6_status",
    "get_komodo_status",
    "get_kuma_status",
    "get_probe_status",
    "get_service_retirement",
}
REQUIRED = {"identifier", "hostname"}
CLI_VIEWS = {
    **{("services", name): ("services", name) for name in VIEWS["services"]},
    ("network", "topology"): ("topology", "networks"),
    ("cloudflare", "status"): ("assurance", "audit"),
    ("cloudflare", "dns"): ("assurance", "dns"),
    ("cloudflare", "access"): ("assurance", "access"),
    ("cloudflare", "tunnel"): ("assurance", "tunnel"),
    ("system", "status"): ("operations", "health"),
    ("system", "evidence"): ("operations", "evidence"),
    ("network", "coverage"): ("operations", "discovery"),
    ("system", "jobs"): ("operations", "jobs"),
    ("system", "history"): ("operations", "history"),
    ("backup", "status"): ("operations", "backup"),
    ("network", "notifications"): ("operations", "notifications"),
    ("network", "findings"): ("findings", "history"),
    ("network", "transitions"): ("findings", "transitions"),
    **{
        (area, name): (area, name)
        for area in ("traefik", "komodo", "kuma", "probes", "unifi")
        for name in VIEWS[area]
    },
}


class SnapshotChanged(ValueError):
    """A page no longer corresponds to the preceding result set."""


def query(
    tools,
    area,
    view,
    value="",
    offset=0,
    project="",
    snapshot_id="",
    limit=None,
    all_pages=False,
):
    """All callers consume the same allowlisted query and pagination contract."""
    if area not in VIEWS or view not in VIEWS[area]:
        raise ValueError("Unknown operator view")
    _, method, field = VIEWS[area][view]
    if len(value) > 512 or len(project) > 253 or offset < 0:
        raise ValueError("Invalid operator view filter")
    if field in REQUIRED and not value and area == "services":
        raise ValueError("An exact service or hostname is required")
    if value and not field:
        raise ValueError("This view accepts no identifier")
    if (
        project
        and area not in {"services", "topology"}
        and (area, view) != ("kuma", "coverage")
    ):
        raise ValueError("Project filter is not supported for this view")
    if project and view in {"ingress", "assurance", "retirement-plan"}:
        raise ValueError("Project filter is not supported for ingress")
    kwargs = {field: value} if field else {}
    if (area, view) == ("kuma", "devices"):
        kwargs["scope"] = "devices"
    if method not in UNPAGED:
        if limit is not None and not 1 <= limit <= 50:
            raise ValueError("--limit must be between 1 and 50")
        if all_pages and offset:
            raise ValueError("--all must start at offset zero")
        kwargs.update(offset=offset, limit=50 if limit is None else limit)
    elif offset or limit is not None or all_pages or snapshot_id:
        raise ValueError("This view does not support pagination")
    if project:
        kwargs["project_name"] = project
    result = getattr(tools, method)(**kwargs)
    if snapshot_id and snapshot_id != result.get("snapshot_id"):
        raise SnapshotChanged("Result set changed; restart pagination at offset zero")
    if not all_pages:
        return result
    if "layers" in result:
        raise ValueError(
            "--all does not combine independently paginated ingress layers"
        )
    identity = result.get("snapshot_id")
    total = result.get("total")
    if not identity or type(total) is not int or not 0 <= total <= 10000:
        raise ValueError("Result exceeds --all row limit or lacks snapshot metadata")
    items = list(result["items"])
    size = len(json.dumps(items, ensure_ascii=True).encode())
    next_offset = result.get("next_offset")
    while next_offset is not None:
        if next_offset != len(items) or next_offset >= total:
            raise ValueError("Invalid pagination continuation")
        kwargs["offset"] = next_offset
        following = getattr(tools, method)(**kwargs)
        if following.get("snapshot_id") != identity or following.get("total") != total:
            raise SnapshotChanged(
                "Result set changed; restart pagination at offset zero"
            )
        batch = following["items"]
        if not batch:
            raise ValueError("Empty continuation page")
        size += len(json.dumps(batch, ensure_ascii=True).encode())
        if size > 16 * 1024 * 1024:
            raise ValueError("Result exceeds --all output limit")
        items.extend(batch)
        next_offset = following.get("next_offset")
    if len(items) != total:
        raise ValueError("Incomplete result set")
    return {**result, "items": items, "next_offset": None}


def display(value):
    """Represent null as unknown and never interpret evidence as markup."""
    if value is None:
        return "Unknown"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, list):
        return ", ".join(display(item) for item in value)
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=True, sort_keys=True)
    return visible_text(value)


def sections(result):
    """Separate context from rows, including nested ingress layer evidence."""
    context = {
        key: val
        for key, val in result.items()
        if key not in {"items", "jobs", "layers"}
    }
    groups = []
    for key in ("items", "jobs"):
        if isinstance(result.get(key), list):
            groups.append((key.capitalize(), result[key]))
    for key, layer in result.get("layers", {}).items():
        groups.append((key.capitalize(), layer.get("items", [])))
        context[key + "_total"] = layer.get("total")
        context[key + "_source_truncated"] = layer.get("source_truncated")
        context[key + "_page_truncated"] = layer.get("page_truncated")
    return context, groups


def cli_text(result):
    context, groups = sections(result)
    lines = [f"{visible_text(key)}: {display(value)}" for key, value in context.items()]
    for title, rows in groups:
        lines.append("\n" + visible_text(title) + ":")
        if not rows:
            lines.append("  No observations in this page")
        for row in rows:
            lines.append(
                "  "
                + " | ".join(
                    f"{visible_text(key)}={display(value)}"
                    for key, value in row.items()
                )
            )
    return "\n".join(lines)


def render(area, tools, table, params):
    """Render only explicit GET views; no buttons trigger collection or writes."""
    views = VIEWS[area]
    view = params.get("view", [next(iter(views))])[0]
    value = params.get("q", [""])[0]
    project = params.get("project", [""])[0]
    offset = int(params.get("offset", ["0"])[0])

    def link(target, label, **extra):
        args = {"view": target, **extra}
        return f'<a href="/{area}?{escape(urlencode(args), quote=True)}">{escape(label)}</a>'

    nav = (
        '<div class="toolbar">'
        + " · ".join(link(key, item[0]) for key, item in views.items())
        + "</div>"
    )
    if view in {"show", "dependencies", "ingress", "assurance"} and not value:
        return nav + "<p>Choose an exact service or alias from the service list.</p>"
    try:
        result = query(
            tools,
            area,
            view,
            value,
            offset,
            project,
            params.get("snapshot_id", [""])[0],
        )
    except SnapshotChanged:
        return (
            nav
            + "<p>Result set changed; "
            + link(view, "restart pagination", q=value, project=project)
            + ".</p>"
        )
    context, groups = sections(result)
    content = nav + f"<h2>{escape(views[view][0])}</h2>"
    if area == "services" and view == "retirement-plan":
        content += (
            "<p>Saved evidence only. Refresh explicitly using the operator CLI.</p>"
            '<form method="get" action="/services">'
            '<input type="hidden" name="view" value="retirement-plan">'
            "<label>Service label or hostname "
            f'<input name="q" value="{escape(value, quote=True)}"></label>'
            '<button type="submit">Show saved review</button></form>'
        )
    content += '<div class="toolbar"><input id="filter" type="search" aria-label="Filter this page" placeholder="Filter this page…"></div>'
    content += (
        '<div class="card">'
        + table(
            ["Evidence", "Value"], [[key, display(val)] for key, val in context.items()]
        )
        + "</div>"
    )
    for title, rows in groups:
        content += f"<h2>{escape(title)}</h2>"
        if not rows:
            content += '<p class="muted">No observations in this page.</p>'
            continue
        columns = list(dict.fromkeys(key for row in rows for key in row))
        content += table(
            columns, [[display(row.get(key)) for key in columns] for row in rows]
        )
    if area == "services" and view == "list":
        links = []
        for row in result.get("items", []):
            identifier = row.get("container_name")
            if identifier:
                options = {"q": identifier, "project": row.get("project") or ""}
                links.append(
                    link("show", identifier, **options)
                    + " · "
                    + link("dependencies", "Dependencies", **options)
                )
            for alias in row.get("aliases", []):
                links.append(
                    link("ingress", "Ingress: " + alias, q=alias)
                    + " · "
                    + link("assurance", "Cross-source evidence", q=alias)
                )
        if links:
            content += (
                '<h2>Investigate a service</h2><div class="card">'
                + "<p>"
                + "</p><p>".join(links)
                + "</p></div>"
            )
    pages = []
    if offset:
        pages.append(
            link(
                view, "Previous (restart if results changed)", q=value, project=project
            )
        )
    if result.get("next_offset") is not None:
        pages.append(
            link(
                view,
                "Next page",
                q=value,
                project=project,
                offset=result["next_offset"],
                snapshot_id=result.get("snapshot_id", ""),
            )
        )
    if pages:
        content += '<div class="toolbar">' + " · ".join(pages) + "</div>"
    return content
