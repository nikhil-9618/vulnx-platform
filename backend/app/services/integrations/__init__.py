"""Integration framework: catalog, credentials, health checks and manager."""


def startup_report() -> dict:
    """Names of integrations that have environment credentials. Never values.

    The API logs this once at startup so a deployment mistake is visible without
    opening the dashboard.
    """
    from app.services.integrations import catalog, credentials

    configured, missing = [], []
    for provider in catalog.CATALOG:
        values = credentials.env_values(provider)
        required = [f.name for f in provider.required_fields]
        if provider.id == "github":
            from app.core.config import settings

            has = bool(settings.github_client_id and settings.github_client_secret)
        else:
            has = not required or all(values.get(name) for name in required)
        (configured if has else missing).append(provider.id)
    return {"configured": configured, "unconfigured": missing, "count": len(configured)}
