from app.config import Settings

UI = "https://dt-30624-01.ui.darktrace.com"


def make_settings(**overrides) -> Settings:
    values = dict(
        demo_mode=True,
        entra_tenant_id="",
        entra_client_id="",
        entra_client_secret="",
        entra_allowed_group_id="",
        app_base_url="http://127.0.0.1:8080",
        session_secret="test-secret",
        darktrace_client_id="",
        darktrace_client_secret="",
        darktrace_access_id="dt-30624-01-threat-visualiser-instance",
        darktrace_ui_base=UI,
        darktrace_deployment_id="",
        darktrace_email_access_id="",
        darktrace_dmarc_access_id="",
        darktrace_csensor_access_id="",
    )
    values.update(overrides)
    return Settings(**values)
