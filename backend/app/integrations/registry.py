from app.core.config import get_settings
from app.integrations.base import Adapter, AdapterError
from app.integrations.mock import (
    AdvisoryMock,
    ConfigurationMock,
    DefenderMock,
    IntuneMock,
    N8nMock,
    SyslogMock,
    UniFiMock,
    ZabbixMock,
)

ADAPTERS: dict[str, type[Adapter]] = {
    adapter.type: adapter
    for adapter in (
        UniFiMock,
        ZabbixMock,
        IntuneMock,
        DefenderMock,
        SyslogMock,
        AdvisoryMock,
        ConfigurationMock,
        N8nMock,
    )
}


def get_adapter(integration_type: str) -> Adapter:
    """Only mock adapters exist so far. Production must never mix synthetic data into its inventory."""
    if get_settings().app_env == "production":
        raise AdapterError(
            "live_adapter_unavailable", "Connections to real systems are not available in this version."
        )
    adapter = ADAPTERS.get(integration_type)
    if adapter is None:
        raise AdapterError("unknown_type", "This integration type is not supported.")
    return adapter()
