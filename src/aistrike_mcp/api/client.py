"""The client that the tools use, with one part for each area of the API."""

import httpx

from aistrike_mcp.api.alerts import AlertsApi
from aistrike_mcp.api.composite_alerts import CompositeAlertsApi
from aistrike_mcp.api.federated_search import FederatedSearchApi
from aistrike_mcp.api.investigations import InvestigationsApi
from aistrike_mcp.api.knowledge import KnowledgeApi
from aistrike_mcp.api.threat_intelligence import ThreatIntelligenceApi
from aistrike_mcp.api.transport import ApiTransport
from aistrike_mcp.config import Settings


class AiStrikeClient:
    """Reads from AiStrike as the owner of the login or API key in `settings`."""

    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None) -> None:
        http = ApiTransport(settings, transport)
        self.alerts = AlertsApi(http)
        self.composite_alerts = CompositeAlertsApi(http)
        self.investigations = InvestigationsApi(http)
        self.threat_intelligence = ThreatIntelligenceApi(http)
        self.knowledge = KnowledgeApi(http)
        self.federated_search = FederatedSearchApi(http)
