from mcp.types import ToolAnnotations
from support import list_tools


def test_tools_are_described_and_say_what_they_do() -> None:
    tools = list_tools()

    assert [tool.name for tool in tools] == [
        "search_alerts",
        "get_alert",
        "get_raw_alert",
        "search_composite_alerts",
        "get_composite_alert",
        "list_filter_values",
        "get_investigation",
        "get_investigation_steps",
        "list_evidence",
        "get_evidence",
        "get_threat_intelligence",
        "list_knowledge",
        "search_knowledge",
        "list_data_sources",
        "list_data_source_fields",
        "list_data_source_values",
        "search_data_sources",
    ]
    for tool in tools:
        if tool.name == "get_threat_intelligence":  # It sends data out, so clients must ask the user.
            assert tool.annotations == ToolAnnotations(
                read_only_hint=False, destructive_hint=False, open_world_hint=True
            )
        else:
            assert tool.annotations == ToolAnnotations(read_only_hint=True)
        assert tool.description
        properties = tool.input_schema.get("properties", {})
        assert all(parameter.get("description") for parameter in properties.values()), tool.name
