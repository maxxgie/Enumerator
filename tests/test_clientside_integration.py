"""Integration tests for Client-Side Vulnerability Detection (Category 7)."""

from unittest.mock import AsyncMock, Mock, patch

import pytest

from scanner.platform.clientside.engine import (
    ClientSidePayloads,
    ClientSideScanResult,
    DOMXSSFinding,
    PostMessageFinding,
    PrototypePollutionFinding,
    TaintFlow,
    TaintSink,
    TaintSource,
)


class TestClientSidePayloads:
    """Test the ClientSidePayloads class."""

    def test_default_payloads_loaded(self):
        """Test that default payloads are loaded for all contexts."""
        payloads = ClientSidePayloads()
        all_payloads = payloads.get_all_payloads()

        # The actual keys used in the implementation
        assert "html" in all_payloads
        assert "js" in all_payloads
        assert "css" in all_payloads
        assert "url" in all_payloads
        assert "proto" in all_payloads
        assert "postmessage" in all_payloads

        # Each context should have at least some payloads
        for context, pl in all_payloads.items():
            assert len(pl) > 0, f"No payloads for context: {context}"

    def test_custom_payloads(self):
        """Test adding custom payloads."""
        custom = {"html": ["<custom>alert(1)</custom>"]}
        payloads = ClientSidePayloads(custom_payloads=custom)
        html_payloads = payloads.get_payloads("html")
        assert "<custom>alert(1)</custom>" in html_payloads

    def test_get_payloads_unknown_context(self):
        """Test getting payloads for unknown context returns empty list."""
        payloads = ClientSidePayloads()
        result = payloads.get_payloads("unknown_context")
        assert result == []

    def test_get_payloads_by_context(self):
        """Test getting payloads for specific contexts."""
        payloads = ClientSidePayloads()

        html_payloads = payloads.get_payloads("html")
        assert len(html_payloads) > 0
        assert any("onerror" in p for p in html_payloads)

        js_payloads = payloads.get_payloads("js")
        assert len(js_payloads) > 0
        assert any("eval" in p for p in js_payloads)

        css_payloads = payloads.get_payloads("css")
        assert len(css_payloads) > 0

        url_payloads = payloads.get_payloads("url")
        assert len(url_payloads) > 0
        assert any("javascript:" in p for p in url_payloads)

        proto_payloads = payloads.get_payloads("proto")
        assert len(proto_payloads) > 0
        assert any("__proto__" in p for p in proto_payloads)

        pm_payloads = payloads.get_payloads("postmessage")
        assert len(pm_payloads) > 0


class TestClientSideDataClasses:
    """Test data classes for client-side findings."""

    def test_dom_xss_finding_creation(self):
        """Test creating a DOMXSSFinding."""
        finding = DOMXSSFinding(
            sink_type="innerHTML",
            source="location.hash",
            payload="<img src=x onerror=alert(1)>",
            url="https://example.com/page#<img src=x onerror=alert(1)>",
            evidence={"sink": "element.innerHTML", "source": "location.hash"},
        )
        assert finding.sink_type == "innerHTML"
        assert finding.source == "location.hash"
        assert finding.severity == "high"
        assert finding.confidence == 0.9

    def test_prototype_pollution_finding_creation(self):
        """Test creating a PrototypePollutionFinding."""
        finding = PrototypePollutionFinding(
            payload="__proto__.polluted=1",
            affected_object="Object.prototype",
            url="https://example.com/page",
            evidence={"object": "Object.prototype", "property": "polluted"},
        )
        assert finding.affected_object == "Object.prototype"
        assert finding.severity == "high"
        assert finding.confidence == 0.85

    def test_post_message_finding_creation(self):
        """Test creating a PostMessageFinding with actual fields."""
        finding = PostMessageFinding(
            origin="https://evil.com",
            data={"type": "eval", "code": "alert(1)"},
            target_origin="*",
            url="https://example.com/page",
            evidence={"origin": "https://evil.com", "handler": "window.addEventListener"},
        )
        assert finding.origin == "https://evil.com"
        assert finding.data == {"type": "eval", "code": "alert(1)"}
        assert finding.target_origin == "*"
        assert finding.severity == "medium"
        assert finding.confidence == 0.8

    def test_client_side_scan_result(self):
        """Test ClientSideScanResult aggregation with actual fields."""
        import uuid
        from datetime import UTC, datetime

        result = ClientSideScanResult(
            url="https://example.com",
            scan_id=str(uuid.uuid4()),
            start_time=datetime.now(UTC).isoformat(),
            end_time=datetime.now(UTC).isoformat(),
            dom_xss_findings=[
                DOMXSSFinding(
                    sink_type="innerHTML",
                    source="location.hash",
                    payload="<img src=x onerror=alert(1)>",
                    url="https://example.com",
                    evidence={},
                )
            ],
            prototype_pollution_findings=[],
            post_message_findings=[],
            taint_flows=[],
            routes_discovered=["/home", "/about"],
            console_errors=[],
            network_requests=[],
        )
        assert result.url == "https://example.com"
        assert len(result.dom_xss_findings) == 1
        assert len(result.prototype_pollution_findings) == 0
        assert len(result.routes_discovered) == 2

    def test_taint_source_sink_flow(self):
        """Test taint tracking data classes."""
        source = TaintSource(
            name="location.hash",
            value="#<script>alert(1)</script>",
            location="https://example.com/page#<script>alert(1)</script>",
        )
        sink = TaintSink(
            function="innerHTML",
            argument_index=0,
            call_stack=["element.innerHTML = value"],
            location="https://example.com/page",
        )
        flow = TaintFlow(source=source, sink=sink, confidence=0.95)
        assert flow.source.name == "location.hash"
        assert flow.sink.function == "innerHTML"
        assert flow.confidence == 0.95


class TestClientSideEngineMock:
    """Test ClientSideEngine with mocked browser."""

    @pytest.mark.asyncio
    async def test_engine_start_stop(self):
        """Test engine start/stop lifecycle."""
        from scanner.platform.clientside.engine import ClientSideEngine

        with patch("scanner.platform.clientside.engine.async_playwright") as mock_playwright:
            mock_pw = AsyncMock()
            mock_browser = AsyncMock()
            mock_context = AsyncMock()
            mock_page = AsyncMock()

            mock_playwright.return_value = mock_pw
            mock_pw.start = AsyncMock(return_value=mock_pw)
            mock_pw.chromium.launch = AsyncMock(return_value=mock_browser)
            mock_browser.new_context = AsyncMock(return_value=mock_context)
            mock_context.new_page = AsyncMock(return_value=mock_page)
            mock_browser.close = AsyncMock()
            # Synchronous Playwright page APIs must stay sync mocks,
            # otherwise they leak unawaited coroutines.
            mock_page.set_default_timeout = Mock()
            mock_page.on = Mock()
            mock_page.remove_listener = Mock()
            mock_page.url = "https://example.com/"

            engine = ClientSideEngine(headless=True)
            await engine.start()
            await engine.stop()

            mock_browser.close.assert_called_once()

    @pytest.mark.asyncio
    async def test_scan_url_returns_result(self):
        """Test scan_url returns a ClientSideScanResult."""

        from scanner.platform.clientside.engine import ClientSideEngine

        with patch("scanner.platform.clientside.engine.async_playwright") as mock_playwright:
            mock_pw = AsyncMock()
            mock_browser = AsyncMock()
            mock_context = AsyncMock()
            mock_page = AsyncMock()

            mock_playwright.return_value = mock_pw
            mock_pw.start = AsyncMock(return_value=mock_pw)
            mock_pw.chromium.launch = AsyncMock(return_value=mock_browser)
            mock_browser.new_context = AsyncMock(return_value=mock_context)
            mock_context.new_page = AsyncMock(return_value=mock_page)
            mock_browser.close = AsyncMock()
            mock_page.goto = AsyncMock()
            mock_page.wait_for_load_state = AsyncMock()
            mock_page.set_default_timeout = Mock()
            mock_page.on = Mock()
            mock_page.remove_listener = Mock()
            mock_page.url = "https://example.com/"
            mock_page.evaluate = AsyncMock(return_value=[])

            engine = ClientSideEngine(headless=True)
            await engine.start()

            # Mock scan_all to return empty results
            with patch.object(engine.scanner, "scan_all", new_callable=AsyncMock) as mock_scan:
                mock_scan.return_value = {
                    "dom_xss": [],
                    "prototype_pollution": [],
                    "post_message": [],
                }
                result = await engine.scan_url("https://example.com")

            assert isinstance(result, ClientSideScanResult)
            assert result.url == "https://example.com"
            await engine.stop()


class TestSPACrawlerMock:
    """Test SPACrawler with mocked browser."""

    @pytest.mark.asyncio
    async def test_spa_crawler_discover_routes(self):
        """Test SPA route discovery."""
        from scanner.platform.clientside.engine import SPACrawler

        with patch("scanner.platform.clientside.engine.async_playwright") as mock_playwright:
            mock_page = AsyncMock()
            mock_page.url = "https://example.com/"

            crawler = SPACrawler(mock_page, max_depth=2, max_routes=10)

            # Mock page interactions
            mock_page.goto = AsyncMock()
            mock_page.wait_for_load_state = AsyncMock()
            mock_page.evaluate = AsyncMock(return_value=["/home", "/about", "/contact"])
            mock_page.query_selector_all = AsyncMock(return_value=[])
            mock_page.on = Mock()
            mock_page.remove_listener = Mock()
            mock_page.main_frame = Mock()

            routes = await crawler.discover_routes("https://example.com/")

            assert isinstance(routes, list)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])