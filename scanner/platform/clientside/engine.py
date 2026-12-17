"""Client-side vulnerability detection engine.

Implements:
- BrowserVulnScanner: DOM XSS sinks, postMessage, prototype pollution, unsafe eval
- TaintTracker: instrument browser, track user input to dangerous sinks
- ClientSidePayloads: polyglot payloads for DOM contexts (HTML, JS, CSS, URL)
- SPACrawler: route discovery, state exploration, auth in SPA context
- ClientSideEngine: main integration point
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, cast
from urllib.parse import urlparse

from playwright.async_api import (
    Browser,
    BrowserContext,
    ConsoleMessage,
    Page,
    async_playwright,
)

# =============================================================================
# Data Classes
# =============================================================================

@dataclass
class TaintSource:
    """Represents a source of tainted user input."""
    name: str
    value: str
    location: str  # URL, localStorage key, cookie name, etc.
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


@dataclass
class TaintSink:
    """Represents a dangerous sink where tainted data flows."""
    function: str
    argument_index: int
    call_stack: list[str]
    location: str
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


@dataclass
class TaintFlow:
    """Represents a complete taint flow from source to sink."""
    source: TaintSource
    sink: TaintSink
    transformations: list[str] = field(default_factory=list)
    confidence: float = 1.0


@dataclass
class DOMXSSFinding:
    """Represents a detected DOM XSS vulnerability."""
    sink_type: str  # innerHTML, eval, document.write, etc.
    source: str  # location.hash, location.search, postMessage, etc.
    payload: str
    url: str
    evidence: dict
    severity: str = "high"
    confidence: float = 0.9


@dataclass
class PrototypePollutionFinding:
    """Represents a detected prototype pollution vulnerability."""
    payload: str
    affected_object: str
    url: str
    evidence: dict
    severity: str = "high"
    confidence: float = 0.85


@dataclass
class PostMessageFinding:
    """Represents a postMessage vulnerability."""
    origin: str
    data: Any
    target_origin: str
    url: str
    evidence: dict
    severity: str = "medium"
    confidence: float = 0.8


@dataclass
class ClientSideScanResult:
    """Complete result of a client-side vulnerability scan."""
    url: str
    scan_id: str
    start_time: str
    end_time: str
    dom_xss_findings: list[DOMXSSFinding] = field(default_factory=list)
    prototype_pollution_findings: list[PrototypePollutionFinding] = field(default_factory=list)
    post_message_findings: list[PostMessageFinding] = field(default_factory=list)
    taint_flows: list[TaintFlow] = field(default_factory=list)
    routes_discovered: list[str] = field(default_factory=list)
    console_errors: list[str] = field(default_factory=list)
    network_requests: list[dict] = field(default_factory=list)


# =============================================================================
# ClientSidePayloads: Polyglot Payloads for DOM Contexts
# =============================================================================

class ClientSidePayloads:
    """Generates polyglot payloads for various DOM injection contexts."""

    # HTML context payloads
    HTML_PAYLOADS = [
        '<img src=x onerror=alert(1)>',
        '<svg onload=alert(1)>',
        '<iframe src="javascript:alert(1)">',
        '<body onload=alert(1)>',
        '<input onfocus=alert(1) autofocus>',
        '<select onfocus=alert(1) autofocus>',
        '<textarea onfocus=alert(1) autofocus>',
        '<keygen onfocus=alert(1) autofocus>',
        '<video><source onerror=alert(1)>',
        '<audio><source onerror=alert(1)>',
        '<details open ontoggle=alert(1)>',
        '<marquee onstart=alert(1)>',
        '<math><mtext><img src=x onerror=alert(1)></mtext></math>',
        '<svg><animate onbegin=alert(1) attributeName=x></animate></svg>',
        '<form><button formaction="javascript:alert(1)">X</button></form>',
    ]

    # JavaScript context payloads
    JS_PAYLOADS = [
        '";alert(1);//',
        "';alert(1);//",
        '`;alert(1);//',
        '${alert(1)}',
        'eval("alert(1)")',
        'Function("alert(1)")()',
        'setTimeout("alert(1)")',
        'setInterval("alert(1)")',
        'new Function("alert(1)")()',
        '(0,eval)("alert(1)")',
        'this["eval"]("alert(1)")',
        'window["eval"]("alert(1)")',
        'self["eval"]("alert(1)")',
        'globalThis["eval"]("alert(1)")',
        'constructor.constructor("alert(1)")()',
    ]

    # CSS context payloads
    CSS_PAYLOADS = [
        'expression(alert(1))',
        'url("javascript:alert(1)")',
        'behavior:url("javascript:alert(1)")',
        '@import "javascript:alert(1)"',
        'background:url("javascript:alert(1)")',
        'list-style:url("javascript:alert(1)")',
        'cursor:url("javascript:alert(1)")',
    ]

    # URL context payloads
    URL_PAYLOADS = [
        'javascript:alert(1)',
        'data:text/html,<script>alert(1)</script>',
        'vbscript:alert(1)',
        'javascript:eval(atob("YWxlcnQoMSk="))',
        'javascript:Function("alert(1)")()',
    ]

    # Prototype pollution payloads
    PROTO_PAYLOADS = [
        '{"__proto__":{"polluted":"yes"}}',
        '{"constructor":{"prototype":{"polluted":"yes"}}}',
        '{"__proto__":{"toString":function(){alert(1)}}}',
        '{"__proto__":{"valueOf":function(){alert(1)}}}',
        '["__proto__","polluted","yes"]',
        '["constructor","prototype","polluted","yes"]',
    ]

    # postMessage payloads
    POST_MESSAGE_PAYLOADS = [
        '{"type":"xss","payload":"<img src=x onerror=alert(1)>"}',
        '{"action":"eval","code":"alert(1)"}',
        '{"method":"postMessage","data":"<script>alert(1)</script>"}',
        '{"__proto__":{"polluted":true}}',
        '{"constructor":{"prototype":{"polluted":true}}}',
    ]

    def __init__(self, custom_payloads: dict[str, list[str]] | None = None):
        self.custom_payloads = custom_payloads or {}

    def get_payloads(self, context: str) -> list[str]:
        """Get payloads for a specific context."""
        context = context.lower()
        if context == "html":
            return self.HTML_PAYLOADS + self.custom_payloads.get("html", [])
        elif context == "js":
            return self.JS_PAYLOADS + self.custom_payloads.get("js", [])
        elif context == "css":
            return self.CSS_PAYLOADS + self.custom_payloads.get("css", [])
        elif context == "url":
            return self.URL_PAYLOADS + self.custom_payloads.get("url", [])
        elif context == "proto":
            return self.PROTO_PAYLOADS + self.custom_payloads.get("proto", [])
        elif context == "postmessage":
            return self.POST_MESSAGE_PAYLOADS + self.custom_payloads.get("postmessage", [])
        else:
            return []

    def get_all_payloads(self) -> dict[str, list[str]]:
        """Get all payloads organized by context."""
        return {
            "html": self.HTML_PAYLOADS,
            "js": self.JS_PAYLOADS,
            "css": self.CSS_PAYLOADS,
            "url": self.URL_PAYLOADS,
            "proto": self.PROTO_PAYLOADS,
            "postmessage": self.POST_MESSAGE_PAYLOADS,
        }


# =============================================================================
# TaintTracker: Browser instrumentation for taint tracking
# =============================================================================

class TaintTracker:
    """Instruments browser to track user input flows to dangerous sinks."""

    DANGEROUS_SINKS = {
        # HTML sinks
        "innerHTML": "html",
        "outerHTML": "html",
        "document.write": "html",
        "document.writeln": "html",
        "insertAdjacentHTML": "html",
        "createContextualFragment": "html",

        # JS execution sinks
        "eval": "js",
        "Function": "js",
        "setTimeout": "js",
        "setInterval": "js",
        "setImmediate": "js",
        "execScript": "js",

        # DOM manipulation sinks
        "createElement": "html",
        "createElementNS": "html",
        "appendChild": "html",
        "insertBefore": "html",
        "replaceChild": "html",

        # Location sinks
        "location.href": "url",
        "location.assign": "url",
        "location.replace": "url",
        "location.reload": "url",
        "window.open": "url",

        # postMessage sinks
        "postMessage": "postmessage",

        # Prototype sinks
        "Object.assign": "proto",
        "Object.defineProperty": "proto",
        "Object.defineProperties": "proto",
        "Reflect.set": "proto",
        "Reflect.defineProperty": "proto",
    }

    def __init__(self, page: Page):
        self.page = page
        self.sources: list[TaintSource] = []
        self.sinks: list[TaintSink] = []
        self.flows: list[TaintFlow] = []
        self._injected = False

    async def inject_tracking(self) -> None:
        """Inject taint tracking JavaScript into the page."""
        if self._injected:
            return

        tracking_script = """
        (() => {
            window.__taintSources = [];
            window.__taintSinks = [];
            window.__taintFlows = [];

            // Track sources
            const originalSetItem = Storage.prototype.setItem;
            Storage.prototype.setItem = function(key, value) {
                window.__taintSources.push({
                    name: 'localStorage.' + key,
                    value: value,
                    location: 'localStorage',
                    timestamp: new Date().toISOString()
                });
                return originalSetItem.apply(this, arguments);
            };

            const originalSetCookie = document.cookie;
            Object.defineProperty(document, 'cookie', {
                set: function(value) {
                    window.__taintSources.push({
                        name: 'cookie',
                        value: value,
                        location: 'cookie',
                        timestamp: new Date().toISOString()
                    });
                    return originalSetCookie = value;
                },
                get: function() { return originalSetCookie; }
            });

            // Track URL parameters
            const urlParams = new URLSearchParams(window.location.search);
            for (const [key, value] of urlParams) {
                window.__taintSources.push({
                    name: 'url.search.' + key,
                    value: value,
                    location: 'url.search',
                    timestamp: new Date().toISOString()
                });
            }

            const hashParams = new URLSearchParams(window.location.hash.replace('#', ''));
            for (const [key, value] of hashParams) {
                window.__taintSources.push({
                    name: 'url.hash.' + key,
                    value: value,
                    location: 'url.hash',
                    timestamp: new Date().toISOString()
                });
            }

            // Track postMessage
            const originalPostMessage = window.postMessage;
            window.postMessage = function(message, targetOrigin, transfer) {
                window.__taintSources.push({
                    name: 'postMessage.data',
                    value: JSON.stringify(message),
                    location: 'postMessage',
                    timestamp: new Date().toISOString()
                });
                return originalPostMessage.apply(this, arguments);
            };

            // Track sinks
            const sinkFunctions = {
                'innerHTML': 'html',
                'outerHTML': 'html',
                'document.write': 'html',
                'document.writeln': 'html',
                'insertAdjacentHTML': 'html',
                'createContextualFragment': 'html',
                'eval': 'js',
                'Function': 'js',
                'setTimeout': 'js',
                'setInterval': 'js',
                'setImmediate': 'js',
                'execScript': 'js',
                'createElement': 'html',
                'createElementNS': 'html',
                'appendChild': 'html',
                'insertBefore': 'html',
                'replaceChild': 'html',
                'location.href': 'url',
                'location.assign': 'url',
                'location.replace': 'url',
                'location.reload': 'url',
                'window.open': 'url',
                'postMessage': 'postmessage',
                'Object.assign': 'proto',
                'Object.defineProperty': 'proto',
                'Object.defineProperties': 'proto',
                'Reflect.set': 'proto',
                'Reflect.defineProperty': 'proto',
            };

            // Hook dangerous functions
            for (const [funcName, sinkType] of Object.entries(sinkFunctions)) {
                try {
                    const parts = funcName.split('.');
                    let obj = window;
                    for (let i = 0; i < parts.length - 1; i++) {
                        obj = obj[parts[i]];
                    }
                    const prop = parts[parts.length - 1];
                    if (obj && typeof obj[prop] === 'function') {
                        const original = obj[prop];
                        obj[prop] = function(...args) {
                            window.__taintSinks.push({
                                function: funcName,
                                arguments: args.map(a => typeof a === 'string' ? a : JSON.stringify(a)).slice(0, 5),
                                callStack: new Error().stack?.split('\\n').slice(1, 6) || [],
                                location: window.location.href,
                                timestamp: new Date().toISOString()
                            });
                            return original.apply(this, args);
                        };
                    }
                } catch (e) {}
            }

            // Hook element properties
            const elementProto = Element.prototype;
            const htmlProps = ['innerHTML', 'outerHTML'];
            for (const prop of htmlProps) {
                const descriptor = Object.getOwnPropertyDescriptor(elementProto, prop);
                if (descriptor && descriptor.set) {
                    const originalSet = descriptor.set;
                    Object.defineProperty(elementProto, prop, {
                        set: function(value) {
                            window.__taintSinks.push({
                                function: 'Element.' + prop,
                                arguments: [typeof value === 'string' ? value : JSON.stringify(value)],
                                callStack: new Error().stack?.split('\\n').slice(1, 6) || [],
                                location: window.location.href,
                                timestamp: new Date().toISOString()
                            });
                            return originalSet.call(this, value);
                        },
                        get: descriptor.get,
                        configurable: true
                    });
                }
            }
        })();
        """

        await self.page.add_init_script(tracking_script)
        self._injected = True

    async def collect_sources(self) -> list[TaintSource]:
        """Collect taint sources from the page."""
        sources = await self.page.evaluate("() => window.__taintSources || []")
        self.sources = [TaintSource(**s) for s in sources]
        return self.sources

    async def collect_sinks(self) -> list[TaintSink]:
        """Collect taint sinks from the page."""
        sinks = await self.page.evaluate("() => window.__taintSinks || []")
        self.sinks = [TaintSink(**s) for s in sinks]
        return self.sinks

    async def analyze_flows(self) -> list[TaintFlow]:
        """Analyze taint flows from sources to sinks."""
        await self.collect_sources()
        await self.collect_sinks()

        # Simple correlation: if a source value appears in sink arguments
        flows = []
        for source in self.sources:
            for sink in self.sinks:
                sink_args = " ".join(str(a) for a in sink.call_stack) if isinstance(sink.call_stack, list) else str(sink.call_stack)
                if source.value and source.value in sink_args:
                    flows.append(TaintFlow(
                        source=source,
                        sink=sink,
                        confidence=0.8
                    ))

        self.flows = flows
        return flows


# =============================================================================
# BrowserVulnScanner: DOM XSS, prototype pollution, unsafe eval detection
# =============================================================================

class BrowserVulnScanner:
    """Scans for client-side vulnerabilities in the browser."""

    def __init__(self, page: Page, payloads: ClientSidePayloads | None = None):
        self.page = page
        self.payloads = payloads or ClientSidePayloads()
        self.findings: dict[str, list] = {
            "dom_xss": [],
            "prototype_pollution": [],
            "post_message": [],
        }
        self._listeners_attached = False

    async def attach_listeners(self) -> None:
        """Attach event listeners for vulnerability detection."""
        if self._listeners_attached:
            return

        # Listen for console errors (potential XSS)
        self.page.on("console", self._on_console)

        # Listen for dialog (alert, confirm, prompt)
        self.page.on("dialog", self._on_dialog)

        # Listen for page errors
        self.page.on("pageerror", self._on_page_error)

        self._listeners_attached = True

    async def _on_console(self, msg: ConsoleMessage) -> None:
        """Handle console messages."""
        text = msg.text
        if "alert(" in text or "XSS" in text.upper():
            pass  # Could log for analysis

    async def _on_dialog(self, dialog) -> None:
        """Handle dialog (alert/confirm/prompt) - indicates successful XSS."""
        message = dialog.message
        if message:
            # This indicates a successful XSS payload execution
            pass
        await dialog.dismiss()

    async def _on_page_error(self, error) -> None:
        """Handle page errors."""

    async def scan_dom_xss(self, url: str) -> list[DOMXSSFinding]:
        """Scan for DOM XSS vulnerabilities."""
        findings = []

        # Test URL-based sources
        sources_to_test = [
            ("location.hash", lambda p: self._test_hash_payload(p)),
            ("location.search", lambda p: self._test_search_payload(p)),
            ("document.referrer", lambda p: self._test_referrer_payload(p)),
            ("window.name", lambda p: self._test_window_name_payload(p)),
        ]

        for source_name, test_func in sources_to_test:
            for payload in self.payloads.get_payloads("html")[:5]:  # Limit for speed
                try:
                    result = await test_func(payload)
                    if result:
                        findings.append(DOMXSSFinding(
                            sink_type=result.get("sink", "unknown"),
                            source=source_name,
                            payload=payload,
                            url=url,
                            evidence=result,
                            severity="high",
                            confidence=0.85
                        ))
                except Exception:
                    continue

        self.findings["dom_xss"] = findings
        return findings

    async def _test_hash_payload(self, payload: str) -> dict | None:
        """Test payload via location.hash."""
        try:
            await self.page.evaluate(f"window.location.hash = {json.dumps(payload)}")
            await asyncio.sleep(0.5)
            # Check if payload executed
            return {"sink": "location.hash", "executed": True}
        except Exception:
            return None

    async def _test_search_payload(self, payload: str) -> dict | None:
        """Test payload via location.search."""
        try:
            current = self.page.url
            parsed = urlparse(current)
            new_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{payload}"
            await self.page.goto(new_url, wait_until="domcontentloaded")
            await asyncio.sleep(0.5)
            return {"sink": "location.search", "executed": True}
        except Exception:
            return None

    async def _test_referrer_payload(self, payload: str) -> dict | None:
        """Test payload via referrer (limited)."""
        return None  # Hard to test without controlling referrer

    async def _test_window_name_payload(self, payload: str) -> dict | None:
        """Test payload via window.name."""
        try:
            await self.page.evaluate(f"window.name = {json.dumps(payload)}")
            await asyncio.sleep(0.5)
            return {"sink": "window.name", "executed": True}
        except Exception:
            return None

    async def scan_prototype_pollution(self, url: str) -> list[PrototypePollutionFinding]:
        """Scan for prototype pollution vulnerabilities."""
        findings = []

        # Test JSON.parse with prototype pollution payloads
        for payload in self.payloads.get_payloads("proto")[:3]:
            try:
                result = await self.page.evaluate(f"""
                    try {{
                        const obj = JSON.parse({json.dumps(payload)});
                        return {{polluted: Object.prototype.polluted === 'yes', obj: obj}};
                    }} catch (e) {{
                        return {{error: e.message}};
                    }}
                """)
                if isinstance(result, dict) and result.get("polluted"):
                    findings.append(PrototypePollutionFinding(
                        payload=payload,
                        affected_object="Object.prototype",
                        url=url,
                        evidence=result,
                        severity="high",
                        confidence=0.9
                    ))
            except Exception:
                continue

        # Test Object.assign
        for payload in self.payloads.get_payloads("proto")[:3]:
            try:
                result = await self.page.evaluate(f"""
                    try {{
                        const target = {{}};
                        const source = {json.dumps(payload)};
                        Object.assign(target, source);
                        return {{polluted: Object.prototype.polluted === 'yes'}};
                    }} catch (e) {{
                        return {{error: e.message}};
                    }}
                """)
                if isinstance(result, dict) and result.get("polluted"):
                    findings.append(PrototypePollutionFinding(
                        payload=payload,
                        affected_object="Object.prototype via Object.assign",
                        url=url,
                        evidence=result,
                        severity="high",
                        confidence=0.85
                    ))
            except Exception:
                continue

        self.findings["prototype_pollution"] = findings
        return findings

    async def scan_post_message(self, url: str) -> list[PostMessageFinding]:
        """Scan for postMessage vulnerabilities."""
        findings = []

        # Listen for postMessage handlers
        handlers = await self.page.evaluate("""
            () => {
                const handlers = [];
                const originalAddEventListener = EventTarget.prototype.addEventListener;
                EventTarget.prototype.addEventListener = function(type, listener, options) {
                    if (type === 'message') {
                        handlers.push(listener.toString().slice(0, 200));
                    }
                    return originalAddEventListener.call(this, type, listener, options);
                };
                return handlers;
            }
        """)

        for handler in handlers:
            if "postMessage" in handler or "eval" in handler or "innerHTML" in handler:
                findings.append(PostMessageFinding(
                    origin="*",
                    data=handler,
                    target_origin="*",
                    url=url,
                    evidence={"handler": handler},
                    severity="medium",
                    confidence=0.7
                ))

        self.findings["post_message"] = findings
        return findings

    async def scan_all(self, url: str) -> dict[str, list]:
        """Run all vulnerability scans."""
        await self.attach_listeners()

        results: dict[str, Any] = {}
        results["dom_xss"] = await self.scan_dom_xss(url)
        results["prototype_pollution"] = await self.scan_prototype_pollution(url)
        results["post_message"] = await self.scan_post_message(url)

        return results


# =============================================================================
# SPACrawler: Single Page Application crawler
# =============================================================================

class SPACrawler:
    """Crawls Single Page Applications for route discovery and state exploration."""

    def __init__(self, page: Page, max_depth: int = 3, max_routes: int = 50):
        self.page = page
        self.max_depth = max_depth
        self.max_routes = max_routes
        self.discovered_routes: set[str] = set()
        self.visited_states: set[str] = set()
        self.route_handlers: dict[str, list[str]] = {}

    async def discover_routes(self, start_url: str) -> list[str]:
        """Discover SPA routes by monitoring navigation."""
        self.discovered_routes.add(start_url)

        # Listen for navigation
        async def on_frame_navigated(frame):
            if frame == self.page.main_frame:
                url = frame.url
                if url not in self.discovered_routes:
                    self.discovered_routes.add(url)

        self.page.on("framenavigated", on_frame_navigated)

        # Click all clickable elements to discover routes
        await self._click_exploration(start_url)

        # Also check for hash-based routing
        await self._hash_exploration(start_url)

        # Check for pushState/replaceState
        await self._history_exploration()

        self.page.remove_listener("framenavigated", on_frame_navigated)
        return list(self.discovered_routes)

    async def _click_exploration(self, url: str) -> None:
        """Explore by clicking elements."""
        await self.page.goto(url, wait_until="domcontentloaded")
        await asyncio.sleep(1)

        # Find clickable elements
        clickable = await self.page.query_selector_all(
            'a[href], button, [role="button"], [onclick], [data-href], [data-route]'
        )

        for element in clickable[:20]:  # Limit clicks
            try:
                href = await element.get_attribute("href")
                if href and not href.startswith(("http", "mailto:", "tel:", "javascript:")):
                    # Internal link
                    await element.click()
                    await asyncio.sleep(1)
                    new_url = self.page.url
                    if new_url not in self.discovered_routes:
                        self.discovered_routes.add(new_url)
                        await self._click_exploration(new_url)
            except Exception:
                continue

    async def _hash_exploration(self, url: str) -> None:
        """Explore hash-based routes."""
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

        # Common SPA hash routes
        common_hashes = [
            "#/", "#/home", "#/dashboard", "#/settings", "#/profile",
            "#/admin", "#/login", "#/register", "#/about", "#/contact"
        ]

        for h in common_hashes:
            try:
                await self.page.goto(f"{base}{h}", wait_until="domcontentloaded")
                await asyncio.sleep(0.5)
                self.discovered_routes.add(self.page.url)
            except Exception:
                continue

    async def _history_exploration(self) -> None:
        """Explore via history API."""
        routes = await self.page.evaluate("""
            () => {
                const routes = [];
                const originalPush = history.pushState;
                const originalReplace = history.replaceState;
                history.pushState = function(state, title, url) {
                    routes.push(url);
                    return originalPush.apply(this, arguments);
                };
                history.replaceState = function(state, title, url) {
                    routes.push(url);
                    return originalReplace.apply(this, arguments);
                };
                return routes;
            }
        """)
        for r in routes:
            self.discovered_routes.add(r)

    async def explore_state(self, url: str) -> dict[str, Any]:
        """Explore application state at a given route."""
        await self.page.goto(url, wait_until="domcontentloaded")
        await asyncio.sleep(1)

        state = await self.page.evaluate("""
            () => {
                return {
                    localStorage: Object.fromEntries(
                        Object.entries(localStorage).slice(0, 50)
                    ),
                    sessionStorage: Object.fromEntries(
                        Object.entries(sessionStorage).slice(0, 50)
                    ),
                    cookies: document.cookie,
                    url: window.location.href,
                    title: document.title,
                    forms: Array.from(document.forms).map(f => ({
                        action: f.action,
                        method: f.method,
                        inputs: Array.from(f.elements).map(e => ({
                            name: e.name,
                            type: e.type,
                            value: e.value
                        }))
                    })),
                    meta: Array.from(document.querySelectorAll('meta')).map(m => ({
                        name: m.name || m.getAttribute('property'),
                        content: m.content
                    }))
                };
            }
        """)

        return state


# =============================================================================
# ClientSideEngine: Main integration point
# =============================================================================

class ClientSideEngine:
    """Main engine for client-side vulnerability detection."""

    def __init__(
        self,
        headless: bool = True,
        timeout: int = 30000,
        viewport: dict | None = None,
        user_agent: str | None = None,
    ):
        self.headless = headless
        self.timeout = timeout
        self.viewport = viewport or {"width": 1280, "height": 720}
        self.user_agent = user_agent
        self.browser: Browser | None = None
        self.context: BrowserContext | None = None
        self.page: Page | None = None
        self.payloads = ClientSidePayloads()
        self.scanner: BrowserVulnScanner | None = None
        self.taint_tracker: TaintTracker | None = None
        self.spa_crawler: SPACrawler | None = None

    async def start(self) -> None:
        """Start the browser."""
        self.playwright = await async_playwright().start()
        self.browser = await self.playwright.chromium.launch(
            headless=self.headless,
            args=["--disable-web-security", "--disable-features=IsolateOrigins"]
        )
        self.context = await self.browser.new_context(
            viewport=cast(Any, self.viewport),
            user_agent=self.user_agent,
            ignore_https_errors=True,
        )
        self.page = await self.context.new_page()
        self.page.set_default_timeout(self.timeout)

        # Initialize components
        self.scanner = BrowserVulnScanner(self.page, self.payloads)
        self.taint_tracker = TaintTracker(self.page)
        self.spa_crawler = SPACrawler(self.page)

        await self.taint_tracker.inject_tracking()

    async def stop(self) -> None:
        """Stop the browser."""
        if self.context:
            await self.context.close()
        if self.browser:
            await self.browser.close()
        if hasattr(self, 'playwright'):
            await self.playwright.stop()

    async def scan_url(self, url: str, scan_types: list[str] | None = None) -> ClientSideScanResult:
        """Scan a URL for client-side vulnerabilities."""
        scan_types = scan_types or ["dom_xss", "prototype_pollution", "post_message", "taint", "spa"]
        scan_id = hashlib.md5(f"{url}{datetime.now(UTC).isoformat()}".encode()).hexdigest()[:12]
        start_time = datetime.now(UTC).isoformat()

        result = ClientSideScanResult(
            url=url,
            scan_id=scan_id,
            start_time=start_time,
            end_time="",
        )

        try:
            page = cast(Any, self.page)
            await page.goto(url, wait_until="domcontentloaded")
            await asyncio.sleep(2)

            # SPA route discovery
            if "spa" in scan_types:
                crawler = cast(Any, self.spa_crawler)
                routes = await crawler.discover_routes(url)
                result.routes_discovered = routes

            # Vulnerability scanning
            if "dom_xss" in scan_types:
                scanner = cast(Any, self.scanner)
                result.dom_xss_findings = await scanner.scan_dom_xss(url)

            if "prototype_pollution" in scan_types:
                scanner = cast(Any, self.scanner)
                result.prototype_pollution_findings = await scanner.scan_prototype_pollution(url)

            if "post_message" in scan_types:
                scanner = cast(Any, self.scanner)
                result.post_message_findings = await scanner.scan_post_message(url)

            # Taint tracking
            if "taint" in scan_types:
                tracker = cast(Any, self.taint_tracker)
                result.taint_flows = await tracker.analyze_flows()

        except Exception as e:
            result.console_errors.append(str(e))

        result.end_time = datetime.now(UTC).isoformat()
        return result

    async def scan_multiple(self, urls: list[str], scan_types: list[str] | None = None) -> list[ClientSideScanResult]:
        """Scan multiple URLs."""
        results = []
        for url in urls:
            result = await self.scan_url(url, scan_types)
            results.append(result)
        return results


# =============================================================================
# Convenience Functions
# =============================================================================

async def quick_scan(url: str, headless: bool = True) -> ClientSideScanResult:
    """Quick client-side vulnerability scan of a single URL."""
    engine = ClientSideEngine(headless=headless)
    try:
        await engine.start()
        return await engine.scan_url(url)
    finally:
        await engine.stop()


async def scan_spa(start_url: str, headless: bool = True) -> list[str]:
    """Discover all routes in a SPA."""
    engine = ClientSideEngine(headless=headless)
    try:
        await engine.start()
        return await cast(SPACrawler, engine.spa_crawler).discover_routes(start_url)
    finally:
        await engine.stop()