"""Main interactive menu for the security operations console."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from ..core.db import Database
from . import discovery, display
from .engagement import Engagement, create_from_prompt
from .prompts import ask, ask_choice, confirm
from .workflow import InteractiveWorkflow

MAIN_MENU = [
    ("1", "Create / Select Engagement"),
    ("2", "Reconnaissance"),
    ("3", "Web Intelligence"),
    ("4", "Network Intelligence"),
    ("5", "Email & Domain Intelligence"),
    ("6", "Attack Surface Intelligence"),
    ("7", "Subdomain Takeover Scanner"),
    ("8", "Security Checks"),
    ("9", "Reports & Dashboard"),
    ("10", "Configuration"),
    ("11", "Database Management"),
    ("12", "Worker / Jobs"),
    ("13", "System Health"),
    ("14", "Programs, Targets & Scope"),
    ("15", "Run Complete Assessment"),
    ("16", "Run Workflow (Guided)"),
    ("17", "Run History & Resume"),
    ("0", "Exit"),
]


class ConsoleApp:
    def __init__(self, engagement: Engagement | None = None,
                 input_func: Callable[[], str] = input,
                 max_iterations: int | None = None):
        self.engagement = engagement
        self.input_func = input_func
        self.max_iterations = max_iterations
        self.db: Database | None = None
        self.wf: InteractiveWorkflow | None = None

    def _open(self) -> None:
        if self.db is not None:
            self.db.close()
        if not self.engagement:
            self.engagement = discovery.choose_engagement(self.input_func)
        self.db = Database(self.engagement.db_path)
        self.wf = InteractiveWorkflow(self.db, self.engagement)

    def _close(self) -> None:
        if self.db is not None:
            self.db.close()
            self.db = None
            self.wf = None

    def _submenu(self, title: str, options: list[tuple[str, str, Callable[[], None]]]) -> None:
        while True:
            display.section(title)
            for key, label, _ in options:
                display.console.print(f"  [cyan]{key:>2}[/cyan] {label}")
            display.console.print("  [cyan] 0[/cyan] Back")
            choice = ask("choose", "0", self.input_func)
            if choice == "0":
                return
            match = next((item for item in options if item[0] == choice), None)
            if not match:
                display.error("invalid option")
                continue
            try:
                match[2]()
            except Exception as exc:  # noqa: BLE001
                display.error(str(exc))

    def _recon(self) -> None:
        assert self.wf is not None
        self._submenu("Reconnaissance", [
            ("1", "Passive subdomain discovery", lambda: self.wf.recon("passive")),
            ("2", "Active subdomain discovery", lambda: self.wf.recon("active")),
            ("3", "Certificate transparency discovery",
             lambda: self.wf.recon_source("crtsh")),
            ("4", "DNS intelligence", self.wf.dns),
            ("5", "DNS history", self._dns_history),
            ("6", "Technology discovery", self._tech),
            ("7", "Asset enumeration", self.wf.asset_enrich),
            ("8", "Full reconnaissance", lambda: self.wf.recon("full")),
        ])

    def _web(self) -> None:
        assert self.wf is not None
        self._submenu("Web Intelligence", [
            ("1", "Crawl website", lambda: self.wf.crawl(50)),
            ("2", "Discover endpoints", self.wf.api_discover),
            ("3", "JavaScript analysis", self._js),
            ("4", "API discovery", self.wf.api_discover),
            ("5", "Parameter discovery", self._params),
            ("6", "Robots.txt analysis", self.wf.web),
            ("7", "Sitemap analysis", self.wf.web),
            ("8", "Full web intelligence", self.wf.web_full),
            ("9", "Resume crawl job", self.wf.crawl_resume),
            ("10", "Crawler endpoints", self.wf.crawl_endpoints),
            ("11", "Crawler JavaScript", self.wf.crawl_js),
            ("12", "Crawler technologies", self.wf.crawl_tech),
            ("13", "Crawler stats", self.wf.crawl_stats),
        ])

    def _network(self) -> None:
        assert self.wf is not None
        self._submenu("Network Intelligence", [
            ("1", "Port intelligence", self.wf.network),
            ("2", "Service detection", self.wf.network),
            ("3", "Banner analysis", self.wf.network),
            ("4", "TLS analysis", self.wf.network),
            ("5", "Exposure scoring", self.wf.network),
            ("6", "Full network intelligence", self.wf.network),
        ])

    def _email(self) -> None:
        assert self.wf is not None
        self._submenu("Email & Domain Intelligence", [
            ("1", "WHOIS/RDAP", self.wf.email),
            ("2", "MX analysis", self.wf.email),
            ("3", "SPF analysis", self.wf.email),
            ("4", "DKIM analysis", self.wf.email),
            ("5", "DMARC analysis", self.wf.email),
            ("6", "Mail provider detection", self.wf.email),
            ("7", "Full email intelligence", self.wf.email),
        ])

    def _attack_surface(self) -> None:
        assert self.db is not None and self.wf is not None
        self._submenu("Attack Surface Intelligence", [
            ("1", "List assets", self._assets),
            ("2", "Criticality ranking", self._criticality),
            ("3", "Relations graph", self._relations),
            ("4", "Asset history", self._history),
            ("5", "Export graph", self._export),
        ])

    def _takeover(self) -> None:
        assert self.wf is not None
        self._submenu("Subdomain Takeover Scanner", [
            ("1", "Scan discovered subdomains", self.wf.takeover),
            ("2", "Verify fingerprints", self.wf.takeover),
            ("3", "Validate candidates", self.wf.takeover),
            ("4", "Generate evidence", self.wf.takeover),
            ("5", "Claim guidance", self._claim_guidance),
            ("6", "Full takeover workflow", self._takeover_full),
        ])

    def _security(self) -> None:
        assert self.wf is not None and self.engagement is not None
        from ..main import security_cli

        def run_all() -> None:
            security_cli.main([
                "all", self.wf._root(),
                "--config", self.engagement.config_path,
                "--db", self.engagement.db_path,
                "--program", str(self.engagement.program_id),
                "--authorize",
            ], standalone_mode=False)

        self._submenu("Security Checks", [
            ("1", "Authentication", self._security_module("auth")),
            ("2", "Authorization", self._security_module("authz")),
            ("3", "Misconfiguration", self._security_module("misconfig")),
            ("4", "Disclosure", self._security_module("disclosure")),
            ("5", "Headers", self._security_module("headers")),
            ("6", "TLS", self._security_module("tls")),
            ("7", "CSP", self._security_module("csp")),
            ("8", "CORS", self._security_module("cors")),
            ("9", "All checks", run_all),
        ])

    def _security_module(self, name: str) -> Callable[[], None]:
        def run() -> None:
            assert self.wf is not None and self.engagement is not None
            from ..main import security_cli
            security_cli.main([
                name, self.wf._root(),
                "--config", self.engagement.config_path,
                "--db", self.engagement.db_path,
                "--program", str(self.engagement.program_id),
                "--authorize",
            ], standalone_mode=False)
        return run

    def _reports(self) -> None:
        assert self.wf is not None
        self._submenu("Reports & Dashboard", [
            ("1", "Generate HTML dashboard", self.wf.dashboard),
            ("2", "Generate PDF report", lambda: self.wf.report("pdf")),
            ("3", "Generate JSON report", lambda: self.wf.report("json")),
            ("4", "Generate SARIF report", lambda: self.wf.report("sarif")),
            ("5", "Compare scans", self.wf.compare),
            ("6", "Export executive report", self.wf.executive),
        ])

    def _config(self) -> None:
        assert self.wf is not None and self.engagement is not None
        self._submenu("Configuration", [
            ("1", "Show effective configuration", self._show_config),
            ("2", "Backup configuration", self.wf.config_backup),
            ("3", "Show engagement paths", self._show_paths),
        ])

    def _database(self) -> None:
        assert self.wf is not None
        self._submenu("Database Management", [
            ("1", "Integrity and schema status", self.wf.db_status),
            ("2", "Backup database", self.wf.db_backup),
            ("3", "Vacuum database", self.wf.db_vacuum),
        ])

    def _worker(self) -> None:
        assert self.wf is not None
        self._submenu("Worker / Jobs", [
            ("1", "List jobs", self.wf.jobs),
            ("2", "Run worker (1 job)", self.wf.run_worker),
        ])

    def _health(self) -> None:
        assert self.wf is not None
        self.wf.health()

    def _programs(self) -> None:
        assert self.db is not None and self.engagement is not None
        pid = self.engagement.program_id

        def show() -> None:
            discovery.browse_programs(self.db)
            discovery.browse_targets(self.db, pid)
            discovery.show_scope(self.db, pid)

        def add() -> None:
            kind = ask_choice("rule kind", ["allow", "deny"], "allow",
                              self.input_func)
            target_type = ask_choice("target type",
                                     ["domain", "wildcard", "subdomain"],
                                     "domain", self.input_func)
            value = ask("scope value", "", self.input_func)
            if value:
                discovery.add_scope(self.db, pid, kind, target_type, value)

        def remove() -> None:
            rule_id = ask("rule id to remove", "", self.input_func)
            if rule_id.isdigit():
                discovery.remove_scope(self.db, pid, int(rule_id))

        def status() -> None:
            value = ask_choice("program status",
                               ["active", "paused", "closed"], "active",
                               self.input_func)
            discovery.set_status(self.db, pid, value)

        self._submenu("Programs, Targets & Scope", [
            ("1", "Show programs / targets / scope", show),
            ("2", "Add scope rule", add),
            ("3", "Remove scope rule", remove),
            ("4", "Set program status", status),
        ])

    def _guided_run(self) -> None:
        assert self.wf is not None
        self.wf.catalog()
        self.wf.module_status()
        presets = ["quick", "recon-only", "web-app", "full"]
        options = presets + ["custom"]
        choice = ask_choice("run mode", options, "quick", self.input_func)
        force = confirm("force re-run (ignore completed state)?", False,
                        self.input_func)
        if choice == "custom":
            selected: list[str] = []
            available = [c.name for c in self._cards()]
            display.table("Available modules", ["module"],
                          [[n] for n in available])
            while True:
                name = ask("module to add (blank to finish)", "",
                           self.input_func)
                if not name:
                    break
                if name in available:
                    selected.append(name)
                else:
                    display.error(f"unknown module: {name}")
            if not selected:
                display.error("no modules selected")
                return
            self.wf.run_modules(selected, force=force, label="custom")
        else:
            self.wf.run_preset(choice, force=force)

    def _cards(self):
        from .catalog import workflow_cards
        return workflow_cards()

    def _history(self) -> None:
        assert self.wf is not None
        rows = self.wf.run_history()
        if not rows:
            return
        run_id = ask("run id to inspect/resume (blank to skip)", "",
                     self.input_func)
        if not run_id:
            return
        self.wf.show_run(run_id)
        if confirm("resume pending modules for this run?", False,
                   self.input_func):
            self.wf.resume_run(run_id)

    def _run(self) -> None:
        assert self.wf is not None
        self.wf.full_assessment()

    def run(self) -> None:
        display.banner()
        self._open()
        iterations = 0
        try:
            while True:
                if self.max_iterations is not None and iterations >= self.max_iterations:
                    break
                iterations += 1
                display.section("Main Menu")
                for key, label in MAIN_MENU:
                    display.console.print(f"  [cyan]{key:>2}[/cyan] {label}")
                choice = ask("select option", "0", self.input_func)
                if choice == "0":
                    break
                if choice == "1":
                    self.engagement = create_from_prompt(self.input_func)
                    self._open()
                    continue
                handlers = {
                    "2": self._recon, "3": self._web, "4": self._network,
                    "5": self._email, "6": self._attack_surface,
                    "7": self._takeover, "8": self._security,
                    "9": self._reports, "10": self._config,
                    "11": self._database, "12": self._worker,
                    "13": self._health, "14": self._programs,
                    "15": self._run, "16": self._guided_run,
                    "17": self._history,
                }
                handler = handlers.get(choice)
                if handler is None:
                    display.error("invalid option")
                    continue
                try:
                    handler()
                except Exception as exc:  # noqa: BLE001
                    display.error(str(exc))
        finally:
            self._close()

    def _dns_history(self) -> None:
        assert self.db is not None
        rows = self.db.list_dns(self.engagement.roots[0]) \
            if hasattr(self.db, "list_dns") else []
        display.table("DNS history", ["type", "value", "source", "observed_at"],
                      [[r.get("rtype"), r.get("value"), r.get("source"),
                        r.get("observed_at")] for r in rows])

    def _tech(self) -> None:
        assert self.db is not None
        rows = self.db.list_tech_hits(self.engagement.program_id) \
            if hasattr(self.db, "list_tech_hits") else []
        display.table("Technologies", ["asset", "technology", "category", "version"],
                      [[r.get("asset_value"), r.get("technology"),
                        r.get("category"), r.get("version")] for r in rows])

    def _js(self) -> None:
        assert self.db is not None
        rows = self.db.list_crawl_urls(self.engagement.program_id) \
            if hasattr(self.db, "list_crawl_urls") else []
        js = [r for r in rows if str(r.get("url", "")).endswith(".js")]
        display.table("JavaScript", ["url"], [[r.get("url")] for r in js])

    def _params(self) -> None:
        assert self.db is not None
        rows = self.db.list_crawl_params(self.engagement.program_id) \
            if hasattr(self.db, "list_crawl_params") else []
        display.table("Parameters", ["name", "url", "kind"],
                      [[r.get("name"), r.get("url"), r.get("kind")] for r in rows])

    def _assets(self) -> None:
        assert self.db is not None
        rows = self.db.list_targets(self.engagement.program_id)
        display.table("Assets", ["criticality", "type", "value"],
                      [[r["criticality"], r["type"], r["value"]]
                       for r in rows])

    def _criticality(self) -> None:
        assert self.db is not None
        rows = sorted(self.db.list_targets(self.engagement.program_id),
                      key=lambda r: r["criticality"], reverse=True)
        display.table("Criticality", ["criticality", "type", "value"],
                      [[r["criticality"], r["type"], r["value"]]
                       for r in rows])

    def _relations(self) -> None:
        assert self.db is not None
        rows = self.db.list_relations(self.engagement.program_id)
        display.table("Relations", ["src", "relation", "dst"],
                      [[r.get("src_value"), r.get("relation"),
                        r.get("dst_value")] for r in rows])

    def _history(self) -> None:
        assert self.db is not None
        rows = self.db.list_asset_history(self.engagement.program_id)
        display.table("Asset history", ["asset", "event", "created_at"],
                      [[r.get("asset_value"), r.get("event"),
                        r.get("created_at")] for r in rows])

    def _export(self) -> None:
        assert self.wf is not None
        from ..platform.asset_intel import AssetIntelligenceEngine
        engine = AssetIntelligenceEngine.for_program(
            self.db, self.engagement.program_id, self.wf.cfg_dict)
        path = str(Path(self.engagement.report_dir) / "assets.json")
        Path(path).write_text(engine.export_graph("json"), encoding="utf-8")
        display.success(f"asset graph exported to {path}")

    def _claim_guidance(self) -> None:
        display.info("claim guidance: review confirmed fingerprints, preserve evidence, "
                     "and follow the program's claim process")

    def _takeover_full(self) -> None:
        assert self.wf is not None
        self.wf.takeover()
        self.wf.report("json")

    def _show_config(self) -> None:
        assert self.engagement is not None
        cfg = self.engagement.config
        display.kv({
            "config": self.engagement.config_path,
            "scope": ", ".join(cfg.scope.allow),
            "authorization": cfg.authorization.program,
            "report_dir": cfg.settings.report_dir,
            "rate_limit_global": cfg.settings.rate_limit_global,
            "concurrency": cfg.settings.concurrency,
        })

    def _show_paths(self) -> None:
        assert self.engagement is not None
        display.kv({
            "database": self.engagement.db_path,
            "config": self.engagement.config_path,
            "reports": self.engagement.report_dir,
            "namespace": self.engagement.asset_namespace,
        })


def run_console(engagement: Engagement | None = None,
                input_func: Callable[[], str] = input,
                max_iterations: int | None = None) -> None:
    ConsoleApp(engagement=engagement, input_func=input_func,
               max_iterations=max_iterations).run()