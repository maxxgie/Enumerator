from __future__ import annotations

from ...core.db import Database


class CrawlerStorage:
    def __init__(self, db: Database, program_id: int):
        self.db = db
        self.program_id = program_id

    def create_job(self, seed: str, config: dict | None = None) -> int:
        return self.db.create_crawl_job(self.program_id, seed, config)

    def update_job(self, job_id: int, status: str, stats: dict | None = None) -> None:
        self.db.update_crawl_job(job_id, status, stats)

    def record_url(self, job_id: int, url: str, **kwargs) -> int:
        return self.db.record_crawl_url(job_id, url, **kwargs)

    def record_param(self, job_id: int, url: str, name: str,
                     location: str = "query", value_sample: str = "",
                     web_url_id: int | None = None) -> int:
        self.db.record_crawl_param_for_url(
            job_id, url, name, location, value_sample)
        return self.db.add_parameter(
            self.program_id, name, location, value_sample,
            "crawler", web_url_id)

    def record_form(self, job_id: int, url: str, action: str, method: str,
                    fields: list | None = None) -> int:
        return self.db.record_crawl_form_for_url(
            job_id, url, action, method, fields)

    def record_js(self, url: str, sha256: str, size: int,
                  endpoints: list | None = None,
                  secrets: list | None = None,
                  libraries: list | None = None) -> int:
        return self.db.add_js_file(
            self.program_id, url, sha256, size, "", endpoints, secrets,
            libraries)

    def record_endpoint(self, method: str, path: str,
                        params: list | None = None, auth: str = "unknown",
                        source: str = "crawler",
                        web_url_id: int | None = None) -> int:
        return self.db.add_endpoint(
            self.program_id, method, path, params, auth, [], source,
            web_url_id)

    def record_tech(self, asset_value: str, technology: str,
                    version: str = "", source: str = "crawler",
                    confidence: float = 0.5) -> int:
        return self.db.record_tech_hit(
            self.program_id, asset_value, technology, version, source,
            confidence)

    def list_jobs(self, limit: int = 100) -> list[dict]:
        return self.db.list_crawl_jobs(self.program_id, limit)

    def list_urls(self, job_id: int | None = None, limit: int = 500) -> list[dict]:
        return self.db.list_crawl_urls(self.program_id, job_id, limit)

    def list_params(self, job_id: int | None = None, limit: int = 1000) -> list[dict]:
        rows = self.db.list_crawl_params(self.program_id, job_id, limit)
        return rows + self.db.list_parameters(self.program_id, limit)

    def list_forms(self, job_id: int | None = None, limit: int = 500) -> list[dict]:
        return self.db.list_crawl_forms(self.program_id, job_id, limit)

    def list_js(self, limit: int = 500) -> list[dict]:
        return self.db.list_js_files(self.program_id, limit)

    def list_endpoints(self, limit: int = 500) -> list[dict]:
        return self.db.list_endpoints(self.program_id, limit)

    def stats(self) -> dict:
        return self.db.crawler_stats(self.program_id)

    def list_technologies(self, limit: int = 500) -> list[dict]:
        return self.db.list_tech_hits(self.program_id, limit=limit)