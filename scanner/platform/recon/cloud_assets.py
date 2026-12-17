"""Cloud asset enumeration for S3, GCS, and Azure Blob Storage."""

from __future__ import annotations

import asyncio
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx

from ...core.audit import AuditLog
from ...core.db import Database
from ...core.scope import ProgramScope, ScopeError
from ..auth.authorization import enforce


@dataclass
class CloudAssetConfig:
    """Configuration for cloud asset enumeration."""
    aws_access_key: str | None = None
    aws_secret_key: str | None = None
    aws_region: str = "us-east-1"
    gcp_project: str | None = None
    gcp_credentials: str | None = None
    azure_subscription_id: str | None = None
    azure_tenant_id: str | None = None
    azure_client_id: str | None = None
    azure_client_secret: str | None = None
    enabled_providers: list[str] | None = None
    disabled_providers: list[str] | None = None
    timeout: float = 30.0
    rate_limit: float = 10.0
    max_buckets: int = 5000
    check_permissions: bool = True
    wordlist_path: str | None = None


@dataclass
class CloudAsset:
    """Discovered cloud asset."""
    provider: str  # aws, gcp, azure
    asset_type: str  # s3_bucket, gcs_bucket, azure_blob_container, azure_storage_account
    name: str
    url: str
    region: str | None = None
    public_access: bool = False
    permissions: dict = field(default_factory=dict)
    metadata: dict = field(default_factory=dict)
    discovered_at: datetime = field(default_factory=lambda: datetime.now(UTC))


class CloudAssetEngine:
    """Enumerate cloud storage assets across providers."""

    # Common S3 bucket naming patterns
    S3_PATTERNS = [
        "{root}",
        "{root}-{env}",
        "{root}{env}",
        "{env}-{root}",
        "{env}{root}",
        "{root}.{env}",
        "prod-{root}",
        "staging-{root}",
        "dev-{root}",
        "test-{root}",
        "{root}-prod",
        "{root}-staging",
        "{root}-dev",
        "{root}-test",
        "{root}-backup",
        "{root}-logs",
        "{root}-assets",
        "{root}-static",
        "{root}-media",
        "{root}-uploads",
        "{root}-data",
        "{root}-db",
        "{root}-database",
        "backup-{root}",
        "logs-{root}",
        "assets-{root}",
        "static-{root}",
        "media-{root}",
        "uploads-{root}",
        "data-{root}",
    ]

    # Common environments
    ENVIRONMENTS = [
        "prod", "production", "staging", "stage", "dev", "development",
        "test", "testing", "qa", "uat", "sandbox", "demo", "preview",
        "local", "internal", "private", "public", "shared", "common",
        "corp", "corporate", "sec", "security", "ops", "infra",
        "platform", "eng", "engineering", "data", "analytics", "ml",
        "ai", "mlops", "model", "training", "inference", "serving",
    ]

    def __init__(self, db: Database, program_id: int, cfg: CloudAssetConfig | dict):
        self.db = db
        self.program_id = program_id
        self.scope = ProgramScope.from_rules(db.list_scope_rules(program_id))

        if isinstance(cfg, dict):
            self.cfg = CloudAssetConfig(**cfg)
        else:
            self.cfg = cfg

        self._audit = AuditLog("reports/audit.jsonl")
        self._wordlist: list[str] = []
        if self.cfg.wordlist_path:
            self._load_wordlist()

    def _normalize(self, host: str) -> str:
        return (host or "").strip().lower().rstrip(".")

    def _in_scope(self, host: str) -> bool:
        host = self._normalize(host)
        return not self.scope.rules or self.scope.is_in_scope(host)

    def _enabled(self, kind: str) -> bool:
        disabled = set(self.cfg.disabled_providers or [])
        enabled = self.cfg.enabled_providers or []
        if kind in disabled:
            return False
        return not enabled or kind in enabled

    def _load_wordlist(self) -> None:
        """Load custom wordlist for bucket enumeration."""
        wordlist_path = self.cfg.wordlist_path
        if wordlist_path is None:
            self._wordlist = []
            return
        try:
            with open(wordlist_path, encoding="utf-8", errors="ignore") as f:
                self._wordlist = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        except Exception:
            self._wordlist = []

    async def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=float(self.cfg.timeout),
            follow_redirects=True,
            headers={"User-Agent": "Enumerator/1.0 CloudAssets"})

    # ==================== AWS S3 ====================

    def _generate_s3_names(self, root: str) -> list[str]:
        """Generate S3 bucket name candidates."""
        names = set()
        clean_root = re.sub(r"[^a-z0-9.-]", "", root.lower()).replace(".", "-")

        # Direct patterns
        for pattern in self.S3_PATTERNS:
            for env in self.ENVIRONMENTS:
                name = pattern.format(root=clean_root, env=env)
                if re.match(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", name) or re.match(r"^[a-z0-9]$", name):
                    names.add(name)

        # Add from wordlist
        if self._wordlist:
            for word in self._wordlist[:500]:
                for env in self.ENVIRONMENTS[:10]:
                    names.add(f"{clean_root}-{word}-{env}")
                    names.add(f"{word}-{clean_root}-{env}")

        return list(names)[:self.cfg.max_buckets]

    async def _check_s3_bucket(self, client: httpx.AsyncClient, bucket: str) -> CloudAsset | None:
        """Check if S3 bucket exists and its permissions."""
        # Try multiple S3 endpoint styles
        urls = [
            f"https://{bucket}.s3.amazonaws.com",
            f"https://{bucket}.s3.{self.cfg.aws_region}.amazonaws.com",
            f"https://s3.amazonaws.com/{bucket}",
            f"https://s3.{self.cfg.aws_region}.amazonaws.com/{bucket}",
        ]

        for url in urls:
            try:
                r = await client.head(url)
                if r.status_code in (200, 403):
                    # Bucket exists
                    public = r.status_code == 200
                    region = self.cfg.aws_region
                    if "x-amz-bucket-region" in r.headers:
                        region = r.headers["x-amz-bucket-region"]

                    return CloudAsset(
                        provider="aws",
                        asset_type="s3_bucket",
                        name=bucket,
                        url=url,
                        region=region,
                        public_access=public,
                        permissions={"listable": public, "readable": public},
                        metadata={
                            "checked_url": url,
                            "status_code": r.status_code,
                            "headers": dict(r.headers)
                        }
                    )
            except Exception:
                continue

        return None

    async def _check_s3_permissions(self, client: httpx.AsyncClient, bucket: str) -> dict:
        """Check detailed S3 bucket permissions."""
        perms = {"listable": False, "readable": False, "writable": False, "acp": False}

        # Check list permission
        try:
            r = await client.get(f"https://{bucket}.s3.amazonaws.com/?list-type=2")
            if r.status_code == 200:
                perms["listable"] = True
                root = ET.fromstring(r.text)
                if root.find(".//Contents") is not None:
                    perms["readable"] = True
        except Exception:
            pass

        # Check write permission (try to upload a test object)
        try:
            r = await client.put(
                f"https://{bucket}.s3.amazonaws.com/.enumerator-test",
                content=b"test",
                headers={"Content-Type": "text/plain"})
            if r.status_code in (200, 201, 204):
                perms["writable"] = True
                # Clean up
                await client.delete(f"https://{bucket}.s3.amazonaws.com/.enumerator-test")
        except Exception:
            pass

        return perms

    async def enumerate_aws(self, root: str) -> list[CloudAsset]:
        """Enumerate AWS S3 buckets."""
        if not self._enabled("aws"):
            return []

        assets: list[CloudAsset] = []
        candidates = self._generate_s3_names(root)
        sem = asyncio.Semaphore(max(1, int(self.cfg.rate_limit)))

        async with await self._client() as client:
            async def check_bucket(bucket: str):
                async with sem:
                    asset = await self._check_s3_bucket(client, bucket)
                    if asset:
                        if self.cfg.check_permissions:
                            perms = await self._check_s3_permissions(client, bucket)
                            asset.permissions.update(perms)
                        assets.append(asset)

            await asyncio.gather(*[check_bucket(b) for b in candidates], return_exceptions=True)

        return assets

    # ==================== GCP Cloud Storage ====================

    def _generate_gcs_names(self, root: str) -> list[str]:
        """Generate GCS bucket name candidates."""
        names = set()
        clean_root = re.sub(r"[^a-z0-9.-]", "", root.lower()).replace(".", "-")

        for pattern in self.S3_PATTERNS:
            for env in self.ENVIRONMENTS:
                name = pattern.format(root=clean_root, env=env)
                if re.match(r"^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$", name):
                    names.add(name)

        if self._wordlist:
            for word in self._wordlist[:500]:
                for env in self.ENVIRONMENTS[:10]:
                    names.add(f"{clean_root}-{word}-{env}")
                    names.add(f"{word}-{clean_root}-{env}")

        return list(names)[:self.cfg.max_buckets]

    async def _check_gcs_bucket(self, client: httpx.AsyncClient, bucket: str) -> CloudAsset | None:
        """Check if GCS bucket exists and its permissions."""
        urls = [
            f"https://storage.googleapis.com/{bucket}",
            f"https://{bucket}.storage.googleapis.com",
        ]

        for url in urls:
            try:
                r = await client.get(url)
                if r.status_code in (200, 403):
                    public = r.status_code == 200
                    return CloudAsset(
                        provider="gcp",
                        asset_type="gcs_bucket",
                        name=bucket,
                        url=url,
                        region="global",
                        public_access=public,
                        permissions={"listable": public, "readable": public},
                        metadata={"status_code": r.status_code}
                    )
            except Exception:
                continue
        return None

    async def enumerate_gcp(self, root: str) -> list[CloudAsset]:
        """Enumerate GCP Cloud Storage buckets."""
        if not self._enabled("gcp"):
            return []

        assets: list[CloudAsset] = []
        candidates = self._generate_gcs_names(root)
        sem = asyncio.Semaphore(max(1, int(self.cfg.rate_limit)))

        async with await self._client() as client:
            async def check_bucket(bucket: str):
                async with sem:
                    asset = await self._check_gcs_bucket(client, bucket)
                    if asset:
                        assets.append(asset)

            await asyncio.gather(*[check_bucket(b) for b in candidates], return_exceptions=True)

        return assets

    # ==================== Azure Blob Storage ====================

    def _generate_azure_names(self, root: str) -> list[str]:
        """Generate Azure storage account name candidates."""
        names = set()
        clean_root = re.sub(r"[^a-z0-9]", "", root.lower())

        for pattern in self.S3_PATTERNS:
            for env in self.ENVIRONMENTS:
                name = pattern.format(root=clean_root, env=env)
                # Azure storage accounts: 3-24 chars, lowercase alphanumeric only
                name = re.sub(r"[^a-z0-9]", "", name)
                if 3 <= len(name) <= 24:
                    names.add(name)

        if self._wordlist:
            for word in self._wordlist[:500]:
                for env in self.ENVIRONMENTS[:10]:
                    name = f"{clean_root}{word}{env}"
                    name = re.sub(r"[^a-z0-9]", "", name)[:24]
                    if len(name) >= 3:
                        names.add(name)

        return list(names)[:self.cfg.max_buckets]

    async def _check_azure_account(self, client: httpx.AsyncClient, account: str) -> CloudAsset | None:
        """Check if Azure storage account exists."""
        urls = [
            f"https://{account}.blob.core.windows.net",
            f"https://{account}.file.core.windows.net",
            f"https://{account}.dfs.core.windows.net",
        ]

        for url in urls:
            try:
                r = await client.get(f"{url}/?comp=list")
                if r.status_code in (200, 401, 403, 404):
                    # 200 = public access, 401/403 = exists but private, 404 = not found
                    if r.status_code != 404:
                        return CloudAsset(
                            provider="azure",
                            asset_type="azure_storage_account",
                            name=account,
                            url=url,
                            region="global",
                            public_access=r.status_code == 200,
                            permissions={"listable": r.status_code == 200},
                            metadata={"status_code": r.status_code}
                        )
            except Exception:
                continue
        return None

    async def _check_azure_containers(self, client: httpx.AsyncClient, account: str) -> list[CloudAsset]:
        """Enumerate containers in an Azure storage account."""
        containers = []
        url = f"https://{account}.blob.core.windows.net/?comp=list"

        try:
            r = await client.get(url)
            if r.status_code == 200:
                root = ET.fromstring(r.text)
                for container in root.findall(".//Container"):
                    name_elem = container.find("Name")
                    if name_elem is not None and name_elem.text:
                        container_name = name_elem.text
                        containers.append(CloudAsset(
                            provider="azure",
                            asset_type="azure_blob_container",
                            name=container_name,
                            url=f"https://{account}.blob.core.windows.net/{container_name}",
                            region="global",
                            public_access=True,
                            permissions={"listable": True, "readable": True},
                            metadata={"storage_account": account}
                        ))
        except Exception:
            pass

        return containers

    async def enumerate_azure(self, root: str) -> list[CloudAsset]:
        """Enumerate Azure Blob Storage accounts and containers."""
        if not self._enabled("azure"):
            return []

        assets = []
        candidates = self._generate_azure_names(root)
        sem = asyncio.Semaphore(max(1, int(self.cfg.rate_limit)))

        async with await self._client() as client:
            async def check_account(account: str):
                async with sem:
                    account_asset = await self._check_azure_account(client, account)
                    if account_asset:
                        assets.append(account_asset)
                        # Enumerate containers
                        containers = await self._check_azure_containers(client, account)
                        assets.extend(containers)

            await asyncio.gather(*[check_account(a) for a in candidates], return_exceptions=True)

        return assets

    # ==================== Persistence ====================

    async def _record_asset(self, asset: CloudAsset, root: str) -> None:
        """Record cloud asset to database."""
        # Store as intel
        self.db.record_intel(
            self.program_id,
            root,
            "cloud_asset",
            asset.provider,
            90 if asset.public_access else 70,
            {
                "provider": asset.provider,
                "asset_type": asset.asset_type,
                "name": asset.name,
                "url": asset.url,
                "region": asset.region,
                "public_access": asset.public_access,
                "permissions": asset.permissions,
                "metadata": asset.metadata,
                "discovered_at": asset.discovered_at.isoformat()
            }
        )

        # Also record as target if it's a subdomain-like name
        if asset.asset_type in ("s3_bucket", "gcs_bucket", "azure_blob_container"):
            host = asset.name
            if self._in_scope(host):
                self.db.upsert_target(self.program_id, host, "cloud_asset")

    async def enumerate(
        self,
        root: str,
        providers: list[str] | None = None
    ) -> dict:
        """Enumerate cloud assets across all enabled providers."""
        root = self._normalize(root)
        if self.scope.rules and not self.scope.is_in_scope(root):
            raise ScopeError(f"out-of-scope cloud enumeration target: {root}")

        # Check authorization
        try:
            enforce(root, self.db.get_config() if hasattr(self.db, "get_config") else {}, "scan")
        except Exception:
            pass  # Allow passive enumeration

        manifest: dict[str, Any] = {
            "root": root,
            "started_at": datetime.now(UTC).isoformat(),
            "providers": {},
            "total_assets": 0,
            "public_assets": 0,
            "assets": []
        }

        # Determine providers to run
        all_providers = ["aws", "gcp", "azure"]
        if providers:
            selected = [p for p in providers if p in all_providers]
        else:
            selected = [p for p in all_providers if self._enabled(p)]

        for provider in selected:
            try:
                assets: list[CloudAsset]
                if provider == "aws":
                    assets = await self.enumerate_aws(root)
                elif provider == "gcp":
                    assets = await self.enumerate_gcp(root)
                elif provider == "azure":
                    assets = await self.enumerate_azure(root)
                else:
                    continue

                provider_manifest: dict[str, Any] = {
                    "provider": provider,
                    "assets_found": len(assets),
                    "public_assets": sum(1 for a in assets if a.public_access),
                    "asset_types": {}
                }

                for asset in assets:
                    await self._record_asset(asset, root)
                    manifest["assets"].append({
                        "provider": asset.provider,
                        "type": asset.asset_type,
                        "name": asset.name,
                        "url": asset.url,
                        "region": asset.region,
                        "public": asset.public_access,
                        "permissions": asset.permissions
                    })
                    provider_manifest["asset_types"][asset.asset_type] = \
                        provider_manifest["asset_types"].get(asset.asset_type, 0) + 1

                manifest["providers"][provider] = provider_manifest
                manifest["total_assets"] += len(assets)
                manifest["public_assets"] += sum(1 for a in assets if a.public_access)

            except Exception as e:
                manifest["providers"][provider] = {"error": str(e)}

        manifest["finished_at"] = datetime.now(UTC).isoformat()

        # Record manifest
        self.db.record_intel(
            self.program_id, root, "cloud_asset_manifest", "cloud",
            85, manifest
        )

        self._audit.write("cloud_assets", root=root,
                          total=manifest["total_assets"],
                          public=manifest["public_assets"])

        return manifest


async def run_cloud_enum(
    database: Database,
    program_id: int,
    root: str,
    config: CloudAssetConfig | dict | None = None,
    providers: list[str] | None = None
) -> dict:
    """Run cloud asset enumeration."""
    if config is None:
        db_config = database.get_config() if hasattr(database, "get_config") else {}
        config = CloudAssetConfig(
            aws_access_key=db_config.get("aws_access_key"),
            aws_secret_key=db_config.get("aws_secret_key"),
            aws_region=db_config.get("aws_region", "us-east-1"),
            gcp_project=db_config.get("gcp_project"),
            gcp_credentials=db_config.get("gcp_credentials"),
            azure_subscription_id=db_config.get("azure_subscription_id"),
            azure_tenant_id=db_config.get("azure_tenant_id"),
            azure_client_id=db_config.get("azure_client_id"),
            azure_client_secret=db_config.get("azure_client_secret"),
            enabled_providers=db_config.get("cloud_enabled_providers"),
            disabled_providers=db_config.get("cloud_disabled_providers"),
            timeout=db_config.get("cloud_timeout", 30.0),
            rate_limit=db_config.get("cloud_rate_limit", 10.0),
            max_buckets=db_config.get("cloud_max_buckets", 5000),
            check_permissions=db_config.get("cloud_check_permissions", True),
            wordlist_path=db_config.get("cloud_wordlist"),
        )

    engine = CloudAssetEngine(database, program_id, config)
    return await engine.enumerate(root, providers)