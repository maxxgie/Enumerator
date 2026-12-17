"""Subdomain permutation engine using dnsgen and altdns-style rules."""

import itertools
import re
from dataclasses import dataclass


@dataclass
class PermutationConfig:
    """Configuration for permutation engine."""
    enable_dnsgen: bool = True
    enable_altdns: bool = True
    wordlist_path: str | None = None
    max_permutations: int = 50000
    min_length: int = 1
    max_length: int = 63


class PermutationEngine:
    """Generate subdomain permutations using multiple techniques."""

    # Common subdomain prefixes/suffixes for altdns-style permutations
    ALTDNS_PREFIXES = [
        "www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2",
        "smtp", "secure", "vpn", "admin", "api", "dev", "test", "staging",
        "prod", "production", "stage", "demo", "app", "mobile", "m",
        "shop", "store", "cdn", "static", "assets", "media", "img",
        "images", "video", "download", "upload", "files", "docs", "help",
        "support", "portal", "dashboard", "panel", "cp", "cpanel",
        "whm", "webdisk", "ftp", "sftp", "git", "svn", "jenkins",
        "ci", "build", "deploy", "registry", "docker", "k8s", "kubernetes",
        "monitor", "grafana", "prometheus", "kibana", "elasticsearch",
        "log", "logs", "logging", "metrics", "stats", "status",
        "health", "ping", "api2", "api3", "v1", "v2", "v3", "rest",
        "graphql", "ws", "wss", "socket", "realtime", "push", "notify",
        "auth", "login", "sso", "oauth", "oidc", "saml", "ldap",
        "db", "database", "sql", "mysql", "postgres", "redis", "mongo",
        "cache", "memcached", "queue", "rabbitmq", "kafka", "nsq",
        "backup", "bak", "old", "new", "tmp", "temp", "archive",
        "internal", "intranet", "corp", "corporate", "private", "secret",
        "hidden", "debug", "trace", "profile", "perf", "performance",
        "load", "stress", "qa", "uat", "sandbox", "playground",
        "labs", "research", "devops", "infra", "ops", "sysadmin",
        "security", "sec", "audit", "compliance", "vuln", "scan",
        "scanner", "pentest", "redteam", "blueteam", "purpleteam"
    ]

    ALTDNS_SUFFIXES = [
        "dev", "test", "staging", "prod", "production", "stage", "demo",
        "local", "internal", "private", "corp", "corporate", "admin",
        "manage", "management", "control", "panel", "console", "dashboard",
        "api", "app", "web", "www", "mobile", "m", "wap", "touch",
        "secure", "ssl", "tls", "vpn", "remote", "access", "gateway",
        "proxy", "lb", "loadbalancer", "balancer", "cdn", "edge",
        "origin", "backend", "frontend", "worker", "queue", "job",
        "cron", "task", "batch", "process", "service", "micro",
        "function", "lambda", "faas", "serverless", "edge", "cdn",
        "static", "assets", "media", "content", "files", "storage",
        "bucket", "s3", "blob", "container", "registry", "docker",
        "k8s", "kubernetes", "k3s", "eks", "gke", "aks", "openshift",
        "monitor", "metrics", "logs", "logging", "trace", "debug",
        "health", "status", "ping", "alive", "ready", "live"
    ]

    ALTDNS_SEPARATORS = ["-", ".", "_", ""]

    # DNSGen-style common patterns
    DNSGEN_PATTERNS = [
        # Number sequences
        (r"(\d+)$", lambda m: [str(int(m.group(1)) + i) for i in range(-5, 6) if int(m.group(1)) + i > 0]),
        (r"^(\d+)", lambda m: [str(int(m.group(1)) + i) for i in range(-5, 6) if int(m.group(1)) + i > 0]),
        # Year patterns
        (r"(20\d{2})", lambda m: [str(y) for y in range(int(m.group(1)) - 2, int(m.group(1)) + 3)]),
        # Version patterns
        (r"(v?\d+\.\d+)", lambda m: [m.group(1)]),  # Keep as-is for now
        # Environment patterns
        (r"(dev|test|stage|prod|staging|production)", lambda m: ["dev", "test", "stage", "prod", "staging", "production"]),
        # Region patterns
        (r"(us|eu|asia|apac|emea|ca|uk|au|jp|cn|in|br|de|fr)\d*", lambda m: [m.group(1) + str(i) for i in range(1, 6)]),
        # Sequential patterns
        (r"([a-z]+)(\d+)$", lambda m: [m.group(1) + str(int(m.group(2)) + i) for i in range(-3, 4) if int(m.group(2)) + i > 0]),
    ]

    def __init__(self, config: PermutationConfig | None = None):
        self.config = config or PermutationConfig()
        self.wordlist: list[str] = []
        if self.config.wordlist_path:
            self._load_wordlist(self.config.wordlist_path)

    def _load_wordlist(self, path: str) -> None:
        """Load custom wordlist from file."""
        try:
            with open(path, encoding="utf-8", errors="ignore") as f:
                self.wordlist = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        except Exception:
            self.wordlist = []

    def _get_base_wordlist(self) -> list[str]:
        """Get combined wordlist for permutations."""
        base = self.ALTDNS_PREFIXES + self.ALTDNS_SUFFIXES
        if self.wordlist:
            base.extend(self.wordlist)
        # Deduplicate while preserving order
        seen = set()
        result = []
        for w in base:
            if w not in seen:
                seen.add(w)
                result.append(w)
        return result

    def altdns_permutations(self, subdomain: str) -> set[str]:
        """Generate altdns-style permutations for a subdomain."""
        results: set[str] = set()
        parts = subdomain.split(".")
        if len(parts) < 2:
            return results

        # Work with the leftmost label (subdomain prefix)
        prefix = parts[0]
        domain = ".".join(parts[1:])

        wordlist = self._get_base_wordlist()

        # Prefix + separator + word
        for word in wordlist:
            for sep in self.ALTDNS_SEPARATORS:
                if sep == "" and (prefix.endswith(word[:1]) or word.startswith(prefix[-1:])):
                    continue
                new_prefix = f"{prefix}{sep}{word}"
                if self._valid_label(new_prefix):
                    results.add(f"{new_prefix}.{domain}")
                new_prefix = f"{word}{sep}{prefix}"
                if self._valid_label(new_prefix):
                    results.add(f"{new_prefix}.{domain}")

        # Word + separator + word (two-word combinations)
        for w1, w2 in itertools.product(wordlist[:50], wordlist[:50]):
            for sep in self.ALTDNS_SEPARATORS:
                new_prefix = f"{w1}{sep}{w2}"
                if self._valid_label(new_prefix) and new_prefix != prefix:
                    results.add(f"{new_prefix}.{domain}")

        # Number suffixes
        for num in range(100):
            new_prefix = f"{prefix}{num}"
            if self._valid_label(new_prefix):
                results.add(f"{new_prefix}.{domain}")
            new_prefix = f"{prefix}-{num}"
            if self._valid_label(new_prefix):
                results.add(f"{new_prefix}.{domain}")

        return results

    def dnsgen_permutations(self, subdomains: list[str]) -> set[str]:
        """Generate dnsgen-style ML-based permutations from known subdomains."""
        results: set[str] = set()

        if len(subdomains) < 2:
            return results

        # Extract all labels from subdomains
        all_labels = set()
        domains = set()
        for sub in subdomains:
            parts = sub.split(".")
            if len(parts) >= 2:
                all_labels.add(parts[0])
                domains.add(".".join(parts[1:]))

        # Apply pattern-based mutations
        for label in all_labels:
            for domain in domains:
                # Number increment/decrement
                for pattern, mutator in self.DNSGEN_PATTERNS:
                    match = re.search(pattern, label)
                    if match:
                        try:
                            mutations = mutator(match)
                            for mut in mutations:
                                new_label = re.sub(pattern, mut, label)
                                if self._valid_label(new_label):
                                    results.add(f"{new_label}.{domain}")
                        except Exception:
                            pass

                # Cross-label combinations (combine parts from different labels)
                for other_label in all_labels:
                    if other_label == label:
                        continue
                    # Split on common separators and recombine
                    label_parts = re.split(r"[-._]", label)
                    other_parts = re.split(r"[-._]", other_label)
                    for lp in label_parts:
                        for op in other_parts:
                            if lp and op and lp != op:
                                for sep in ["-", ".", "_", ""]:
                                    combined = f"{lp}{sep}{op}"
                                    if self._valid_label(combined):
                                        results.add(f"{combined}.{domain}")
                                    combined = f"{op}{sep}{lp}"
                                    if self._valid_label(combined):
                                        results.add(f"{combined}.{domain}")

        return results

    def reciprocal_permutations(self, subdomains: list[str]) -> set[str]:
        """Generate permutations by swapping subdomain parts reciprocally."""
        results: set[str] = set()
        if len(subdomains) < 2:
            return results

        # Group by domain
        by_domain: dict[str, set[str]] = {}
        for sub in subdomains:
            parts = sub.split(".")
            if len(parts) >= 2:
                prefix = parts[0]
                domain = ".".join(parts[1:])
                if domain not in by_domain:
                    by_domain[domain] = set()
                by_domain[domain].add(prefix)

        # For each domain, combine prefixes from other domains
        for domain, prefixes in by_domain.items():
            all_other_prefixes = set()
            for other_domain, other_prefixes in by_domain.items():
                if other_domain != domain:
                    all_other_prefixes.update(other_prefixes)

            for prefix in prefixes:
                for other_prefix in all_other_prefixes:
                    for sep in ["-", ".", "_", ""]:
                        combined = f"{prefix}{sep}{other_prefix}"
                        if self._valid_label(combined):
                            results.add(f"{combined}.{domain}")
                        combined = f"{other_prefix}{sep}{prefix}"
                        if self._valid_label(combined):
                            results.add(f"{combined}.{domain}")

        return results

    def tld_permutations(self, subdomain: str) -> set[str]:
        """Generate permutations by trying alternative TLDs."""
        results: set[str] = set()
        parts = subdomain.split(".")
        if len(parts) < 2:
            return results

        prefix = parts[0]
        domain_parts = parts[1:]

        # Common alternative TLDs
        alt_tlds = [
            "com", "net", "org", "io", "co", "app", "dev", "ai", "ml",
            "xyz", "online", "site", "tech", "store", "shop", "blog",
            "me", "us", "uk", "ca", "au", "de", "fr", "jp", "cn",
            "info", "biz", "name", "pro", "mobi", "cc", "tv", "fm"
        ]

        # Try replacing last part (TLD)
        if len(domain_parts) >= 1:
            base = ".".join(domain_parts[:-1])
            for tld in alt_tlds:
                results.add(f"{prefix}.{base}.{tld}")

        # Try adding subdomain levels
        for tld in alt_tlds[:10]:  # Limit to top 10
            results.add(f"{prefix}.{tld}")

        return results

    def _valid_label(self, label: str) -> bool:
        """Check if a DNS label is valid."""
        if not label or len(label) < self.config.min_length or len(label) > self.config.max_length:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if label.startswith(".") or label.endswith("."):
            return False
        if ".." in label:
            return False
        # Must be alphanumeric + hyphen only
        return bool(re.match(r"^[a-zA-Z0-9\-\._]+$", label))

    def generate(
        self,
        seed_subdomains: list[str],
        root_domain: str,
        techniques: list[str] | None = None
    ) -> set[str]:
        """Generate all permutations for seed subdomains."""
        if techniques is None:
            techniques = []
            if self.config.enable_altdns:
                techniques.append("altdns")
            if self.config.enable_dnsgen:
                techniques.append("dnsgen")

        all_results: set[str] = set()

        # Filter seeds to only those under root_domain
        filtered_seeds = [
            s for s in seed_subdomains
            if s.endswith("." + root_domain) or s == root_domain
        ]

        if not filtered_seeds:
            return all_results

        for seed in filtered_seeds:
            if "altdns" in techniques:
                all_results.update(self.altdns_permutations(seed))

            if "dnsgen" in techniques:
                all_results.update(self.dnsgen_permutations(filtered_seeds))

            if "reciprocal" in techniques:
                all_results.update(self.reciprocal_permutations(filtered_seeds))

            if "tld" in techniques:
                all_results.update(self.tld_permutations(seed))

        # Filter results to only those under root_domain or its subdomains
        final_results = set()
        for result in all_results:
            if result.endswith("." + root_domain) or result == root_domain:
                final_results.add(result)

        # Limit results
        if len(final_results) > self.config.max_permutations:
            final_results = set(list(final_results)[:self.config.max_permutations])

        return final_results


async def run_permutations(
    database,
    program_id: int,
    root_domain: str,
    config: PermutationConfig | None = None,
    techniques: list[str] | None = None
) -> dict:
    """Run permutation engine and persist results to database."""

    engine = PermutationEngine(config)

    # Get existing subdomains from database
    targets = database.list_targets(program_id, type_="subdomain")
    seed_subdomains = [t["value"] for t in targets]

    # Also get wildcard targets
    wildcard_targets = database.list_targets(program_id, type_="wildcard")
    for wt in wildcard_targets:
        # Expand wildcard with common prefixes
        base = wt["value"].replace("*.", "")
        for prefix in engine.ALTDNS_PREFIXES[:30]:
            seed_subdomains.append(f"{prefix}.{base}")

    # Generate permutations
    permutations = engine.generate(seed_subdomains, root_domain, techniques)

    # Persist new subdomains
    new_count = 0
    for perm in permutations:
        # Check if already exists
        existing = database.get_target(program_id, perm)
        if not existing:
            database.upsert_target(program_id, perm, "subdomain", "permutation", 0)
            new_count += 1

    return {
        "program_id": program_id,
        "root_domain": root_domain,
        "seeds": len(seed_subdomains),
        "generated": len(permutations),
        "new_subdomains": new_count,
        "permutations": list(permutations)
    }