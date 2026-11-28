"""Per-provider validation playbooks.

Each playbook lists the concrete, non-destructive steps an operator follows to
claim a dangling resource for a given service, plus how the scanner verifies it.
"""

from __future__ import annotations

GENERIC = {
    "steps": [
        "Confirm the CNAME target is unclaimed in your provider account.",
        "Register/claim the resource (bucket, app, domain) at the provider.",
        "Publish the canary TXT or well-known file from the claim instructions.",
        "Run `claim verify` to confirm control.",
    ],
    "verify": ["dns_txt", "http"],
}

PLAYBOOKS: dict[str, dict] = {
    "AWS S3": {
        "steps": [
            "Create a bucket named exactly as the dangling CNAME target.",
            "Enable static website hosting; set index/error to the canary file.",
            "Publish canary at /.well-known/takeover-claim.txt.",
        ],
        "verify": ["http"],
    },
    "GitHub Pages": {
        "steps": [
            "Create a repo named <account>.github.io (or use the custom domain).",
            "Add the canary file to the published branch.",
            "Verify DNS TXT or the well-known file.",
        ],
        "verify": ["dns_txt", "http"],
    },
    "Heroku": {
        "steps": [
            "Create a Heroku app with the exact dangling app name.",
            "Deploy a static canary route.",
        ],
        "verify": ["http"],
    },
    "Shopify": {
        "steps": [
            "Create a Shopify store and claim the myshopify.com subdomain.",
            "Publish the canary via theme/page.",
        ],
        "verify": ["http"],
    },
    "Azure Web Apps": {
        "steps": [
            "Create an App Service with the dangling azurewebsites.net name.",
            "Deploy the canary file.",
        ],
        "verify": ["http"],
    },
    "Ghost": {
        "steps": [
            "Create a Ghost instance and claim the ghost.io subdomain.",
            "Publish the canary as a page.",
        ],
        "verify": ["http"],
    },
    "Tumblr": {
        "steps": [
            "Create a Tumblr blog with the dangling subdomain.",
            "Publish the canary as a post/page.",
        ],
        "verify": ["http"],
    },
    "WordPress": {
        "steps": [
            "Create a WordPress.com site with the dangling subdomain.",
            "Publish the canary.",
        ],
        "verify": ["http"],
    },
    "Bitbucket": {
        "steps": [
            "Create a Bitbucket repo/site with the dangling name.",
            "Publish the canary via Pages.",
        ],
        "verify": ["http"],
    },
    "Intercom": {
        "steps": [
            "Create/claim the Intercom workspace subdomain.",
            "Publish the canary via a help article.",
        ],
        "verify": ["http"],
    },
    "Kinsta": {
        "steps": [
            "Create a Kinsta site with the dangling name.",
            "Deploy the canary.",
        ],
        "verify": ["http"],
    },
}


def for_service(service: str | None) -> dict:
    if not service:
        return GENERIC
    return PLAYBOOKS.get(service, GENERIC)