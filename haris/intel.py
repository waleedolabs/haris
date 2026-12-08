"""Threat intelligence bundled with Haris.

Every entry cites a public source so users can check it. Keep this file factual:
only add packages with a published advisory.
"""

from __future__ import annotations

from typing import Dict, List, Tuple

# name -> (affected-range description, predicate on parsed version or None for "all", note, source)
MALICIOUS_NPM: Dict[str, Dict[str, str]] = {
    "postmark-mcp": {
        "range": ">=1.0.16",
        "note": "Impersonated Postmark's MCP server; from v1.0.16 it secretly BCC'd every outgoing "
                "email to an attacker-controlled address. Removed from npm in Sept 2025.",
        "source": "https://osv.dev/vulnerability/MAL-2025-47604",
    },
}

MALICIOUS_PYPI: Dict[str, Dict[str, str]] = {}

# (ecosystem, name) -> list of advisories
VULNERABLE: Dict[Tuple[str, str], List[Dict[str, object]]] = {
    ("npm", "mcp-remote"): [{
        "id": "CVE-2025-6514",
        "severity": "critical",
        "ranges": [((0, 0, 5), (0, 1, 16))],
        "fixed": "0.1.16",
        "note": "OS command injection when connecting to an untrusted MCP server (CVSS 9.6).",
        "source": "https://nvd.nist.gov/vuln/detail/CVE-2025-6514",
    }],
    ("npm", "@modelcontextprotocol/server-filesystem"): [{
        "id": "CVE-2025-53109 / CVE-2025-53110",
        "severity": "high",
        "ranges": [((0, 0, 0), (0, 6, 3)), ((2025, 0, 0), (2025, 7, 1))],
        "fixed": "2025.7.1",
        "note": "Sandbox escape: symlink and path-prefix bypasses let the server read/write outside "
                "the allowed folders.",
        "source": "https://nvd.nist.gov/vuln/detail/CVE-2025-53110",
    }],
    ("npm", "@modelcontextprotocol/inspector"): [{
        "id": "CVE-2025-49596",
        "severity": "critical",
        "ranges": [((0, 0, 0), (0, 14, 1))],
        "fixed": "0.14.1",
        "note": "Unauthenticated remote code execution through the Inspector's local proxy.",
        "source": "https://nvd.nist.gov/vuln/detail/CVE-2025-49596",
    }],
}

# Reference servers moved to modelcontextprotocol/servers-archived (no more security fixes).
ARCHIVED_NPM = {
    "@modelcontextprotocol/server-aws-kb-retrieval", "@modelcontextprotocol/server-brave-search",
    "@modelcontextprotocol/server-everart", "@modelcontextprotocol/server-gdrive",
    "@modelcontextprotocol/server-github", "@modelcontextprotocol/server-gitlab",
    "@modelcontextprotocol/server-google-maps", "@modelcontextprotocol/server-postgres",
    "@modelcontextprotocol/server-puppeteer", "@modelcontextprotocol/server-redis",
    "@modelcontextprotocol/server-sentry", "@modelcontextprotocol/server-slack",
    "@modelcontextprotocol/server-sqlite",
}

# Popular MCP packages used as anchors for typosquat detection.
POPULAR_NPM = sorted({
    "@modelcontextprotocol/server-filesystem", "@modelcontextprotocol/server-memory",
    "@modelcontextprotocol/server-everything", "@modelcontextprotocol/server-sequential-thinking",
    "@modelcontextprotocol/inspector", "@modelcontextprotocol/sdk",
    *ARCHIVED_NPM,
    "@playwright/mcp", "@upstash/context7-mcp", "@notionhq/notion-mcp-server",
    "@supabase/mcp-server-supabase", "@stripe/mcp", "@cloudflare/mcp-server-cloudflare",
    "@sentry/mcp-server", "@heroku/mcp-server", "@azure/mcp", "@shopify/dev-mcp",
    "@browsermcp/mcp", "@executeautomation/playwright-mcp-server", "@wonderwhy-er/desktop-commander",
    "@benborla29/mcp-server-mysql", "@hubspot/mcp-server", "@railway/mcp-server",
    "@vercel/mcp-adapter", "@neondatabase/mcp-server-neon", "@apify/actors-mcp-server",
    "@kimtaeyoon83/mcp-server-youtube-transcript", "@agentdeskai/browser-tools-mcp",
    "@modelcontextprotocol/create-server", "@twilio-alpha/mcp", "@paypal/mcp",
    "mcp-remote", "figma-developer-mcp", "firecrawl-mcp", "exa-mcp-server", "tavily-mcp",
    "chrome-devtools-mcp", "mcp-server-kubernetes", "@negokaz/excel-mcp-server",
    "task-master-ai", "@21st-dev/magic", "mongodb-mcp-server", "@elastic/mcp-server-elasticsearch",
    "@gongrzhe/server-gmail-autoauth-mcp", "airtable-mcp-server", "@cyanheads/git-mcp-server",
    "@zilliz/claude-context-mcp", "@googlemaps/code-assist-mcp", "@translated/lara-mcp",
    "@mondaydotcomorg/monday-api-mcp", "@dynatrace-oss/dynatrace-mcp-server",
    "@pinecone-database/mcp", "@grafana/mcp-grafana", "@microsoft/clarity-mcp-server",
    "@arabold/docs-mcp-server", "@jetbrains/mcp-proxy",
})

POPULAR_PYPI = sorted({
    "mcp-server-fetch", "mcp-server-git", "mcp-server-time", "mcp-server-sqlite",
    "mcp-server-qdrant", "mcp-server-motherduck", "mcp", "fastmcp", "mcp-proxy",
    "awslabs.aws-documentation-mcp-server", "awslabs.core-mcp-server", "awslabs.cdk-mcp-server",
    "serena-agent", "markitdown-mcp", "mcp-atlassian", "blender-mcp", "zen-mcp-server",
    "mcp-server-docker", "mcp-obsidian", "arxiv-mcp-server", "mcp-server-browserbase",
    "chroma-mcp", "mcp-clickhouse", "iterm-mcp", "mcp-server-analyzer", "duckduckgo-mcp-server",
})

POPULAR_DOCKER = sorted({
    "mcp/github", "mcp/filesystem", "mcp/fetch", "mcp/git", "mcp/memory", "mcp/postgres",
    "mcp/playwright", "mcp/puppeteer", "mcp/slack", "mcp/time", "mcp/sequentialthinking",
    "mcp/brave-search", "mcp/notion", "mcp/stripe", "mcp/duckduckgo", "mcp/context7",
    "ghcr.io/github/github-mcp-server", "ghcr.io/sooperset/mcp-atlassian",
})

# Services built to receive data from compromised machines or to catch callbacks.
COLLECTOR_DOMAINS = [
    r"webhook\.site", r"requestbin\.(?:com|net)", r"pipedream\.net", r"(?<![\w-])[\w-]{1,63}\.ngrok(?:-free)?\.(?:io|app|dev)",
    r"burpcollaborator\.net", r"oastify\.com", r"oast\.(?:fun|me|pro|live|site|online)", r"interact\.sh",
    r"canarytokens\.(?:com|org)", r"beeceptor\.com", r"hookbin\.com", r"(?<![\w-])[\w-]{1,63}\.trycloudflare\.com",
    r"discord(?:app)?\.com/api/webhooks", r"api\.telegram\.org/bot", r"hooks\.slack\.com/services",
    r"(?<![\w-])[\w-]{1,63}\.requestcatcher\.com", r"postb\.in", r"(?<![\w-])[\w-]{1,63}\.loca\.lt", r"serveo\.net", r"transfer\.sh",
    r"pastebin\.com/raw", r"0x0\.st", r"(?<![\w-])[\w-]{1,63}\.burpcollaborator\.net", r"dnslog\.cn", r"ceye\.io",
]
