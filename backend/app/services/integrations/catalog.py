"""Provider catalog for the integrations dashboard.

Each entry describes a real external service: where its documentation lives, which
credentials it needs, and which settings attribute supplies an environment-level
default. The organization can store its own credentials in the encrypted
``integrations`` table; the environment value is used when no row exists.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class CredentialField:
    name: str
    label: str
    env: str | None = None
    required: bool = True
    secret: bool = True
    placeholder: str = ""
    help: str = ""


@dataclass(frozen=True)
class Provider:
    id: str
    name: str
    category: str
    description: str
    docs_url: str
    fields: tuple[CredentialField, ...] = ()
    configurable: bool = True
    toggleable: bool = True
    note: str = ""
    tags: tuple[str, ...] = field(default_factory=tuple)

    @property
    def required_fields(self) -> tuple[CredentialField, ...]:
        return tuple(f for f in self.fields if f.required)


AI = "ai"
SOURCE = "source_control"
INTEL = "intelligence"
EMAIL = "email"
PLATFORM = "platform"
MONITOR = "monitoring"
SCANNER = "scanner"

CATALOG: tuple[Provider, ...] = (
    Provider(
        id="gemini",
        name="Google Gemini",
        category=AI,
        description="Explains findings, drafts remediation and summarizes reports with Google AI Studio models.",
        docs_url="https://ai.google.dev/gemini-api/docs",
        fields=(
            CredentialField("api_key", "API key", env="gemini_api_key", placeholder="AIza..."),
            CredentialField("model", "Model", env="gemini_model", required=False, secret=False, placeholder="gemini-2.0-flash"),
        ),
        note="Scan text is treated as untrusted data. Prompts are wrapped and model output is never executed.",
        tags=("llm", "analysis"),
    ),
    Provider(
        id="groq",
        name="Groq",
        category=AI,
        description="Alternative low-latency AI provider on an OpenAI-compatible endpoint.",
        docs_url="https://console.groq.com/docs/api-reference",
        fields=(
            CredentialField("api_key", "API key", env="groq_api_key", placeholder="gsk_..."),
            CredentialField("model", "Model", env="groq_model", required=False, secret=False, placeholder="llama-3.3-70b-versatile"),
        ),
        note="Used as a fallback only when the organization allows it. Rate limits are reported, never retried in a loop.",
        tags=("llm", "fallback"),
    ),
    Provider(
        id="github",
        name="GitHub",
        category=SOURCE,
        description="OAuth connection to read authorized repositories and run SAST, secret and dependency scans.",
        docs_url="https://docs.github.com/en/apps/oauth-apps",
        fields=(
            CredentialField("client_id", "OAuth client ID", env="github_client_id", secret=False),
            CredentialField("client_secret", "OAuth client secret", env="github_client_secret"),
        ),
        note="Tokens are encrypted at rest and can be revoked from this page.",
        tags=("oauth", "repositories"),
    ),
    Provider(
        id="osv",
        name="OSV",
        category=INTEL,
        description="Open Source Vulnerabilities: package and version matching with fixed versions.",
        docs_url="https://google.github.io/osv.dev/api/",
        fields=(CredentialField("base_url", "API base URL", env="osv_api_url", required=False, secret=False),),
        configurable=False,
        toggleable=False,
        tags=("cve", "dependency"),
    ),
    Provider(
        id="nvd",
        name="NVD",
        category=INTEL,
        description="NIST National Vulnerability Database: CVSS, CWE and references. An API key raises the rate limit.",
        docs_url="https://nvd.nist.gov/developers/vulnerabilities",
        fields=(CredentialField("api_key", "API key (optional)", env="nvd_api_key", required=False),),
        tags=("cve", "cvss"),
    ),
    Provider(
        id="cisa_kev",
        name="CISA KEV",
        category=INTEL,
        description="Known Exploited Vulnerabilities catalog used to raise remediation priority with evidence.",
        docs_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        fields=(CredentialField("feed_url", "Feed URL", env="kev_api_url", required=False, secret=False),),
        configurable=False,
        toggleable=False,
        tags=("exploitation", "priority"),
    ),
    Provider(
        id="epss",
        name="FIRST EPSS",
        category=INTEL,
        description="Exploit Prediction Scoring System: probability of exploitation in the next 30 days.",
        docs_url="https://www.first.org/epss/api",
        fields=(CredentialField("base_url", "API base URL", env="epss_api_url", required=False, secret=False),),
        configurable=False,
        toggleable=False,
        tags=("exploitation", "probability"),
    ),
    Provider(
        id="github_advisories",
        name="GitHub Advisory Database",
        category=INTEL,
        description="Advisories for open-source packages, including patched versions and references.",
        docs_url="https://docs.github.com/en/rest/security-advisories/global-advisories",
        fields=(CredentialField("token", "Token (optional)", required=False, help="Raises the rate limit. The GitHub connection token is used when present."),),
        tags=("ghsa", "dependency"),
    ),
    Provider(
        id="circl",
        name="CIRCL CVE Search",
        category=INTEL,
        description="Additional CVE intelligence source used when other providers return nothing.",
        docs_url="https://cve.circl.lu/",
        fields=(CredentialField("base_url", "API base URL", env="circl_api_url", required=False, secret=False),),
        configurable=False,
        toggleable=False,
        tags=("cve", "fallback"),
    ),
    Provider(
        id="resend",
        name="Resend",
        category=EMAIL,
        description="Transactional email for verification, password reset and critical finding alerts.",
        docs_url="https://resend.com/docs/api-reference",
        fields=(
            CredentialField("api_key", "API key", env="resend_api_key", placeholder="re_..."),
            CredentialField("from_email", "From address", env="resend_from", required=False, secret=False),
        ),
        tags=("email",),
    ),
    Provider(
        id="supabase",
        name="Supabase",
        category=PLATFORM,
        description="Optional managed Postgres and storage. VulnX keeps its own authentication and access control.",
        docs_url="https://supabase.com/docs",
        fields=(
            CredentialField("url", "Project URL", env="supabase_url", secret=False, placeholder="https://xyz.supabase.co"),
            CredentialField("anon_key", "Anon key", env="supabase_anon_key", required=False),
            CredentialField("service_role_key", "Service role key", env="supabase_service_role_key", required=False,
                            help="Server-only. Never sent to the browser."),
        ),
        note="The service role key stays on the server. Row Level Security is expected on every Supabase table.",
        tags=("database",),
    ),
    Provider(
        id="sentry",
        name="Sentry",
        category=MONITOR,
        description="Error and performance monitoring for the API, workers and the web app.",
        docs_url="https://docs.sentry.io/",
        fields=(CredentialField("dsn", "DSN", env="sentry_dsn", secret=False, placeholder="https://key@o0.ingest.sentry.io/1"),),
        tags=("errors",),
    ),
    Provider(
        id="cloudflare",
        name="Cloudflare",
        category=PLATFORM,
        description="Read-only DNS and zone insight for domains inside an authorized assessment scope.",
        docs_url="https://developers.cloudflare.com/api/",
        fields=(CredentialField("api_token", "API token", env="cloudflare_api_token", placeholder="Read-only DNS token"),),
        note="DNS records are never modified. VulnX only reads zone data.",
        tags=("dns",),
    ),
    Provider(
        id="zap",
        name="OWASP ZAP",
        category=SCANNER,
        description="Dynamic application security testing through the ZAP API.",
        docs_url="https://www.zaproxy.org/docs/api/",
        fields=(
            CredentialField("api_url", "API URL", env="zap_api_url", secret=False, placeholder="http://zap:8080"),
            CredentialField("api_key", "API key", env="zap_api_key", required=False),
        ),
        tags=("dast",),
    ),
    Provider(
        id="semgrep",
        name="Semgrep",
        category=SCANNER,
        description="Static analysis for source code on the isolated scanner worker.",
        docs_url="https://semgrep.dev/docs/",
        fields=(CredentialField("binary", "Binary path", env="semgrep_bin", required=False, secret=False),),
        configurable=False,
        toggleable=False,
        tags=("sast",),
    ),
    Provider(
        id="trivy",
        name="Trivy",
        category=SCANNER,
        description="Dependency, container and configuration scanning.",
        docs_url="https://trivy.dev/",
        fields=(CredentialField("binary", "Binary path", env="trivy_bin", required=False, secret=False),),
        configurable=False,
        toggleable=False,
        tags=("sca", "container"),
    ),
    Provider(
        id="mobsf",
        name="MobSF",
        category=SCANNER,
        description="Static analysis for Android and iOS packages.",
        docs_url="https://mobsf.github.io/docs/",
        fields=(
            CredentialField("url", "API URL", env="mobsf_url", secret=False, placeholder="http://mobsf:8000"),
            CredentialField("api_key", "API key", env="mobsf_api_key", required=False),
        ),
        tags=("mobile",),
    ),
    Provider(
        id="nmap",
        name="Nmap",
        category=SCANNER,
        description="Authorized network discovery limited to the approved scope.",
        docs_url="https://nmap.org/book/man.html",
        fields=(CredentialField("binary", "Binary path", env="nmap_bin", required=False, secret=False),),
        configurable=False,
        toggleable=False,
        tags=("discovery",),
    ),
    Provider(
        id="gitleaks",
        name="Gitleaks",
        category=SCANNER,
        description="Secret detection across an authorized repository artifact.",
        docs_url="https://github.com/gitleaks/gitleaks",
        fields=(CredentialField("binary", "Binary path", env="gitleaks_bin", required=False, secret=False),),
        configurable=False,
        toggleable=False,
        tags=("secrets",),
    ),
    Provider(
        id="testssl",
        name="testssl.sh",
        category=SCANNER,
        description="TLS configuration assessment for approved hosts and ports.",
        docs_url="https://testssl.sh/",
        fields=(CredentialField("binary", "Binary path", env="testssl_bin", required=False, secret=False),),
        configurable=False,
        toggleable=False,
        tags=("tls",),
    ),
)

BY_ID: dict[str, Provider] = {provider.id: provider for provider in CATALOG}

CATEGORY_LABELS = {
    AI: "AI providers",
    SOURCE: "Source control",
    INTEL: "Vulnerability intelligence",
    EMAIL: "Email",
    PLATFORM: "Platform services",
    MONITOR: "Monitoring",
    SCANNER: "Security scanners",
}


def get(provider_id: str) -> Provider | None:
    return BY_ID.get(provider_id)
