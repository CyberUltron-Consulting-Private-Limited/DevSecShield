from pydantic import BaseModel, Field
from helpers.enums import *


class BaseVulnerability(BaseModel):
    title: str = Field(description="The title of the vulnerability")
    description: str = Field(description="The description of the vulnerability")
    impact: Impact = Field(description="The impact of the vulnerability")
    owasp_top_10: list[OWASPTop10] = Field(
        description="A list of OWASP top 10 vulnerabilities that this vulnerability is related to"
    )
    compliance_controls: list[ComplianceControls] = Field(
        description="A list of compliance controls that this vulnerability is related to"
    )
    suggested_fix: str = Field(description="The suggested fix for the vulnerability")


class DASTVulnerability(BaseVulnerability):
    category: DASTVulnerabilityGroup = Field(description="The category of the finding")
    confidence: DASTConfidence = Field(description="The confidence of the finding")
    cwe: list[str] = Field(default_factory=list, description="CWE identifiers (e.g. CWE-693, CWE-598)")
    finding_codes: list[str] = Field(
        default_factory=list,
        description="Stable scanner rule codes used for CVSS v3.1 assessment and deduplication",
    )
    verification_status: str = Field(
        default="observed",
        description="'confirmed' when backed by active request/response exploit proof, 'observed' for passive/header checks",
    )
    affected_urls: list[str] = Field(
        default_factory=list,
        description="All URLs where this finding was observed after cross-page deduplication",
    )
    affected_url_count: int = Field(
        default=1,
        description="Count of affected URLs merged into this finding",
    )


class FinalVulnResponse(BaseModel):
    vulnerabilities: list[DASTVulnerability] = Field(description="A list of vulnerabilities")
