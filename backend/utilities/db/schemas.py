from pydantic import BaseModel, Field
from typing import Any, Literal
from fastapi import HTTPException, status
from pydantic import field_validator, model_validator

from backend.utilities.scan.path_patterns import check_excludes

from backend.utilities.git_hosts import check_repo_url
from backend.utilities.dast.schemas import DastAuthType, DastOtpSource, validate_auth_fields

class CreateScanData(BaseModel):
    title: str = Field(min_length=1, max_length=256)

class SendMessageToScanData(BaseModel):
    user_message: str


class ToggleFindingStateData(BaseModel):
    finding_id: str
    state: Literal["fixed" , "ignored" , "in_progress" , "not_started"]


class CreateTeamData(BaseModel):
    name: str
    description: str | None = None

class JiraTeamSettingsData(BaseModel):
    email: str | None = None
    api_token: str | None = Field(default=None, repr=False)  # secret: never printed
    url: str | None = None

class TicketingIntegrationSettingsData(BaseModel):
    jira: JiraTeamSettingsData | None = None



class UpdateTeamData(BaseModel):
    name: str | None = None
    description: str | None = None
    integration_settings: TicketingIntegrationSettingsData | None = None

class JiraScanSettingsData(BaseModel):
    jira_project_id: str | None = None
    auto_create_tickets: bool | None = None

class ScanTicketingIntegrationSettingsData(BaseModel):
    jira: JiraScanSettingsData | None = None

class UpdateScanData(BaseModel):
    title: str | None = Field(default=None, max_length=256)
    integration_settings: ScanTicketingIntegrationSettingsData | None = None

    @field_validator("title")
    @classmethod
    def _title_not_blank(cls, value: str | None) -> str | None:
        """A rename to an empty or blank title is refused (422), as a new scan's (QA stg3 Q3-15: it returned 200 and
        left the scan untitled); no ``title`` keeps the current one."""
        if value is None:
            return None
        stripped = value.strip()
        if not stripped:
            raise ValueError("title must not be empty")
        return stripped

    @model_validator(mode="before")
    @classmethod
    def _title_null_is_not_a_rename(cls, raw: Any) -> Any:
        """``{"title": null}`` renames nothing and is refused (422), as a blank title (QA stg4 q3 N7: it returned 200)."""
        if isinstance(raw, dict) and "title" in raw and raw["title"] is None:
            raise ValueError("title must be a non-empty string")
        return raw

    @model_validator(mode="after")
    def _something_to_update(self) -> "UpdateScanData":
        """A body with nothing to change (``{}``) is refused (422), never a silent 200 (QA stg4 q3 N7)."""
        if self.title is None and self.integration_settings is None:
            raise ValueError("nothing to update: give a title or integration_settings")
        return self

class RemoveOrAddMembersToTeamData(BaseModel):
    intent : Literal["remove" , "add"]
    email_ids: list[str]
    # "add" only: the role the invitees join with (default member); who may give which: utilities/rbac/permissions.py
    role : Literal["owner", "admin", "member", "viewer"] | None = None


class ChangeMemberRoleData(BaseModel):
    email : str
    role : Literal["owner", "admin", "member", "viewer"]

class CreateTicketData(BaseModel):
    ticket_type: Literal["jira"]
    summary: str
    description: str
    finding_ids: list[str] | None = None
# ----------------------------------------------------- Start scan related schemas --------------------------------------------

def _validate_repo_url(repo_url: str, provider_host: str, provider_label: str) -> None:
    """
    Validate that `repo_url` is an https URL of the provider host (e.g. 'github.com') or a subdomain of it, or of a
    self-hosted Git server the operator listed in GIT_ALLOWED_HOSTS (plain http only for hosts listed as http://).
    Exact host / suffix matching rejects look-alike hosts such as 'github.com.evil.tld'. The scan worker applies the
    same rules (backend/utilities/git_hosts.py is shared byte for byte with it).

    Raises ValueError on failure. Pydantic converts the ValueError raised
    inside a `mode="after"` validator into a ValidationError, which the
    scan handlers map to a 422 response.
    """
    check_repo_url(repo_url, provider_host, provider_label)


class GithubContextSchema(BaseModel):
    mode: Literal["github"] = "github"
    repo_url: str
    PAT: str = Field(repr=False)  # secret: never in a printed or logged model
    branch: str = "main"

    @model_validator(mode="after")
    def validate_repo_url(self):
        _validate_repo_url(self.repo_url, "github.com", "GitHub")
        return self

class GitlabContextSchema(BaseModel):
    mode: Literal["gitlab"] = "gitlab"
    repo_url: str
    PAT: str = Field(repr=False)  # secret: never in a printed or logged model
    branch: str = "main"

    @model_validator(mode="after")
    def validate_repo_url(self):
        _validate_repo_url(self.repo_url, "gitlab.com", "GitLab")
        return self

class BitbucketContextSchema(BaseModel):
    mode: Literal["bitbucket"] = "bitbucket"
    repo_url: str
    PAT: str = Field(repr=False)  # secret: never in a printed or logged model
    branch: str = "main"

    @model_validator(mode="after")
    def validate_repo_url(self):
        _validate_repo_url(self.repo_url, "bitbucket.org", "Bitbucket")
        return self

class BaseStartRepositoryScanData(BaseModel):
    repo_context: GithubContextSchema | GitlabContextSchema | BitbucketContextSchema | None = None
    zip_file_used : bool = False # if true , then the zip file was used to start the scan 


class StartSastScanData(BaseStartRepositoryScanData):
    exclude_path_arrays: list[list[str]] | None = None
    app_lang: Literal["python", "javascript", "java", "php", "c", "ruby", "rust", "swift", "csharp", "kotlin"]

    @model_validator(mode="after")
    def validate_exclude_path_arrays(self):
        # an exclude made only of "*" / "**" would leave nothing to scan and report clean (path_patterns.py)
        check_excludes(self.exclude_path_arrays)
        return self

    @model_validator(mode="after")
    def validate_data(self):
        if not self.app_lang:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="App language is required")

        if self.app_lang not in ["python", "javascript", "java", "php", "c", "ruby", "rust", "swift", "csharp", "kotlin"]:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid app language")
        
        if not self.repo_context and not self.zip_file_used:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Repository context or zip file is required")

        return self

class IACContextSchema(BaseModel):
    mode : Literal["terraform","k8s","pulumi","ansible","helm","aws_cloudformation","aws_cdk"] 
    include_path_arrays: list[list[str]] = []

class StartIACScanData(BaseStartRepositoryScanData):
    iac_contexts: list[IACContextSchema]
    environment: Literal["production", "staging", "development"] = "development"


    @model_validator(mode="after")
    def validate_data(self):
        if not self.iac_contexts:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="IAC contexts are required")
        if not self.repo_context and not self.zip_file_used:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Repository context or zip file is required")
        return self


class StartSBOMScanData(BaseStartRepositoryScanData):
    zip_file_used : bool = False # if true , then the zip file was used to start the scan 
    sbom_file_used : bool = False # if true , then the sbom file was used to start the scan 

    @model_validator(mode="after")
    def validate_data(self):
        if not self.sbom_file_used and not self.zip_file_used and not self.repo_context:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="SBOM file or zip file or repository context is required")
        return self


class StartMCPScanData(BaseModel):
    server_url: str
    server_mode: Literal["httpstreamable", "sse"]
    headers: dict | None = None
    environment: Literal["production", "staging", "development"] = "development"

    @model_validator(mode="after")
    def validate_data(self):
        if not self.server_url or not self.server_url.strip():
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MCP server URL is required")
        return self






class StartLLMBenchmarkingData(BaseModel):
    model_type: Literal["openai", "anthropic", "gemini", "custom"]
    model_name: str
    generations: int | None = 1
    probes: list[str] = ["all"]
    api_key: str | None = Field(default=None, repr=False)  # secret: never printed
    headers: dict | None = None
    request_template: dict | None = None
    response_json_field: str | None = None
    model_uri: str | None = None
    method: Literal["get", "post"] = "post"


class AuthRequirements(BaseModel):
    auth_type: DastAuthType = "password"
    login_url: str | None = None
    xpath_of_username_field: str | None = None
    xpath_of_password_field: str | None = None
    username: str | None = None
    password: str | None = Field(default=None, repr=False)  # secret: never in a printed or logged model
    xpath_of_submit_button: str | None = None
    # Session import (for live SMS OTP / MPIN / CAPTCHA / SSO)
    session_cookie: str | None = Field(default=None, repr=False)
    auth_header_name: str | None = None
    auth_header_value: str | None = Field(default=None, repr=False)
    local_storage_json: str | None = Field(default=None, repr=False)
    session_storage_json: str | None = Field(default=None, repr=False)
    session_check_url: str | None = None
    logged_in_indicator: str | None = None
    # 2-step mobile/email + OTP form (static test OTP or TOTP, with optional MPIN)
    xpath_of_send_otp_button: str | None = None
    xpath_of_otp_field: str | None = None
    otp_source: DastOtpSource = "static"
    otp_code: str | None = Field(default=None, repr=False)
    totp_secret: str | None = Field(default=None, repr=False)
    mpin: str | None = Field(default=None, repr=False)
    xpath_of_mpin_field: str | None = None
    xpath_of_mpin_submit_button: str | None = None

    @model_validator(mode="after")
    def validate_auth(self):
        validate_auth_fields(
            auth_type=self.auth_type,
            login_url=self.login_url,
            xpath_of_username_field=self.xpath_of_username_field,
            xpath_of_password_field=self.xpath_of_password_field,
            username=self.username,
            password=self.password,
            xpath_of_submit_button=self.xpath_of_submit_button,
            session_cookie=self.session_cookie,
            auth_header_name=self.auth_header_name,
            auth_header_value=self.auth_header_value,
            local_storage_json=self.local_storage_json,
            session_storage_json=self.session_storage_json,
            xpath_of_otp_field=self.xpath_of_otp_field,
            otp_source=self.otp_source,
            otp_code=self.otp_code,
            totp_secret=self.totp_secret,
            mpin=self.mpin,
            xpath_of_mpin_field=self.xpath_of_mpin_field,
            logged_in_indicator=self.logged_in_indicator,
            require_secrets=True,
        )
        return self

class StartDASTScanData(BaseModel):
    """
    Both include and exclude url patterns are not going to be used together 
    """
    target_url: str
    auth : AuthRequirements 
    scan_speed : Literal["fast" , "medium" , "slow"] = "medium"
    max_urls: int = 100
    target_environment: Literal["auto", "production", "non_production"] = "auto"
    additional_urls_to_scan: list[str] | None = None # these urls will be scanned definitely 
    exclude_url_patterns: list[str] | None = None # either exclude urls that match these patterns or include urls that match these patterns
    include_url_patterns: list[str] | None = None # either exclude urls that match these patterns or include urls that match these patterns


class StartCBOMScanData(BaseStartRepositoryScanData):
    zip_file_used : bool = False
    cbom_file_used : bool = False  # if true, a pre-existing CBOM JSON file was uploaded
    scan_binaries : bool = False   # if true, enable cbomkit-theia binary/config scanning
    include_vendored : bool = False  # code scans: also read vendor/, dist/, build/, node_modules/ (opt-in)
    scan_history : bool = False  # repository scans: clone with history (capped) and read keys found only there

    @model_validator(mode="after")
    def validate_data(self):
        if not self.cbom_file_used and not self.zip_file_used and not self.repo_context:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="CBOM file or zip file or repository context is required")
        return self


class StartAIBOMScanData(BaseStartRepositoryScanData):
    zip_file_used : bool = False
    ai_bom_file_used : bool = False  # if true, a pre-existing AI-BOM JSON file was uploaded
    scan_binaries : bool = False   # if true, enable binary/config scanning

    @model_validator(mode="after")
    def validate_data(self):
        if not self.ai_bom_file_used and not self.zip_file_used and not self.repo_context:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="AI-BOM file or zip file or repository context is required")
        return self


class StartScanPayload(BaseModel):
    sast : StartSastScanData | None = None
    iac : StartIACScanData | None = None
    sbom_sca : StartSBOMScanData | None = None
    mcp : StartMCPScanData | None = None
    llm : StartLLMBenchmarkingData | None = None
    dast : StartDASTScanData | None = None
    cbom : StartCBOMScanData | None = None
    ai_bom : StartAIBOMScanData | None = None