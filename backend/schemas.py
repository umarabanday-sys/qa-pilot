from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.security import validate_csv_path, validate_target_url


class RunAuditRequest(BaseModel):
    model_config = ConfigDict(validate_default=True)

    target_url: str = Field(
        default="http://127.0.0.1:8000",
        description="Allowlisted FastAPI/HTML portal origin",
    )
    require_hitl: bool = Field(
        default=True,
        description="Force or allow HITL pause before final sign-off",
    )
    test_scope: str = Field(default="full_compliance_and_api", description="Audit scope")
    csv_path: str = Field(
        default="target_app/sample_users.csv",
        description="Allowlisted project-relative CSV dataset",
    )

    @field_validator("target_url")
    @classmethod
    def target_url_must_be_allowlisted(cls, value: str) -> str:
        return validate_target_url(value)

    @field_validator("csv_path")
    @classmethod
    def csv_path_must_be_allowlisted(cls, value: str) -> str:
        return validate_csv_path(value)
