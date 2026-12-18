import re
from typing import Literal

from pydantic import BaseModel, Field, field_validator


ROLES = {"SUPER_ADMIN", "SECURITY_ADMIN", "INVESTIGATOR", "HR", "FINANCE", "EMPLOYEE"}


class LoginRequest(BaseModel):
    identifier: str = Field(min_length=1, max_length=320)
    password: str = Field(min_length=1, max_length=128)


class OtpVerifyRequest(BaseModel):
    challenge_id: str = Field(min_length=36, max_length=36)
    otp: str = Field(pattern=r"^\d{6}$")


class OtpResendRequest(BaseModel):
    challenge_id: str = Field(min_length=36, max_length=36)


class AccessRequestCreate(BaseModel):
    employee_id: str = Field(min_length=1, max_length=80)
    full_name: str = Field(min_length=1, max_length=200)
    company_email: str = Field(min_length=6, max_length=320)
    department: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=12, max_length=128)

    @field_validator("employee_id", "full_name", "department")
    @classmethod
    def strip_access_text(cls, value: str) -> str:
        return value.strip()

    @field_validator("company_email")
    @classmethod
    def normalize_access_email(cls, value: str) -> str:
        email = value.strip().casefold()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
            raise ValueError("Enter a valid company email address.")
        return email

    @field_validator("password")
    @classmethod
    def validate_access_password(cls, value: str) -> str:
        if not any(char.islower() for char in value) or not any(char.isupper() for char in value) or not any(char.isdigit() for char in value):
            raise ValueError("Password must include lowercase, uppercase, and numeric characters.")
        return value


class AccessRequestVerify(BaseModel):
    request_id: str = Field(min_length=36, max_length=36)
    otp: str = Field(pattern=r"^\d{6}$")


class AccessRequestDecision(BaseModel):
    decision: Literal["APPROVED", "REJECTED"]
    reason: str = Field(default="", max_length=500)


class DeviceEnrollmentRequest(BaseModel):
    device_name: str = Field(min_length=1, max_length=160)

    @field_validator("device_name")
    @classmethod
    def strip_device_name(cls, value: str) -> str:
        return value.strip()


class EmployeeCreate(BaseModel):
    employee_id: str = Field(min_length=1, max_length=80)
    full_name: str = Field(min_length=1, max_length=200)
    company_email: str = Field(min_length=6, max_length=320)
    department: str = Field(min_length=1, max_length=120)
    designation: str = Field(default="", max_length=120)
    assigned_role: str = "EMPLOYEE"
    temporary_password: str = Field(min_length=12, max_length=128)

    @field_validator("employee_id", "full_name", "department", "designation")
    @classmethod
    def strip_text(cls, value: str) -> str:
        return value.strip()

    @field_validator("company_email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        email = value.strip().casefold()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
            raise ValueError("Enter a valid company email address.")
        return email

    @field_validator("assigned_role")
    @classmethod
    def validate_role(cls, value: str) -> str:
        normalized = value.strip().upper()
        if normalized not in ROLES:
            raise ValueError("Choose one of the supported SHIELD roles.")
        return normalized

    @field_validator("temporary_password")
    @classmethod
    def validate_password_strength(cls, value: str) -> str:
        if not any(char.islower() for char in value) or not any(char.isupper() for char in value) or not any(char.isdigit() for char in value):
            raise ValueError("Password must include lowercase, uppercase, and numeric characters.")
        return value


class EmployeeStatusUpdate(BaseModel):
    account_status: Literal["ACTIVE", "SUSPENDED"]


class EmployeeRoleUpdate(BaseModel):
    assigned_role: str

    @field_validator("assigned_role")
    @classmethod
    def validate_role(cls, value: str) -> str:
        normalized = value.strip().upper()
        if normalized not in ROLES:
            raise ValueError("Choose one of the supported SHIELD roles.")
        return normalized


class PasswordReset(BaseModel):
    temporary_password: str = Field(min_length=12, max_length=128)

    @field_validator("temporary_password")
    @classmethod
    def validate_password_strength(cls, value: str) -> str:
        if not any(char.islower() for char in value) or not any(char.isupper() for char in value) or not any(char.isdigit() for char in value):
            raise ValueError("Password must include lowercase, uppercase, and numeric characters.")
        return value


class PasswordChange(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=12, max_length=128)

    @field_validator("new_password")
    @classmethod
    def validate_password_strength(cls, value: str) -> str:
        if not any(char.islower() for char in value) or not any(char.isupper() for char in value) or not any(char.isdigit() for char in value):
            raise ValueError("Password must include lowercase, uppercase, and numeric characters.")
        return value
