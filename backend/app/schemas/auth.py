"""
Pydantic Schemas — Auth
"""
from pydantic import BaseModel, EmailStr, field_validator
from typing import Optional
from app.models.models import UserRole


class UserRegister(BaseModel):
    email: EmailStr
    password: str
    full_name: str
    org_name: str
    marketing_opt_in: bool = False

    @field_validator("password")
    @classmethod
    def password_strength(cls, v):
        if len(v) < 8:
            raise ValueError("Password must be at least 8 characters")
        return v


class UserLogin(BaseModel):
    email: EmailStr
    password: str


class UserResponse(BaseModel):
    id: str
    email: str
    full_name: Optional[str]
    org_id: Optional[str]
    org_name: Optional[str]
    role: Optional[UserRole]
    is_superadmin: bool = False

    class Config:
        from_attributes = True


class OtpChallengeResponse(BaseModel):
    status: str
    requires_otp: bool = True
    email: str
    purpose: str
    email_sent: bool
    message: str


class OtpVerifyRequest(BaseModel):
    email: EmailStr
    otp_code: str
    purpose: str = "login"


class OtpResendRequest(BaseModel):
    email: EmailStr
    purpose: str = "login"


class GoogleAuthRequest(BaseModel):
    id_token: str
    marketing_opt_in: Optional[bool] = None


class GoogleConfigResponse(BaseModel):
    enabled: bool
    apiKey: str
    authDomain: str
    projectId: str
    appId: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    user: UserResponse


class OrganizationCreate(BaseModel):
    name: str
