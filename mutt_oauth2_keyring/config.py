import os
from enum import Enum
from pydantic import (
    AfterValidator,
    field_validator,
    HttpUrl
)
from pydantic_core import PydanticCustomError
from pydantic_settings import (
    BaseSettings,
    EnvSettingsSource,
    PydanticBaseSettingsSource,
    YamlConfigSettingsSource,
)
from typing import Annotated, List, Optional


class SaslMethod(str, Enum):
    OAUTHBEARER = "OAUTHBEARER"
    XOAUTH2 = "XOAUTH2"


class AuthFlow(str, Enum):
    AUTHCODE = "authcode"
    DEVICECODE = "devicecode"


class Registration(BaseSettings):
    name: str
    # FIXME: Not yet implemented
    issuer_endpoint: Optional[Annotated[HttpUrl, AfterValidator(str)]] = None
    authorization_endpoint: Annotated[HttpUrl, AfterValidator(str)]
    token_endpoint: Annotated[HttpUrl, AfterValidator(str)]
    device_authorization_endpoint: Annotated[HttpUrl, AfterValidator(str)]
    redirect_uri: Optional[Annotated[HttpUrl, AfterValidator(str)]] = None
    auth_flow: AuthFlow = AuthFlow.AUTHCODE
    email: str
    sasl_method: SaslMethod
    scopes: List[str]
    client_id: str
    client_secret: Optional[str] = None
    tenant: Optional[str] = None


class Settings(BaseSettings):
    registrations: list[Registration]

    @field_validator("registrations", mode="after")
    @classmethod
    def check_registration_uniqueness(
        cls, registrations: list[Registration]
    ) -> list[Registration]:
        names = [registration.name for registration in registrations]
        if len(names) != len(set(names)):
            raise PydanticCustomError(
                "registration_name_uniqueness", "Registration names must be unique"
            )
        return registrations

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        return (
            init_settings,
            EnvSettingsSource(
                settings_cls,
                env_nested_delimiter="__",
                case_sensitive=False,
                env_prefix="MUTT_OAUTH2_KEYRING_",
            ),
            YamlConfigSettingsSource(
                settings_cls,
                yaml_file=os.environ.get("MUTT_OAUTH2_KEYRING_CONFIGURATION"),
            ),
            YamlConfigSettingsSource(
                settings_cls,
                yaml_file=os.path.expanduser(
                    "~/.config/mutt-oauth2-keyring/config.yaml"
                ),
            ),
        )
