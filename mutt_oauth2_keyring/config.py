import os
from enum import Enum
from typing import Annotated

from pydantic import AfterValidator, HttpUrl, field_validator, model_validator
from pydantic_core import PydanticCustomError
from pydantic_settings import (
    BaseSettings,
    EnvSettingsSource,
    PydanticBaseSettingsSource,
    YamlConfigSettingsSource,
)
from typing_extensions import Self


class AuthFlow(str, Enum):
    AUTHCODE = "authcode"
    DEVICECODE = "devicecode"


class Registration(BaseSettings):
    name: str
    issuer_endpoint: Annotated[HttpUrl, AfterValidator(str)] | None = None
    authorization_endpoint: Annotated[HttpUrl, AfterValidator(str)] | None = None
    token_endpoint: Annotated[HttpUrl, AfterValidator(str)] | None = None
    device_authorization_endpoint: Annotated[HttpUrl, AfterValidator(str)] | None = None
    redirect_uri: Annotated[HttpUrl, AfterValidator(str)] | None = None
    auth_flow: AuthFlow = AuthFlow.AUTHCODE
    email: str
    scopes: list[str]
    client_id: str
    client_secret: str | None = None
    tenant: str | None = None

    @model_validator(mode="after")
    def check_endpoints(self) -> Self:
        if self.issuer_endpoint is not None:
            return self

        if self.token_endpoint is None:
            raise PydanticCustomError(
                "missing_token_endpoint",
                f"Missing token_endpoint for registration {self.name}",
            )

        if self.auth_flow == AuthFlow.AUTHCODE and self.authorization_endpoint is None:
            raise PydanticCustomError(
                "missing_authorization_endpoint",
                (
                    "Missing authorization_endpoint for registration "
                    f"{self.name} with flow {self.auth_flow.value}"
                ),
            )

        if (
            self.auth_flow == AuthFlow.DEVICECODE
            and self.device_authorization_endpoint is None
        ):
            raise PydanticCustomError(
                "missing_device_authorization_endpoint",
                (
                    "Missing device_authorization_endpoint for registration "
                    f"{self.name} with flow {self.auth_flow.value}"
                ),
            )
        return self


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
