from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, EmailStr, Field, ValidationError

from app.oauth.utils import SUPPORTED_GRANTS


def _extract_field_errors(exc: ValidationError) -> dict[str, list[str]]:
    errors: dict[str, list[str]] = {}
    for err in exc.errors():
        loc = err.get("loc") or ()
        field_name = str(loc[0]) if loc else "__all__"
        msg = err.get("msg") or "Некорректное значение"
        if msg.startswith("Value error, "):
            msg = msg.removeprefix("Value error, ")
        errors.setdefault(field_name, []).append(msg)
    return errors


def _split_tokens(raw: str | None) -> list[str]:
    if not raw:
        return []
    parts = raw.replace(",", " ").replace("\n", " ").replace("\r", " ").split()
    seen: list[str] = []
    for item in parts:
        cleaned = item.strip()
        if cleaned and cleaned not in seen:
            seen.append(cleaned)
    return seen


class LoginForm(BaseModel):
    email: str = ""
    password: str = ""
    next_url: str = ""

    @classmethod
    def from_form_data(cls, form_data: Any) -> tuple["LoginForm", dict[str, list[str]]]:
        raw_email = str(form_data.get("email") or "").strip().lower()
        raw_password = str(form_data.get("password") or "")
        raw_next = str(form_data.get("next") or "").strip()

        instance = cls(email=raw_email, password=raw_password, next_url=raw_next)
        errors: dict[str, list[str]] = {}

        if not raw_email or "@" not in raw_email:
            errors.setdefault("email", []).append("Введите корректный email.")
        if not raw_password:
            errors.setdefault("password", []).append("Введите пароль.")

        return instance, errors


class RegisterForm(BaseModel):
    email: str = ""
    password: str = ""
    password_confirm: str = ""

    @classmethod
    def from_form_data(cls, form_data: Any) -> tuple["RegisterForm", dict[str, list[str]]]:
        raw_email = str(form_data.get("email") or "").strip().lower()
        raw_password = str(form_data.get("password") or "")
        raw_confirm = str(form_data.get("password_confirm") or "")

        instance = cls(
            email=raw_email,
            password=raw_password,
            password_confirm=raw_confirm,
        )
        errors: dict[str, list[str]] = {}

        if not raw_email or "@" not in raw_email:
            errors.setdefault("email", []).append("Введите корректный email.")
        if not raw_password:
            errors.setdefault("password", []).append("Введите пароль.")
        if raw_password != raw_confirm:
            errors.setdefault("password_confirm", []).append("Пароли не совпадают.")

        return instance, errors


class ChangePasswordForm(BaseModel):
    old_password: str = ""
    new_password: str = ""
    new_password_confirm: str = ""

    @classmethod
    def from_form_data(
        cls, form_data: Any
    ) -> tuple["ChangePasswordForm", dict[str, list[str]]]:
        old_pw = str(form_data.get("old_password") or "")
        new_pw = str(form_data.get("new_password") or "")
        confirm_pw = str(form_data.get("new_password_confirm") or "")

        instance = cls(
            old_password=old_pw,
            new_password=new_pw,
            new_password_confirm=confirm_pw,
        )
        errors: dict[str, list[str]] = {}

        if not old_pw:
            errors.setdefault("old_password", []).append("Введите текущий пароль.")
        if not new_pw:
            errors.setdefault("new_password", []).append("Введите новый пароль.")
        if new_pw != confirm_pw:
            errors.setdefault("new_password_confirm", []).append(
                "Новый пароль и подтверждение не совпадают."
            )

        return instance, errors


class _ClientPayload(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    scopes: list[str]
    grant_types: list[str]
    redirect_uris: list[str]
    is_confidential: bool


class ClientForm(BaseModel):
    name: str = ""
    scopes_raw: str = "openid profile email"
    grant_types_raw: str = "authorization_code refresh_token"
    redirect_uris_raw: str = ""
    is_confidential: bool = False

    @property
    def scopes(self) -> list[str]:
        return _split_tokens(self.scopes_raw)

    @property
    def grant_types(self) -> list[str]:
        return _split_tokens(self.grant_types_raw)

    @property
    def redirect_uris(self) -> list[str]:
        return _split_tokens(self.redirect_uris_raw)

    @classmethod
    def from_form_data(cls, form_data: Any) -> tuple["ClientForm", dict[str, list[str]]]:
        name = str(form_data.get("name") or "").strip()
        scopes_raw = str(form_data.get("scopes") or "").strip()
        grants_raw = str(form_data.get("grant_types") or "").strip()
        redirects_raw = str(form_data.get("redirect_uris") or "").strip()
        is_conf = str(form_data.get("is_confidential") or "").lower() in {
            "1",
            "true",
            "on",
            "yes",
        }

        instance = cls(
            name=name,
            scopes_raw=scopes_raw,
            grant_types_raw=grants_raw,
            redirect_uris_raw=redirects_raw,
            is_confidential=is_conf,
        )
        errors: dict[str, list[str]] = {}

        try:
            _ClientPayload(
                name=name,
                scopes=instance.scopes,
                grant_types=instance.grant_types,
                redirect_uris=instance.redirect_uris,
                is_confidential=is_conf,
            )
        except ValidationError as exc:
            for field_name, msgs in _extract_field_errors(exc).items():
                target = {
                    "scopes": "scopes",
                    "grant_types": "grant_types",
                    "redirect_uris": "redirect_uris",
                }.get(field_name, field_name)
                errors.setdefault(target, []).extend(msgs)

        if not instance.grant_types:
            errors.setdefault("grant_types", []).append("Укажите хотя бы один grant_type.")
        else:
            invalid_grants = [
                g for g in instance.grant_types if g not in SUPPORTED_GRANTS
            ]
            if invalid_grants:
                errors.setdefault("grant_types", []).append(
                    f"Неподдерживаемые grant_types: {', '.join(invalid_grants)}"
                )

        for uri in instance.redirect_uris:
            parsed = urlsplit(uri)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                errors.setdefault("redirect_uris", []).append(
                    f"Некорректный redirect_uri: {uri}"
                )

        if "authorization_code" in instance.grant_types and not instance.redirect_uris:
            errors.setdefault("redirect_uris", []).append(
                "Для authorization_code требуется хотя бы один redirect_uri."
            )

        return instance, errors


class ValidatedEmail(BaseModel):
    email: EmailStr
