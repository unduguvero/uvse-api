"""Sandbox-only payout protocol and Safaricom Daraja B2C adapter."""

import base64
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Literal, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
from uuid import UUID
from zoneinfo import ZoneInfo

from pydantic import SecretStr

from uvse_api.core.config import Settings

DarajaTransport = Callable[
    [str, Literal["GET", "POST"], dict[str, str], dict[str, object] | None],
    Mapping[str, object],
]
_DARAJA_SANDBOX_BASE_URL = "https://sandbox.safaricom.co.ke"


@dataclass(frozen=True, slots=True)
class WithdrawalInstruction:
    request_id: str
    amount_minor: int
    phone_number: str
    callback_token: str


@dataclass(frozen=True, slots=True)
class PayoutAcceptance:
    state: Literal["processing"]
    originator_conversation_id: str
    conversation_id: str


@dataclass(frozen=True, slots=True)
class StatusQueryInstruction:
    payout_intent_id: str
    original_conversation_id: str
    callback_token: str


@dataclass(frozen=True, slots=True)
class StatusQueryAcceptance:
    originator_conversation_id: str
    conversation_id: str


@dataclass(frozen=True, slots=True)
class ReversalInstruction:
    reversal_id: str
    original_transaction_id: str
    amount_minor: int
    callback_token: str


@dataclass(frozen=True, slots=True)
class ReversalAcceptance:
    originator_conversation_id: str
    conversation_id: str


class PayoutProvider(Protocol):
    provider_key: str

    def initiate_payout(self, instruction: WithdrawalInstruction) -> PayoutAcceptance: ...


class StatusQueryProvider(Protocol):
    provider_key: str

    def query_status(self, instruction: StatusQueryInstruction) -> StatusQueryAcceptance: ...


class ReversalProvider(Protocol):
    provider_key: str

    def initiate_reversal(self, instruction: ReversalInstruction) -> ReversalAcceptance: ...


@dataclass(frozen=True, slots=True)
class StkDepositInstruction:
    deposit_id: str
    amount_minor: int
    phone_number: str
    callback_token: str


@dataclass(frozen=True, slots=True)
class StkDepositAcceptance:
    merchant_request_id: str
    checkout_request_id: str


class StkDepositProvider(Protocol):
    provider_key: str

    def initiate_deposit(self, instruction: StkDepositInstruction) -> StkDepositAcceptance: ...


class ProviderOperationError(RuntimeError):
    """Provider error with a safe normalized code and no provider body text."""

    def __init__(self, code: Literal["provider_rejected", "provider_ambiguous"]) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class DarajaB2CConfig:
    consumer_key: SecretStr
    consumer_secret: SecretStr
    initiator_name: str
    security_credential: SecretStr
    business_shortcode: str
    command_id: str
    callback_base_url: str
    maximum_amount_minor: int
    base_url: str = _DARAJA_SANDBOX_BASE_URL
    timeout_seconds: int = 10


@dataclass(frozen=True, slots=True)
class DarajaStkConfig:
    consumer_key: SecretStr
    consumer_secret: SecretStr
    shortcode: str
    passkey: SecretStr
    callback_base_url: str
    maximum_amount_minor: int
    base_url: str = _DARAJA_SANDBOX_BASE_URL
    timeout_seconds: int = 10


class DarajaStkDepositProvider:
    """M-Pesa STK Push sandbox adapter; callback confirmation settles deposits."""

    provider_key = "mpesa_daraja_stk"

    def __init__(self, config: DarajaStkConfig, *, transport: DarajaTransport | None = None):
        callback_url = urlsplit(config.callback_base_url)
        try:
            callback_port = callback_url.port
        except ValueError:
            raise ValueError("daraja_sandbox_configuration_invalid") from None
        if (
            config.base_url != _DARAJA_SANDBOX_BASE_URL
            or not config.shortcode.isascii()
            or not config.shortcode.isdigit()
            or not 5 <= len(config.shortcode) <= 12
            or callback_url.scheme != "https"
            or callback_url.hostname is None
            or callback_url.username is not None
            or callback_url.password is not None
            or callback_url.query
            or callback_url.fragment
            or (callback_port is not None and not 1 <= callback_port <= 65_535)
            or type(config.maximum_amount_minor) is not int
            or not 100 <= config.maximum_amount_minor <= 9_223_372_036_854_775_807
            or not 1 <= config.timeout_seconds <= 30
        ):
            raise ValueError("daraja_sandbox_configuration_invalid")
        self.config = config
        self._transport = transport or self._request

    def _request(
        self,
        url: str,
        method: Literal["GET", "POST"],
        headers: dict[str, str],
        body: dict[str, object] | None,
    ) -> Mapping[str, object]:
        encoded = json.dumps(body, separators=(",", ":")).encode() if body is not None else None
        request = Request(url, data=encoded, headers=headers, method=method)
        try:
            with urlopen(request, timeout=self.config.timeout_seconds) as response:
                payload = json.loads(response.read(65_537))
        except HTTPError as error:
            if 400 <= error.code < 500:
                raise ProviderOperationError("provider_rejected") from None
            raise ProviderOperationError("provider_ambiguous") from None
        except (TimeoutError, URLError, OSError, json.JSONDecodeError):
            raise ProviderOperationError("provider_ambiguous") from None
        if not isinstance(payload, dict):
            raise ProviderOperationError("provider_ambiguous")
        return payload

    @staticmethod
    def parse_acceptance(response: Mapping[str, object]) -> StkDepositAcceptance:
        if response.get("ResponseCode") != "0":
            if isinstance(response.get("ResponseCode"), str):
                raise ProviderOperationError("provider_rejected")
            raise ProviderOperationError("provider_ambiguous")
        merchant_id = response.get("MerchantRequestID")
        checkout_id = response.get("CheckoutRequestID")
        if (
            not isinstance(merchant_id, str)
            or not 1 <= len(merchant_id) <= 80
            or not isinstance(checkout_id, str)
            or not 1 <= len(checkout_id) <= 80
        ):
            raise ProviderOperationError("provider_ambiguous")
        return StkDepositAcceptance(merchant_id, checkout_id)

    def initiate_deposit(self, instruction: StkDepositInstruction) -> StkDepositAcceptance:
        phone = instruction.phone_number
        if phone.startswith("+"):
            phone = phone[1:]
        if (
            type(instruction.amount_minor) is not int
            or not 100 <= instruction.amount_minor <= self.config.maximum_amount_minor
            or instruction.amount_minor % 100 != 0
            or not _is_uuid(instruction.deposit_id)
            or len(phone) != 12
            or not phone.startswith("254")
            or not phone.isascii()
            or not phone.isdigit()
            or not instruction.callback_token.isascii()
            or not 43 <= len(instruction.callback_token) <= 128
        ):
            raise ProviderOperationError("provider_rejected")
        token = self._access_token()
        timestamp = datetime.now(ZoneInfo("Africa/Nairobi")).strftime("%Y%m%d%H%M%S")
        shortcode = self.config.shortcode
        password = base64.b64encode(
            f"{shortcode}{self.config.passkey.get_secret_value()}{timestamp}".encode("ascii")
        ).decode("ascii")
        callback = (
            f"{self.config.callback_base_url.rstrip('/')}/api/v1/integrations/payments/"
            f"mpesa/stk/callback/{instruction.callback_token}"
        )
        body: dict[str, object] = {
            "BusinessShortCode": shortcode,
            "Password": password,
            "Timestamp": timestamp,
            "TransactionType": "CustomerPayBillOnline",
            "Amount": instruction.amount_minor // 100,
            "PartyA": phone,
            "PartyB": shortcode,
            "PhoneNumber": phone,
            "CallBackURL": callback,
            "AccountReference": "UVSEDEPOSIT",
            "TransactionDesc": "Wallet deposit",
        }
        try:
            response = self._transport(
                f"{self.config.base_url}/mpesa/stkpush/v1/processrequest",
                "POST",
                {"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                body,
            )
        except ProviderOperationError:
            raise
        except Exception:
            raise ProviderOperationError("provider_ambiguous") from None
        return self.parse_acceptance(response)

    def _access_token(self) -> str:
        pair = (
            f"{self.config.consumer_key.get_secret_value()}:"
            f"{self.config.consumer_secret.get_secret_value()}"
        ).encode()
        authorization = base64.b64encode(pair).decode("ascii")
        response = self._transport(
            f"{self.config.base_url}/oauth/v1/generate?grant_type=client_credentials",
            "GET",
            {"Authorization": f"Basic {authorization}", "Accept": "application/json"},
            None,
        )
        token = response.get("access_token")
        if not isinstance(token, str) or not 16 <= len(token) <= 4096:
            raise ProviderOperationError("provider_ambiguous")
        return token


class DarajaB2CPayoutProvider:
    """M-Pesa B2C sandbox adapter; acceptance only means provider processing."""

    provider_key = "mpesa_daraja_b2c"

    def __init__(self, config: DarajaB2CConfig, *, transport: DarajaTransport | None = None):
        if config.base_url != _DARAJA_SANDBOX_BASE_URL:
            raise ValueError("daraja_sandbox_only")
        callback_url = urlsplit(config.callback_base_url)
        try:
            callback_port = callback_url.port
        except ValueError:
            raise ValueError("daraja_sandbox_configuration_invalid") from None
        if (
            not config.initiator_name
            or len(config.initiator_name) > 80
            or not config.business_shortcode.isascii()
            or not config.business_shortcode.isdigit()
            or not 5 <= len(config.business_shortcode) <= 12
            or config.command_id not in {"BusinessPayment", "SalaryPayment", "PromotionPayment"}
            or callback_url.scheme != "https"
            or callback_url.hostname is None
            or callback_url.username is not None
            or callback_url.password is not None
            or callback_url.query
            or callback_url.fragment
            or (callback_port is not None and not 1 <= callback_port <= 65_535)
            or type(config.maximum_amount_minor) is not int
            or not 100 <= config.maximum_amount_minor <= 9_223_372_036_854_775_807
            or not 1 <= config.timeout_seconds <= 30
        ):
            raise ValueError("daraja_sandbox_configuration_invalid")
        self.config = config
        self._transport = transport or self._request

    def _request(
        self,
        url: str,
        method: Literal["GET", "POST"],
        headers: dict[str, str],
        body: dict[str, object] | None,
    ) -> Mapping[str, object]:
        encoded = json.dumps(body, separators=(",", ":")).encode() if body is not None else None
        request = Request(url, data=encoded, headers=headers, method=method)
        try:
            with urlopen(request, timeout=self.config.timeout_seconds) as response:
                payload = json.loads(response.read(65_537))
        except HTTPError as error:
            if 400 <= error.code < 500:
                raise ProviderOperationError("provider_rejected") from None
            raise ProviderOperationError("provider_ambiguous") from None
        except (TimeoutError, URLError, OSError, json.JSONDecodeError):
            raise ProviderOperationError("provider_ambiguous") from None
        if not isinstance(payload, dict):
            raise ProviderOperationError("provider_ambiguous")
        return payload

    def _access_token(self) -> str:
        pair = (
            f"{self.config.consumer_key.get_secret_value()}:"
            f"{self.config.consumer_secret.get_secret_value()}"
        ).encode()
        authorization = base64.b64encode(pair).decode("ascii")
        response = self._transport(
            f"{self.config.base_url}/oauth/v1/generate?grant_type=client_credentials",
            "GET",
            {"Authorization": f"Basic {authorization}", "Accept": "application/json"},
            None,
        )
        token = response.get("access_token")
        if not isinstance(token, str) or not 16 <= len(token) <= 4096:
            raise ProviderOperationError("provider_ambiguous")
        return token

    @staticmethod
    def parse_acceptance(response: Mapping[str, object]) -> PayoutAcceptance:
        response_code = response.get("ResponseCode")
        if response_code != "0":
            if isinstance(response_code, str) and response_code:
                raise ProviderOperationError("provider_rejected")
            raise ProviderOperationError("provider_ambiguous")
        originator_id = response.get("OriginatorConversationID")
        conversation_id = response.get("ConversationID")
        if (
            not isinstance(originator_id, str)
            or not 1 <= len(originator_id) <= 80
            or not isinstance(conversation_id, str)
            or not 1 <= len(conversation_id) <= 80
        ):
            raise ProviderOperationError("provider_ambiguous")
        return PayoutAcceptance(
            state="processing",
            originator_conversation_id=originator_id,
            conversation_id=conversation_id,
        )

    def initiate_payout(self, instruction: WithdrawalInstruction) -> PayoutAcceptance:
        if (
            type(instruction.amount_minor) is not int
            or not 100 <= instruction.amount_minor <= self.config.maximum_amount_minor
            or instruction.amount_minor % 100 != 0
            or not _is_uuid(instruction.request_id)
            or len(instruction.phone_number) != 12
            or not instruction.phone_number.startswith("254")
            or not instruction.phone_number.isascii()
            or not instruction.phone_number.isdigit()
            or not instruction.callback_token.isascii()
            or len(instruction.callback_token) < 32
        ):
            raise ProviderOperationError("provider_rejected")
        token = self._access_token()
        callback = (
            f"{self.config.callback_base_url.rstrip('/')}/api/v1/integrations/payments/"
            f"mpesa/callback/{instruction.callback_token}"
        )
        body: dict[str, object] = {
            "InitiatorName": self.config.initiator_name,
            "SecurityCredential": self.config.security_credential.get_secret_value(),
            "CommandID": self.config.command_id,
            "Amount": instruction.amount_minor // 100,
            "PartyA": self.config.business_shortcode,
            "PartyB": instruction.phone_number,
            "Remarks": "Undugu wallet withdrawal",
            "QueueTimeOutURL": f"{callback}/timeout",
            "ResultURL": f"{callback}/result",
            "Occasion": instruction.request_id,
        }
        try:
            response = self._transport(
                f"{self.config.base_url}/mpesa/b2c/v1/paymentrequest",
                "POST",
                {"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                body,
            )
        except ProviderOperationError:
            raise
        except Exception:
            raise ProviderOperationError("provider_ambiguous") from None
        return self.parse_acceptance(response)

    def query_status(self, instruction: StatusQueryInstruction) -> StatusQueryAcceptance:
        if (
            not _is_uuid(instruction.payout_intent_id)
            or not _valid_provider_identifier(instruction.original_conversation_id)
            or not instruction.callback_token.isascii()
            or not 43 <= len(instruction.callback_token) <= 128
        ):
            raise ProviderOperationError("provider_rejected")
        token = self._access_token()
        callback = (
            f"{self.config.callback_base_url.rstrip('/')}/api/v1/integrations/payments/"
            f"mpesa/callback/{instruction.callback_token}"
        )
        body: dict[str, object] = {
            "Initiator": self.config.initiator_name,
            "SecurityCredential": self.config.security_credential.get_secret_value(),
            "CommandID": "TransactionStatusQuery",
            "OriginalConversationID": instruction.original_conversation_id,
            "PartyA": self.config.business_shortcode,
            "IdentifierType": "4",
            "ResultURL": f"{callback}/status-result",
            "QueueTimeOutURL": f"{callback}/status-timeout",
            "Remarks": "Undugu withdrawal status reconciliation",
            "Occasion": instruction.payout_intent_id,
        }
        try:
            response = self._transport(
                f"{self.config.base_url}/mpesa/transactionstatus/v1/query",
                "POST",
                {"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                body,
            )
        except ProviderOperationError:
            raise
        except Exception:
            raise ProviderOperationError("provider_ambiguous") from None
        acceptance = self.parse_acceptance(response)
        return StatusQueryAcceptance(
            originator_conversation_id=acceptance.originator_conversation_id,
            conversation_id=acceptance.conversation_id,
        )

    def initiate_reversal(self, instruction: ReversalInstruction) -> ReversalAcceptance:
        if (
            not _is_uuid(instruction.reversal_id)
            or not _valid_provider_identifier(instruction.original_transaction_id)
            or type(instruction.amount_minor) is not int
            or not 100 <= instruction.amount_minor <= self.config.maximum_amount_minor
            or instruction.amount_minor % 100 != 0
            or not instruction.callback_token.isascii()
            or not 43 <= len(instruction.callback_token) <= 128
        ):
            raise ProviderOperationError("provider_rejected")
        token = self._access_token()
        callback = (
            f"{self.config.callback_base_url.rstrip('/')}/api/v1/integrations/payments/"
            f"mpesa/reversal/callback/{instruction.callback_token}"
        )
        body: dict[str, object] = {
            "Initiator": self.config.initiator_name,
            "SecurityCredential": self.config.security_credential.get_secret_value(),
            "CommandID": "TransactionReversal",
            "TransactionID": instruction.original_transaction_id,
            "Amount": instruction.amount_minor // 100,
            "ReceiverParty": self.config.business_shortcode,
            "RecieverIdentifierType": "4",
            "ResultURL": f"{callback}/result",
            "QueueTimeOutURL": f"{callback}/timeout",
            "Remarks": "Undugu withdrawal reversal",
            "Occasion": instruction.reversal_id,
        }
        try:
            response = self._transport(
                f"{self.config.base_url}/mpesa/reversal/v1/request",
                "POST",
                {"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                body,
            )
        except ProviderOperationError:
            raise
        except Exception:
            raise ProviderOperationError("provider_ambiguous") from None
        acceptance = self.parse_acceptance(response)
        return ReversalAcceptance(
            originator_conversation_id=acceptance.originator_conversation_id,
            conversation_id=acceptance.conversation_id,
        )


def _is_uuid(value: str) -> bool:
    try:
        return str(UUID(value)) == value
    except ValueError:
        return False


def _valid_provider_identifier(value: str) -> bool:
    return (
        bool(value)
        and len(value) <= 80
        and value.isascii()
        and all(character.isalnum() or character in "_-" for character in value)
    )


def configured_daraja_sandbox_provider(settings: Settings) -> DarajaB2CPayoutProvider | None:
    """Return Daraja only for an explicitly enabled, non-production sandbox setup."""
    if not settings.daraja_sandbox_enabled:
        return None
    if settings.environment == "production":
        raise ValueError("daraja_sandbox_forbidden_in_production")
    required = (
        settings.daraja_consumer_key,
        settings.daraja_consumer_secret,
        settings.daraja_initiator_name,
        settings.daraja_security_credential,
        settings.daraja_business_shortcode,
        settings.daraja_callback_base_url,
        settings.daraja_maximum_amount_minor,
    )
    if any(value is None for value in required):
        raise ValueError("daraja_sandbox_configuration_required")
    consumer_key = settings.daraja_consumer_key
    consumer_secret = settings.daraja_consumer_secret
    initiator_name = settings.daraja_initiator_name
    security_credential = settings.daraja_security_credential
    business_shortcode = settings.daraja_business_shortcode
    callback_base_url = settings.daraja_callback_base_url
    maximum_amount_minor = settings.daraja_maximum_amount_minor
    if (
        consumer_key is None
        or consumer_secret is None
        or initiator_name is None
        or security_credential is None
        or business_shortcode is None
        or callback_base_url is None
        or maximum_amount_minor is None
    ):
        raise ValueError("daraja_sandbox_configuration_required")
    return DarajaB2CPayoutProvider(
        DarajaB2CConfig(
            consumer_key=consumer_key,
            consumer_secret=consumer_secret,
            initiator_name=initiator_name,
            security_credential=security_credential,
            business_shortcode=business_shortcode,
            command_id=settings.daraja_command_id,
            callback_base_url=callback_base_url,
            maximum_amount_minor=maximum_amount_minor,
        )
    )


def configured_daraja_stk_provider(settings: Settings) -> DarajaStkDepositProvider | None:
    """Return STK Push only when its explicit sandbox toggle and credentials exist."""
    if not settings.daraja_stk_enabled:
        return None
    if settings.environment == "production":
        raise ValueError("daraja_sandbox_forbidden_in_production")
    required = (
        settings.daraja_sandbox_enabled,
        settings.daraja_consumer_key,
        settings.daraja_consumer_secret,
        settings.daraja_stk_shortcode,
        settings.daraja_stk_passkey,
        settings.daraja_callback_base_url,
        settings.daraja_maximum_amount_minor,
    )
    if any(value is None or value is False for value in required):
        raise ValueError("daraja_stk_configuration_required")
    consumer_key = settings.daraja_consumer_key
    consumer_secret = settings.daraja_consumer_secret
    shortcode = settings.daraja_stk_shortcode
    passkey = settings.daraja_stk_passkey
    callback_base_url = settings.daraja_callback_base_url
    maximum_amount_minor = settings.daraja_maximum_amount_minor
    if (
        consumer_key is None
        or consumer_secret is None
        or shortcode is None
        or passkey is None
        or callback_base_url is None
        or maximum_amount_minor is None
    ):
        raise ValueError("daraja_stk_configuration_required")
    return DarajaStkDepositProvider(
        DarajaStkConfig(
            consumer_key=consumer_key,
            consumer_secret=consumer_secret,
            shortcode=shortcode,
            passkey=passkey,
            callback_base_url=callback_base_url,
            maximum_amount_minor=maximum_amount_minor,
        )
    )
