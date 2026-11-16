from __future__ import annotations

import base64
import re

import pytest
from pydantic import SecretStr

from uvse_api.core.config import Settings
from uvse_api.integrations.payments.providers import (
    DarajaB2CConfig,
    DarajaB2CPayoutProvider,
    DarajaStkConfig,
    DarajaStkDepositProvider,
    ProviderOperationError,
    ReversalInstruction,
    StatusQueryInstruction,
    StkDepositInstruction,
    WithdrawalInstruction,
    configured_daraja_sandbox_provider,
)


def provider() -> DarajaB2CPayoutProvider:
    return DarajaB2CPayoutProvider(
        DarajaB2CConfig(
            consumer_key=SecretStr("consumer-key"),
            consumer_secret=SecretStr("consumer-secret"),
            initiator_name="sandbox-initiator",
            security_credential=SecretStr("sandbox-security-credential"),
            business_shortcode="600000",
            command_id="BusinessPayment",
            callback_base_url="https://api.example.test",
            maximum_amount_minor=150_000_000,
        ),
        transport=lambda *_args, **_kwargs: {},
    )


def test_daraja_b2c_acceptance_is_processing_not_settlement() -> None:
    response = {
        "OriginatorConversationID": "originator-123",
        "ConversationID": "conversation-456",
        "ResponseCode": "0",
    }
    result = provider().parse_acceptance(response)
    assert result.state == "processing"
    assert result.originator_conversation_id == "originator-123"
    assert result.conversation_id == "conversation-456"


def test_daraja_b2c_rejection_does_not_masquerade_as_processing() -> None:
    with pytest.raises(ProviderOperationError) as error:
        provider().parse_acceptance({"ResponseCode": "1", "ResponseDescription": "Rejected"})
    assert error.value.code == "provider_rejected"


def test_daraja_b2c_malformed_acceptance_is_ambiguous() -> None:
    with pytest.raises(ProviderOperationError) as error:
        provider().parse_acceptance({"ResponseCode": "0"})
    assert error.value.code == "provider_ambiguous"


def test_daraja_provider_refuses_live_urls_and_invalid_callbacks() -> None:
    with pytest.raises(ValueError, match="sandbox_only"):
        DarajaB2CPayoutProvider(
            DarajaB2CConfig(
                consumer_key=SecretStr("key"),
                consumer_secret=SecretStr("secret"),
                initiator_name="sandbox-initiator",
                security_credential=SecretStr("credential"),
                business_shortcode="600000",
                command_id="BusinessPayment",
                callback_base_url="https://api.example.test",
                maximum_amount_minor=100_000,
                base_url="https://api.safaricom.co.ke",
            ),
            transport=lambda *_args, **_kwargs: {},
        )
    with pytest.raises(ValueError, match="configuration_invalid"):
        DarajaB2CPayoutProvider(
            DarajaB2CConfig(
                consumer_key=SecretStr("key"),
                consumer_secret=SecretStr("secret"),
                initiator_name="sandbox-initiator",
                security_credential=SecretStr("credential"),
                business_shortcode="600000",
                command_id="BusinessPayment",
                callback_base_url="https://user:password@api.example.test",
                maximum_amount_minor=100_000,
            ),
            transport=lambda *_args, **_kwargs: {},
        )


def test_payment_rail_is_disabled_by_default_and_sandbox_is_forbidden_in_production() -> None:
    assert configured_daraja_sandbox_provider(Settings()) is None
    with pytest.raises(ValueError, match="daraja_sandbox_forbidden_in_production"):
        configured_daraja_sandbox_provider(
            Settings(environment="production", daraja_sandbox_enabled=True)
        )


def test_enabled_sandbox_requires_explicit_provider_limit() -> None:
    with pytest.raises(ValueError, match="daraja_sandbox_configuration_required"):
        configured_daraja_sandbox_provider(
            Settings(
                daraja_sandbox_enabled=True,
                daraja_consumer_key=SecretStr("consumer"),
                daraja_consumer_secret=SecretStr("secret"),
                daraja_initiator_name="sandbox-initiator",
                daraja_security_credential=SecretStr("credential"),
                daraja_business_shortcode="600000",
                daraja_callback_base_url="https://api.example.test",
            )
        )


def test_provider_request_uses_only_explicit_money_and_safe_correlation() -> None:
    calls: list[tuple[str, dict[str, object]]] = []

    def transport(
        url: str,
        method: str,
        headers: dict[str, str],
        body: dict[str, object] | None,
    ):
        del headers
        calls.append((url, body or {}))
        if method == "GET":
            return {"access_token": "sandbox-access-token"}
        return {
            "OriginatorConversationID": "originator-123",
            "ConversationID": "conversation-456",
            "ResponseCode": "0",
        }

    adapter = DarajaB2CPayoutProvider(provider().config, transport=transport)
    result = adapter.initiate_payout(
        WithdrawalInstruction(
            request_id="00000000-0000-4000-8000-000000000001",
            amount_minor=100_000,
            phone_number="254700000001",
            callback_token="T" * 43,
        )
    )
    assert result.state == "processing"
    assert calls[1][0] == "https://sandbox.safaricom.co.ke/mpesa/b2c/v1/paymentrequest"
    payout_body = calls[1][1]
    assert payout_body["Amount"] == 1000
    assert payout_body["PartyB"] == "254700000001"
    assert payout_body["Occasion"] == "00000000-0000-4000-8000-000000000001"
    assert "T" * 43 in str(payout_body["ResultURL"])


def test_status_query_uses_original_payout_correlation_and_separate_callback() -> None:
    calls: list[tuple[str, str, dict[str, object] | None]] = []

    def transport(
        url: str,
        method: str,
        headers: dict[str, str],
        body: dict[str, object] | None,
    ):
        del headers
        calls.append((url, method, body))
        if method == "GET":
            return {"access_token": "sandbox-access-token"}
        return {
            "OriginatorConversationID": "status-originator",
            "ConversationID": "status-conversation",
            "ResponseCode": "0",
        }

    adapter = DarajaB2CPayoutProvider(provider().config, transport=transport)
    accepted = adapter.query_status(
        StatusQueryInstruction(
            payout_intent_id="00000000-0000-4000-8000-000000000002",
            original_conversation_id="payout-originator",
            callback_token="T" * 43,
        )
    )

    assert accepted.originator_conversation_id == "status-originator"
    assert accepted.conversation_id == "status-conversation"
    url, method, body = calls[1]
    assert url.endswith("/mpesa/transactionstatus/v1/query")
    assert method == "POST"
    assert body == {
        "Initiator": "sandbox-initiator",
        "SecurityCredential": "sandbox-security-credential",
        "CommandID": "TransactionStatusQuery",
        "OriginalConversationID": "payout-originator",
        "PartyA": "600000",
        "IdentifierType": "4",
        "ResultURL": "https://api.example.test/api/v1/integrations/payments/mpesa/callback/"
        + "T" * 43
        + "/status-result",
        "QueueTimeOutURL": "https://api.example.test/api/v1/integrations/payments/mpesa/callback/"
        + "T" * 43
        + "/status-timeout",
        "Remarks": "Undugu withdrawal status reconciliation",
        "Occasion": "00000000-0000-4000-8000-000000000002",
    }


def test_reversal_uses_exact_original_receipt_and_capability_callback() -> None:
    calls: list[tuple[str, str, dict[str, object] | None]] = []

    def transport(url, method, headers, body):
        del headers
        calls.append((url, method, body))
        if method == "GET":
            return {"access_token": "sandbox-access-token"}
        return {
            "OriginatorConversationID": "reversal-originator",
            "ConversationID": "reversal-conversation",
            "ResponseCode": "0",
        }

    adapter = DarajaB2CPayoutProvider(provider().config, transport=transport)
    accepted = adapter.initiate_reversal(
        ReversalInstruction(
            reversal_id="00000000-0000-4000-8000-000000000004",
            original_transaction_id="QHX7ABC123",
            amount_minor=12_300,
            callback_token="R" * 43,
        )
    )

    assert accepted.originator_conversation_id == "reversal-originator"
    assert accepted.conversation_id == "reversal-conversation"
    url, method, body = calls[1]
    assert url == "https://sandbox.safaricom.co.ke/mpesa/reversal/v1/request"
    assert method == "POST"
    assert body == {
        "Initiator": "sandbox-initiator",
        "SecurityCredential": "sandbox-security-credential",
        "CommandID": "TransactionReversal",
        "TransactionID": "QHX7ABC123",
        "Amount": 123,
        "ReceiverParty": "600000",
        "RecieverIdentifierType": "4",
        "ResultURL": "https://api.example.test/api/v1/integrations/payments/mpesa/reversal/callback/"
        + "R" * 43
        + "/result",
        "QueueTimeOutURL": "https://api.example.test/api/v1/integrations/payments/mpesa/reversal/callback/"
        + "R" * 43
        + "/timeout",
        "Remarks": "Undugu withdrawal reversal",
        "Occasion": "00000000-0000-4000-8000-000000000004",
    }


@pytest.mark.parametrize(
    "instruction",
    [
        ReversalInstruction("bad-id", "QHX7ABC123", 12_300, "R" * 43),
        ReversalInstruction("00000000-0000-4000-8000-000000000004", "", 12_300, "R" * 43),
        ReversalInstruction("00000000-0000-4000-8000-000000000004", "QHX7ABC123", 12_301, "R" * 43),
        ReversalInstruction("00000000-0000-4000-8000-000000000004", "QHX7ABC123", 12_300, "short"),
    ],
)
def test_reversal_rejects_missing_receipt_unsupported_amount_and_invalid_correlation(
    instruction: ReversalInstruction,
) -> None:
    with pytest.raises(ProviderOperationError, match="provider_rejected"):
        provider().initiate_reversal(instruction)


def test_reversal_malformed_acceptance_is_ambiguous() -> None:
    def transport(url, method, headers, body):
        del url, headers, body
        if method == "GET":
            return {"access_token": "sandbox-access-token"}
        return {"ResponseCode": "0"}

    adapter = DarajaB2CPayoutProvider(provider().config, transport=transport)
    with pytest.raises(ProviderOperationError, match="provider_ambiguous"):
        adapter.initiate_reversal(
            ReversalInstruction(
                reversal_id="00000000-0000-4000-8000-000000000004",
                original_transaction_id="QHX7ABC123",
                amount_minor=12_300,
                callback_token="R" * 43,
            )
        )


@pytest.mark.parametrize(
    "instruction",
    [
        WithdrawalInstruction("not-a-uuid", 100_000, "254700000001", "T" * 43),
        WithdrawalInstruction(
            "00000000-0000-4000-8000-000000000001", 100_001, "254700000001", "T" * 43
        ),
        WithdrawalInstruction(
            "00000000-0000-4000-8000-000000000001", 150_000_100, "254700000001", "T" * 43
        ),
    ],
)
def test_daraja_adapter_rejects_unsupported_amounts_and_request_ids(
    instruction: WithdrawalInstruction,
) -> None:
    with pytest.raises(ProviderOperationError, match="provider_rejected"):
        provider().initiate_payout(instruction)


def test_stk_deposit_uses_sandbox_prompt_and_capability_callback() -> None:
    calls: list[tuple[str, str, dict[str, object] | None]] = []

    def transport(url, method, headers, body):
        del headers
        calls.append((url, method, body))
        if method == "GET":
            return {"access_token": "sandbox-access-token"}
        return {
            "ResponseCode": "0",
            "MerchantRequestID": "merchant-123",
            "CheckoutRequestID": "checkout-456",
        }

    adapter = DarajaStkDepositProvider(
        DarajaStkConfig(
            consumer_key=SecretStr("consumer-key"),
            consumer_secret=SecretStr("consumer-secret"),
            shortcode="174379",
            passkey=SecretStr("sandbox-passkey"),
            callback_base_url="https://api.example.test",
            maximum_amount_minor=10_000,
        ),
        transport=transport,
    )
    accepted = adapter.initiate_deposit(
        StkDepositInstruction(
            deposit_id="00000000-0000-4000-8000-000000000003",
            amount_minor=1_000,
            phone_number="254712345678",
            callback_token="D" * 43,
        )
    )
    assert accepted.merchant_request_id == "merchant-123"
    assert accepted.checkout_request_id == "checkout-456"
    url, method, body = calls[1]
    assert url.endswith("/mpesa/stkpush/v1/processrequest")
    assert method == "POST"
    assert body is not None
    assert body["Amount"] == 10
    assert body["PartyA"] == "254712345678"
    assert body["PartyB"] == "174379"
    assert body["PhoneNumber"] == "254712345678"
    assert body["AccountReference"] == "UVSEDEPOSIT"
    assert body["CallBackURL"] == (
        "https://api.example.test/api/v1/integrations/payments/mpesa/stk/callback/" + "D" * 43
    )
    timestamp = str(body["Timestamp"])
    assert re.fullmatch(r"20\d{12}", timestamp)
    expected = base64.b64encode(f"174379sandbox-passkey{timestamp}".encode("ascii")).decode("ascii")
    assert body["Password"] == expected
