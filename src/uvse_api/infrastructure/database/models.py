"""Explicit model registration for migrations; no connection or table creation."""

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.compliance.kyc.models import KycAsset, KycCase, KycReview, KycTaxPinReview
from uvse_api.domains.compliance.models import ConsentEvidence, CurrentLegal, LegalDocument
from uvse_api.domains.finance.activation.models import (
    FinanceActivationFee,
    FinanceActivationFeePayment,
    FinanceActivationFeeRecovery,
)
from uvse_api.domains.finance.contribution_programs.collective_goal_evidence_models import (
    CollectiveGoalEvidence,
)
from uvse_api.domains.finance.contribution_programs.collective_goal_models import (
    CollectiveGoalPlan,
    CollectiveGoalPlanVote,
)
from uvse_api.domains.finance.contribution_programs.collective_installment_models import (
    CollectiveGoalInstallment,
    CollectiveGoalInstallmentDecision,
)
from uvse_api.domains.finance.contribution_programs.collective_installment_settlement_models import (
    CollectiveGoalInstallmentSettlement,
)
from uvse_api.domains.finance.contribution_programs.collective_residual_models import (
    CollectiveGoalResidualCase,
    CollectiveGoalResidualSettlement,
    CollectiveGoalResidualVote,
)
from uvse_api.domains.finance.contribution_programs.goal_continuation_models import (
    ContributionGoalContinuation,
)
from uvse_api.domains.finance.contribution_programs.goal_tranche_models import (
    ContributionGoalTranche,
)
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCloseoutRequest,
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionCycleReminder,
    ContributionEscrowAccount,
    ContributionExtensionRequest,
    ContributionGoalException,
    ContributionGoalWithdrawal,
    ContributionGoalWithdrawalQuota,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
    ContributionPayout,
    ContributionProgram,
    ContributionRefund,
    MerryGoRoundObligationAllocation,
)
from uvse_api.domains.finance.contributions.group_governance_models import (
    FinanceGroupGovernanceCase,
    FinanceGroupGovernanceVote,
    FinanceGroupPenaltyResolution,
    FinanceGroupPenaltyWaiver,
)
from uvse_api.domains.finance.contributions.group_penalty_policy_models import (
    FinanceGroupPenaltyPolicyProposal,
    FinanceGroupPenaltyPolicyVersion,
    FinanceGroupPenaltyPolicyVote,
    FinanceGroupPenaltyRotationPolicy,
)
from uvse_api.domains.finance.contributions.models import (
    ContributionObligation,
    ContributionPayment,
    ContributionReminder,
    ContributionSubscription,
    FinanceGroupPenaltyAssessment,
    FinanceGroupPenaltyPayment,
)
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.investments.models import (
    FinanceInvestmentDraft,
    FinanceInvestmentOpportunity,
    FinanceInvestmentVersion,
)
from uvse_api.domains.finance.ledger.models import (
    FinanceAccount,
    FinanceJournalBatch,
    FinanceJournalEntry,
)
from uvse_api.domains.finance.lending.models import (
    FinanceLoan,
    FinanceLoanApplication,
    FinanceLoanGuaranteeDecision,
    FinanceLoanGuaranteeOffer,
    FinanceLoanGuaranteeWithdrawal,
    FinanceLoanProductPolicy,
)
from uvse_api.domains.finance.member_exit.late_payout_models import (
    FormerMemberLatePayout as FormerMemberLatePayout,
)
from uvse_api.domains.finance.member_exit.late_payout_models import (
    FormerMemberLatePayoutReview as FormerMemberLatePayoutReview,
)
from uvse_api.domains.finance.member_exit.models import MemberExitCase as MemberExitCase
from uvse_api.domains.finance.member_exit.models import MemberExitCompletion as MemberExitCompletion
from uvse_api.domains.finance.member_exit.models import MemberExitReview as MemberExitReview
from uvse_api.domains.finance.member_exit.payout_failure_models import (
    FinanceExitPayoutFailure as FinanceExitPayoutFailure,
)
from uvse_api.domains.finance.member_exit.payout_settlement_models import (
    FinanceExitPayoutSettlement as FinanceExitPayoutSettlement,
)
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_models import (
    MerryGoRoundCboGuaranteeAssent,
    MerryGoRoundCboGuaranteeCommitment,
    MerryGoRoundCboGuaranteeDelivery,
    MerryGoRoundCboGuaranteeVote,
)
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_repayment_models import (
    MerryGoRoundCboGuaranteeRepayment,
)
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_use_models import (
    MerryGoRoundCboGuaranteeInstallment,
    MerryGoRoundCboGuaranteeUse,
)
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_void_models import (
    MerryGoRoundCboGuaranteeVoid,
)
from uvse_api.domains.finance.merry_go_round.collection_models import MerryGoRoundWalletMandate
from uvse_api.domains.finance.merry_go_round.discipline_models import (
    MerryGoRoundDisciplineCase,
    MerryGoRoundDisciplineDecision,
    MerryGoRoundDisciplineNotice,
    MerryGoRoundDisciplineResponse,
    MerryGoRoundDisciplineRosterSeal,
    MerryGoRoundDisciplineVote,
)
from uvse_api.domains.finance.merry_go_round.models import (
    MerryGoRoundEnrollment,
    MerryGoRoundRecipient,
    MerryGoRoundRound,
    MerryGoRoundVoluntaryExit,
)
from uvse_api.domains.finance.merry_go_round.recovery_attempt_models import (
    MerryGoRoundRecoveryAttempt,
)
from uvse_api.domains.finance.merry_go_round.recovery_models import (
    MerryGoRoundRecoveryMandate,
    MerryGoRoundRecoveryNotice,
    MerryGoRoundRecoveryVisibility,
)
from uvse_api.domains.finance.merry_go_round.reversal_models import (
    MerryGoRoundAllocationReversal,
    MerryGoRoundReversalApproval,
    MerryGoRoundReversalCase,
)
from uvse_api.domains.finance.merry_go_round.rotation_terms_models import (
    MerryGoRoundTermsNotice,
    MerryGoRoundTermsOutcome,
    MerryGoRoundTermsProposal,
    MerryGoRoundTermsVote,
)
from uvse_api.domains.finance.merry_go_round.savings_application_models import (
    MerryGoRoundSavingsRecoveryApplication,
)
from uvse_api.domains.finance.merry_go_round.savings_recovery_models import (
    MerryGoRoundSavingsRecoveryMandate,
    MerryGoRoundSavingsRecoveryNotice,
)
from uvse_api.domains.finance.policies.models import (
    FinanceApprovalPolicy,
    FinanceApprovalTier,
    FinanceCboSubscriptionPolicy,
    FinanceDebitLimitPolicy,
    FinanceEligibilityMemberSnapshot,
    FinanceEligibilityPolicy,
    FinanceFeePolicy,
    FinanceQuote,
    FinanceQuoteAllocation,
)
from uvse_api.domains.finance.programs.contribution_mandate_models import (
    FinanceGrowContributionMandate,
)
from uvse_api.domains.finance.programs.contribution_schedule_models import (
    FinanceGrowContributionObligation,
    FinanceGrowContributionSchedule,
)
from uvse_api.domains.finance.programs.matching_budget_models import (
    GrowMatchingBudget,
    GrowMatchingBudgetDecision,
    GrowMatchingBudgetIntent,
    GrowMatchingBudgetPosting,
)
from uvse_api.domains.finance.programs.matching_grant_models import (
    GrowMatchingGrantApproval,
    GrowMatchingGrantSettlement,
)
from uvse_api.domains.finance.programs.matching_models import (
    GrowMatchingClaim,
    GrowMatchingClaimFile,
    GrowMatchingMilestone,
    GrowMatchingVerification,
)
from uvse_api.domains.finance.programs.models import (
    FinanceGrowProgram,
    FinanceGrowProgramEnrollment,
    FinanceGrowProgramProposal,
    FinanceGrowProgramTermsAcceptance,
    FinanceGrowProgramVersion,
)
from uvse_api.domains.finance.programs.savings_funding_models import (
    FinanceGrowSavingsCustody,
    FinanceGrowSavingsFunding,
)
from uvse_api.domains.finance.reconciliation.models import (
    FinanceProviderPayoutCostPosting,
    FinanceProviderStatementBatch,
    FinanceProviderStatementCase,
    FinanceProviderStatementLine,
    FinanceProviderStatementReference,
    FinanceProviderStatementResult,
    FinanceProviderStatementRun,
    FinanceReconciliationFinding,
)
from uvse_api.domains.finance.requests.dispute_models import (
    FinanceTransferDispute,
    FinanceTransferDisputeConsent,
    FinanceTransferDisputeReview,
    FinanceTransferDisputeRevocation,
    FinanceTransferDisputeScope,
)
from uvse_api.domains.finance.requests.dispute_settlement_models import (
    FinanceTransferDisputeSettlement,
)
from uvse_api.domains.finance.requests.emergency_review_models import (
    FinanceEmergencyReview,
    FinanceEmergencyReviewScope,
)
from uvse_api.domains.finance.requests.models import (
    FinanceApprovalDecision,
    FinanceDepositCallbackReceipt,
    FinanceDepositIntent,
    FinancePayoutIntent,
    FinancePayoutReversalEvent,
    FinancePayoutReversalIntent,
    FinanceProviderEvent,
    FinanceRequest,
    FinanceRequestAllocation,
    FinanceStatusQuery,
)
from uvse_api.domains.finance.requests.transfer_posting_models import FinanceMemberTransferPosting
from uvse_api.domains.finance.savings.fixed_deposit_models import (
    FinanceFixedDeposit,
    FinanceFixedDepositRollover,
)
from uvse_api.domains.finance.savings.models import FinanceSavingsAccount
from uvse_api.domains.finance.savings.organization_funding_models import (
    OrganizationSavingsMemberContribution,
)
from uvse_api.domains.finance.savings.organization_wallet_funding_models import (
    OrganizationSavingsWalletMovement,
    OrganizationSavingsWalletMovementDecision,
)
from uvse_api.domains.finance.share_capital.dividend_models import (
    FinanceShareCapitalDividendDeclaration,
    FinanceShareCapitalDividendEntitlement,
)
from uvse_api.domains.finance.share_capital.dividend_settlement_models import (
    FinanceShareCapitalDividendFunding,
    FinanceShareCapitalDividendPayment,
)
from uvse_api.domains.finance.share_capital.evidence_models import (
    CapitalCaseEvidence,
    CapitalCaseEvidenceRead,
)
from uvse_api.domains.finance.share_capital.holding_models import (
    FinanceShareCapitalIssuance,
    FinanceShareCapitalIssuanceConfirmation,
)
from uvse_api.domains.finance.share_capital.models import FinanceShareCapitalPurchase
from uvse_api.domains.finance.share_capital.policy_models import (
    FinanceShareCapitalIssuerApproval,
    FinanceShareCapitalIssuerTerms,
)
from uvse_api.domains.finance.share_capital.redemption_funding_models import (
    FinanceCapitalRedemptionFunding,
    FinanceCapitalRedemptionFundingVote,
    FinanceCapitalRedemptionPosting,
)
from uvse_api.domains.finance.share_capital.redemption_models import (
    FinanceShareCapitalRedemptionDecision,
    FinanceShareCapitalRedemptionLot,
    FinanceShareCapitalRedemptionQuote,
)
from uvse_api.domains.finance.subscriptions.models import (
    FinanceCboSubscription,
    FinanceCboSubscriptionNotice,
    FinanceCboSubscriptionObligation,
    FinanceCboSubscriptionPayment,
    FinanceCboSubscriptionReceipt,
)
from uvse_api.domains.finance.succession.models import (
    FinanceSuccessionClaim as FinanceSuccessionClaim,
)
from uvse_api.domains.finance.succession.models import (
    FinanceSuccessionDecision as FinanceSuccessionDecision,
)
from uvse_api.domains.finance.wallets.models import (
    FinanceWallet,
    FinanceWalletBalance,
    FinanceWithdrawalDestination,
)
from uvse_api.domains.finance.welfare.evidence_models import (
    WelfareUseEvidence,
    WelfareUseEvidenceRead,
)
from uvse_api.domains.finance.welfare.funding_models import WelfareContribution
from uvse_api.domains.finance.welfare.models import WelfareFund, WelfareFundProposal
from uvse_api.domains.finance.welfare.proposal_evidence_models import WelfareProposalEvidence
from uvse_api.domains.finance.welfare.settlement_models import WelfareSettlement
from uvse_api.domains.finance.welfare.use_models import (
    WelfareResidualTerms,
    WelfareUseCase,
    WelfareUseDecision,
)
from uvse_api.domains.iam.authentication.models import LoginChallenge
from uvse_api.domains.iam.credentials.models import PasswordCredential
from uvse_api.domains.iam.credentials.reset_models import PasswordResetChallenge
from uvse_api.domains.iam.grants.models import BootstrapReservation, PlatformGrant
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.invitations.models import Invitation
from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof, RecoveryBundle, RecoveryCode
from uvse_api.domains.iam.onboarding.activation_models import OnboardingCompletion
from uvse_api.domains.iam.onboarding.binding_models import OnboardingBinding
from uvse_api.domains.iam.onboarding.completion_recovery_models import (
    CompletionRecoveryChallenge,
    CompletionSessionIssuance,
)
from uvse_api.domains.iam.onboarding.models import OnboardingProgress
from uvse_api.domains.iam.persons.models import (
    IdentityLinkRequest,
    IdentityPersonBinding,
    IdentityPersonEvent,
    VerifiedPerson,
)
from uvse_api.domains.iam.profiles.models import Profile, ProfileAvatar
from uvse_api.domains.iam.recovery.models import (
    FactorRecoveryCase,
    FactorRecoveryEnrollment,
    FactorRecoveryEvidence,
    FactorRecoveryReview,
)
from uvse_api.domains.iam.registration.models import RegistrationReceipt
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.refresh_models import RefreshFamily, RefreshToken
from uvse_api.domains.iam.verification.models import EmailVerificationChallenge
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.notifications.delivery.models import EmailDelivery, ResendWebhookEvent
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.domains.organizations.models import (
    AdminAssignment,
    ExecutiveAppointment,
    GroupPlacementRequest,
    Membership,
    Organization,
)
from uvse_api.domains.organizations.transfer_models import (
    MembershipTransfer,
    MembershipTransferVote,
)
from uvse_api.domains.support.models import SupportCase, SupportCaseMessage
from uvse_api.infrastructure.idempotency.models import IdempotencyRecord
from uvse_api.infrastructure.jobs.models import DurableJob, DurableSchedule
from uvse_api.infrastructure.outbox.models import OutboxEvent
from uvse_api.infrastructure.security.rate_limits import RateLimitBucket

__all__ = [
    "RefreshFamily",
    "RefreshToken",
    "LoginChallenge",
    "CompletionRecoveryChallenge",
    "CompletionSessionIssuance",
    "OnboardingCompletion",
    "OnboardingBinding",
    "MfaFactor",
    "MfaSessionProof",
    "RecoveryBundle",
    "RecoveryCode",
    "WalletPin",
    "KycAsset",
    "KycCase",
    "KycReview",
    "KycTaxPinReview",
    "FactorRecoveryCase",
    "FactorRecoveryEnrollment",
    "FactorRecoveryEvidence",
    "FactorRecoveryReview",
    "ContributionExtensionRequest",
    "ContributionCloseoutRequest",
    "Profile",
    "ProfileAvatar",
    "OnboardingProgress",
    "VerifiedPerson",
    "IdentityPersonBinding",
    "IdentityLinkRequest",
    "IdentityPersonEvent",
    "AdminAssignment",
    "ExecutiveAppointment",
    "ConsentEvidence",
    "CurrentLegal",
    "LegalDocument",
    "Invitation",
    "RegistrationReceipt",
    "EmailVerificationChallenge",
    "EmailDelivery",
    "ResendWebhookEvent",
    "NotificationInboxItem",
    "RateLimitBucket",
    "AuditRecord",
    "BootstrapReservation",
    "Identity",
    "IdentitySession",
    "IdempotencyRecord",
    "DurableJob",
    "DurableSchedule",
    "Membership",
    "MembershipTransfer",
    "MembershipTransferVote",
    "GroupPlacementRequest",
    "Organization",
    "OutboxEvent",
    "PasswordCredential",
    "PasswordResetChallenge",
    "PlatformGrant",
    "FinanceAccount",
    "FinanceJournalBatch",
    "FinanceJournalEntry",
    "FinanceWallet",
    "WelfareFundProposal",
    "WelfareFund",
    "WelfareContribution",
    "WelfareSettlement",
    "WelfareResidualTerms",
    "WelfareUseCase",
    "WelfareUseDecision",
    "WelfareProposalEvidence",
    "WelfareUseEvidence",
    "WelfareUseEvidenceRead",
    "FinanceWalletBalance",
    "FinanceWithdrawalDestination",
    "FinanceHold",
    "FinanceInvestmentDraft",
    "FinanceInvestmentOpportunity",
    "FinanceInvestmentVersion",
    "FinanceReconciliationFinding",
    "FinanceProviderPayoutCostPosting",
    "FinanceProviderStatementBatch",
    "FinanceProviderStatementCase",
    "FinanceProviderStatementLine",
    "FinanceProviderStatementReference",
    "FinanceProviderStatementRun",
    "FinanceProviderStatementResult",
    "FinanceFixedDeposit",
    "FinanceFixedDepositRollover",
    "FinanceSavingsAccount",
    "OrganizationSavingsMemberContribution",
    "OrganizationSavingsWalletMovement",
    "OrganizationSavingsWalletMovementDecision",
    "FinanceShareCapitalPurchase",
    "FinanceShareCapitalDividendDeclaration",
    "CapitalCaseEvidence",
    "CapitalCaseEvidenceRead",
    "FinanceShareCapitalDividendEntitlement",
    "FinanceShareCapitalDividendFunding",
    "FinanceShareCapitalDividendPayment",
    "FinanceShareCapitalIssuance",
    "FinanceShareCapitalIssuanceConfirmation",
    "FinanceShareCapitalIssuerApproval",
    "FinanceShareCapitalIssuerTerms",
    "FinanceShareCapitalRedemptionDecision",
    "FinanceShareCapitalRedemptionLot",
    "FinanceShareCapitalRedemptionQuote",
    "FinanceCapitalRedemptionFunding",
    "FinanceCapitalRedemptionFundingVote",
    "FinanceCapitalRedemptionPosting",
    "FinanceLoanProductPolicy",
    "FinanceLoanApplication",
    "FinanceLoanGuaranteeDecision",
    "FinanceLoanGuaranteeOffer",
    "FinanceLoanGuaranteeWithdrawal",
    "FinanceLoan",
    "FinanceFeePolicy",
    "FinanceApprovalPolicy",
    "FinanceApprovalTier",
    "FinanceCboSubscriptionPolicy",
    "FinanceDebitLimitPolicy",
    "FinanceCboSubscription",
    "FinanceCboSubscriptionNotice",
    "FinanceCboSubscriptionObligation",
    "FinanceCboSubscriptionPayment",
    "FinanceCboSubscriptionReceipt",
    "FinanceGrowContributionMandate",
    "FinanceGrowContributionObligation",
    "FinanceGrowContributionSchedule",
    "FinanceGrowProgram",
    "GrowMatchingClaim",
    "GrowMatchingClaimFile",
    "GrowMatchingGrantApproval",
    "GrowMatchingGrantSettlement",
    "GrowMatchingBudget",
    "GrowMatchingBudgetDecision",
    "GrowMatchingBudgetIntent",
    "GrowMatchingBudgetPosting",
    "GrowMatchingMilestone",
    "GrowMatchingVerification",
    "FinanceGrowProgramEnrollment",
    "FinanceGrowProgramProposal",
    "FinanceGrowProgramTermsAcceptance",
    "FinanceGrowProgramVersion",
    "FinanceGrowSavingsCustody",
    "FinanceGrowSavingsFunding",
    "FinanceEligibilityPolicy",
    "FinanceEligibilityMemberSnapshot",
    "FinanceActivationFee",
    "FinanceActivationFeePayment",
    "FinanceActivationFeeRecovery",
    "FinanceQuote",
    "FinanceQuoteAllocation",
    "FinanceEmergencyReview",
    "FinanceEmergencyReviewScope",
    "FinanceRequest",
    "FinanceRequestAllocation",
    "FinanceMemberTransferPosting",
    "FinanceTransferDispute",
    "FinanceTransferDisputeConsent",
    "FinanceTransferDisputeReview",
    "FinanceTransferDisputeRevocation",
    "FinanceTransferDisputeScope",
    "FinanceTransferDisputeSettlement",
    "FinanceApprovalDecision",
    "FinanceDepositCallbackReceipt",
    "FinanceDepositIntent",
    "FinancePayoutIntent",
    "FinanceExitPayoutFailure",
    "FinanceExitPayoutSettlement",
    "FinancePayoutReversalIntent",
    "FinancePayoutReversalEvent",
    "FinanceProviderEvent",
    "FinanceStatusQuery",
    "ContributionObligation",
    "FinanceGroupGovernanceCase",
    "FinanceGroupGovernanceVote",
    "FinanceGroupPenaltyAssessment",
    "FinanceGroupPenaltyPayment",
    "FinanceGroupPenaltyPolicyProposal",
    "FinanceGroupPenaltyPolicyVersion",
    "FinanceGroupPenaltyPolicyVote",
    "FinanceGroupPenaltyRotationPolicy",
    "FinanceGroupPenaltyResolution",
    "FinanceGroupPenaltyWaiver",
    "ContributionPayment",
    "ContributionSubscription",
    "ContributionReminder",
    "ContributionProgram",
    "ContributionCycle",
    "ContributionCycleParticipation",
    "ContributionCycleReminder",
    "CollectiveGoalEvidence",
    "CollectiveGoalPlan",
    "CollectiveGoalPlanVote",
    "CollectiveGoalInstallment",
    "CollectiveGoalInstallmentDecision",
    "CollectiveGoalInstallmentSettlement",
    "CollectiveGoalResidualCase",
    "CollectiveGoalResidualSettlement",
    "CollectiveGoalResidualVote",
    "ContributionGoalContinuation",
    "ContributionGoalException",
    "ContributionGoalTranche",
    "ContributionGoalWithdrawal",
    "ContributionGoalWithdrawalQuota",
    "ContributionParticipation",
    "ContributionEscrowAccount",
    "ContributionPaymentAllocation",
    "ContributionPaymentCommand",
    "ContributionPayout",
    "ContributionRefund",
    "MerryGoRoundCboGuaranteeAssent",
    "MerryGoRoundCboGuaranteeDelivery",
    "MerryGoRoundCboGuaranteeCommitment",
    "MerryGoRoundCboGuaranteeVote",
    "MerryGoRoundObligationAllocation",
    "MerryGoRoundDisciplineCase",
    "MerryGoRoundDisciplineDecision",
    "MerryGoRoundDisciplineNotice",
    "MerryGoRoundDisciplineResponse",
    "MerryGoRoundDisciplineRosterSeal",
    "MerryGoRoundDisciplineVote",
    "MerryGoRoundRecoveryAttempt",
    "MerryGoRoundCboGuaranteeInstallment",
    "MerryGoRoundCboGuaranteeRepayment",
    "MerryGoRoundCboGuaranteeUse",
    "MerryGoRoundSavingsRecoveryApplication",
    "MerryGoRoundRecoveryMandate",
    "MerryGoRoundRecoveryNotice",
    "MerryGoRoundRecoveryVisibility",
    "MerryGoRoundSavingsRecoveryMandate",
    "MerryGoRoundSavingsRecoveryNotice",
    "MerryGoRoundRecipient",
    "MerryGoRoundAllocationReversal",
    "MerryGoRoundCboGuaranteeVoid",
    "MerryGoRoundEnrollment",
    "MerryGoRoundReversalApproval",
    "MerryGoRoundReversalCase",
    "MerryGoRoundRound",
    "MerryGoRoundTermsNotice",
    "MerryGoRoundTermsOutcome",
    "MerryGoRoundTermsProposal",
    "MerryGoRoundTermsVote",
    "MerryGoRoundVoluntaryExit",
    "MerryGoRoundWalletMandate",
    "SupportCase",
    "SupportCaseMessage",
]
