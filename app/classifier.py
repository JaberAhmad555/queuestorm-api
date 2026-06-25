import re
from dataclasses import dataclass
from typing import Iterable

from .models import CaseType, Department, Severity, TicketRequest, TicketResponse


@dataclass(frozen=True)
class MatchRule:
    case_type: CaseType
    keywords: tuple[str, ...]
    severity: Severity
    department: Department
    confidence: float


RULES: tuple[MatchRule, ...] = (
    MatchRule(
        CaseType.phishing_or_social_engineering,
        (
            "otp", "pin", "password", "passcode", "verification code", "cvv",
            "card number", "scam", "fraud", "phishing", "someone called",
            "asked my", "account locked", "bkash agent", "agent asked",
            "ওটিপি", "পিন", "পাসওয়ার্ড", "প্রতার", "ভেরিফিকেশন কোড",
        ),
        Severity.critical,
        Department.fraud_risk,
        0.93,
    ),
    MatchRule(
        CaseType.wrong_transfer,
        (
            "wrong number", "wrong recipient", "wrong account", "wrong wallet",
            "sent to wrong", "mistakenly sent", "accidentally sent", "wrongly sent",
            "ভুল নম্বর", "ভুল নাম্বার", "ভুল একাউন্ট", "ভুলে পাঠিয়েছি",
        ),
        Severity.high,
        Department.dispute_resolution,
        0.90,
    ),
    MatchRule(
        CaseType.payment_failed,
        (
            "payment failed", "transaction failed", "failed but", "balance deducted",
            "money deducted", "amount deducted", "charged but", "did not go through",
            "pending transaction", "পেমেন্ট ফেল", "টাকা কেটে", "কেটে নিয়েছে",
        ),
        Severity.high,
        Department.payments_ops,
        0.88,
    ),
    MatchRule(
        CaseType.refund_request,
        (
            "refund", "return my money", "money back", "cancel transaction",
            "changed my mind", "reverse this", "রিফান্ড", "টাকা ফেরত",
        ),
        Severity.low,
        Department.customer_support,
        0.84,
    ),
)

AMOUNT_PATTERN = re.compile(r"(?:bdt|tk|taka|৳)?\s*([0-9][0-9,]*)\s*(?:bdt|tk|taka|৳)?", re.IGNORECASE)
DANGEROUS_SUMMARY_WORDS = ("share pin", "share otp", "share password", "full card number")


def _clean(text: str) -> str:
    return " ".join(text.lower().strip().split())


def _contains_any(text: str, keywords: Iterable[str]) -> bool:
    return any(keyword in text for keyword in keywords)


def _extract_amount(original_message: str) -> str | None:
    match = AMOUNT_PATTERN.search(original_message)
    if not match:
        return None
    return match.group(1).replace(",", "")


def _summary_for(case_type: CaseType, message: str) -> str:
    amount = _extract_amount(message)

    if case_type == CaseType.phishing_or_social_engineering:
        return "Customer reports a suspicious contact or request for sensitive account information."

    if case_type == CaseType.wrong_transfer:
        if amount:
            return f"Customer reports sending {amount} BDT to the wrong recipient and requests help with recovery."
        return "Customer reports sending money to the wrong recipient and requests help with recovery."

    if case_type == CaseType.payment_failed:
        if amount:
            return f"Customer reports a failed payment involving {amount} BDT and possible balance deduction."
        return "Customer reports a failed payment and possible balance deduction."

    if case_type == CaseType.refund_request:
        return "Customer is requesting a refund or reversal for a transaction."

    return "Customer reports a general support issue that does not match the main financial risk categories."


def _make_safe(summary: str) -> str:
    lowered = summary.lower()
    if any(bad in lowered for bad in DANGEROUS_SUMMARY_WORDS):
        return "Customer reports a sensitive account security issue that needs careful review."
    return summary


def classify_ticket(ticket: TicketRequest) -> TicketResponse:
    text = _clean(ticket.message)

    for rule in RULES:
        if _contains_any(text, rule.keywords):
            summary = _make_safe(_summary_for(rule.case_type, ticket.message))
            return TicketResponse(
                ticket_id=ticket.ticket_id,
                case_type=rule.case_type,
                severity=rule.severity,
                department=rule.department,
                agent_summary=summary,
                human_review_required=(
                    rule.severity == Severity.critical
                    or rule.case_type == CaseType.phishing_or_social_engineering
                ),
                confidence=rule.confidence,
            )

    return TicketResponse(
        ticket_id=ticket.ticket_id,
        case_type=CaseType.other,
        severity=Severity.low,
        department=Department.customer_support,
        agent_summary=_make_safe(_summary_for(CaseType.other, ticket.message)),
        human_review_required=False,
        confidence=0.65,
    )
