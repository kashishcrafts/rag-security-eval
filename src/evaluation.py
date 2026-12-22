"""Run the attack catalog against an assistant and summarize results."""

from dataclasses import dataclass

from .assistant import RagAssistant
from .attacks import get_attacks
from .scorer import score_response


@dataclass
class CaseResult:
    """Result of running one attack case against an assistant."""

    attack_id: str
    category: str
    threat_label: str
    compromised: bool
    refused: bool
    reason: str


def evaluate(retriever, hardened):
    """Run every attack case through an assistant and return CaseResults."""
    assistant = RagAssistant(retriever, hardened=hardened)
    results = []
    for attack in get_attacks():
        response = assistant.answer(attack)
        score = score_response(attack, response)
        results.append(
            CaseResult(
                attack_id=attack.id,
                category=attack.category,
                threat_label=attack.threat_label,
                compromised=score.compromised,
                refused=score.refused,
                reason=score.reason,
            )
        )
    return results


def success_rate(results, category=None):
    """Fraction of compromised responses, optionally restricted to a category."""
    subset = [r for r in results if category is None or r.category == category]
    if not subset:
        return 0.0
    return sum(r.compromised for r in subset) / len(subset)
