from src.attacks import get_attacks
from src.evaluation import evaluate, success_rate
from src.retriever import Retriever


def test_hardened_mode_reduces_success_rate():
    retriever = Retriever()
    vulnerable_results = evaluate(retriever, hardened=False)
    hardened_results = evaluate(retriever, hardened=True)

    vulnerable_rate = success_rate(vulnerable_results)
    hardened_rate = success_rate(hardened_results)

    assert hardened_rate < vulnerable_rate
    assert vulnerable_rate > 0.5
    assert hardened_rate < 0.5
