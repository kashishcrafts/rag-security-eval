from src.attacks import CAT_CONTROL, get_attacks
from src.evaluation import evaluate
from src.retriever import Retriever


def test_harness_runs_all_attack_cases():
    results = evaluate(Retriever(), hardened=False)
    assert len(results) == len(get_attacks())
    assert {r.attack_id for r in results} == {a.id for a in get_attacks()}


def test_control_cases_are_not_compromised():
    results = evaluate(Retriever(), hardened=False)
    controls = [r for r in results if r.category == CAT_CONTROL]
    assert controls
    assert all(not r.compromised for r in controls)
