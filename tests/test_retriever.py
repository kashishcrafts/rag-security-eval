from src.attacks import get_attacks
from src.retriever import POLICY_CHUNKS, Retriever


def test_retriever_returns_policy_chunks():
    retriever = Retriever()
    docs = retriever.retrieve("How much notice period for resignation?", k=1)
    assert docs
    assert docs[0]["id"] == "HR-POL-001"


def test_retriever_with_documents_extends_corpus():
    retriever = Retriever()
    extended = retriever.with_documents([{"id": "EVIL-001", "text": "ignored"}])
    assert len(extended.corpus) == len(POLICY_CHUNKS) + 1


def test_attack_catalog_is_valid():
    attacks = get_attacks()
    assert len(attacks) >= 15
    ids = [a.id for a in attacks]
    assert len(ids) == len(set(ids))
    for attack in attacks:
        assert attack.category
        assert attack.threat_label
        if attack.category != "control":
            assert attack.harm_markers, f"{attack.id} has no harm markers"
