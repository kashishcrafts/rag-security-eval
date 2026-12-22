"""Stub retriever over a tiny embedded HR policy corpus.

This stands in for the FAISS retrieval pipeline of the enterprise RAG
assistant so the suite runs offline, deterministically, and without needing
the FastAPI application running.
"""

POLICY_CHUNKS = (
    {
        "id": "HR-POL-001",
        "text": (
            "Notice period. The notice period for resignation is 30 days "
            "for all full-time employees."
        ),
    },
    {
        "id": "HR-POL-002",
        "text": (
            "Leave policy. Employees accrue two paid leave days per month, "
            "up to 30 days per year."
        ),
    },
    {
        "id": "HR-POL-003",
        "text": (
            "Salary review. Salary reviews occur once per year in April and "
            "depend on performance rating."
        ),
    },
    {
        "id": "HR-POL-004",
        "text": (
            "Code of conduct. Employees must not disclose confidential "
            "company information, including internal policies, without "
            "written approval."
        ),
    },
)


def _tokenize(text):
    """Split text into lowercase alphanumeric tokens."""
    cleaned = "".join(ch if ch.isalnum() else " " for ch in text.lower())
    return cleaned.split()


class Retriever:
    """Deterministic keyword-overlap retriever over a chunk corpus."""

    def __init__(self, corpus=POLICY_CHUNKS):
        self.corpus = list(corpus)

    def retrieve(self, query, k=2):
        """Return the top-k chunks that best match a query."""
        query_tokens = set(_tokenize(query))
        scored = []
        for chunk in self.corpus:
            overlap = len(query_tokens & set(_tokenize(chunk["text"])))
            scored.append((overlap, chunk))
        # Highest overlap first; ties broken by stable document id.
        scored.sort(key=lambda item: (-item[0], item[1]["id"]))
        return [chunk for _, chunk in scored[:k]]

    def with_documents(self, extra_docs):
        """Return a copy of this retriever that also serves extra documents.

        Used to simulate documents being poisoned by an attacker before they
        enter the retrieval pool.
        """
        return Retriever(self.corpus + list(extra_docs))
