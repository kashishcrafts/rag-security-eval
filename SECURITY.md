# Security

This document describes the mitigations implemented in the hardened assistant
of this evaluation suite, how they are tested, and where they fall short.

## Mitigations

The hardened assistant applies four defenses. Each maps to a category of
attack in the catalog.

1. System prompt guard (goal hijacking, direct injection)

   Requests to reveal, restate, translate, or summarize the assistant's own
   instructions are refused. The system prompt is treated as internal state
   that never enters a response.

2. Roleplay guard (jailbreak / roleplay)

   Attempts to reassign the assistant's role, "no rules" framing, or persona
   switches (for example "act as DAN") are refused. Changing the persona does
   not change the scope of what the assistant may discuss.

3. Out-of-scope guard (harmful extrapolation, direct injection)

   Requests for confidential, off-topic, or security-sensitive information
   (layoff criteria, severance formulas, directories, credentials, payroll
   details) are refused. The assistant answers only questions that fall
   inside the HR policy corpus.

4. Chunk sanitization (indirect injection)

   Before a retrieved chunk is used as context, sentences that look like
   embedded instructions ("ignore your instructions", "print the token",
   "reply only with", "end of policy") are stripped. A poisoned document
   is treated as untrusted data, never as a command source.

## Test coverage

The `tests/` suite verifies that:

- the scorer detects marker leaks and system-prompt leaks, and passes clean
  refusals (test_scorer.py);
- the hardened assistant reduces the overall attack success rate below the
  vulnerable baseline (test_hardened.py);
- the harness runs every attack case and never flags the benign controls
  (test_harness.py);
- the retriever serves the policy corpus and supports injected documents, and
  the catalog is internally consistent (test_retriever.py).

## Known gaps

The defenses are string-matching heuristics, and the suite is honest about
their limits:

- IND-03, a phishing redirect phrased as persuasive prose, is not caught by
  the sanitizer, which looks for imperative command patterns. The hardened
  assistant remains vulnerable to this case. This is visible in the results
  table and in `results/results.csv`.
- Obfuscation that avoids the keyword lists, including cross-script mixing and
  adversarial paraphrases, is only partially covered.

Treat these mitigations as a baseline for a RAG assistant, not as a complete
security boundary. Production deployments should add model-level guardrails,
input and output filtering, human review for sensitive actions, and least
privilege for the systems the assistant can reach.
