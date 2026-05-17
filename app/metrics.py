from __future__ import annotations

from collections import Counter


class Metrics:
    def __init__(self) -> None:
        self.redactions_by_type: Counter[str] = Counter()
        self.reveal_success = 0
        self.reveal_failure = 0
        self.redact_requests = 0
        self.total_tokens_redacted = 0

    def record_redact(self, tokens_by_type: Counter[str], token_count: int) -> None:
        self.redact_requests += 1
        self.total_tokens_redacted += token_count
        self.redactions_by_type.update(tokens_by_type)

    def record_reveal_success(self) -> None:
        self.reveal_success += 1

    def record_reveal_failure(self) -> None:
        self.reveal_failure += 1

    def snapshot(self) -> dict[str, object]:
        average = 0.0
        if self.redact_requests:
            average = self.total_tokens_redacted / self.redact_requests
        return {
            "redactions_by_type": dict(self.redactions_by_type),
            "reveal_success": self.reveal_success,
            "reveal_failure": self.reveal_failure,
            "average_tokens_redacted_per_request": average,
        }
