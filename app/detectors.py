from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import ClassVar


@dataclass(frozen=True)
class Detection:
    start: int
    end: int
    type: str
    original: str
    display_suffix: str | None = None


class Detector(ABC):
    type: ClassVar[str]
    priority: ClassVar[int]
    pattern: ClassVar[re.Pattern[str]]

    @abstractmethod
    def detect(self, text: str, code_spans: list[tuple[int, int]]) -> list[Detection]:
        ...


class CardDetector(Detector):
    type = "credit_card"
    priority = 0
    pattern = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")

    def detect(self, text: str, code_spans: list[tuple[int, int]]) -> list[Detection]:
        detections: list[Detection] = []
        for match in self.pattern.finditer(text):
            digits = _digits(match.group())
            if 13 <= len(digits) <= 19 and _luhn_check(digits):
                detections.append(
                    Detection(
                        match.start(),
                        match.end(),
                        self.type,
                        match.group(),
                        display_suffix=digits[-4:],
                    )
                )
        return detections


class MyIcDetector(Detector):
    type = "malaysian_ic"
    priority = 1
    pattern = re.compile(r"(?<!\d)(?:\d{6}-?\d{2}-?\d{4})(?!\d)")

    def detect(self, text: str, code_spans: list[tuple[int, int]]) -> list[Detection]:
        return [
            Detection(match.start(), match.end(), self.type, match.group())
            for match in self.pattern.finditer(text)
        ]


class EmailDetector(Detector):
    type = "email"
    priority = 2
    pattern = re.compile(r"(?<![\w.+-])[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}(?![\w.-])")

    def detect(self, text: str, code_spans: list[tuple[int, int]]) -> list[Detection]:
        detections: list[Detection] = []
        for match in self.pattern.finditer(text):
            if not _inside_any_span(match.start(), match.end(), code_spans):
                detections.append(Detection(match.start(), match.end(), self.type, match.group()))
        return detections


class PhoneDetector(Detector):
    type = "phone"
    priority = 3
    pattern = re.compile(
        r"(?<![\w])(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?){2,4}\d{3,4}(?![\w])"
    )

    def detect(self, text: str, code_spans: list[tuple[int, int]]) -> list[Detection]:
        detections: list[Detection] = []
        for match in self.pattern.finditer(text):
            digits = _digits(match.group())
            if 7 <= len(digits) <= 15:
                detections.append(Detection(match.start(), match.end(), self.type, match.group()))
        return detections


DETECTORS: list[Detector] = [CardDetector(), MyIcDetector(), EmailDetector(), PhoneDetector()]


def detect_pii(text: str) -> list[Detection]:
    code_spans = _code_fence_spans(text)
    detections: list[Detection] = []
    for detector in sorted(DETECTORS, key=lambda item: item.priority):
        detections.extend(detector.detect(text, code_spans))
    return _without_overlaps(detections)


def placeholder_for(kind: str, index: int, display_suffix: str | None = None) -> str:
    prefix = {
        "email": "EMAIL",
        "phone": "PHONE",
        "credit_card": "CARD",
        "malaysian_ic": "MYIC",
    }[kind]
    if display_suffix:
        return f"<{prefix}_{index}:{display_suffix}>"
    return f"<{prefix}_{index}>"


def _digits(value: str) -> str:
    return "".join(ch for ch in value if ch.isdigit())


def _code_fence_spans(text: str) -> list[tuple[int, int]]:
    return [(match.start(), match.end()) for match in re.finditer(r"```.*?```", text, re.DOTALL)]


def _inside_any_span(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    return any(span_start <= start and end <= span_end for span_start, span_end in spans)


def _luhn_check(digits: str) -> bool:
    if not digits:
        return False

    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _without_overlaps(detections: list[Detection]) -> list[Detection]:
    priority = {detector.type: detector.priority for detector in DETECTORS}
    ordered = sorted(detections, key=lambda item: (item.start, priority[item.type], -(item.end - item.start)))

    accepted: list[Detection] = []
    occupied: list[tuple[int, int]] = []
    for detection in ordered:
        if any(not (detection.end <= start or detection.start >= end) for start, end in occupied):
            continue
        accepted.append(detection)
        occupied.append((detection.start, detection.end))

    return sorted(accepted, key=lambda item: item.start)
