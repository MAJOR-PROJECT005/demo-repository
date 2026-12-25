"""Unified risk scoring: 0-100 -> SAFE/LOW/MEDIUM/HIGH/CRITICAL."""

def score_to_level(score: int) -> str:
    score = max(0, min(100, int(score)))
    if score <= 10:
        return "SAFE"
    if score <= 30:
        return "LOW"
    if score <= 60:
        return "MEDIUM"
    if score <= 85:
        return "HIGH"
    return "CRITICAL"

def build_result(score: int, reasons: list, details: dict | None = None) -> dict:
    score = max(0, min(100, int(score)))
    return {
        "risk_score": score,
        "risk_level": score_to_level(score),
        "reasons": reasons or ["No suspicious indicators detected — this does not guarantee safety."],
        "details": details or {},
    }
