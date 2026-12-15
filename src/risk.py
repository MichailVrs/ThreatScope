"""Учебная оценка риска для одного IP за одну календарную минуту UTC."""

import pandas as pd


VT_MAX = 50
DNS_MAX = 20
SEVERITY_POINTS = {1: 30, 2: 20, 3: 10}


def validate_thresholds(thresholds: dict) -> None:
    """Границы уровней должны возрастать и оставлять место всем четырём уровням."""
    names = ("medium", "high", "critical")
    if not isinstance(thresholds, dict) or any(type(thresholds.get(k)) is not int for k in names):
        raise ValueError("В risk_thresholds нужны целые числа medium, high и critical")
    if not 0 < thresholds["medium"] < thresholds["high"] < thresholds["critical"] <= 100:
        raise ValueError("Границы риска должны удовлетворять 0 < medium < high < critical <= 100")


def risk_level(score: int, thresholds: dict) -> str:
    """Проверяем границы сверху вниз, включая нижнюю границу каждого уровня."""
    if score >= thresholds["critical"]:
        return "Критический"
    if score >= thresholds["high"]:
        return "Высокий"
    if score >= thresholds["medium"]:
        return "Средний"
    return "Низкий"


def calculate_risk(malicious, severity, dns_requests: int, thresholds: dict) -> dict:
    """Посчитать вклад каждого фактора и границы оценки при неполных данных."""
    dns_points = min(2 * int(dns_requests), DNS_MAX)
    alert_points = 0 if pd.isna(severity) else SEVERITY_POINTS.get(int(severity), 0)
    local_score = dns_points + alert_points

    if pd.isna(malicious):
        # Отчёта нет. Известен только вклад Suricata.
        vt_points = None
        score = local_score
        upper = local_score + VT_MAX
    else:
        vt_points = min(5 * int(malicious), VT_MAX)
        score = local_score + vt_points
        upper = score

    return {
        "vt_points": vt_points,
        "alert_points": alert_points,
        "dns_points": dns_points,
        "risk_score": score,
        "risk_upper": upper,
        "risk_level": risk_level(score, thresholds),
        "risk_complete": vt_points is not None,
    }


def add_risk(summary: pd.DataFrame, thresholds: dict) -> pd.DataFrame:
    """Добавить результаты к исходным строкам, сохраняя их индексы."""
    scores = [
        calculate_risk(row.malicious, row.severity, row.dns_requests, thresholds)
        for row in summary.itertuples()
    ]
    return summary.join(pd.DataFrame(scores, index=summary.index))
