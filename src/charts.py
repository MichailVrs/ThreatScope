"""Графики для отчёта ThreatScope. Данные берём из тех же полей, что и в JSON."""

from pathlib import Path

from matplotlib.figure import Figure
from matplotlib.ticker import MaxNLocator


INK = "#162C44"
MUTED = "#50657A"
TEAL = "#007D79"
COLORS = {
    "Низкий": "#158477",
    "Средний": "#E8AE37",
    "Высокий": "#DF702C",
    "Критический": "#B83455",
    "Нет отчёта VT": "#94A3B8",
}


def chart_frame(report: dict, title: str, subtitle: str) -> Figure:
    """Общий заголовок и подпись источника для обоих изображений."""
    figure = Figure(figsize=(10, 5.6), dpi=150, facecolor="white")
    figure.text(0.06, 0.91, "THREATSCOPE", color=TEAL, weight="bold", size=11)
    figure.text(0.06, 0.81, title, size=22, weight="bold", color=INK)
    figure.text(0.06, 0.745, subtitle, size=12, color=MUTED)
    mode = "Учебные ответы VirusTotal" if report["virustotal_mode"] == "sample" else "Режим API VirusTotal"
    figure.text(0.06, 0.055, "Источник событий — Suricata EVE", size=10, color=MUTED)
    figure.text(0.94, 0.055, mode, ha="right", size=10, color=MUTED)
    return figure


def plot_top_ips(report: dict, path: Path) -> None:
    """Сравнить до пяти IP с наибольшим числом запросов за весь период."""
    top = report["top_ips"]
    total = report["totals"]["dns_requests"]
    figure = chart_frame(report, "DNS-запросы по IP-адресам",
                         f"Всего запросов за период — {total}. Показано адресов — {len(top)}.")
    if top:
        wide_labels = max(map(len, top)) > 16
        left = 0.45 if wide_labels else 0.23
        ax = figure.add_axes([left, 0.23, 0.93 - left, 0.44])
        ax.set_xlabel("Количество DNS-запросов", labelpad=8, fontsize=11, color=INK)
        ax.set_ylabel("IP-адрес отправителя", labelpad=12, fontsize=11, color=INK)
        values = list(top.values())
        bars = ax.barh(list(top), values, height=0.56, color=TEAL)
        if len(top) == 1:
            ax.set_ylim(-1.5, 1.5)  # Оставить отступы вокруг единственного столбца.
        ax.invert_yaxis()
        ax.set_xlim(0, max(values) * 1.14)
        ax.xaxis.set_major_locator(MaxNLocator(nbins=6, integer=True))
        ax.set_axisbelow(True)
        ax.grid(axis="x", color="#E1E9EE")
        ax.spines[:].set_visible(False)
        ax.tick_params(length=0, pad=9, colors=MUTED)
        ax.tick_params(axis="y", labelsize=10 if wide_labels else 13, colors=INK)
        ax.bar_label(bars, padding=8, size=13, weight="bold", color=INK)
    else:
        figure.text(0.5, 0.42, "В журнале нет DNS-запросов", ha="center", size=16, color=MUTED)
    figure.savefig(path)


def plot_risk_distribution(report: dict, path: Path) -> None:
    """Показать число оценок по уровням, выделив неполные данные отдельно."""
    counts = report["risk_distribution"].copy()
    total = report["totals"]["assessments"]
    if report["totals"]["incomplete"]:
        counts["Нет отчёта VT"] = report["totals"]["incomplete"]
    figure = chart_frame(report, "Распределение по уровням риска",
                         "Каждая оценка относится к одному IP-адресу за одну минуту.")
    ax = figure.add_axes([0.05, 0.115, 0.37, 0.58])
    ax.pie(list(counts.values()), colors=[COLORS[name] for name in counts],
           startangle=90, counterclock=False, wedgeprops={"width": 0.30, "edgecolor": "white", "lw": 2})
    ax.text(0, 0.06, str(total), ha="center", va="center", fontsize=26, weight="bold", color=INK)
    ax.text(0, -0.22, "всего оценок", ha="center", fontsize=10, color=MUTED)
    for x, label in [(0.51, "Категория"), (0.80, "Оценок"), (0.93, "Доля")]:
        figure.text(x, 0.61, label, ha="left" if x == 0.51 else "right", size=11, color=MUTED)
    for i, (name, count) in enumerate(counts.items()):
        y = 0.515 - i * 0.085
        figure.text(0.47, y, "●", color=COLORS[name], size=14)
        figure.text(0.51, y, name, size=13, color=INK)
        figure.text(0.80, y, str(count), ha="right", size=13, weight="bold", color=INK)
        share = f"{count / total:.1%}".replace(".0%", "%").replace(".", ",")
        figure.text(0.93, y, share, ha="right", size=13, color=MUTED)
    figure.savefig(path)
