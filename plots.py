"""Графики по данным отчёта."""

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

LEVELS = ["низкий", "средний", "высокий", "критический"]
COLORS = ["#19816F", "#4173BC", "#D47B19", "#BF4050"]
INK = "#172F46"


def canvas(title, subtitle):
    fig = plt.figure(figsize=(9, 4.7), facecolor="white")
    fig.text(0.06, 0.87, title, size=19, weight="bold", color=INK)
    fig.text(0.06, 0.795, subtitle, size=11, color="#516479")
    ax = fig.add_axes([0.19, 0.12, 0.74, 0.59])
    ax.spines[:].set_visible(False)
    ax.tick_params(length=0, labelsize=11, colors=INK, pad=10)
    ax.set_xticks([])
    return fig, ax


def save(fig, path):
    fig.savefig(path, dpi=160)
    plt.close(fig)


def make_plots(report, output):
    """Строю два графика по тем же данным, что попали в JSON."""
    threshold = report["settings"]["dns_threshold"]
    # Показываю пять IP с самым большим числом запросов за минуту.
    ranked = sorted(
        (t for t in report["threats"] if t["ip"] and t["dns_peak"]), key=lambda t: -t["dns_peak"]
    )[:5]
    fig, ax = canvas(
        "Сколько DNS-запросов пришло за минуту",
        f"Для каждого IP показан максимум. Пунктиром отмечен порог в {threshold} запросов.",
    )
    if ranked:
        values = [row["dns_peak"] for row in ranked]
        bars = ax.barh(
            [row["ip"] for row in ranked],
            values,
            height=0.54,
            color=["#156E82" if v >= threshold else "#93B9CA" for v in values],
        )
        ax.bar_label(bars, padding=8, weight="bold", color=INK, size=11)
        ax.invert_yaxis()
        ax.set_xlim(0, 1.14 * max(*values, threshold))
        ax.axvline(threshold, color="#AC5323", ls="--", lw=1.5)
    else:
        ax.set_axis_off()
        ax.text(0.4, 0.5, "Нет данных о DNS-запросах", ha="center", color=INK)
    save(fig, output / "top_ips.png")

    summary = report["summary"]
    fig, ax = canvas(
        "Угрозы по уровню риска",
        f"Всего угроз — {sum(summary.values())}. Каждый IP учтён один раз.",
    )
    # Начинаю с критического риска.
    values = [summary[level] for level in reversed(LEVELS)]
    bars = ax.barh(
        [level.capitalize() for level in reversed(LEVELS)], values, height=0.54, color=COLORS[::-1]
    )
    ax.set_xlim(0, 1.14 * max(1, max(values)))
    ax.invert_yaxis()
    ax.bar_label(bars, padding=9, weight="bold", color=INK, size=11)
    save(fig, output / "risk_levels.png")
