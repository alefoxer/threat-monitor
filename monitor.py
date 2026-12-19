"""Учебный мониторинг угроз. Запуск: python monitor.py --help."""

import argparse
import json
import logging
import smtplib
import ssl
from bisect import bisect_right
from email.message import EmailMessage
from pathlib import Path

from plots import LEVELS, make_plots
from sources import CVE, ROOT, enrich, load_events

logger = logging.getLogger(__name__)


def score_risk(alerts, peak, records, threshold):
    points = {
        "alerts": min(30, 10 * alerts),
        "dns": min(30, 15 * peak // threshold),
        "vulnerability": max(
            (int(4 * (r["cvss"] or 0) + 10 * (r["epss"] or 0)) for r in records), default=0
        ),
    }
    return min(100, sum(points.values())), points


def analyze(events, info, config):
    findings = []
    observed = set()
    threshold = config["dns_threshold"]

    def add(ip, alerts, peak, cves, reasons):
        score, points = score_risk(alerts, peak, [info[c] for c in cves], threshold)
        level = LEVELS[bisect_right(config["risk_thresholds"], score)]
        findings.append(
            {
                "ip": ip,
                "alerts": alerts,
                "dns_peak": peak,
                "cves": cves,
                "reasons": reasons,
                "points": points,
                "risk_score": score,
                "risk_level": level,
            }
        )

    for ip, group in events.groupby("ip"):
        alerts = int((group["kind"] == "alert").sum())
        counts = group.loc[group["kind"] == "dns", "minute"].value_counts()
        peak = int(counts.max()) if not counts.empty else 0
        cves = sorted({c for values in group["cves"] for c in values})
        observed.update(cves)
        reasons = []
        if alerts:
            reasons.append("Срабатывание Suricata")
        if peak >= threshold:
            reasons.append("Частые DNS-запросы")
        if any(info[c]["high_cvss"] for c in cves):
            reasons.append("Высокий CVSS")
        if reasons:
            add(ip, alerts, peak, cves, reasons)

    # Контрольный список проверяется и при отсутствии лога. IP ему не приписываем.
    for cve in sorted(set(info) - observed):
        if info[cve]["high_cvss"]:
            add(None, 0, 0, [cve], ["Высокий CVSS в контрольном списке"])
    return sorted(findings, key=lambda row: -row["risk_score"])


def notify(message, smtp, timeout):
    if not all(smtp.get(k) for k in ("host", "user", "password", "recipient")):
        logger.info("Имитация email: %s", message)
        return "email_simulated"
    try:
        letter = EmailMessage()
        letter["From"] = smtp["user"]
        letter["To"] = smtp["recipient"]
        letter["Subject"] = "Мониторинг угроз"
        letter.set_content(message)
        with smtplib.SMTP_SSL(
            smtp["host"],
            smtp.get("port", 465),
            timeout=timeout,
            context=ssl.create_default_context(),
        ) as server:
            server.login(smtp["user"], smtp["password"])
            server.send_message(letter)
        return "email_sent"
    except (OSError, smtplib.SMTPException, ValueError, TypeError):
        logger.warning("Не удалось отправить email")
        return "email_failed"


def respond(item, config, send_email=False):
    target = item["ip"] or ", ".join(item["cves"])
    level = item["risk_level"]
    message = f"{target} | риск {level} ({item['risk_score']}/100) | " + ", ".join(item["reasons"])
    logger.info(message)
    actions = ["logged"]
    if level != LEVELS[0]:
        print(message)
        actions.append("console")
    if level == LEVELS[3] and item["ip"]:
        print("  Имитация блокировки IP", target)
        logger.info("Имитация блокировки IP %s", target)
        actions.append("block_simulated")
    if level in LEVELS[2:]:
        action = notify(message, config["smtp"] if send_email else {}, config["timeout"])
        print(
            " ",
            {
                "email_sent": "Email отправлен",
                "email_failed": "Ошибка отправки email",
                "email_simulated": "Имитация отправки email",
            }[action],
        )
        actions.append(action)
    return actions


def settings():
    parser = argparse.ArgumentParser(description="Анализ Suricata, Vulners и FIRST EPSS")
    parser.add_argument("--config", type=Path, help="Путь к локальному config.json")
    parser.add_argument("--log", type=Path, help="Файл Suricata EVE JSON")
    parser.add_argument("--output", type=Path, help="Каталог отчёта и графиков")
    parser.add_argument("--dns-threshold", type=int, help="Запросов за календарную минуту")
    parser.add_argument("--cvss-threshold", type=float, help="Порог CVSS от 0 до 10")
    parser.add_argument("--offline", action="store_true", help="Не обращаться к сети")
    parser.add_argument("--send-email", action="store_true", help="Разрешить отправку через SMTP")
    args = parser.parse_args()
    default = ROOT / "config.example.json"
    local = ROOT / "config.json"
    path = args.config or (local if local.exists() else default)
    try:
        config = json.loads(default.read_text(encoding="utf-8"))
        if path != default:
            config.update(json.loads(path.read_text(encoding="utf-8")))
        for key in ("dns_threshold", "cvss_threshold", "output", "log"):
            value = getattr(args, key)
            if value is not None:
                config[key] = value
        for key in ("log", "output", "journal"):
            config[key] = (
                Path(config[key]).resolve() if getattr(args, key, None) else ROOT / config[key]
            )
        if path == default and args.log and config["log"] != ROOT / "samples/eve.json":
            config["watch_cves"] = []
        cuts = config["risk_thresholds"]
        if not (len(cuts) == 3 and 0 < cuts[0] < cuts[1] < cuts[2] <= 100):
            parser.error("Нужны три возрастающих порога риска от 1 до 100")
        if not (
            isinstance(config["dns_threshold"], int)
            and config["dns_threshold"] > 0
            and 0 <= config["cvss_threshold"] <= 10
            and 0 < config["timeout"] <= 300
        ):
            parser.error("Проверьте пороги DNS, CVSS и тайм-аут")
        if not all(CVE.fullmatch(c) for c in config["watch_cves"]):
            parser.error("Неверный формат CVE")
        if not isinstance(config["smtp"], dict) or not isinstance(config["vulners_api_key"], str):
            parser.error("Проверьте настройки SMTP и Vulners")
    except (ValueError, KeyError, TypeError, OSError):
        parser.error("Не удалось прочитать настройки " + str(path))
    if args.offline and args.send_email:
        parser.error("--offline несовместим с --send-email")
    return config, args


def main():
    config, args = settings()
    output = config["output"]
    output.mkdir(parents=True, exist_ok=True)
    config["journal"].parent.mkdir(parents=True, exist_ok=True)
    journal = logging.FileHandler(config["journal"], encoding="utf-8")
    console = logging.StreamHandler()
    console.setLevel(logging.WARNING)
    logging.basicConfig(
        level=logging.INFO,
        handlers=[journal, console],
        format="%(asctime)s %(levelname)s %(message)s",
    )
    logger.info("Начало анализа %s", config["log"].name)
    events, stats = load_events(config["log"])
    ids = {c for values in events["cves"] for c in values}
    ids.update(c.upper().replace("_", "-") for c in config["watch_cves"])
    info, status = enrich(ids, config, args.offline)
    print(f"Vulners API: {status['Vulners']}. FIRST EPSS: {status['FIRST']}.")
    if any(v["cvss_source"] == "Vulners docs" for v in info.values()):
        print("Использованы оценки CVSS из примера ответа Vulners.")
    findings = analyze(events, info, config)
    for item in findings:
        item["actions"] = respond(item, config, args.send_email)
    report = {
        "log_file": config["log"].name,
        "sources": {"Suricata": stats, **status},
        "settings": {k: config[k] for k in ("dns_threshold", "cvss_threshold", "risk_thresholds")},
        "vulnerabilities": info,
        "summary": {level: sum(f["risk_level"] == level for f in findings) for level in LEVELS},
        "threats": findings,
    }
    (output / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    make_plots(report, output)
    logger.info("Источники %s. Найдено угроз: %d", report["sources"], len(findings))
    print(f"Обработано событий: {stats['used']}. Угроз: {len(findings)}. Результаты: {output}")


if __name__ == "__main__":
    try:
        main()
    except OSError as error:
        raise SystemExit(f"Ошибка записи файлов: {error}")
