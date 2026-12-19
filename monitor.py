"""Анализ лога Suricata и оценка риска."""

import argparse
import json
import logging
import re
import smtplib
import ssl
from email.message import EmailMessage
from pathlib import Path

from plots import LEVELS, make_plots
from sources import CVE, ROOT, check_domains, enrich, load_events

logger = logging.getLogger(__name__)


def score_risk(alerts, peak, records, threshold, detections=None):
    """Считаю баллы по каждому признаку и складываю их."""
    # Если у IP несколько CVE, беру ту, которая даёт больше баллов.
    cve_points = 0
    for record in records:
        cvss = record["cvss"] or 0
        epss = record["epss"] or 0
        cve_points = max(cve_points, int(4 * cvss + 10 * epss))

    points = {
        "alerts": min(30, 10 * alerts),
        "dns": min(30, 15 * peak // threshold),
        "vulnerability": cve_points,
    }
    # Ноль означает, что домен проверили. None означает, что ответа нет.
    if detections is not None:
        points["virustotal"] = min(20, 5 * detections)
    return min(100, sum(points.values())), points


def risk_level(score, thresholds):
    medium, high, critical = thresholds
    if score >= critical:
        return "критический"
    if score >= high:
        return "высокий"
    if score >= medium:
        return "средний"
    return "низкий"


def analyze(events, info, config, vt=None):
    """Объединяю события с одного IP в одну запись отчёта."""
    vt = vt or {}
    findings = []
    observed = set()
    threshold = config["dns_threshold"]

    def add_finding(ip, alerts, peak, cves, reasons, domains=None):
        records = [info[cve] for cve in cves]
        # Из всех доменов выбираю тот, который чаще отмечали как вредоносный.
        detections = max(vt[name] for name in domains) if domains else None
        score, points = score_risk(alerts, peak, records, threshold, detections)
        level = risk_level(score, config["risk_thresholds"])
        findings.append(
            {
                "ip": ip,
                "alerts": alerts,
                "dns_peak": peak,
                "cves": cves,
                "reasons": reasons,
                "checked_domains": domains or [],
                "points": points,
                "risk_score": score,
                "risk_level": level,
            }
        )

    for ip, group in events.groupby("ip"):
        alerts = int((group["kind"] == "alert").sum())
        # Считаю запросы по минутам и выбираю самую активную минуту.
        counts = group.loc[group["kind"] == "dns", "minute"].value_counts()
        peak = int(counts.max()) if not counts.empty else 0
        cves = sorted({c for values in group["cves"] for c in values})
        observed.update(cves)
        domains = sorted(set(group["domain"]) & set(vt))
        reasons = []
        if any(vt[d] for d in domains):
            reasons.append("VirusTotal отметил домен из DNS-запроса")
        if alerts:
            reasons.append("Срабатывание Suricata")
        if peak >= threshold:
            reasons.append("Частые DNS-запросы")
        if any(info[c]["high_cvss"] for c in cves):
            reasons.append("Высокий CVSS")
        if reasons:
            add_finding(ip, alerts, peak, cves, reasons, domains)

    # Если CVE есть только в настройках, записываю её без IP.
    for cve in sorted(set(info) - observed):
        if info[cve]["high_cvss"]:
            add_finding(None, 0, 0, [cve], ["Высокий балл CVSS у уязвимости из списка"])
    return sorted(findings, key=lambda row: -row["risk_score"])


def notify(message, smtp, timeout):
    if not all(smtp.get(k) for k in ("host", "user", "password", "recipient")):
        logger.info("Письмо не отправлялось: %s", message)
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
        logger.warning("Не удалось отправить письмо")
        return "email_failed"


def respond(item, config, send_email=False):
    target = item["ip"] or ", ".join(item["cves"])
    level = item["risk_level"]
    message = f"{target} | риск {level} ({item['risk_score']}/100) | " + ", ".join(item["reasons"])
    logger.info(message)
    actions = ["logged"]
    if level != "низкий":
        print(message)
        actions.append("console")
    if level == "критический" and item["ip"]:
        print("  Имитация блокировки IP", target)
        logger.info("Имитация блокировки IP %s", target)
        actions.append("block_simulated")
    if level in ("высокий", "критический"):
        action = notify(message, config["smtp"] if send_email else {}, config["timeout"])
        print(
            " ",
            {
                "email_sent": "Письмо отправлено",
                "email_failed": "Не удалось отправить письмо",
                "email_simulated": "Имитация отправки письма",
            }[action],
        )
        actions.append(action)
    return actions


def settings():
    """Беру настройки из файла. Параметры из команды имеют приоритет."""
    parser = argparse.ArgumentParser(description="Проверка событий Suricata")
    parser.add_argument("--config", type=Path, help="Путь к локальному config.json")
    parser.add_argument("--log", type=Path, help="Файл Suricata EVE JSON")
    parser.add_argument("--output", type=Path, help="Папка для отчёта и графиков")
    parser.add_argument("--dns-threshold", type=int, help="Порог DNS-запросов за минуту")
    parser.add_argument("--cvss-threshold", type=float, help="Порог CVSS от 0 до 10")
    parser.add_argument("--offline", action="store_true", help="Работать без интернета")
    parser.add_argument("--send-email", action="store_true", help="Отправлять письма через SMTP")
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
        if not isinstance(config["virustotal_api_key"], str) or not all(
            re.fullmatch(r"[a-z0-9-]+(?:[.][a-z0-9-]+)+", name) for name in config["vt_domains"]
        ):
            parser.error("Проверьте ключ VirusTotal и список доменов")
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
    vt, status["VirusTotal"] = check_domains(events, config, args.offline)
    if vt:
        source = (
            "Сохранённый ответ VirusTotal" if status["VirusTotal"] == "sample" else "VirusTotal API"
        )
        for name, count in vt.items():
            print(f"{source} — {name}, срабатываний: {count}")
    if any(v["cvss_source"] == "Vulners docs" for v in info.values()):
        print("Использован сохранённый пример Vulners.")
    if any(v["epss"] is not None for v in info.values()):
        print("Получены оценки FIRST EPSS.")
    findings = analyze(events, info, config, vt)
    for item in findings:
        item["actions"] = respond(item, config, args.send_email)
    report = {
        "log_file": config["log"].name,
        "sources": {"Suricata": stats, **status},
        # В отчёт добавляю только пороги. В полном файле настроек есть ключи.
        "settings": {k: config[k] for k in ("dns_threshold", "cvss_threshold", "risk_thresholds")},
        "vulnerabilities": info,
        "virustotal_malicious": vt,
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
