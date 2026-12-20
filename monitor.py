"""Проверка лога Suricata и доменов через VirusTotal."""

import argparse
import json
import logging
import re
import smtplib
import ssl
from email.message import EmailMessage
from ipaddress import ip_address
from pathlib import Path

import pandas as pd
import requests
from matplotlib.figure import Figure

ROOT = Path(__file__).resolve().parent
LEVELS = ["низкий", "средний", "высокий", "критический"]
log = logging.getLogger(__name__)


def settings():
    parser = argparse.ArgumentParser(description="Проверка лога Suricata")
    parser.add_argument("--config", type=Path, help="Файл настроек")
    parser.add_argument("--log", type=Path, help="Лог Suricata")
    parser.add_argument("--output", type=Path, help="Папка для отчёта")
    parser.add_argument("--dns-threshold", type=int, help="Порог запросов за минуту")
    parser.add_argument("--cvss-threshold", type=float, help="Порог CVSS")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--offline", action="store_true", help="Запуск без сети")
    mode.add_argument("--send-email", action="store_true", help="Отправлять письма")
    args = parser.parse_args()
    try:
        # Параметры из команды заменяют настройки из файла.
        cfg = json.loads((ROOT / "config.example.json").read_text(encoding="utf-8"))
        local = args.config or ROOT / "config.json"
        if args.config or local.exists():
            cfg.update(json.loads(local.read_text(encoding="utf-8")))
        cfg["log"] = args.log or ROOT / cfg["log"]
        cfg["output"] = args.output or ROOT / cfg["output"]
        for name in ("dns_threshold", "cvss_threshold"):
            if getattr(args, name) is not None:
                cfg[name] = getattr(args, name)
        a, b, c = cfg["risk_thresholds"]
        if not all(isinstance(v, (int, float)) and 0 <= v <= 10 for v in cfg["cvss"].values()):
            parser.error("Оценка CVSS должна быть от 0 до 10")
        if not (0 < a < b < c <= 100 and cfg["timeout"] > 0):
            parser.error("Проверьте границы риска и время ожидания")
        if cfg["dns_threshold"] < 1 or not 0 <= cfg["cvss_threshold"] <= 10:
            parser.error("Проверьте пороги DNS и CVSS")
    except (ValueError, KeyError, TypeError, AttributeError, OSError):
        parser.error("Не удалось прочитать настройки")
    return cfg, args


def load_events(path):
    rows = []
    stats = {"used": 0, "invalid": 0, "ignored": 0, "status": "ok"}
    try:
        with open(path, "rb") as file:
            for number, line in enumerate(file, 1):
                try:
                    event = json.loads(line)
                    kind = event["event_type"]
                    domain, cves = "", []
                    if kind == "alert":
                        alert = event["alert"]
                        text = str(alert.get("signature")) + " " + str(alert.get("metadata"))
                        codes = re.findall(r"\bCVE[-_]\d{4}[-_]\d{4,10}\b", text.upper())
                        cves = [code.replace("_", "-") for code in codes]
                    elif kind == "dns" and event["dns"]["type"] in ("query", "request"):
                        domain = event["dns"]["rrname"].lower().rstrip(".")
                    else:
                        stats["ignored"] += 1
                        continue
                    ip = str(ip_address(event["src_ip"]))
                    time = pd.to_datetime(event["timestamp"], utc=True, errors="coerce")
                    if not isinstance(time, pd.Timestamp):
                        raise TypeError
                    rows.append((ip, time.floor("min"), kind, domain, cves))
                except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
                    stats["invalid"] += 1
                    log.warning("Пропускаю строку %d в логе", number)
    except OSError as error:
        stats["status"] = "unavailable"
        log.warning("Не удалось прочитать лог %s", error)
    stats["used"] = len(rows)
    if stats["invalid"]:
        stats["status"] = "partial" if rows else "invalid"
    return pd.DataFrame(rows, columns=["ip", "minute", "kind", "domain", "cves"]), stats


def get_json(url, timeout, **kwargs):
    try:
        response = requests.get(url, timeout=timeout, allow_redirects=False, **kwargs)
        if response.status_code == 429:
            return {}, "rate_limit_429"
        if response.status_code != 200:
            return {}, f"http_{response.status_code}"
        return response.json(), "ok"
    except requests.Timeout:
        return {}, "timeout"
    except (requests.RequestException, ValueError):
        return {}, "request_error"


def check_domains(events, cfg, offline=False):
    # Проверяю только домены из списка в настройках.
    domains = set(events["domain"]) & set(cfg["vt_domains"])
    key = cfg["virustotal_api_key"]
    if not domains:
        return {}, "no_domains"
    if offline or not key:
        if (ROOT / cfg["log"]).resolve() == ROOT / "samples/eve.json":
            saved = cfg["vt_sample"]["malicious"]
            return {d: saved[d] for d in domains if d in saved}, "sample"
        return {}, "offline" if offline else "no_key"

    results = {}
    for domain in sorted(domains):
        data, status = get_json("https://www.virustotal.com/api/v3/domains/" + domain,
                                cfg["timeout"], headers={"x-apikey": key})
        if status != "ok":
            return results, status
        try:
            record = data["data"]
            count = record["attributes"]["last_analysis_stats"]["malicious"]
            if record["id"] != domain or type(count) is not int or count < 0:
                raise ValueError
            results[domain] = count
        except (KeyError, TypeError, ValueError):
            return results, "invalid_data"
    return results, "ok"


def check_cves(ids, cfg, offline=False):
    info = {}
    for code in sorted(ids):
        score = cfg["cvss"].get(code)
        info[code] = {"cvss": score, "epss": None, "epss_date": None,
                      "high_cvss": score is not None and score >= cfg["cvss_threshold"]}
    if offline or not ids:
        return info, "offline" if offline else "no_ids"
    codes = list(info)
    for start in range(0, len(codes), 100):
        batch = codes[start:start + 100]
        data, status = get_json("https://api.first.org/data/v1/epss", cfg["timeout"],
                                params={"cve": ",".join(batch)})
        if status != "ok":
            return info, status
        try:
            for row in data["data"]:
                value = float(row["epss"])
                if row["cve"] in batch and 0 <= value <= 1:
                    info[row["cve"]].update(epss=value, epss_date=row.get("date"))
        except (KeyError, TypeError, ValueError, OverflowError):
            return info, "invalid_data"
    return info, "ok"


def risk_points(alerts, peak, threshold, records, detections):
    # Если у IP несколько CVE, беру ту, которая даёт больше баллов.
    highest = 0
    for row in records:
        points = 4 * (row["cvss"] or 0) + 10 * (row["epss"] or 0)
        highest = max(highest, int(points))
    return {
        "alerts": min(30, 10 * alerts),
        "dns": min(30, 15 * peak // threshold),
        "vulnerability": highest,
        "virustotal": min(20, 5 * detections),
    }


def analyze(events, cfg, vt, info):
    threats = []
    threshold = cfg["dns_threshold"]
    for ip, group in events.groupby("ip"):
        alerts = int((group["kind"] == "alert").sum())
        counts = group.loc[group["kind"] == "dns", "minute"].value_counts()
        peak = int(counts.max()) if not counts.empty else 0
        domains = sorted(set(group["domain"]) & set(vt))
        detections = max((vt[name] for name in domains), default=0)
        codes = sorted({code for codes in group["cves"] for code in codes})
        records = [info[code] for code in codes]
        reasons = []
        if alerts:
            reasons.append("Срабатывание Suricata")
        if peak >= threshold:
            reasons.append("Частые DNS-запросы")
        if detections:
            reasons.append("Подозрительный домен по данным VirusTotal")
        if any(record["high_cvss"] for record in records):
            reasons.append("Высокий CVSS")
        if reasons:
            points = risk_points(alerts, peak, threshold, records, detections)
            threats.append({"ip": ip, "alerts": alerts, "dns_peak": peak, "cves": codes,
                            "checked_domains": domains, "reasons": reasons, "points": points})

    # При отсутствии лога проверяю только CVE из настроек.
    if events.empty:
        for code, record in info.items():
            if record["high_cvss"]:
                threats.append({"ip": None, "cves": [code], "reasons": ["Высокий CVSS"],
                                "points": risk_points(0, 0, threshold, [record], 0)})
    for item in threats:
        score = min(100, sum(item["points"].values()))
        item["risk_score"] = score
        # Каждый пройденный порог повышает уровень риска на одну ступень.
        item["risk_level"] = LEVELS[sum(score >= n for n in cfg["risk_thresholds"])]
    return sorted(threats, key=lambda item: -item["risk_score"])


def send_email(message, cfg):
    smtp = cfg["smtp"]
    if not all(smtp.get(k) for k in ("user", "host", "recipient", "password")):
        log.warning("Заполните настройки почты")
        return "email_failed"
    letter = EmailMessage()
    try:
        letter["From"], letter["To"] = smtp["user"], smtp["recipient"]
        letter["Subject"] = "Мониторинг угроз"
        letter.set_content(message)
        with smtplib.SMTP_SSL(smtp["host"], smtp.get("port", 465), timeout=cfg["timeout"],
                              context=ssl.create_default_context()) as server:
            server.login(smtp["user"], smtp["password"])
            server.send_message(letter)
        return "email_sent"
    except (OSError, ValueError, TypeError):
        log.warning("Не удалось отправить письмо")
        return "email_failed"


def respond(item, cfg, mail=False):
    level = item["risk_level"]
    target = item["ip"] or item["cves"][0]
    message = f"{target} | риск {level} ({item['risk_score']}/100) | " + ", ".join(item["reasons"])
    log.info(message)
    actions = ["logged"]
    if level != "низкий":
        print(message)
        actions.append("console")
    if level == "критический" and item["ip"]:
        print("  Имитация блокировки IP", target)
        actions.append("block_simulated")
    if level in ("высокий", "критический"):
        if not mail:
            print("  Имитация отправки письма")
        actions.append(send_email(message, cfg) if mail else "email_simulated")
    log.info("%s — %s", target, ", ".join(actions))
    return actions


def chart(path, title, labels, values, colors, threshold=None):
    fig = Figure(figsize=(9, 4.5), tight_layout=True)
    ax = fig.subplots()
    ax.set_title(title, loc="left", fontsize=17, weight="bold", color="#172F46", pad=18)
    ax.spines[:].set_visible(False)
    ax.set_xticks([])
    ax.tick_params(length=0, pad=10, labelsize=11)
    if not labels:
        ax.text(0.5, 0.5, "Нет данных о DNS-запросах", ha="center")
    else:
        bars = ax.barh(labels, values, color=colors, height=0.56)
        ax.bar_label(bars, padding=8, weight="bold", color="#172F46")
        ax.invert_yaxis()
        ax.set_xlim(0, 1.15 * max(1, threshold or 0, max(values)))
        if threshold:
            ax.axvline(threshold, color="#AC5323", linestyle="--")
    fig.savefig(path, dpi=160)


def save_report(report, output):
    output.mkdir(parents=True, exist_ok=True)
    text = json.dumps(report, ensure_ascii=False, indent=2)
    (output / "report.json").write_text(text + "\n", encoding="utf-8")
    threshold = report["settings"]["dns_threshold"]
    peaks = {t["ip"]: t["dns_peak"] for t in report["threats"] if t.get("dns_peak")}
    top = sorted(peaks, key=peaks.get, reverse=True)[:5]
    values = [peaks[ip] for ip in top]
    chart(output / "top_ips.png", f"Максимум DNS-запросов за минуту  ·  Порог {threshold}", top, values,
          ["#156E82" if n >= threshold else "#93B9CA" for n in values], threshold)
    chart(output / "risk_levels.png", "Угрозы по уровню риска",
          [level.capitalize() for level in reversed(LEVELS)],
          [report["summary"][level] for level in reversed(LEVELS)],
          ["#BF4050", "#D47B19", "#4173BC", "#19816F"])


def main():
    cfg, args = settings()
    journal = ROOT / cfg["journal"]
    journal.parent.mkdir(parents=True, exist_ok=True)
    console = logging.StreamHandler()
    console.setLevel(logging.WARNING)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[logging.FileHandler(journal, encoding="utf-8"), console])
    events, stats = load_events(cfg["log"])
    ids = {code for codes in events["cves"] for code in codes}
    if events.empty and stats["status"] != "ok":
        ids = set(cfg["cvss"])
    vt, vt_status = check_domains(events, cfg, args.offline)
    info, first_status = check_cves(ids, cfg, args.offline)
    sources = {"Suricata": stats, "VirusTotal": vt_status, "FIRST": first_status}
    print(f"VirusTotal — {vt_status}, FIRST — {first_status}")
    for domain, count in vt.items():
        print(f"{domain} — срабатываний в VirusTotal: {count}")
    log.info("Источники %s", sources)
    threats = analyze(events, cfg, vt, info)
    for item in threats:
        item["actions"] = respond(item, cfg, args.send_email)
    report = {
        "sources": sources, "log_file": cfg["log"].name,
        "settings": {k: cfg[k] for k in ("dns_threshold", "cvss_threshold", "risk_thresholds")},
        "vulnerabilities": info, "virustotal_malicious": vt,
        "summary": {level: sum(t["risk_level"] == level for t in threats) for level in LEVELS},
        "threats": threats,
    }
    save_report(report, cfg["output"])
    print(f"Найдено угроз: {len(threats)}. Результаты: {cfg['output']}")


if __name__ == "__main__":
    try:
        main()
    except OSError as error:
        raise SystemExit(f"Ошибка записи файлов: {error}")
