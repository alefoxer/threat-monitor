"""Чтение EVE JSON и получение оценок для известных CVE."""

import json
import logging
import re
from ipaddress import ip_address
from pathlib import Path

import pandas as pd
import requests

logger = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parent
CVE = re.compile(r"\bCVE[-_]\d{4}[-_]\d{4,10}\b", re.IGNORECASE)
VULNERS = "https://vulners.com/api/v3/search/id/"
FIRST = "https://api.first.org/data/v1/epss"


def load_events(path):
    rows = []
    stats = {"used": 0, "invalid": 0, "ignored": 0, "status": "ok"}
    try:
        # Читаю по одной строке, чтобы при ошибке не потерять остальные события.
        with open(path, "rb") as stream:
            for number, line in enumerate(stream, 1):
                try:
                    event = json.loads(line)
                    kind = event["event_type"]
                    cves = []
                    if kind == "alert":
                        alert = event["alert"]
                        text = (
                            str(alert.get("signature", "")) + " " + str(alert.get("metadata", {}))
                        )
                        cves = [c.upper().replace("_", "-") for c in CVE.findall(text)]
                    elif kind != "dns" or event["dns"]["type"] not in ("query", "request"):
                        stats["ignored"] += 1
                        continue
                    ip = str(ip_address(event["src_ip"]))
                    if not isinstance(event["timestamp"], str):
                        raise TypeError
                    stamp = pd.to_datetime(event["timestamp"], utc=True, errors="coerce")
                    if not isinstance(stamp, pd.Timestamp):
                        raise TypeError
                    rows.append((ip, stamp.floor("min"), kind, cves))
                except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
                    stats["invalid"] += 1
                    logger.warning("Suricata: пропущена повреждённая строка %d", number)
    except OSError as error:
        logger.warning("Не удалось прочитать лог %s: %s", path, error.strerror)
        stats["status"] = "unavailable"
    stats["used"] = len(rows)
    if stats["invalid"] and stats["status"] == "ok":
        stats["status"] = "partial" if rows else "invalid"
    return pd.DataFrame(rows, columns=["ip", "minute", "kind", "cves"]), stats


def request_json(service, method, url, timeout, **kwargs):
    try:
        response = requests.request(method, url, timeout=timeout, allow_redirects=False, **kwargs)
        if response.status_code == 429:
            logger.warning("%s: исчерпан лимит запросов (429)", service)
            return {}, "rate_limit"
        if response.status_code != 200:
            logger.warning("%s: HTTP %s", service, response.status_code)
            return {}, f"http_{response.status_code}"
        data = response.json()
        if not isinstance(data, dict):
            raise TypeError
        return data, "ok"
    except requests.Timeout:
        status = "timeout"
    except requests.exceptions.JSONDecodeError:
        status = "invalid_json"
    except requests.RequestException:
        status = "request_error"
    except (ValueError, TypeError):
        status = "invalid_json"
    logger.warning("%s: %s", service, status)
    return {}, status


def cvss_score(document):
    """Если нет CVSS v3, беру оценку из поля cvss.score."""
    if not isinstance(document, dict):
        return None
    for keys in (("cvss3", "cvssV3", "baseScore"), ("cvss", "score")):
        try:
            value = document
            for key in keys:
                value = value[key]
            score = float(value)
            if 0 <= score <= 10:
                return score
        except (KeyError, TypeError, ValueError, OverflowError):
            continue
    return None


def enrich(cves, config, offline=False):
    """Для каждой CVE сначала проверяю ответ API, потом сохранённый пример."""
    info = {
        c: {"cvss": None, "cvss_source": None, "epss": None, "epss_date": None}
        for c in sorted(cves)
    }
    status = {
        "Vulners": "offline" if offline else "no_key",
        "FIRST": "offline" if offline else "no_ids",
    }
    try:
        cache = json.loads((ROOT / "samples/vulners.json").read_text(encoding="utf-8"))
        if not isinstance(cache, dict):
            raise TypeError
    except (OSError, ValueError, TypeError):
        logger.warning("Пример Vulners недоступен")
        cache = {}
    key = config["vulners_api_key"]
    if not info:
        return {}, {"Vulners": "no_ids", "FIRST": "no_ids"}
    if not offline and not key:
        logger.info("Нет ключа Vulners. Использую опубликованные примеры для известных CVE.")
    ids = list(info)
    # Не более 100 идентификаторов на запрос. После сбоя пропускаю остальные запросы к этому API.
    for start in range(0, len(ids), 100):
        batch = ids[start : start + 100]
        docs = {}
        if key and not offline and status["Vulners"] in ("no_key", "ok"):
            payload, status["Vulners"] = request_json(
                "Vulners",
                "POST",
                VULNERS,
                config["timeout"],
                headers={"X-Api-Key": key},
                json={"id": batch, "fields": ["id", "cvss3", "cvss"]},
            )
            data = payload.get("data", payload)
            docs = data.get("documents", data) if isinstance(data, dict) else {}
            if not isinstance(docs, dict) or not any(c in docs for c in batch):
                docs = {}
                if status["Vulners"] == "ok":
                    status["Vulners"] = "no_documents"
                    logger.warning("Vulners: нет подходящих документов")
        for c in batch:
            score = cvss_score(docs.get(c))
            source = "Vulners API"
            if score is None:
                score = cvss_score(cache.get(c))
                source = "Vulners docs"
            if score is not None:
                info[c].update(cvss=score, cvss_source=source)
        if offline or status["FIRST"] not in ("ok", "no_ids"):
            continue
        payload, status["FIRST"] = request_json(
            "FIRST", "GET", FIRST, config["timeout"], params={"cve": ",".join(batch)}
        )
        if status["FIRST"] != "ok":
            continue
        rows = payload.get("data")
        if not isinstance(rows, list):
            status["FIRST"] = "invalid_data"
            logger.warning("FIRST: неверный формат данных")
            continue
        for row in rows:
            try:
                c = row["cve"]
                probability = float(row["epss"])
                if c in batch and 0 <= probability <= 1:
                    info[c].update(epss=probability, epss_date=row.get("date"))
            except (TypeError, KeyError, ValueError, OverflowError):
                logger.warning("FIRST: некорректная запись")
    for item in info.values():
        item["high_cvss"] = item["cvss"] is not None and item["cvss"] >= config["cvss_threshold"]
    return info, status
