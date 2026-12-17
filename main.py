"""Учебный монитор: анализирует события, обогащает их данными CISA KEV."""

import json
import argparse
import csv
import logging
import re
from collections import Counter
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import requests


FOLDER = Path(__file__).parent
LOG_FILE = FOLDER / "eve.log"
REPORT_FILE = FOLDER / "report.json"
CHART_FILE = FOLDER / "chart.png"
RISK_CHART_FILE = FOLDER / "risk_levels.png"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REQUEST_LIMIT = 4
CVSS_ALERT_LIMIT = 7.0
LOGGER = logging.getLogger("threat_monitor")


def load_events(path):
    """Загрузить события из журнала Suricata EVE (JSON Lines)."""
    with path.open(encoding="utf-8") as file:
        events = []
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(f"Ошибка JSON в строке {line_number}: {error.msg}") from error
            events.append(event)
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("Каждая строка журнала должна содержать JSON-объект")
        # Suricata EVE хранит источник в src_ip; ip оставлен для удобных учебных записей.
        if "ip" not in event and "src_ip" in event:
            event["ip"] = event["src_ip"]
        alert = event.get("alert", {})
        signature = alert.get("signature", "") if isinstance(alert, dict) else ""
        cve_match = re.search(r"CVE-\d{4}-\d{4,}", signature, re.IGNORECASE)
        if "cve" not in event and cve_match:
            event["cve"] = cve_match.group(0).upper()
        if "ip" not in event:
            raise ValueError("В событии отсутствует поле src_ip (или ip)")
    return events


def get_known_exploited_cves():
    """Получить список CVE, которые CISA отмечает как эксплуатируемые."""
    response = requests.get(KEV_URL, timeout=15)
    response.raise_for_status()
    data = response.json()
    return {item["cveID"] for item in data["vulnerabilities"]}


def get_cvss_score(cve):
    """Получить CVSS из NVD; вернуть None, если данных нет или API недоступен."""
    try:
        response = requests.get(NVD_URL, params={"cveId": cve}, timeout=15)
        response.raise_for_status()
        records = response.json().get("vulnerabilities", [])
        if not records:
            return None
        metrics = records[0]["cve"].get("metrics", {})
        for metric_name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(metric_name, [])
            if entries:
                return float(entries[0]["cvssData"]["baseScore"])
    except (requests.RequestException, ValueError, KeyError, TypeError) as error:
        print(f"Не удалось получить CVSS для {cve}: {error}")
    return None


def analyze_events(events, request_limit, known_cves, cvss_scores, cvss_alert_limit=CVSS_ALERT_LIMIT):
    """Найти слишком активные IP и CVE из каталога CISA KEV."""
    frame = pd.DataFrame(events)
    counts = frame.groupby("ip").size().sort_values(ascending=False)
    threats = []

    for ip, count in counts.items():
        if count > request_limit:
            threats.append({
                "type": "suspicious_traffic",
                "ip": ip,
                "requests": int(count),
                "reason": f"Больше {request_limit} запросов в журнале",
                "action": "",
            })

    for event in events:
        cve = event.get("cve")
        if cve and cve in known_cves:
            score = cvss_scores.get(cve)
            threats.append({
                "type": "known_exploited_vulnerability",
                "ip": event["ip"],
                "cve": cve,
                "cvss_score": score,
                "severity": "высокая" if score is not None and score >= cvss_alert_limit else "не определена",
                "reason": "CVE присутствует в каталоге CISA KEV",
                "action": "",
            })

    # Итоговый балл: частота событий до 40, CVSS до 40, CISA KEV до 20.
    counts_by_ip = counts.to_dict()
    for threat in threats:
        ip = threat["ip"]
        ip_events = [event for event in events if event["ip"] == ip]
        cves = [event.get("cve") for event in ip_events if event.get("cve")]
        scores = [cvss_scores[cve] for cve in cves if cvss_scores.get(cve) is not None]
        cvss = max(scores, default=0.0)
        kev = any(cve in known_cves for cve in cves)
        frequency = min(counts_by_ip.get(ip, 0) / max(2 * request_limit, 1), 1.0)
        risk = round(40 * frequency + 40 * (cvss / 10) + 20 * int(kev), 1)
        if risk >= 75:
            level, action = "критический", "Имитация блокировки IP и уведомление"
        elif risk >= 50:
            level, action = "высокий", "Уведомление"
        elif risk >= 25:
            level, action = "средний", "Запись в журнал"
        else:
            level, action = "низкий", "Запись в журнал"
        threat["risk_score"] = risk
        threat["risk_level"] = level
        threat["risk_factors"] = {
            "requests_from_ip": int(counts_by_ip.get(ip, 0)),
            "cvss_score": cvss if scores else None,
            "in_cisa_kev": kev,
        }
        threat["action"] = action

    return counts, threats


def save_chart(counts, path=CHART_FILE):
    """Сохранить график числа событий по IP."""
    top_ips = counts.head(5).sort_values()
    plt.figure(figsize=(8, 4.5))
    top_ips.plot(kind="barh", color="#3973ac")
    plt.title("Число событий по IP-адресам")
    plt.xlabel("Количество событий")
    plt.ylabel("IP-адрес")
    plt.tight_layout()
    plt.savefig(path, dpi=150)
    plt.close()


def save_risk_chart(threats, path=RISK_CHART_FILE):
    """Сохранить распределение угроз по уровням риска."""
    levels = ["низкий", "средний", "высокий", "критический"]
    distribution = {level: sum(t["risk_level"] == level for t in threats) for level in levels}
    plt.figure(figsize=(7, 4))
    plt.bar(distribution.keys(), distribution.values(), color=["#70ad47", "#ffc000", "#ed7d31", "#c00000"])
    plt.title("Угрозы по уровням риска")
    plt.ylabel("Количество угроз")
    plt.tight_layout()
    plt.savefig(path, dpi=150)
    plt.close()


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Анализ учебного журнала Suricata EVE")
    parser.add_argument("--logs", type=Path, default=LOG_FILE, help="путь к журналу EVE в формате JSON Lines")
    parser.add_argument("--config", type=Path, default=FOLDER / "config.json", help="файл настроек")
    parser.add_argument("--threshold", type=int, help="порог запросов на IP")
    parser.add_argument("--cvss-threshold", type=float, help="порог CVSS для высокой угрозы")
    parser.add_argument("--format", choices=("json", "csv"), default="json", help="формат отчёта")
    parser.add_argument("--output", type=Path, help="путь к отчёту")
    parser.add_argument("--chart", type=Path, default=CHART_FILE, help="путь к PNG-графику")
    return parser.parse_args(argv)


def read_config(path):
    defaults = {"request_limit": REQUEST_LIMIT, "cvss_alert_limit": CVSS_ALERT_LIMIT}
    try:
        with path.open(encoding="utf-8") as file:
            settings = json.load(file)
        defaults.update(settings)
    except FileNotFoundError:
        LOGGER.info("Файл настроек не найден; используются значения по умолчанию")
    if not isinstance(defaults["request_limit"], int) or defaults["request_limit"] < 0:
        raise ValueError("request_limit должен быть целым числом не меньше нуля")
    return defaults


def write_report(report, path, output_format):
    path.parent.mkdir(parents=True, exist_ok=True)
    if output_format == "json":
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        return
    rows = report["threats"]
    fields = sorted({key for row in rows for key in row}) or ["type", "ip"]
    with path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def main(argv=None):
    args = parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[logging.FileHandler(FOLDER / "monitor.log", encoding="utf-8"), logging.StreamHandler()])
    try:
        settings = read_config(args.config)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        LOGGER.error("Ошибка настроек: %s", error)
        return 1
    request_limit = args.threshold if args.threshold is not None else settings["request_limit"]
    cvss_limit = args.cvss_threshold if args.cvss_threshold is not None else settings["cvss_alert_limit"]
    try:
        events = load_events(args.logs)
    except (OSError, json.JSONDecodeError, KeyError, ValueError) as error:
        LOGGER.error("Не удалось прочитать журнал: %s", error)
        return 1

    api_status = "успешно"
    try:
        known_cves = get_known_exploited_cves()
    except (requests.RequestException, ValueError, KeyError) as error:
        known_cves = set()
        api_status = f"недоступен: {error}"
        LOGGER.warning("Не удалось получить данные CISA; анализирую только журнал: %s", error)

    cves = {event.get("cve") for event in events if event.get("cve")}
    cvss_scores = {cve: get_cvss_score(cve) for cve in cves}
    counts, threats = analyze_events(events, request_limit, known_cves, cvss_scores, cvss_limit)

    LOGGER.info("Обработано событий из журнала: %s", len(events))
    LOGGER.info("Источник API CISA KEV: %s", api_status)
    if threats:
        for threat in threats:
            LOGGER.warning("Угроза: %s — %s; риск %s (%s); действие: %s",
                           threat["reason"], threat["ip"], threat["risk_score"],
                           threat["risk_level"], threat["action"])
    else:
        LOGGER.info("Подозрительных событий по заданным правилам не найдено")

    report = {
        "events_analyzed": len(events),
        "request_limit": request_limit,
        "cvss_alert_limit": cvss_limit,
        "sources": {"local_log": "успешно", "cisa_kev_api": api_status, "nvd_api": "запрошен для CVE из журнала"},
        "requests_by_ip": {ip: int(count) for ip, count in counts.items()},
        "risk_level_counts": {
            level: sum(threat["risk_level"] == level for threat in threats)
            for level in ("низкий", "средний", "высокий", "критический")
        },
        "threats": threats,
    }
    report_path = args.output or FOLDER / f"report.{args.format}"
    write_report(report, report_path, args.format)
    save_chart(counts, args.chart)
    save_risk_chart(threats, args.chart.with_name("risk_levels.png"))
    LOGGER.info("Отчёт сохранён: %s", report_path)
    LOGGER.info("График сохранён: %s", args.chart)
    LOGGER.info("График уровней риска сохранён: %s", args.chart.with_name("risk_levels.png"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
