"""
Скрипт обращения к API антивирусного сервиса VirusTotal (v3) для получения
статуса / отчёта анализа файла по его SHA-256 хешу.

Как подготовить окружение и запустить:
1. Установите библиотеку requests:
     pip install requests
2. Получите бесплатный API-ключ в личном кабинете VirusTotal и задайте
   переменную окружения VT_API_KEY (через переменную среды или файл .env
   рядом со скриптом — не забудьте добавить .env в .gitignore):
     - Файл .env рядом со скриптом:
         VT_API_KEY=ваш_api_ключ
     - Windows (PowerShell):
         $env:VT_API_KEY="ваш_api_ключ"
     - Windows (CMD):
         set VT_API_KEY=ваш_api_ключ
     - Linux / macOS:
         export VT_API_KEY="ваш_api_ключ"
3. Запустите скрипт, передав SHA-256 хеш файла (по умолчанию используется
   хеш тестового файла EICAR):
     python vt_scan_status.py
     python vt_scan_status.py <sha256_хеш> -o output/result.json

   Для проверки без реального сетевого запроса / ключа можно запустить с флагом --mock:
     python vt_scan_status.py --mock
"""

import argparse
import json
import os
import sys
from pathlib import Path

import requests

VT_FILES_URL = "https://www.virustotal.com/api/v3/files/{file_id}"
EICAR_SHA256 = (
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
)


def get_mock_response(file_id: str) -> dict:
    """Возвращает имитацию JSON-ответа VirusTotal для офлайн-проверки."""
    return {
        "data": {
            "id": file_id,
            "type": "file",
            "attributes": {
                "meaningful_name": "eicar_test_file.com",
                "last_analysis_stats": {
                    "malicious": 58,
                    "suspicious": 1,
                    "undetected": 10,
                    "harmless": 0,
                    "timeout": 0,
                },
                "status": "completed",
            },
        },
        "_mock": True,
    }


def fetch_file_report(file_id: str, api_key: str) -> dict:
    """Выполняет GET-запрос к VirusTotal API v3 и возвращает распарсенный JSON."""
    url = VT_FILES_URL.format(file_id=file_id.strip())
    headers = {
        "accept": "application/json",
        "x-apikey": api_key.strip(),
    }
    response = requests.get(url, headers=headers, timeout=30)
    response.raise_for_status()
    return response.json()


def save_json(payload: dict, output_path: Path) -> None:
    """Сохраняет JSON-ответ в файл в читаемом виде."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as file:
        json.dump(payload, file, ensure_ascii=False, indent=2)


def main() -> None:
    # Подхватываем переменные окружения из локального .env (если он существует),
    # не перезаписывая уже заданные в системе/IDE значения (setdefault)
    env_path = Path(__file__).resolve().parent / ".env"
    if env_path.exists():
        for line in env_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))

    parser = argparse.ArgumentParser(
        description="Получение отчёта/статуса сканирования файла через VirusTotal API v3"
    )
    parser.add_argument(
        "file_id",
        nargs="?",
        default=EICAR_SHA256,
        help="SHA-256 хеш файла (по умолчанию — тестовый хеш EICAR)",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=Path("output/vt_report.json"),
        help="Путь для сохранения JSON-ответа (по умолчанию: output/vt_report.json)",
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Использовать тестовый mock-ответ вместо реального запроса к API",
    )
    args = parser.parse_args()

    if args.mock:
        data = get_mock_response(args.file_id)
    else:
        api_key = os.getenv("VT_API_KEY")
        if not api_key:
            print(
                "Ошибка: не задана переменная окружения VT_API_KEY. "
                "Укажите ключ в VT_API_KEY или запустите с флагом --mock.",
                file=sys.stderr,
            )
            sys.exit(1)

        try:
            data = fetch_file_report(args.file_id, api_key)
        except requests.HTTPError as exc:
            status = exc.response.status_code if exc.response is not None else "unknown"
            body = exc.response.text if exc.response is not None else ""
            print(f"Ошибка HTTP при обращении к API (статус {status}): {body}", file=sys.stderr)
            sys.exit(1)
        except requests.RequestException as exc:
            print(f"Ошибка сетевого запроса: {exc}", file=sys.stderr)
            sys.exit(1)

    formatted_json = json.dumps(data, ensure_ascii=False, indent=2)
    print(formatted_json)
    save_json(data, args.output)
    print(f"\nJSON сохранён в: {args.output}")


if __name__ == "__main__":
    main()