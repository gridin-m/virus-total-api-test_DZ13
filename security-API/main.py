import os
import time

import requests
import json
import base64

from dotenv import load_dotenv

"""
для проверки будем использовать какой-нибудь обычный url и тестовый файл eicar, антивирусы используют его как общепризнанный стандарт,то есть такой файл,
который не несёт вреда но распознаётся антивирусом как вредоносная программа, например как объясняют в лаборатории касперского,
EICAR-Test-File детектируется небольшой 68-байтный COM-файл, который не является вредоносной программой,
а всего лишь выводит текстовое сообщение и возвращает управление операционной системе,
этот файл используют для проверки антивируса   
"""

load_dotenv()

# как в прошлой лабе получаем ключ
api_key = os.getenv("VIRUS_TOTAL_API_KEY")

# проверяем, найден ли ключ
if not api_key:
    print("Ошибка: отсутсвует API ключ.")
    exit()

headers = {
    "x-apikey": api_key
}

base_url = "https://www.virustotal.com/api/v3"

print("Проверка URL google.com")

# проверка url
test_url = "https://www.google.com"
print(f"отправка url на проверку: {test_url}")

scan_url = f"{base_url}/urls"
data = {"url": test_url}
url_data = None
url_stats = {}

try:
    # отправляем url для сканирования
    scan_response = requests.post(scan_url, headers=headers, data=data)
    scan_response.raise_for_status()
    scan_result = scan_response.json()

    # получаем id анализа из ответа
    analysis_id = scan_result.get("data", {}).get("id")
    print(f"ID анализа: {analysis_id}")

    time.sleep(5)

    # получаем результаты по ID
    analysis_url = f"{base_url}/analyses/{analysis_id}"
    result_response = requests.get(analysis_url, headers=headers)
    result_response.raise_for_status()

    url_data = result_response.json()
    print("Результаты получены успешно")

    with open("url_scan.json", "w", encoding="utf-8") as f:
        json.dump(url_data, f, indent=2, ensure_ascii=False)

    # статистика по url
    if url_data:
        url_stats = url_data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})

        print("\nСтатистика проверки google.com:")
        print(f"безопасных (harmless): {url_stats.get('harmless', 0)}")
        print(f"вредоносных (malicious): {url_stats.get('malicious', 0)}")
        print(f"подозрительных (suspicious): {url_stats.get('suspicious', 0)}")
        print(f"не обнаружено (undetected): {url_stats.get('undetected', 0)}")

except requests.exceptions.RequestException as e:
    print(f"Ошибка при запросе url: {e}")

# тестовый файл eicar (общепринятый)
eicar_string = "x5o!p%@ap[4\\pzx54(p^)7cc)7}$eicar-standard-antivirus-test-file!$h+h*"
print(f"Файл eicar создан: {eicar_string}")
file_name = "eicar_test.txt"
with open(file_name, "w") as f:
    f.write(eicar_string)

# отправка файла на проверку
files = {"file": (file_name, open(file_name, "rb"))}
upload_url = f"{base_url}/files"

print("Отправка файла на VirusTotal")
file_data = None
file_stats = {}

try:
    response = requests.post(upload_url, headers=headers, files=files)
    response.raise_for_status()

    # получение id анализа
    upload_result = response.json()
    analysis_id = upload_result.get("data", {}).get("id")
    print("ID анализа загружен")

    # ждём результат сканиривания
    time.sleep(15)

    # запрос результатов
    analysis_url = f"{base_url}/analyses/{analysis_id}"
    result_response = requests.get(analysis_url, headers=headers)
    result_response.raise_for_status()

    # вывод результатов для файла
    file_data = result_response.json()

    with open("file_scan.json", "w", encoding="utf-8") as f:
        json.dump(file_data, f, indent=2, ensure_ascii=False)

    # статистика по файлу
    if file_data:
        file_stats = file_data.get("data", {}).get("attributes", {}).get("stats", {})

        print("\nРезультаты проверки eicar файла")
        print(f"вредоносных (malicious): {file_stats.get('malicious', 0)}")
        print(f"подозрительных (suspicious): {file_stats.get('suspicious', 0)}")
        print(f"безопасных (harmless): {file_stats.get('harmless', 0)}")
        print(f"не обнаружено (undetected): {file_stats.get('undetected', 0)}")

except requests.exceptions.RequestException as e:
    print(f"Ошибка при отправке файла или получении результатов: {e}")
finally:
    files["file"][1].close()

print(f"\ngoogle.com:")
print(f"Вредоносных обнаружений: {url_stats.get('malicious', 0)}")

print(f"\neicar:")
print(f"Вредоносных обнаружений: {file_stats.get('malicious', 0)}")

print("В файле url_scan.json результат проверки url")
print("В файле file_scan.json результат проверки eicar")

# удаление тестового файла
if os.path.exists(file_name):
    os.remove(file_name)
    print(f"\nтестовый файл '{file_name}' удален")