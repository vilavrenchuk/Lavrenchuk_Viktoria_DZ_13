import requests
import json
import time

""" Для работы скрипта необходимо получить API Key на сайте https://www.virustotal.com/
Вставьте ключ в переменную API_KEY """
API_KEY = '114ebca1e2c7ea587e45c3f3ceee1226e8c271c9072b9c6155a49cb57f3092fe'

# URL, который необходимо проверить
URL_TO_SCAN = 'http://testphp.vulnweb.com/'

BASE_URL = 'https://www.virustotal.com/api/v3'
headers = {
    "x-apikey": API_KEY
}

def scan_url(url):
  print(f"[*] Отправляю URL на сканирование: {url}")
  endpoint = '/urls'

  data = {'url': url}

  try:
    response = requests.post(BASE_URL + endpoint, headers=headers, data=data)

    if response.status_code == 200:
      result = response.json()
      analysis_id = result['data']['id']
      print(f"[+] URL отправлен. ID анализа: {analysis_id}")
      return analysis_id

    else:
      print(f"[-] Ошибка при отправке: {response.status_code}")
      print(response.text)
      return None

  except Exception as e:
    print(f"[-] Произошла ошибка: {e}")
    return None

def get_analysis_report(analysis_id):
  print(f"[*] Получаю отчет для ID: {analysis_id}")
  endpoint = f'/analyses/{analysis_id}'

  try:
    response = requests.get(BASE_URL + endpoint, headers=headers)

    if response.status_code == 200:
      return response.json()

    else:
      print(f"[-] Ошибка при получении отчета: {response.status_code}")
      return None

  except Exception as e:
      print(f"[-] Произошла ошибка: {e}")
      return None

analysis_id = scan_url(URL_TO_SCAN)

if analysis_id:
  max_retries = 10
  for i in range(max_retries):
    print(f"[*] Проверка готовности ({i+1}/{max_retries})...")
    time.sleep(5)

    report = get_analysis_report(analysis_id)

    if report:
      status = report['data']['attributes']['status']
      print(f"    Статус анализа: {status}")

      if status == 'completed':
        print("\nРЕЗУЛЬТАТ АНАЛИЗА")
        print(json.dumps(report, indent=4))

        stats = report['data']['attributes']['stats']
        print("\nКраткая сводка")
        print(f"Безопасно (Harmless): {stats['harmless']}")
        print(f"Вредоносно (Malicious): {stats['malicious']}")
        print(f"Подозрительно (Suspicious): {stats['suspicious']}")
        break

  else:
    print("[-] Время ожидания истекло")
