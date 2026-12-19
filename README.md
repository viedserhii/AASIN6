# Лабораторна робота №6: Розробка розподіленої системи з шифрованим комунікаційним каналом

Харківський національний університет імені В.Н. Каразіна  
Кафедра інтелектуальних програмних систем і технологій  
Дисципліна: Архітектура, адміністрування та безпека інформаційних мереж

## Опис проєкту

Розподілена система складається з:
- **`shared_crypto/`** — спільного модуля (бібліотеки) з інтерфейсами, моделями та реалізаціями `RsaService` (RSA-2048, OAEP SHA-256, Base64) і `AesService` (AES-256-CBC, PKCS7, Base64) на базі бібліотеки `cryptography`.
- **`server/`** — Web API на базі **FastAPI** з підтримкою OpenAPI/Swagger, потокобезпечним in-memory сховищем (`InMemoryKeyStore`), автоматичною генерацією **10 пар RSA-ключів** під час старту та ендпоінтами для обміну шифрованими повідомленнями.
- **`client/`** — консольного додатку, який реалізує повну sequence-діаграму безпечної взаємодії з сервером.
- **`tests/`** — набору юніт- та інтеграційних тестів (`unittest`).
- **Docker** (`Dockerfile`, `docker-compose.yml`) та **GitHub Actions CI** (`.github/workflows/ci.yml`).

## Структура проєкту

```text
lab6-encrypted-channel/
├── .github/workflows/ci.yml   # CI: збірка (compileall) та запуск тестів
├── shared_crypto/             # Спільний модуль для клієнта та сервера
│   ├── models.py              # RsaKeys, AesKey
│   ├── interfaces.py          # IRsaService, IAesService
│   ├── rsa_service.py         # RsaService (RSA-2048 OAEP-SHA256)
│   └── aes_service.py         # AesService (AES-256-CBC PKCS7)
├── server/                    # Web API сервер
│   ├── storage.py             # In-memory сховище ключів та сесій
│   ├── app.py                 # FastAPI застосунок та OpenAPI-документація
│   └── requirements.txt
├── client/                    # Консольний додаток
│   ├── cli.py                 # Інтерактивний клієнт за sequence-діаграмою
│   └── requirements.txt
├── tests/                     # Юніт- та інтеграційні тести
│   ├── test_rsa_service.py
│   ├── test_aes_service.py
│   └── test_api.py
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── README.md
```

## API-ендпоінти

| Метод | Ендпоінт | Заголовки | Опис |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | — | Стан сервера, кількість RSA-пар та активних сесій |
| `POST` | `/api/crypto-keys/generate/rsa-keys` | — | Генерує пару RSA-ключів, зберігає у пам'яті та повертає `{"id": int}` (400 при помилці) |
| `GET` | `/api/crypto-keys/rsa-public-key/{key_id}` | — | Повертає публічний ключ у Base64 (404, якщо `key_id` не знайдено) |
| `GET` | `/api/crypto-keys/rsa-public-key/random` | відповідь: `x-rsa-id` | Випадково обирає пару RSA-ключів, повертає публічний ключ у Base64 та її ID у заголовку `x-rsa-id` |
| `POST` | `/api/secure-channel/handshake` | запит: `x-rsa-id` | Розшифровує приватним ключем параметри сесії (`sessionId`, `key`, `iv`), зберігає в пам'яті, повертає підтвердження |
| `POST` | `/api/secure-channel/message` | запит/відповідь: `x-session-id` | Розшифровує повідомлення AES-ключем сесії, додає мітку часу `Received: ...`, шифрує та повертає відповідь |

OpenAPI-схема доступна за адресою `/openapi.json`, інтерактивний Swagger UI — за `/docs`.

## Запуск

### 1. Встановлення залежностей

```bash
pip install -r requirements.txt
```

### 2. Запуск Web API сервера

Локально:
```bash
uvicorn server.app:app --host 127.0.0.1 --port 8000 --reload
```

Або через Docker:
```bash
docker compose up --build
```

### 3. Запуск консольного клієнта

В окремому терміналі:
```bash
python -m client.cli --server http://127.0.0.1:8000
```

Для виходу введіть `exit` або `quit`.

### 4. Запуск тестів

```bash
python -m compileall -q shared_crypto server client tests
python -m unittest discover -s tests -v
```
