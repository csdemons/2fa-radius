# Публикация через nginx: https://enter.rrcki.ru

Схема: nginx на хосте 2f терминирует TLS на :443 и проксирует:

- `/` → `http://127.0.0.1:3000` (2f Admin Portal);
- `/kc/` → `http://127.0.0.1:8080` (Keycloak, `KC_HTTP_RELATIVE_PATH=/kc`);
- `:80` → 301 на `https://$host$request_uri`.

Конфиг: `deploy/nginx/enter.rrcki.ru.conf`.

## Настройки Keycloak / bridge / portal

| Компонент | Переменная | Значение |
|---|---|---|
| Keycloak | `KC_HOSTNAME` | `https://enter.rrcki.ru/kc` |
| Keycloak | `KC_HTTP_RELATIVE_PATH` | `/kc` |
| Keycloak | `KC_PROXY_HEADERS` | `xforwarded` |
| bridge | `KC_URL` | `http://localhost:8080/kc` |
| portal | `KEYCLOAK_URL` | `http://localhost:8080/kc` (серверные вызовы) |
| portal | `KEYCLOAK_PUBLIC_URL` | `https://enter.rrcki.ru/kc` (редирект браузера) |
| portal | `PORTAL_BASE_URL` | `https://enter.rrcki.ru` |

Клиент `2f-portal` в realm `2f` должен иметь redirect URIs
`https://enter.rrcki.ru/*` и `https://enter.rrcki.ru/callback`
(в `keycloak/realm-2f.json` уже добавлены; для уже импортированного realm
обновите через Admin API/консоль).

## Сертификат

Файлы на хосте:

    /etc/ssl/2f/enter.rrcki.ru.key   (0600, приватный ключ RSA 4096)
    /etc/ssl/2f/enter.rrcki.ru.csr   (запрос на сертификат)
    /etc/ssl/2f/enter.rrcki.ru.crt   (сейчас временный self-signed)

Генерация нового CSR (если нужно):

    openssl genrsa -out /etc/ssl/2f/enter.rrcki.ru.key 4096
    chmod 600 /etc/ssl/2f/enter.rrcki.ru.key
    openssl req -new -key /etc/ssl/2f/enter.rrcki.ru.key \
      -out /etc/ssl/2f/enter.rrcki.ru.csr \
      -subj "/C=RU/O=RRCKI/OU=IT/CN=enter.rrcki.ru" \
      -addext "subjectAltName=DNS:enter.rrcki.ru" -sha256

После получения сертификата от CA:

    # fullchain (сертификат + промежуточные) в .crt, ключ не меняется
    cp issued-fullchain.crt /etc/ssl/2f/enter.rrcki.ru.crt
    chmod 644 /etc/ssl/2f/enter.rrcki.ru.crt
    nginx -t && systemctl reload nginx

DNS: A-запись `enter.rrcki.ru` → IP хоста 2f. До появления DNS проверка:

    curl -sk --resolve enter.rrcki.ru:443:<IP> https://enter.rrcki.ru/health
    curl -sk --resolve enter.rrcki.ru:443:<IP> https://enter.rrcki.ru/kc/realms/2f/.well-known/openid-configuration

Ожидаемый issuer: `https://enter.rrcki.ru/kc/realms/2f`.
