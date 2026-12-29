# Спайк: TOTP-секреты в Keycloak (D-002)

Цель — эмпирически ответить, можно ли работать с TOTP-секретами
через Keycloak Admin REST API, прежде чем проектировать bridge-сервис.

## Что проверяет

- **READ** — отдаёт ли `GET /admin/realms/{realm}/users/{id}/credentials`
  секрет существующего TOTP-credential.
- **CREATE** — можно ли программно создать TOTP-credential.
- **VERIFY** — есть ли эндпоинт проверки TOTP-кода (в штатном Keycloak
  его, ожидаемо, нет).

## Запуск

Поднять временный Keycloak (или использовать существующий):

    podman run -d --name kc-spike -p 8080:8080 \
      -e KC_BOOTSTRAP_ADMIN_USERNAME=admin \
      -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
      quay.io/keycloak/keycloak:26.0 start-dev

Запустить спайк:

    pip install requests
    KC_URL=http://localhost:8080 KC_REALM=master \
    KC_ADMIN_USER=admin KC_ADMIN_PASS=admin \
    python3 spike.py

Спайк создаст тестового пользователя `spike-totp-user` и опросит API.

## Интерпретация

- `READ=ДА` и `CREATE=ДА` → секреты можно держать в Keycloak;
  bridge читает/создаёт TOTP через Admin API. централизация полная.
- иначе → fallback (D-002): отдельный зашифрованный стор TOTP-секретов
  (PostgreSQL с шифрованием столбцов или HashiCorp Vault), а
  пользователи/группы/отзыв остаются в Keycloak.

## Очистка

Удалить тестового пользователя и остановить Keycloak:

    podman rm -f kc-spike
