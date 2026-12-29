# Поток аутентификации (RDP и SSH)

Единая схема для Windows (RDP через NPS) и Linux (SSH через `pam_radius_auth`).

## Как пользователь вводит данные

В поле пароля пользователь вводит **одно значение**:

    <пароль><6 цифр TOTP>

Например, пароль `S3cret!` и код `123456` → `S3cret!123456`.

- Разделение делает bridge: если длина строки > 6 и последние 6 символов —
  цифры, они считаются TOTP-кодом; остальное — пароль.
- Если пароль сам заканчивается цифрами, последние 6 цифр всё равно будут
  приняты за TOTP. Это фундаментальное свойство формата «одно поле»
  (документируется как ограничение UX).

## Последовательность

```
Клиент (mstsc / ssh)
   │  пароль = "<пароль><6 цифр TOTP>"
   ▼
NAS / RADIUS-клиент:  Linux — pam_radius_auth (PAP)
                      Windows — NPS (RD Gateway / Connection Request Policy)
   │  Access-Request (User-Name, User-Password, NAS-IP-Address, ...)
   ▼
FreeRADIUS (virtual server twof, mods-enabled/rest)
   │  authorize: нет User-Password → reject (PAP обязателен)
   │  authorize: pap расшифровывает User-Password
   │  authenticate: Auth-Type REST → POST /auth в bridge
   ▼
2f-bridge (POST /auth)
   1. split_credentials(password) → (пароль, otp)
   2. Keycloak Admin API: пользователь существует? enabled?
   3. Keycloak password grant (клиент 2f-bridge): пароль верен?
      - PASSWORD_OK / PASSWORD_NEEDS_OTP → пароль принят
      - PASSWORD_INVALID → invalid_password
      - ошибка/сеть → backend_error (fail-closed)
   4. TOTP-секрет пользователя (провайдер keycloak / file)
      - otp есть, секрета нет → totp_not_enrolled
      - verify(secret, otp) с окном → иначе invalid_totp
      - otp нет, а TOTP обязателен/секрет есть → totp_required
   5. groups = get_user_groups(user_id)
   6. inventory: target = called_station или nas_ip
      - require_group_match и inventory: is_allowed(groups, target)?
      - иначе target_denied / target_unknown
   7. HTTP 200 + reply_attributes  ИЛИ  HTTP 401 + reason
   ▼
FreeRADIUS
   200 → Access-Accept (reply-атрибуты, см. reply_attributes)
   401 → Access-Reject
   5xx / ошибка сети / модуль → fail → Access-Reject (fail-closed)
   ▼
NAS: пускает или отказывает; для NPS/NAP применяются Network Policy
```

## Отзыв доступа

- **Мгновенный запрет новых сессий:** отключить пользователя в Keycloak
  (`enabled=false`) или убрать его из группы / изменить inventory.
  Следующий Access-Request получит `user_disabled` / `target_denied`.
- **Активные сессии:** отключение в Keycloak не рвёт уже открытые RDP/SSH.
  Механизм принудительного разрыва — отдельное решение D-004 (open):
  таймауты переподключения, агент на сервере, разлогин сессий через
  Keycloak (`/users/{id}/sessions` — только сессии Keycloak, не RDP/SSH).
- **Отзыв TOTP:** удалить TOTP-секрет (портал → пользователь → TOTP →
  удалить) или сбросить секрет; следующий вход потребует новый.

## Известные ограничения / открытые вопросы

- **D-005 (пилот):** NPS по умолчанию может использовать MS-CHAPv2 —
  он необратим в открытый пароль, поэтому bridge не сможет выделить
  `<пароль><TOTP>`. Для пилота настраивается PAP (см.
  `docs/WINDOWS-NPS-GPO.md`). Linux `pam_radius_auth` отправляет PAP.
- **Keycloak direct grant + OTP:** если у пользователя в Keycloak заведён
  OTP-credential, password grant без параметра `otp` возвращает общий
  «Invalid user credentials», и bridge не отличит его от неверного пароля.
  Поэтому в поставке TOTP-секреты хранятся в файловом сторе bridge
  (`BRIDGE_SECRET_PROVIDER=file`), а в Keycloak OTP-credential пользователям
  не заводится. Провайдер `keycloak` остаётся best-effort вариантом (D-002).
- **Экранирование JSON:** FreeRADIUS подставляет значения в JSON-шаблон
  как есть. Пароли с символами `"` и `\` могут ломать JSON-запрос —
  учитывайте это при выдаче паролей (или доработайте шаблон/модуль).
