# ansible/ — раскатка RADIUS-клиентов на 600 серверов

## Linux (300 серверов) — роль `linux_radius_client`

Роль устанавливает `pam_radius_auth` (`libpam-radius-auth` / `pam_radius`),
кладёт конфиг с адресом FreeRADIUS и shared secret и добавляет
`auth requisite pam_radius_auth.so` в начало auth-стека `/etc/pam.d/sshd`.

    cp ansible/inventory/hosts.example.yml ansible/inventory/hosts.yml
    ansible-playbook -i ansible/inventory/hosts.yml ansible/site.yml \
      -e radius_server=10.0.0.10 -e radius_secret='<секрет>'

Важно:
- `radius_secret` должен совпадать с `clients.conf` FreeRADIUS;
- `pam_control: requisite` (по умолчанию) — fail-closed: при отказе RADIUS
  локальный пароль не пускает. `sufficient` мягче, но допускает обход 2FA
  через локальный pam_unix;
- `PasswordAuthentication yes` нужен, чтобы пользователь вводил
  `<пароль><6 цифр TOTP>` одним полем;
- SSH-ключи (`PubkeyAuthentication`) проходят мимо auth-стека PAM — для
  серверов под 2FA-политикой их нужно контролировать отдельно
  (`PubkeyAuthentication no` или отдельные учётные записи);
- target для inventory — NAS-IP-Address (адрес сервера), который шлёт
  pam_radius_auth; учитывайте это в `inventory.json`.

## Windows (300 серверов) — NPS + GPO

Подробная инструкция: `docs/WINDOWS-NPS-GPO.md`.
Кратко: на каждом Windows-сервере (или RD Gateway) NPS добавляет FreeRADIUS
как RADIUS-клиент и форвардит Access-Request (PAP!) в FreeRADIUS; GPO
раздаёт настройки NPS/NAP. Помните про D-005: MS-CHAPv2 необратим в
пароль+TOTP, поэтому для пилота нужен PAP (см. `docs/DECISIONS.md`).
