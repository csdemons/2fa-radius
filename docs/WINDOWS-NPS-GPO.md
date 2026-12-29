# Windows: NPS + GPO (RDP)

Цель: RDP-подключения к ~300 Windows-серверам проходят 2FA через
FreeRADIUS + bridge. Пользователь вводит в `mstsc` (поле пароля)
`<пароль><6 цифр TOTP>`.

> **D-005 (открытый пункт пилота).** NPS/RD Gateway по умолчанию может
> использовать MS-CHAPv2. MS-CHAPv2 необратим в открытый пароль, поэтому
> FreeRADIUS/bridge не смогут выделить TOTP. Для пилота включите PAP
> (см. ниже). Проверьте поведение на 2–3 серверах до массовой раскатки.

## Вариант A: RD Gateway + NPS (рекомендуется для пилота)

Схема: клиент `mstsc` → RD Gateway (TLS) → NPS (Connection Authorization
Policy / Resource Authorization Policy) → RADIUS-форвардинг в FreeRADIUS.

1. **Установить роли** на RD Gateway/NPS-сервере:
   `Remote Desktop Services → RD Gateway`, `Network Policy Server`.
2. **NPS → RADIUS Clients**: NPS выступает RADIUS-*клиентом* для
   FreeRADIUS, поэтому в `clients.conf` FreeRADIUS должен быть блок для
   IP этого NPS с тем же секретом, что и `Remote RADIUS Server Group`.
3. **NPS → Remote RADIUS Server Groups**: создать группу «2f-freeradius»:
   - Address: IP FreeRADIUS, Port 1812, Shared Secret = ваш секрет;
   - Authentication: PAP (Unencrypted authentication (PAP, SPAP)) — чтобы
     NPS принял/переслал пароль в открытом виде (требование bridge).
4. **Connection Request Policies**:
   - условие: Day-and-Time / NAS Port Type = Microsoft: SSL/TLS
     (RD Gateway), NAS Port Type 802.1X? — для пилота проще «все запросы»;
   - Authentication: «Forward credentials to remote RADIUS server»,
     выбрать группу «2f-freeradius»;
   - Settings → Authentication: override → PAP.
5. **Network Policies** (CAP/RAP):
   - CAP: Allow, Condition: User Groups (AD) или только RADIUS-атрибуты;
     Authentication: PAP; Authorization: Allow;
   - RAP: Allow, условие по группам серверов/Computer Groups.
6. Проверка: `Event Viewer → Applications and Services Logs → Microsoft →
   Windows → NPS → Operational`; на бридже — audit-лог и `GET /health`.

## Вариант B: NPS как RADIUS-сервер для входа в Windows

Если 2FA нужна при интерактивном RDP-логине (без RD Gateway), Windows
NPS может проверять подключения RADIUS для входа, но это сложнее
(Network Policy с условием Windows Groups и «Unencrypted authentication»).
Для MVP предпочтителен вариант A.

## GPO

1. Создать OU «2f-protected-servers» (или использовать существующий OU
   серверов) и привязать GPO.
2. Computer Configuration → Policies → Administrative Templates → Windows
   Components → Remote Desktop Services → Remote Desktop Session Host →
   Connections: включить «Require user authentication for remote
   connections by using Network Level Authentication».
3. Computer Configuration → Administrative Templates → Windows Components →
   Remote Desktop Services → RD Gateway:
   - «Specify RD Gateway server for users» (DNS/IP RD Gateway);
   - «Enable connection through RD Gateway»;
   - «Set RD Gateway authentication method» → «Use RD Gateway credentials».
4. (Опционально) Windows Remote Management / WinRM — для управления NPS
   через Ansible/Playbook (экспорт `netsh nps export`, импорт на серверах).
5. Проверка применения: `gpresult /h report.html` на тестовом сервере.

## Важно

- Каждый Windows-сервер (или NPS-узел) должен быть описан в
  `inventory.json` по **NAS-IP-Address**, который он отправляет в
  FreeRADIUS (обычно это адрес самого NPS-сервера). Иначе bridge вернёт
  `target_denied` (группа не совпадает) при `default_policy=deny`.
- Группы серверов в Keycloak (`win-servers`, `dmz`, …) должны совпадать
  с группами в `inventory.json` **с учётом регистра**.
- Отключение пользователя в Keycloak (`enabled=false`) запрещает новые
  подключения; уже открытые RDP-сессии не рвутся (D-004, open).
- Секрет RADIUS для каждого NPS лучше делать уникальным; не используйте
  общий `change-me` дольше пилота.
