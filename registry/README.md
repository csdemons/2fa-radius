# Внутренний registry: ia-registry-01.rrcki.ru:5000

## Логин

    podman login ia-registry-01.rrcki.ru:5000

Учётные данные кладутся в `~/.config/containers/auth.json` (или
`/run/containers/<uid>/auth.json` для системных quadlet-юнитов).

## Insecure registry (plain HTTP)

Если registry работает по HTTP без TLS, Podman откажется пулить/пушить.
Скопируйте `registries.conf` в `/etc/containers/registries.conf` или
`~/.config/containers/registries.conf` — там уже стоит `insecure = true`
для нашего registry.

## Пуш образов

Используйте `scripts/build.sh` (он собирает и пушит все образы с
префиксом `ia-registry-01.rrcki.ru:5000/`).

## Quadlets и доступ к auth.json

Системные quadlet-юниты (`/etc/containers/systemd/`) запускаются от
root и читают `/run/containers/0/auth.json` (или `$REGISTRY_AUTH_FILE`).
Убедитесь, что логин выполнен для того же uid, под которым работает юнит.
