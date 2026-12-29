#!/usr/bin/env bash
# Собрать и (опционально) запушить все образы 2f во внутренний registry.
# Использование:
#   scripts/build.sh          # только сборка
#   scripts/build.sh push     # сборка + пуш
set -euo pipefail

REGISTRY="${REGISTRY:-ia-registry-01.rrcki.ru:5000}"
TAG="${TAG:-latest}"
PUSH="${1:-}"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

build() {
  local name="$1" dir="$2"
  echo "==> build ${REGISTRY}/${name}:${TAG}"
  podman build -t "${REGISTRY}/${name}:${TAG}" "${ROOT}/images/${dir}"
  if [[ "$PUSH" == "push" ]]; then
    echo "==> push ${REGISTRY}/${name}:${TAG}"
    podman push "${REGISTRY}/${name}:${TAG}"
  fi
}

build 2f-bridge bridge
build 2f-freeradius freeradius
build 2f-admin-portal admin-portal

echo "Готово."
