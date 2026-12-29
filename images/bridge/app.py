"""2f-bridge entry point.

Assembles the components from configuration and starts the HTTP server that
FreeRADIUS calls for every RDP/SSH authentication. All logic lives in the
``twof`` package; this file only wires it together.
"""
import logging
import sys

from twof.audit import AuditLogger
from twof.auth import Authenticator
from twof.config import load_config
from twof.inventory import Inventory
from twof.keycloak import KeycloakClient
from twof.secrets import build_secret_provider
from twof.server import serve


def build(config):
    """Construct the authenticator from config (used by app and tests)."""
    audit = AuditLogger(config.audit_file)
    kc = KeycloakClient(config.keycloak.url, config.keycloak.realm,
                        timeout=config.keycloak.timeout)
    secrets = build_secret_provider(config, keycloak_client=kc)
    # No inventory file => no group->server enforcement (dev mode). With a
    # file, targets are checked against the mapping.
    inventory = Inventory(config.inventory_file) if config.inventory_file else None
    auth = Authenticator(config, kc, secrets, inventory, audit)
    return auth, audit


def main() -> int:
    config = load_config()
    logging.basicConfig(
        level=getattr(logging, config.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        stream=sys.stdout,
    )
    auth, audit = build(config)
    try:
        serve(config, auth)
    finally:
        audit.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())