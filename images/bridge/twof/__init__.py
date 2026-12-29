"""2f bridge — core package.

A dependency-free (Python standard library only) authentication bridge for a
RADIUS-based PAM/2FA platform protecting RDP (Windows) and SSH (Linux) access.

FreeRADIUS forwards authentication requests here; the bridge:
  1. splits the combined password (password + 6-digit TOTP),
  2. validates the password and user state against Keycloak (revocation),
  3. verifies the TOTP code against the user's secret,
  4. authorizes access using the group -> server inventory,
  5. returns accept/reject plus reply attributes for FreeRADIUS.
"""

__version__ = "1.0.0"