"""SSH keypair discovery for Azure VM provisioning."""
from __future__ import annotations

from pathlib import Path


def find_ssh_keypair() -> tuple[str, str]:
    """Return (public_key_text, private_key_path) using the first found key pair.

    Returns ('', '') if no key pair is found.
    """
    for stem in ("id_ed25519", "id_rsa", "id_ecdsa", "id_dsa"):
        pub = Path.home() / ".ssh" / f"{stem}.pub"
        priv = Path.home() / ".ssh" / stem
        if pub.exists() and priv.exists():
            key_text = pub.read_text().strip()
            print(f"==> [vm] using SSH keypair: {priv}")
            return key_text, str(priv)
    print("    [vm] no SSH keypair found — VM will use password auth only")
    return "", ""
