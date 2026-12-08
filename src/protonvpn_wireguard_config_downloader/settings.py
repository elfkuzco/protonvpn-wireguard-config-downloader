import os
import platform
import re
from pathlib import Path
from typing import Any

import distro


def getenv(key: str, *, mandatory: bool = False, default: Any = None) -> Any:
    value = os.getenv(key, default=default)

    if mandatory and not value:
        raise OSError(f"Please set the {key} environment variable")

    return value


def to_semver_build_metadata(value: str) -> str:
    """Format a value to comply with semver build metadata rules.

    Mirrors proton.vpn.session.utils.to_semver_build_metadata_format so
    the x-pm-appversion header matches the format sent by Proton's own
    clients.
    """
    return re.sub(r"[^a-zA-Z0-9\-]", "", value.replace("_", "-"))


def get_app_version(version: str) -> str:
    """Build the x-pm-appversion header value expected by Proton."""
    app_version = f"linux-vpn-gui@{version}"
    architecture = to_semver_build_metadata(platform.machine())
    return f"{app_version}+{architecture}" if architecture else app_version


class Settings:
    USERNAME = getenv("USERNAME", mandatory=True)
    PASSWORD = getenv("PASSWORD", mandatory=True)
    DEBUG = bool(getenv("DEBUG", default=False))
    WORKDIR = Path(getenv("WORKDIR", default="/data")).resolve()
    PROTONVPN_VERSION = getenv("PROTONVPN_APP_VERSION", default="6.3.0")
    PROTONVPN_APP_VERSION = get_app_version(PROTONVPN_VERSION)
    USER_AGENT = (
        f"ProtonVPN/{PROTONVPN_VERSION} (Linux; {distro.name()}/{distro.version()})"
    )
    WIREGUARD_PORT = int(getenv("WIREGUARD_PORT", default=51820))
    # Resolver(s) written into the generated configs. 10.2.0.1 is Proton's own
    # resolver (same as the configs downloaded from account.protonvpn.com).
    WIREGUARD_DNS = getenv("WIREGUARD_DNS", default="10.2.0.1")
    # Where the Ed25519 key and its persistent certificate are kept between runs.
    # Reusing the key avoids creating a new device entry on the account each run.
    WIREGUARD_KEY_DIR = Path(
        getenv("WIREGUARD_KEY_DIR", default=str(WORKDIR / ".wireguard-key"))
    ).resolve()
    # Name shown for the key under Downloads > WireGuard configuration on
    # account.protonvpn.com.
    WIREGUARD_DEVICE_NAME = getenv(
        "WIREGUARD_DEVICE_NAME", default="protonvpn-wireguard-config-downloader"
    )
    # Lifetime of the persistent certificate, and how long before expiry to
    # renew it.
    WIREGUARD_CERT_DURATION_DAYS = int(
        getenv("WIREGUARD_CERT_DURATION_DAYS", default=365)
    )
    WIREGUARD_CERT_RENEW_DAYS = int(getenv("WIREGUARD_CERT_RENEW_DAYS", default=30))
    # NetShield level baked into the certificate: 0 = off, 1 = malware,
    # 2 = malware + ads + trackers. Needs DNS = 10.2.0.1 to take effect.
    WIREGUARD_NETSHIELD = int(getenv("WIREGUARD_NETSHIELD", default=0))
