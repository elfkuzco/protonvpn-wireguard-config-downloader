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

    Mirrors ``proton.vpn.session.utils.to_semver_build_metadata_format`` so
    the ``x-pm-appversion`` header matches the format sent by Proton's own
    clients.
    """
    return re.sub(r"[^a-zA-Z0-9\-]", "", value.replace("_", "-"))


def get_app_version(version: str) -> str:
    """Build the ``x-pm-appversion`` header value expected by Proton."""
    app_version = f"linux-vpn-gui@{version}"
    architecture = to_semver_build_metadata(platform.machine())
    return f"{app_version}+{architecture}" if architecture else app_version


class Settings:
    USERNAME = getenv("USERNAME", mandatory=True)
    PASSWORD = getenv("PASSWORD", mandatory=True)
    DEBUG = bool(getenv("DEBUG", default=False))
    WORKDIR = Path(getenv("WORKDIR", default="/data")).resolve()
    PROTONVPN_VERSION = getenv("PROTONVPN_APP_VERSION", default="4.21.0")
    PROTONVPN_APP_VERSION = get_app_version(PROTONVPN_VERSION)
    USER_AGENT = (
        f"ProtonVPN/{PROTONVPN_VERSION} (Linux; {distro.name()}/{distro.version()})"
    )
    WIREGUARD_PORT = int(getenv("WIREGUARD_PORT", default=51820))
