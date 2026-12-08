from abc import ABC, abstractmethod
from pathlib import Path
from typing import cast

from proton.vpn.core.connection import (  # pyright: ignore[reportMissingTypeStubs]
    VPNServer,
)
from proton.vpn.session import VPNSession  # pyright: ignore[reportMissingTypeStubs]

from protonvpn_wireguard_config_downloader import logger
from protonvpn_wireguard_config_downloader.protonvpn import get_wireguard_private_key
from protonvpn_wireguard_config_downloader.settings import Settings

WIREGUARD_CONFIG_TEMPLATE = """\
[Interface]
PrivateKey = {private_key}
Address = 10.2.0.2/32
DNS = {dns}

[Peer]
PublicKey = {public_key}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = {server_ip}:{port}
PersistentKeepalive = 25
"""


class VPNServerSaver(ABC):
    """Abstract base class for saving VPN server."""

    @abstractmethod
    def save(self, vpn_server: VPNServer):
        """Save the given VPN server."""

    async def start(self, session: VPNSession, *, clean: bool) -> None:
        """Hook called once before any server is saved."""


def _wireguard_port(vpn_server: VPNServer) -> int:
    """Return the configured WireGuard port if ``vpn_server`` offers it."""
    udp_ports = cast(
        list[int],
        vpn_server.wireguard_ports.udp,  # pyright: ignore[reportUnknownMemberType]
    )
    if Settings.WIREGUARD_PORT not in udp_ports:
        raise ValueError(
            f"Port {Settings.WIREGUARD_PORT} is not available for "
            f"{vpn_server.server_name} (UDP ports: {udp_ports})."
        )
    return Settings.WIREGUARD_PORT


def _generate_wireguard_config(private_key: str, vpn_server: VPNServer) -> str:
    """Render the WireGuard configuration for vpn_server."""
    return WIREGUARD_CONFIG_TEMPLATE.format(
        private_key=private_key,
        dns=Settings.WIREGUARD_DNS,
        public_key=vpn_server.x25519pk,
        server_ip=vpn_server.server_ip,
        port=_wireguard_port(vpn_server),  # pyright: ignore[reportUnknownMemberType]
    )


class StdoutSaver(VPNServerSaver):
    """Writes VPN data to stdout."""

    def save(self, vpn_server: VPNServer):
        print(f"{vpn_server.server_name}-{vpn_server.label}.conf")  # noqa: T201


class FileSaver(VPNServerSaver):
    def __init__(self, dest_dir: Path, key_dir: Path):
        self.dest_dir = dest_dir
        self.key_dir = key_dir
        self._clean = True
        self._cleaned = False
        self._private_key: str | None = None

    async def start(self, session: VPNSession, *, clean: bool) -> None:
        """Get a certified key and prepare the destination."""
        # Done before any cleanup so that failing to get a valid certificate
        # never deletes previously working configs.
        self._private_key = await get_wireguard_private_key(session, self.key_dir)
        self.dest_dir.mkdir(parents=True, exist_ok=True)
        self._clean = clean

    def _remove_stale_configs(self) -> None:
        stale_fpaths = list(self.dest_dir.glob("*.conf"))
        for fpath in stale_fpaths:
            fpath.unlink()
        logger.info(
            f"Removed {len(stale_fpaths)} existing configuration file(s) "
            f"from {self.dest_dir}"
        )

    def save(self, vpn_server: VPNServer):
        """Save the Wireguard config for the the VPN server to filesystem."""
        if self._private_key is None:
            raise RuntimeError("FileSaver.start() must be awaited before save().")

        if self._clean and not self._cleaned:
            self._remove_stale_configs()
            self._cleaned = True

        logger.debug(
            f"Saving configuration file for VPN server: {vpn_server.server_name}"
        )
        dest_fpath = self.dest_dir / f"{vpn_server.server_name}-{vpn_server.label}.conf"
        dest_fpath.write_text(
            _generate_wireguard_config(self._private_key, vpn_server), encoding="utf-8"
        )
        logger.info(
            f"Saved configuration file for VPN server: {vpn_server.server_name},  "
            f"name: {dest_fpath.name}"
        )
