import json
import time
from collections.abc import Generator
from pathlib import Path
from typing import Any, cast

from proton.session.exceptions import (  # pyright: ignore[reportMissingTypeStubs]
    ProtonAPIError,
)
from proton.sso import ProtonSSO  # pyright: ignore[reportMissingTypeStubs]
from proton.vpn.core.connection import (  # pyright: ignore[reportMissingTypeStubs]
    ProtocolPorts,
    VPNServer,
)
from proton.vpn.session import VPNSession  # pyright: ignore[reportMissingTypeStubs]
from proton.vpn.session.key_mgr import (  # pyright: ignore[reportMissingTypeStubs]
    KeyHandler,
)
from proton.vpn.session.servers.types import (  # pyright: ignore[reportMissingTypeStubs]
    ServerFeatureEnum,
)

from protonvpn_wireguard_config_downloader import logger
from protonvpn_wireguard_config_downloader.exceptions import (
    ProtonVPNAPIError,
    ProtonVPNAuthenticationError,
)
from protonvpn_wireguard_config_downloader.settings import Settings


def _api_error(error: ProtonAPIError) -> ProtonVPNAPIError:
    """Build an error that includes the app version sent to Proton's API."""
    return ProtonVPNAPIError(
        f"Proton API request failed: {error}. "
        f"App version sent (x-pm-appversion): {Settings.PROTONVPN_APP_VERSION}. "
        f"User agent sent: {Settings.USER_AGENT}. "
        "If Proton reports that the app version is no longer supported, set "
        "PROTONVPN_APP_VERSION to a newer ProtonVPN Linux version."
    )


async def login(username: str, password: str) -> VPNSession:
    """Log in to Proton VPN account."""

    logger.debug("Logging in to ProtonVPN...")
    logger.debug("Using app version: %s", Settings.PROTONVPN_APP_VERSION)
    sso = ProtonSSO(
        user_agent=Settings.USER_AGENT, appversion=Settings.PROTONVPN_APP_VERSION
    )
    session = cast(VPNSession, sso.get_session(username, override_class=VPNSession))

    try:
        logger.debug("Authenticating credentials with ProtonVPN.")
        login_result = await session.login(username, password)  # pyright: ignore[reportUnknownMemberType, reportArgumentType]
        if not login_result.authenticated:
            raise ProtonVPNAuthenticationError(
                "Authentication credentials are invalid."
            )

        if login_result.twofa_required:
            twofa_code = input("Enter 2FA code for account: ")
            logger.debug("Verifying 2FA code...")
            login_result = await session.provide_2fa(twofa_code)
            if login_result.twofa_required:
                raise ProtonVPNAuthenticationError("Invalid 2FA code.")

        if not login_result.success:
            raise ProtonVPNAuthenticationError("Unable to authenticate to ProtonVPN.")

        logger.debug("Fetching client session data.")
        await session.fetch_session_data()  # pyright: ignore[reportUnknownMemberType]
    except ProtonAPIError as e:
        raise _api_error(e) from e

    logger.info("Logged in to ProtonVPN.")
    return session


async def logout(session: VPNSession) -> None:
    """Log out from the Proton VPN account."""
    if not session.authenticated:
        return
    logger.debug("Logging out...")
    try:
        await session.async_logout()  # pyright: ignore[reportUnknownMemberType]
    except ProtonAPIError as e:
        raise _api_error(e) from e
    logger.info("Logged out from ProtonVPN.")


_KEY_FILENAME = "ed25519_sk.pem"
_CERT_FILENAME = "certificate.json"
_SECONDS_PER_DAY = 24 * 60 * 60


async def _request_persistent_certificate(
    session: VPNSession, keys: KeyHandler
) -> dict[str, Any]:
    """Ask Proton to certify keys the way account.protonvpn.com does.

    A persistent certificate is what the website issues for third-party
    WireGuard clients: it is not tied to this login session (so logging out
    does not revoke it) and does not need the official app's local agent to
    activate the connection.
    """
    duration_min = Settings.WIREGUARD_CERT_DURATION_DAYS * 24 * 60
    payload = {
        "ClientPublicKey": keys.ed25519_pk_pem,
        "Mode": "persistent",
        "DeviceName": Settings.WIREGUARD_DEVICE_NAME,
        "Duration": f"{duration_min} min",
        "Features": {"NetShieldLevel": Settings.WIREGUARD_NETSHIELD},
    }
    logger.debug("Requesting persistent WireGuard certificate...")
    try:
        cert = cast(
            dict[str, Any],
            await session.async_api_request(  # pyright: ignore[reportUnknownMemberType]
                "/vpn/v1/certificate", jsondata=payload
            ),
        )
    except ProtonAPIError as e:
        raise _api_error(e) from e
    return cert


async def get_wireguard_private_key(session: VPNSession, key_dir: Path) -> str:
    """Return a WireGuard private key backed by a valid persistent certificate.

    The key is created once and stored in key_dir. Its certificate is only
    requested again when it is missing or close to expiry.
    """
    key_dir.mkdir(parents=True, exist_ok=True)
    key_fpath = key_dir / _KEY_FILENAME
    cert_fpath = key_dir / _CERT_FILENAME

    if key_fpath.exists():
        keys = KeyHandler.from_sk_file(str(key_fpath))  # pyright: ignore[reportUnknownMemberType]
        if cert_fpath.exists():
            cert = json.loads(cert_fpath.read_text(encoding="utf-8"))
            remaining = float(cert["ExpirationTime"]) - time.time()
            if remaining > Settings.WIREGUARD_CERT_RENEW_DAYS * _SECONDS_PER_DAY:
                logger.info(
                    "Reusing WireGuard key (certificate valid for %.0f more days).",
                    remaining / _SECONDS_PER_DAY,
                )
                return keys.x25519_sk_str
            logger.info("WireGuard certificate expires soon, renewing it.")
    else:
        logger.info(f"Generating a new WireGuard key in {key_dir}")
        keys = KeyHandler()
        key_fpath.write_text(keys.ed25519_sk_pem, encoding="utf-8")

    cert = await _request_persistent_certificate(session, keys)
    remaining = float(cert["ExpirationTime"]) - time.time()
    if cert.get("Mode") != "persistent" or remaining <= 0:
        raise ProtonVPNAPIError(
            f"Proton returned an unusable certificate (mode={cert.get('Mode')!r}, "
            f"seconds remaining={remaining:.0f}); refusing to write WireGuard "
            "configurations that cannot connect."
        )
    cert_fpath.write_text(json.dumps(cert, indent=2), encoding="utf-8")
    logger.info(
        "Persistent WireGuard certificate for %r is valid for %.0f days.",
        cert.get("DeviceName"),
        remaining / _SECONDS_PER_DAY,
    )
    return keys.x25519_sk_str


def vpn_servers(
    *,
    session: VPNSession,
    wireguard_port: int,
    server_features: set[ServerFeatureEnum],
    server_excludes: set[ServerFeatureEnum],
    threshold: int,
) -> Generator[VPNServer, None, None]:
    """Generate the available VPN servers for this account.

    Raises:
        ValueError: Specified wireguard port is not available for this client.
    """
    client_config = session.client_config
    if (
        wireguard_port not in client_config.wireguard_ports.udp  # pyright: ignore[reportUnknownMemberType]
    ):  # pyright: ignore[reportUnknownMemberType]
        raise ValueError(f"Port {wireguard_port} is not available in client config.")

    # Build up the list of servers that:
    # - are enabled
    # - are less than or equal to the user tier
    # - have all the required features and none of the excluded ones
    # - have scores lower than threshold
    logical_servers = (
        server
        for server in session.server_list.logicals
        if server.enabled
        and server.tier <= session.server_list.user_tier
        and len(server_features) <= len(server.features)
        and len(server_features & set(server.features)) == len(server_features)
        and not (server_excludes & set(server.features))
        and server.load <= threshold
    )

    return (
        VPNServer(
            server_ip=physical_server.entry_ip,
            domain=physical_server.domain,
            x25519pk=physical_server.x25519_pk,
            openvpn_ports=client_config.openvpn_ports,  # pyright: ignore[reportArgumentType, reportUnknownArgumentType]
            wireguard_ports=ProtocolPorts(udp=[wireguard_port], tcp=[]),
            server_id=logical_server.id,
            # The config's country is the VPN exit location, which is what the
            # backend uses to pick the test origin.
            server_name=f"{logical_server.exit_country.lower()}-{logical_server.name}",
            label=physical_server.label,
            has_ipv6_support=ServerFeatureEnum.IPV6 in logical_server.features,
        )
        for logical_server in logical_servers
        for physical_server in logical_server.physical_servers
        if physical_server.enabled
    )
