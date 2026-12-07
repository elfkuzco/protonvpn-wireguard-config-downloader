class ProtonVPNAuthenticationError(Exception):
    """When the authentication credentials are invalid."""


class ProtonVPNAPIError(Exception):
    """When Proton's API rejects a request."""
