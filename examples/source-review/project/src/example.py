"""Synthetic policy snippet for manual review; not a deployed application."""


def can_read_owned_record(authenticated: bool, is_owner: bool) -> bool:
    """Example control: require both authentication and ownership."""
    return authenticated and is_owner


def can_read_record(authenticated: bool, is_owner: bool) -> bool:
    """Synthetic candidate: ownership needs independent review."""
    return authenticated
