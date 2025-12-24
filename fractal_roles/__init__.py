"""Fractal Roles provides a flexible way to define fine-grained roles & permissions for users of your Python applications."""

from fractal_roles.exceptions import ForbiddenException
from fractal_roles.models import (
    Method,
    Methods,
    RestrictiveRole,
    Role,
    TokenPayloadRolesMixin,
)
from fractal_roles.services import RolesService

__version__ = "1.0.7"

__all__ = [
    # Core classes
    "Role",
    "RestrictiveRole",
    "Method",
    "Methods",
    # Protocol
    "TokenPayloadRolesMixin",
    # Service
    "RolesService",
    # Exceptions
    "ForbiddenException",
]
