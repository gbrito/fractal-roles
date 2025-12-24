"""Role verification service.

This module provides RolesService which verifies that a token payload
has the required permissions for accessing an endpoint with a specific
HTTP method.
"""

from typing import Generic, List, Optional, TypeVar, Union

from fractal_roles.exceptions import ForbiddenException
from fractal_roles.models import Methods, RestrictiveRole, Role, TokenPayloadRolesMixin

# TypeVar bound to TokenPayloadRolesMixin for generic typing
TokenPayloadT = TypeVar("TokenPayloadT", bound=TokenPayloadRolesMixin)


class RolesService(Generic[TokenPayloadT]):
    """Service for verifying role-based access control.

    RolesService checks if a token payload has permission to access
    a specific endpoint with a given HTTP method. It works by:

    1. Iterating through registered roles
    2. Finding roles that match entries in the payload's roles list
    3. Checking if the matched role allows the endpoint/method combination
    4. Setting the specification_func on the payload for data filtering

    Attributes:
        roles: List of Role instances to check against.

    Example:
        ```python
        class Admin(Role):
            users = Methods(method=Method())

        class Editor(Role):
            name = "editor"  # Custom role name
            posts = Methods(
                get=Method(),
                post=Method(),
                put=Method(),
                delete=None,
            )

        class MyRolesService(RolesService):
            roles = [Admin(), Editor()]

        service = MyRolesService()

        # Verify access
        payload = service.verify(token_payload, "users", "get")
        # Use payload.specification for filtering
        ```
    """

    roles: List[Union[Role, RestrictiveRole]] = []

    def verify(
        self,
        payload: TokenPayloadT,
        endpoint: str,
        method: str,
    ) -> TokenPayloadT:
        """Verify that a payload has permission for an endpoint/method.

        Args:
            payload: Token payload implementing TokenPayloadRolesMixin.
            endpoint: The endpoint being accessed (e.g., "users", "posts").
            method: The HTTP method (e.g., "get", "post", "put", "delete").

        Returns:
            The payload with specification_func set if permission granted.

        Raises:
            ForbiddenException: If the payload doesn't have permission.
        """
        for role in self.roles:
            if self._check_role(payload, endpoint, method, role):
                return payload
        raise ForbiddenException("No permission!")

    def _check_role(
        self,
        payload: TokenPayloadT,
        endpoint: str,
        method: str,
        role: Union[Role, RestrictiveRole],
    ) -> Optional[TokenPayloadT]:
        """Check if a specific role grants permission.

        Args:
            payload: Token payload to check.
            endpoint: The endpoint being accessed.
            method: The HTTP method.
            role: The role to check against.

        Returns:
            The payload if permission is granted, None otherwise.
        """
        if not payload.roles:
            return None

        # Get the role name (custom name or lowercased class name)
        role_name = role.get_role_name()

        if role_name in payload.roles:
            return self._check_endpoint(payload, endpoint, method, role)

        return None

    def _check_endpoint(
        self,
        payload: TokenPayloadT,
        endpoint: str,
        method: str,
        role: Union[Role, RestrictiveRole],
    ) -> Optional[TokenPayloadT]:
        """Check if the role allows access to the endpoint.

        Args:
            payload: Token payload to check.
            endpoint: The endpoint being accessed.
            method: The HTTP method.
            role: The role to check against.

        Returns:
            The payload if permission is granted, None otherwise.
        """
        methods: Optional[Methods] = getattr(role, endpoint, None)
        if methods is not None:
            return self._check_method(payload, method, methods)
        return None

    def _check_method(
        self,
        payload: TokenPayloadT,
        method: str,
        methods: Methods,
    ) -> Optional[TokenPayloadT]:
        """Check if the Methods allows the HTTP method.

        Args:
            payload: Token payload to check.
            method: The HTTP method.
            methods: The Methods object for the endpoint.

        Returns:
            The payload with specification_func set if allowed, None otherwise.
        """
        method_permission = getattr(methods, method, None)
        if method_permission is not None:
            # Set the specification function on the payload
            payload.specification_func = method_permission.specification_func
            return payload
        return None
