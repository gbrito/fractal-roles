"""Core models for fractal-roles.

This module provides the building blocks for defining roles and permissions:
- Role: Base class for defining roles with endpoint permissions
- Method: Represents a single HTTP method permission with optional specification
- Methods: Groups permissions for all HTTP methods on an endpoint
- TokenPayloadRolesMixin: Protocol for token payloads with role support
"""

from dataclasses import dataclass, field
from typing import Any, Callable, ClassVar, Optional, Protocol, Union

from fractal_specifications.generic.specification import (
    EmptySpecification,
    Specification,
)


# Type alias for specification factory functions
SpecificationFunc = Callable[..., Specification]


def _default_specification_func(payload: Any) -> Specification:
    """Default specification function that returns EmptySpecification."""
    return EmptySpecification()


class Role:
    """Base class for defining roles with endpoint permissions.

    Roles define what endpoints a user can access and what HTTP methods
    they can use. By default, all endpoints return a Methods object with
    default permissions.

    Subclasses can override specific endpoints to customize permissions:

    ```python
    class Admin(Role):
        # Full access to users endpoint
        users = Methods(method=Method())

        # Read-only access to reports
        reports = Methods(
            get=Method(),
            post=None,
            put=None,
            delete=None,
        )
    ```

    Attributes:
        name: Optional custom name for role matching. If not set,
              the lowercased class name is used for matching against
              the roles list in token payloads.

    Example:
        ```python
        class OrgAdmin(Role):
            name = "org_admin"  # Matches "org_admin" instead of "orgadmin"
        ```
    """

    # Optional custom name for role matching (defaults to class name lowercase)
    name: ClassVar[Optional[str]] = None

    def __getattr__(self, item: str) -> "Methods":
        """Return default Methods for any undefined endpoint.

        This allows roles to have implicit permissions for all endpoints
        unless explicitly overridden.
        """
        return Methods()

    @classmethod
    def get_role_name(cls) -> str:
        """Get the name used for role matching.

        Returns the custom `name` attribute if set, otherwise returns
        the lowercased class name.

        Returns:
            The role name used for matching against payload.roles.
        """
        if cls.name is not None:
            return cls.name
        return cls.__name__.lower()


class RestrictiveRole:
    """Base class for restrictive roles.

    Unlike Role, RestrictiveRole does not provide default permissions
    for undefined endpoints. Subclasses must explicitly define all
    allowed endpoints.

    This is useful for roles that should only have access to specific
    endpoints and nothing else.
    """

    name: ClassVar[Optional[str]] = None

    @classmethod
    def get_role_name(cls) -> str:
        """Get the name used for role matching."""
        if cls.name is not None:
            return cls.name
        return cls.__name__.lower()


@dataclass
class Method:
    """Represents permission for a single HTTP method.

    Attributes:
        specification_func: A callable that takes a token payload and returns
            a Specification for filtering data. Defaults to returning
            EmptySpecification (no filtering).

    Example:
        ```python
        def my_clients_spec(payload):
            return ClientsOwnedByUser(user_id=payload.user_id)

        # Method with custom specification for data filtering
        Method(specification_func=my_clients_spec)
        ```
    """

    specification_func: Union[SpecificationFunc, None] = field(
        default_factory=lambda: _default_specification_func
    )


@dataclass
class Methods:
    """Groups HTTP method permissions for an endpoint.

    Each attribute (get, post, put, delete) can be:
    - A Method instance: Permission granted with optional specification
    - None: Permission denied for that HTTP method

    Attributes:
        get: Permission for GET requests
        post: Permission for POST requests
        put: Permission for PUT requests
        delete: Permission for DELETE requests

    Example:
        ```python
        # Full CRUD access
        Methods(method=Method())

        # Read-only access
        Methods(
            get=Method(),
            post=None,
            put=None,
            delete=None,
        )

        # Custom specifications per method
        Methods(
            get=Method(specification_func=all_items_spec),
            post=Method(specification_func=owned_items_spec),
            put=Method(specification_func=owned_items_spec),
            delete=None,
        )
        ```
    """

    get: Optional[Method] = None
    post: Optional[Method] = None
    put: Optional[Method] = None
    delete: Optional[Method] = None

    # Sentinel value to detect when kwargs are not provided
    _NOT_PROVIDED: object = object()

    def __init__(
        self,
        method: Optional[Method] = _NOT_PROVIDED,  # type: ignore[assignment]
        *,
        get: Optional[Method] = _NOT_PROVIDED,  # type: ignore[assignment]
        post: Optional[Method] = _NOT_PROVIDED,  # type: ignore[assignment]
        put: Optional[Method] = _NOT_PROVIDED,  # type: ignore[assignment]
        delete: Optional[Method] = _NOT_PROVIDED,  # type: ignore[assignment]
    ) -> None:
        """Initialize Methods with permissions.

        Args:
            method: Default method to use for all HTTP methods if specific
                ones are not provided. Pass `None` to deny all methods by default.
                If not provided at all, creates a new Method() as default.
            get: Permission for GET requests. Overrides `method` if provided.
            post: Permission for POST requests. Overrides `method` if provided.
            put: Permission for PUT requests. Overrides `method` if provided.
            delete: Permission for DELETE requests. Overrides `method` if provided.

        Note:
            When specific method kwargs (get, post, etc.) are explicitly passed
            as None, they will be None (no permission). Only when they are not
            provided at all will the `method` default be used.

        Examples:
            # All methods allowed with default specification
            Methods()

            # All methods allowed with custom specification
            Methods(method=Method(my_spec_func))

            # All methods denied by default
            Methods(method=None)

            # Only GET allowed
            Methods(method=None, get=Method())
        """
        # Determine the default method:
        # - If method is not provided at all, use Method()
        # - If method is explicitly None, use None (deny all)
        # - Otherwise use the provided method
        if method is Methods._NOT_PROVIDED:
            default_method: Optional[Method] = Method()
        else:
            default_method = method

        # Use provided values, or fall back to default_method
        self.get = default_method if get is Methods._NOT_PROVIDED else get
        self.post = default_method if post is Methods._NOT_PROVIDED else post
        self.put = default_method if put is Methods._NOT_PROVIDED else put
        self.delete = default_method if delete is Methods._NOT_PROVIDED else delete


class TokenPayloadRolesMixin(Protocol):
    """Protocol for token payloads that support role-based access control.

    Token payload classes should implement this protocol to work with
    RolesService. The service will:
    1. Check if any role name matches an entry in `roles`
    2. Set `specification_func` based on the matched permission
    3. Use `specification` property to get the filtering specification

    Attributes:
        roles: List of role names the user has (e.g., ["admin", "editor"])
        specification_func: Callable set by RolesService after verification

    Example:
        ```python
        @dataclass
        class MyTokenPayload:
            user_id: str
            roles: list[str] | None = None
            specification_func: Callable = lambda p: EmptySpecification()

            @property
            def specification(self) -> Specification:
                if self.specification_func:
                    return self.specification_func(self)
                return EmptySpecification()
        ```
    """

    roles: Optional[list[str]]
    specification_func: SpecificationFunc

    @property
    def specification(self) -> Specification:
        """Get the specification for filtering data.

        Called after RolesService.verify() to get the appropriate
        specification for the current request.
        """
        if self.specification_func is not None:
            return self.specification_func(self)
        return EmptySpecification()
