"""Exceptions for fractal-roles."""


class ForbiddenException(Exception):
    """Raised when a user doesn't have permission to access a resource.

    This exception is raised by RolesService.verify() when the token
    payload doesn't have any role that grants permission for the
    requested endpoint/method combination.

    Attributes:
        message: The error message describing why access was denied.

    Example:
        ```python
        try:
            service.verify(payload, "admin", "delete")
        except ForbiddenException as e:
            return Response(status=403, body=str(e))
        ```
    """

    def __init__(self, message: str = "No permission!") -> None:
        """Initialize ForbiddenException.

        Args:
            message: The error message. Defaults to "No permission!".
        """
        self.message = message
        super().__init__(self.message)
