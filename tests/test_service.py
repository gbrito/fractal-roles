import pytest

from fractal_roles.exceptions import ForbiddenException


def test_basic(dataset, user_payload, basic_roles_service):
    payload = basic_roles_service.verify(user_payload, "demo", "get")
    assert len(list(filter(payload.specification.is_satisfied_by, dataset))) == 3


def test_basic_guest_get(dataset, guest_payload, basic_roles_service):
    payload = basic_roles_service.verify(guest_payload, "demo", "get")
    assert len(list(filter(payload.specification.is_satisfied_by, dataset))) == 3


def test_basic_guest_post(guest_payload, basic_roles_service):
    with pytest.raises(ForbiddenException):
        basic_roles_service.verify(guest_payload, "demo", "post")


def test_account(dataset, user_payload, account_roles_service):
    payload = account_roles_service.verify(user_payload, "demo", "get")
    assert len(list(filter(payload.specification.is_satisfied_by, dataset))) == 2


def test_account_user(dataset, user_payload, account_user_roles_service):
    payload = account_user_roles_service.verify(user_payload, "demo", "get")
    assert len(list(filter(payload.specification.is_satisfied_by, dataset))) == 1


def test_error(user_payload, account_user_roles_service):
    with pytest.raises(ForbiddenException):
        account_user_roles_service.verify(user_payload, "demo", "post")


# Tests for custom role names


def test_custom_name_role_matches(custom_name_payload, custom_name_roles_service):
    """Role with custom name='org_admin' should match payload with 'org_admin' role."""
    payload = custom_name_roles_service.verify(custom_name_payload, "demo", "get")
    assert payload is not None


def test_class_name_role_does_not_match_underscore(
    custom_name_payload, class_name_roles_service
):
    """Role without custom name (uses 'orgadmin') should NOT match 'org_admin'."""
    with pytest.raises(ForbiddenException):
        class_name_roles_service.verify(custom_name_payload, "demo", "get")


def test_custom_name_role_does_not_match_class_name():
    """Custom name role should not match class name."""
    from tests.fixtures import TokenPayloadRoles
    from fractal_roles import Method, Methods, Role, RolesService

    class OrgAdmin(Role):
        name = "org_admin"  # Custom name
        demo = Methods(method=Method())

    class MyService(RolesService):
        roles = [OrgAdmin()]

    service = MyService()

    # Payload with "orgadmin" (class name) should NOT match
    payload = TokenPayloadRoles(roles=["orgadmin"], account_id=1, user_id=1)
    with pytest.raises(ForbiddenException):
        service.verify(payload, "demo", "get")


def test_get_role_name_with_custom_name():
    """Role.get_role_name() should return custom name when set."""
    from fractal_roles import Role

    class OrgAdmin(Role):
        name = "org_admin"

    assert OrgAdmin.get_role_name() == "org_admin"


def test_get_role_name_without_custom_name():
    """Role.get_role_name() should return lowercased class name when no custom name."""
    from fractal_roles import Role

    class OrgAdmin(Role):
        pass

    assert OrgAdmin.get_role_name() == "orgadmin"


def test_restrictive_role_get_role_name():
    """RestrictiveRole.get_role_name() should work the same as Role."""
    from fractal_roles import RestrictiveRole

    class CustomRestrictive(RestrictiveRole):
        name = "custom_restrictive"

    class DefaultRestrictive(RestrictiveRole):
        pass

    assert CustomRestrictive.get_role_name() == "custom_restrictive"
    assert DefaultRestrictive.get_role_name() == "defaultrestrictive"


# Tests for exports


def test_all_exports_available():
    """All expected classes should be importable from package root."""
    from fractal_roles import (
        ForbiddenException,
        Method,
        Methods,
        RestrictiveRole,
        Role,
        RolesService,
        TokenPayloadRolesMixin,
    )

    # Just verify they're all importable
    assert Role is not None
    assert RestrictiveRole is not None
    assert Method is not None
    assert Methods is not None
    assert TokenPayloadRolesMixin is not None
    assert RolesService is not None
    assert ForbiddenException is not None
