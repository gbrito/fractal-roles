from dataclasses import dataclass, field
from typing import Callable, List, Optional

import pytest
from fractal_specifications.generic.operators import EqualsSpecification
from fractal_specifications.generic.specification import (
    EmptySpecification,
    Specification,
)

from fractal_roles.models import (
    Method,
    Methods,
    RestrictiveRole,
    Role,
    SpecificationFunc,
)
from fractal_roles.services import RolesService as BaseRolesService


@dataclass
class Task:
    id: int
    account_id: int
    created_by: int
    name: str


@pytest.fixture
def dataset():
    return [
        Task(1, 1, 1, "A"),
        Task(2, 1, 2, "B"),
        Task(3, 2, 3, "C"),
    ]


def _default_spec_func(payload) -> Specification:
    return EmptySpecification()


@dataclass
class TokenPayloadRoles:
    """Token payload for testing that implements TokenPayloadRolesMixin protocol."""

    roles: Optional[List[str]] = None
    account_id: int = 0
    user_id: int = 0
    specification_func: SpecificationFunc = field(default=_default_spec_func)

    @property
    def specification(self) -> Specification:
        if self.specification_func is not None:
            return self.specification_func(self)
        return EmptySpecification()


@pytest.fixture
def user_payload():
    return TokenPayloadRoles(roles=["user"], account_id=1, user_id=1)


@pytest.fixture
def guest_payload():
    return TokenPayloadRoles(roles=["guest"], account_id=1, user_id=1)


@pytest.fixture
def account_user_roles_service():
    class AccountMethods(Methods):
        ...
        # def __init__(self, method: Optional[Method] = None, **kwargs):
        #     if not method:
        #         method = Method(lambda payload: AccountRole.filter_account(payload))
        #     super().__init__(method, **kwargs)

    class AccountRole(Role):
        ...
        # def __getattr__(self, item):
        #     return AccountMethods()

        @staticmethod
        def filter_account(payload: TokenPayloadRoles) -> Specification:
            return EqualsSpecification("account_id", payload.account_id)

    class Admin(AccountRole): ...

    def only_me(payload: TokenPayloadRoles) -> Specification:
        return AccountRole.filter_account(payload) & EqualsSpecification(
            "created_by", payload.user_id
        )

    get_only_me = Methods(get=Method(only_me), post=None, put=None, delete=None)

    class User(AccountRole):
        demo = get_only_me

    class RolesService(BaseRolesService):
        def __init__(self):
            self.roles = [Admin(), User()]

    return RolesService()


@pytest.fixture
def account_roles_service():
    class AccountMethods(Methods):
        def __init__(self, method: Optional[Method] = None, **kwargs):
            if not method:
                method = Method(lambda payload: AccountRole.filter_account(payload))
            super().__init__(method, **kwargs)

    class AccountRole(Role):
        def __getattr__(self, item):
            return AccountMethods()

        @staticmethod
        def filter_account(payload: TokenPayloadRoles) -> Specification:
            return EqualsSpecification("account_id", payload.account_id)

    class Admin(AccountRole): ...

    class User(AccountRole): ...

    class RolesService(BaseRolesService):
        def __init__(self):
            self.roles = [Admin(), User()]

    return RolesService()


@pytest.fixture
def basic_roles_service():
    class User(Role): ...

    class Guest(RestrictiveRole):
        demo = Methods(
            method=None,
            get=Method(None),
        )

    class RolesService(BaseRolesService):
        def __init__(self):
            self.roles = [User(), Guest()]

    return RolesService()


# New fixtures for testing custom role names


@pytest.fixture
def custom_name_payload():
    """Payload with org_admin role name (with underscore)."""
    return TokenPayloadRoles(roles=["org_admin"], account_id=1, user_id=1)


@pytest.fixture
def custom_name_roles_service():
    """Service with a role that uses a custom name."""

    class OrgAdmin(Role):
        # Custom name uses underscore instead of class name (orgadmin)
        name = "org_admin"

        demo = Methods(method=Method())

    class RolesService(BaseRolesService):
        def __init__(self):
            self.roles = [OrgAdmin()]

    return RolesService()


@pytest.fixture
def class_name_roles_service():
    """Service with a role that uses default class name (no custom name)."""

    class OrgAdmin(Role):
        # No custom name - will use "orgadmin"
        demo = Methods(method=Method())

    class RolesService(BaseRolesService):
        def __init__(self):
            self.roles = [OrgAdmin()]

    return RolesService()
