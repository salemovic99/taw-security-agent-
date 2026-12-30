"""What one user may do, and where."""

from collections.abc import Iterable
from dataclasses import dataclass, field
from uuid import UUID


@dataclass(frozen=True)
class Access:
    organization_wide: frozenset[str] = frozenset()
    by_site: dict[UUID, frozenset[str]] = field(default_factory=dict)

    @classmethod
    def from_grants(cls, grants: Iterable[tuple[UUID | None, str]]) -> "Access":
        everywhere: set[str] = set()
        sites: dict[UUID, set[str]] = {}
        for site_id, permission in grants:
            if site_id is None:
                everywhere.add(permission)
            else:
                sites.setdefault(site_id, set()).add(permission)
        return cls(frozenset(everywhere), {site: frozenset(codes) for site, codes in sites.items()})

    def allows(self, permission: str, site_id: UUID | None = None) -> bool:
        """Without a site, only an organization-wide grant is enough."""
        if permission in self.organization_wide:
            return True
        return site_id is not None and permission in self.by_site.get(site_id, frozenset())

    def allows_somewhere(self, permission: str) -> bool:
        return self.sites_for(permission) != frozenset()

    def sites_for(self, permission: str) -> frozenset[UUID] | None:
        """Sites to filter a query by. None means every site of the organization."""
        if permission in self.organization_wide:
            return None
        return frozenset(site for site, codes in self.by_site.items() if permission in codes)
