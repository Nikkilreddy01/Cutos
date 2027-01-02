"""SSO / SAML 2.0 / OIDC / LDAP / Active Directory validation & mapping helpers."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any

ROLE_PRIORITY = ("admin", "analyst", "auditor", "read_only")
_LDAP_SPECIAL = re.compile(r'([\\,+"<>;=#])')


def escape_ldap_dn(value: str) -> str:
    """Escape RFC 4514 special characters to prevent LDAP DN injection."""
    return _LDAP_SPECIAL.sub(r"\\\1", value.strip())


def parse_saml_metadata(xml_text: str) -> dict[str, Any]:
    """Safely parse SAML 2.0 EntityDescriptor metadata (rejects DOCTYPE/XXE)."""
    if "<!DOCTYPE" in xml_text.upper() or "<!ENTITY" in xml_text.upper():
        raise ValueError("XML DOCTYPE/ENTITY declarations are forbidden")
    root = ET.fromstring(xml_text)
    entity_id = root.attrib.get("entityID", "").strip()
    if not entity_id:
        raise ValueError("SAML metadata missing entityID")
    sso_urls: list[str] = []
    certs = 0
    for elem in root.iter():
        tag = elem.tag.split("}")[-1]
        if tag == "SingleSignOnService" and elem.attrib.get("Location"):
            sso_urls.append(elem.attrib["Location"])
        elif tag == "X509Certificate" and (elem.text or "").strip():
            certs += 1
    if not sso_urls:
        raise ValueError("SAML metadata missing SingleSignOnService Location")
    return {"entity_id": entity_id, "sso_urls": sso_urls, "certificate_count": certs, "valid": certs > 0}


def map_groups_to_role(groups: list[str], mappings: dict[str, str], default_role: str = "read_only") -> str:
    """Resolve the highest-privilege Cutos role from IdP group claims."""
    matched = {mappings[g] for g in groups if g in mappings}
    for role in ROLE_PRIORITY:
        if role in matched:
            return role
    return default_role
