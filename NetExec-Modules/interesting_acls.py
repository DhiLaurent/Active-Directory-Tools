from impacket.ldap import ldaptypes
from impacket.ldap.ldapasn1 import SDFlagsControl, SimplePagedResultsControl
from impacket.uuid import bin_to_string

from nxc.helpers.misc import CATEGORY
from nxc.helpers.msada_guids import SCHEMA_OBJECTS, EXTENDED_RIGHTS
from nxc.parsers.ldap_results import parse_result_attributes


OBJECT_TYPES_GUID = {}
OBJECT_TYPES_GUID.update(SCHEMA_OBJECTS)
OBJECT_TYPES_GUID.update(EXTENDED_RIGHTS)


WELL_KNOWN_SIDS = {
    "S-1-0-0": "Nobody",
    "S-1-1-0": "Everyone",
    "S-1-5-7": "Anonymous",
    "S-1-5-9": "Enterprise Domain Controllers",
    "S-1-5-10": "SELF",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-18": "SYSTEM",
    "S-1-5-19": "LOCAL SERVICE",
    "S-1-5-20": "NETWORK SERVICE",
    "S-1-5-32-544": "Administrators",
    "S-1-5-32-545": "Users",
    "S-1-5-32-546": "Guests",
    "S-1-5-32-547": "Power Users",
    "S-1-5-32-548": "Account Operators",
    "S-1-5-32-549": "Server Operators",
    "S-1-5-32-550": "Print Operators",
    "S-1-5-32-551": "Backup Operators",
    "S-1-5-32-552": "Replicators",
}


DEFAULT_PRIVILEGED_SIDS = {
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-32-548",
    "S-1-5-32-549",
    "S-1-5-32-550",
    "S-1-5-32-551",
}


PRIVILEGED_DOMAIN_RIDS = {
    "512",
    "518",
    "519",
}


FORCE_CHANGE_PASSWORD_GUID = "00299570-246d-11d0-a768-00aa006e0529"
CONTROL_ACCESS_MASK = 0x00000100

GENERIC_ALL_MASK = 0x000F01FF
GENERIC_WRITE_MASK = 0x00020028
GENERIC_WRITE_COMPAT_MASK = 0x00000028

WRITE_DACL_MASK = 0x00040000
WRITE_OWNER_MASK = 0x00080000

OBJECT_SPECIFIC_MASK = (
    0x00000001 |
    0x00000002 |
    0x00000008 |
    0x00000010 |
    0x00000020 |
    0x00000040 |
    0x00000080 |
    0x00000100
)


class NXCModule:
    name = "interesting_acls"
    description = "Find interesting explicit permissions in Active Directory DACLs"
    supported_protocols = ["ldap"]
    category = CATEGORY.ENUMERATION

    def __init__(self, context=None, module_options=None):
        self.context = context
        self.connection = None
        self.sid_cache = {}
        self.domain_sid = None
        self.objects_analyzed = 0
        self.findings = 0
        self.ignore_principals = set()
        self.show_privileged = False
        self.finding_cache = {}

    def options(self, context, module_options):
        ignored = module_options.get("IGNORE")

        if ignored is not None:
            self.ignore_principals = {
                name.strip().lower()
                for name in ignored.split(",")
                if name.strip()
            }

        show_privileged = module_options.get("SHOWPRIVILEGED", "false")

        self.show_privileged = str(show_privileged).strip().lower() in (
            "true", "1", "yes", "on"
        )

    def on_login(self, context, connection):
        self.context = context
        self.connection = connection

        self.context.log.highlight("[*] Interesting ACLs - Active Directory")
        self.context.log.highlight(
            "[*] Enumerating objects and analyzing explicit DACL permissions..."
        )

        if not self.show_privileged:
            self.context.log.highlight(
                "[*] Standard privileged principals are hidden (SHOWPRIVILEGED=true to show)"
            )

        try:
            self._get_domain_sid()
            self._enumerate_objects()
        except Exception as e:
            self.context.log.fail(f"LDAP enumeration failed: {e}")
            self.context.log.debug(f"Exception: {e}")
            return

        self._print_findings()

        self.context.log.highlight("")
        self.context.log.highlight("[*] Scan completed.")
        self.context.log.highlight(
            f"    Objects analyzed : {self.objects_analyzed}"
        )
        self.context.log.highlight(
            f"    Findings         : {self.findings}"
        )

    def _get_domain_sid(self):
        try:
            response = self.connection.search(
                searchFilter="(objectClass=domainDNS)",
                attributes=["objectSid"],
            )

            entries = parse_result_attributes(response)

            for entry in entries:
                sid = entry.get("objectSid")

                if sid:
                    self.domain_sid = str(sid)
                    self.context.log.debug(
                        f"Domain SID: {self.domain_sid}"
                    )
                    return

        except Exception as e:
            self.context.log.debug(
                f"Could not retrieve domain SID: {e}"
            )

    def _enumerate_objects(self):
        search_filter = (
            "(|"
            "(objectCategory=person)"
            "(objectCategory=computer)"
            "(objectCategory=group)"
            ")"
        )

        response = self.connection.search(
            searchFilter=search_filter,
            attributes=[
                "sAMAccountName",
                "name",
                "distinguishedName",
                "objectSid",
                "nTSecurityDescriptor",
            ],
            searchControls=[
                SDFlagsControl(criticality=False, flags=0x04),
                SimplePagedResultsControl(
                    criticality=True,
                    size=1000,
                ),
            ],
            sizeLimit=0,
        )

        entries = parse_result_attributes(response)

        self.context.log.debug(
            f"LDAP objects returned: {len(entries)}"
        )

        for entry in entries:
            try:
                self._cache_object(entry)
            except Exception as e:
                self.context.log.debug(
                    f"Could not cache object: {e}"
                )

        for entry in entries:
            try:
                self._analyze_object(entry)
            except Exception as e:
                target = entry.get("sAMAccountName", "UNKNOWN")
                self.context.log.debug(
                    f"Error analyzing {target}: {e}"
                )

    def _cache_object(self, entry):
        sid = entry.get("objectSid")

        if not sid:
            return

        sid = str(sid)

        name = (
            entry.get("sAMAccountName")
            or entry.get("name")
            or sid
        )

        self.sid_cache[sid] = str(name)

    def _analyze_object(self, entry):
        raw_sd = entry.get("nTSecurityDescriptor")

        if not raw_sd:
            return

        target = (
            entry.get("sAMAccountName")
            or entry.get("name")
            or "UNKNOWN"
        )

        target_dn = entry.get("distinguishedName", "UNKNOWN")
        target_sid = str(entry.get("objectSid", ""))

        security_descriptor = ldaptypes.SR_SECURITY_DESCRIPTOR(
            data=raw_sd
        )

        dacl = security_descriptor["Dacl"]

        if not dacl:
            self.context.log.debug(
                f"No DACL found for {target}"
            )
            return

        self.objects_analyzed += 1

        for ace in dacl["Data"]:
            try:
                self._analyze_ace(
                    ace,
                    target,
                    target_dn,
                    target_sid,
                )
            except Exception as e:
                self.context.log.debug(
                    f"Could not parse ACE on {target}: {e}"
                )

    def _analyze_ace(self, ace, target, target_dn, target_sid):
        ace_type = ace["TypeName"]

        if ace_type not in (
            "ACCESS_ALLOWED_ACE",
            "ACCESS_ALLOWED_OBJECT_ACE",
        ):
            return

        if ace.hasFlag(ldaptypes.ACE.INHERITED_ACE):
            return

        trustee_sid = ace["Ace"]["Sid"].formatCanonical()

        if trustee_sid == target_sid:
            return

        if trustee_sid == "S-1-5-10":
            return

        if not self.show_privileged and self._is_privileged(trustee_sid):
            return

        source = self._resolve_sid(trustee_sid)

        if source.lower() in self.ignore_principals:
            return

        access_mask = ace["Ace"]["Mask"]["Mask"]

        permissions = self._get_interesting_permissions(
            access_mask,
            ace,
        )

        if not permissions:
            return

        object_guid = self._get_object_guid(
            ace,
            access_mask,
        )

        key = (
            trustee_sid,
            target_dn,
            object_guid or "",
        )

        if key not in self.finding_cache:
            self.finding_cache[key] = {
                "source": source,
                "target": target,
                "target_dn": target_dn,
                "permissions": set(),
                "object_guid": object_guid,
            }

        self.finding_cache[key]["permissions"].update(
            permissions
        )

    def _get_interesting_permissions(self, access_mask, ace):
        permissions = []

        if (access_mask & GENERIC_ALL_MASK) == GENERIC_ALL_MASK:
            return ["GenericAll"]

        raw_guid = self._get_raw_object_guid(ace)

        if access_mask & CONTROL_ACCESS_MASK:
            if raw_guid == FORCE_CHANGE_PASSWORD_GUID:
                permissions.append("ForceChangePassword")
            elif not raw_guid:
                permissions.append("AllExtendedRights")

        generic_write = (
            (access_mask & GENERIC_WRITE_MASK) == GENERIC_WRITE_MASK
            or
            (access_mask & GENERIC_WRITE_COMPAT_MASK)
            == GENERIC_WRITE_COMPAT_MASK
        )

        if generic_write:
            permissions.append("GenericWrite")

        if access_mask & WRITE_DACL_MASK:
            permissions.append("WriteDACL")

        if access_mask & WRITE_OWNER_MASK:
            permissions.append("WriteOwner")

        return permissions

    def _get_raw_object_guid(self, ace):
        if ace["TypeName"] != "ACCESS_ALLOWED_OBJECT_ACE":
            return None

        object_flags = ace["Ace"]["Flags"]

        if not (
            object_flags
            & ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ACE_OBJECT_TYPE_PRESENT
        ):
            return None

        return bin_to_string(
            ace["Ace"]["ObjectType"]
        ).strip("{}").lower()

    def _get_object_guid(self, ace, access_mask):
        if ace["TypeName"] != "ACCESS_ALLOWED_OBJECT_ACE":
            return None

        if not (access_mask & OBJECT_SPECIFIC_MASK):
            return None

        guid = self._get_raw_object_guid(ace)

        if not guid:
            return None

        return (
            OBJECT_TYPES_GUID.get(guid)
            or OBJECT_TYPES_GUID.get("{" + guid + "}")
            or guid
        )

    def _resolve_sid(self, sid):
        if sid in self.sid_cache:
            return self.sid_cache[sid]

        if sid in WELL_KNOWN_SIDS:
            return WELL_KNOWN_SIDS[sid]

        return sid

    def _is_privileged(self, sid):
        if sid in DEFAULT_PRIVILEGED_SIDS:
            return True

        if self.domain_sid:
            prefix = self.domain_sid + "-"

            if sid.startswith(prefix):
                rid = sid[len(prefix):]

                if rid in PRIVILEGED_DOMAIN_RIDS:
                    return True

        return False

    def _print_findings(self):
        for finding in self.finding_cache.values():
            permissions = sorted(
                finding["permissions"]
            )

            self._print_finding(
                finding["source"],
                finding["target"],
                finding["target_dn"],
                permissions,
                finding["object_guid"],
            )

        self.findings = len(self.finding_cache)

    def _print_finding(
        self,
        source,
        target,
        target_dn,
        permissions,
        object_guid,
    ):
        self.context.log.highlight("")
        self.context.log.highlight(
            "[+] Interesting Permission Found"
        )
        self.context.log.highlight("")
        self.context.log.highlight(
            f"    Source      : {source}"
        )
        self.context.log.highlight(
            f"    Target      : {target}"
        )
        self.context.log.highlight(
            f"    Permission  : {', '.join(permissions)}"
        )

        if object_guid:
            self.context.log.highlight(
                f"    Object      : {object_guid}"
            )

        self.context.log.highlight(
            "    Access      : Allow"
        )
        self.context.log.highlight(
            "    Inherited   : No"
        )
        self.context.log.highlight(
            f"    DN          : {target_dn}"
        )
