
from impacket.ldap import ldaptypes
from impacket.ldap.ldapasn1 import SDFlagsControl, SimplePagedResultsControl
from impacket.uuid import bin_to_string

from nxc.helpers.misc import CATEGORY
from nxc.helpers.msada_guids import SCHEMA_OBJECTS, EXTENDED_RIGHTS
from nxc.parsers.ldap_results import parse_result_attributes


OBJECT_TYPES_GUID = {}
OBJECT_TYPES_GUID.update(SCHEMA_OBJECTS)
OBJECT_TYPES_GUID.update(EXTENDED_RIGHTS)
OBJECT_TYPES_GUID = {
    str(guid).strip("{}").lower(): name
    for guid, name in OBJECT_TYPES_GUID.items()
}

EXTENDED_RIGHTS_GUIDS = {
    str(guid).strip("{}").lower()
    for guid in EXTENDED_RIGHTS
}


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


PRIVILEGED_DOMAIN_RIDS = {
    "512",
    "518",
    "519",
}


IGNORED_SOURCE_NAMES = {
    "enterprise admins",
    "schema admins",
    "domain admins",
    "exchange trusted subsystem",
    "exchange servers",
    "organization management",
}


ADS_RIGHT_DS_SELF = 0x00000008
ADS_RIGHT_DS_WRITE_PROP = 0x00000020
ADS_RIGHT_DS_CONTROL_ACCESS = 0x00000100

GENERIC_ALL = 0x10000000
GENERIC_WRITE = 0x40000000

GENERIC_ALL_MASK = 0x000F01FF
GENERIC_WRITE_MASK = 0x00020028
GENERIC_WRITE_COMPAT_MASK = 0x00000028

FORCE_CHANGE_PASSWORD_GUID = "00299570-246d-11d0-a768-00aa006e0529"
USER_CHANGE_PASSWORD_GUID = "ab721a53-1e2f-11d0-9819-00aa0040529b"

SELF_MEMBERSHIP_GUID = "bf9679c0-0de6-11d0-a285-00aa003049e2"
SERVICE_PRINCIPAL_NAME_GUID = "f3a64788-5306-11d1-a9c5-0000f80367c1"
WRITE_ACCOUNT_RESTRICTIONS_GUID = "4c164200-20c0-11d0-a768-00aa006e0529"

OBJECT_TYPES_GUID[WRITE_ACCOUNT_RESTRICTIONS_GUID] = "User-Account-Restrictions"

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
        self.sid_existence_cache = {}
        self.domain_sid = None
        self.objects_analyzed = 0
        self.findings = 0
        self.show_orphaned = False

    def options(self, context, module_options):
        value = module_options.get("SHOW_ORPHANED", "false")

        self.show_orphaned = str(value).strip().lower() in (
            "1",
            "true",
            "yes",
            "on",
        )

    def on_login(self, context, connection):
        self.context = context
        self.connection = connection

        self.context.log.highlight("[*] Interesting ACLs - Active Directory")
        self.context.log.highlight("[*] Enumerating objects and analyzing explicit DACL permissions...")

        if self.show_orphaned:
            self.context.log.highlight("[*] Orphaned SID display: enabled")

        try:
            self._get_domain_sid()
            self._enumerate_objects()
        except Exception as e:
            self.context.log.fail(f"LDAP enumeration failed: {e}")
            self.context.log.debug(f"Exception: {e}")
            return

        self.context.log.highlight("")
        self.context.log.highlight("[*] Scan completed.")
        self.context.log.highlight(f"    Objects analyzed : {self.objects_analyzed}")
        self.context.log.highlight(f"    Findings         : {self.findings}")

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
                    self.domain_sid = self._normalize_sid(sid)
                    self.context.log.debug(f"Domain SID: {self.domain_sid}")
                    return

        except Exception as e:
            self.context.log.debug(f"Could not retrieve domain SID: {e}")

    def _enumerate_objects(self):
        search_filter = (
            "(|"
            "(objectCategory=person)"
            "(objectCategory=computer)"
            "(objectCategory=group)"
            "(objectClass=groupPolicyContainer)"
            ")"
        )

        response = self.connection.search(
            searchFilter=search_filter,
            attributes=[
                "sAMAccountName",
                "name",
                "displayName",
                "distinguishedName",
                "objectClass",
                "objectSid",
                "nTSecurityDescriptor",
            ],
            searchControls=[
                SDFlagsControl(criticality=False, flags=0x04),
                SimplePagedResultsControl(criticality=True, size=1000),
            ],
        )

        entries = parse_result_attributes(response)

        self.context.log.debug(f"LDAP objects returned: {len(entries)}")

        for entry in entries:
            try:
                self._cache_object(entry)
            except Exception as e:
                self.context.log.debug(f"Could not cache object: {e}")

        for entry in entries:
            try:
                self._analyze_object(entry)
            except Exception as e:
                target = entry.get("sAMAccountName", "UNKNOWN")
                self.context.log.debug(f"Error analyzing {target}: {e}")

    def _normalize_sid(self, value):
        if value is None:
            return ""

        if isinstance(value, str):
            value = value.strip()
            return value if value.upper().startswith("S-") else ""

        if isinstance(value, bytearray):
            value = bytes(value)

        if isinstance(value, bytes):
            try:
                return ldaptypes.LDAP_SID(data=value).formatCanonical()
            except Exception:
                return ""

        try:
            if hasattr(value, "asOctets"):
                return ldaptypes.LDAP_SID(data=value.asOctets()).formatCanonical()
            if hasattr(value, "formatCanonical"):
                return value.formatCanonical()
        except Exception:
            return ""

        return ""

    def _cache_object(self, entry):
        sid = self._normalize_sid(entry.get("objectSid"))

        if not sid:
            return

        name = (
            entry.get("sAMAccountName")
            or entry.get("name")
            or sid
        )

        self.sid_cache[sid] = str(name)

    def _get_target_type(self, entry, is_gpo=False):
        if is_gpo:
            return "GPO"

        object_classes = entry.get("objectClass") or []

        if isinstance(object_classes, (str, bytes)):
            object_classes = [object_classes]

        normalized_classes = set()

        for object_class in object_classes:
            if isinstance(object_class, bytes):
                object_class = object_class.decode("utf-8", errors="ignore")

            normalized_classes.add(str(object_class).casefold())

        if "computer" in normalized_classes:
            return "Computer"

        if "group" in normalized_classes:
            return "Group"

        if "user" in normalized_classes or "person" in normalized_classes:
            return "User"

        return "Other"

    def _is_orphaned_domain_sid(self, sid, sid_object):
        if not self.domain_sid or not sid.startswith(self.domain_sid + "-"):
            return False

        if sid in self.sid_cache:
            return False

        if sid in self.sid_existence_cache:
            return not self.sid_existence_cache[sid]

        try:
            sid_data = sid_object.getData()

            escaped_sid = "".join(
                "\\{:02x}".format(byte)
                for byte in sid_data
            )

            response = self.connection.search(
                searchFilter="(objectSid={})".format(escaped_sid),
                attributes=["objectSid"],
            )

            entries = parse_result_attributes(response)
            exists = bool(entries)

            self.sid_existence_cache[sid] = exists

            return not exists

        except Exception as e:
            self.context.log.debug(
                f"Could not verify SID existence for {sid}: {e}"
            )
            return False

    def _analyze_object(self, entry):
        raw_sd = entry.get("nTSecurityDescriptor")

        if not raw_sd:
            return

        target_dn = entry.get("distinguishedName", "UNKNOWN")
        is_gpo = ",cn=policies,cn=system," in target_dn.casefold()

        target = (
            entry.get("displayName") if is_gpo else None
        ) or entry.get("sAMAccountName") or entry.get("name") or "UNKNOWN"

        target_type = self._get_target_type(entry, is_gpo)
        target_sid = self._normalize_sid(entry.get("objectSid"))

        security_descriptor = ldaptypes.SR_SECURITY_DESCRIPTOR(
            data=raw_sd
        )

        dacl = security_descriptor["Dacl"]

        if not dacl:
            self.context.log.debug(f"No DACL found for {target}")
            return

        self.objects_analyzed += 1

        for ace in dacl["Data"]:
            try:
                self._analyze_ace(
                    ace,
                    target,
                    target_type,
                    target_dn,
                    target_sid,
                )
            except Exception as e:
                self.context.log.debug(
                    f"Could not parse ACE on {target}: {e}"
                )

    def _analyze_ace(self, ace, target, target_type, target_dn, target_sid):
        ace_type = ace["TypeName"]

        if ace_type not in (
            "ACCESS_ALLOWED_ACE",
            "ACCESS_ALLOWED_OBJECT_ACE",
        ):
            return

        if ace.hasFlag(ldaptypes.ACE.INHERITED_ACE):
            return

        if ace.hasFlag(ldaptypes.ACE.INHERIT_ONLY_ACE):
            return

        sid_object = ace["Ace"]["Sid"]
        trustee_sid = self._normalize_sid(sid_object)

        if not trustee_sid or trustee_sid == target_sid:
            return

        if trustee_sid in ("S-1-5-10", "S-1-3-0"):
            return

        if self._is_orphaned_domain_sid(trustee_sid, sid_object):
            if not self.show_orphaned:
                return

        source = self._resolve_sid(trustee_sid)

        if self._is_privileged(trustee_sid) or self._is_ignored_source(trustee_sid, source):
            return

        access_mask = ace["Ace"]["Mask"]["Mask"]

        permissions = self._get_interesting_permissions(
            access_mask,
            ace,
        )

        if not permissions:
            return

        if (
            trustee_sid == "S-1-5-11"
            and "ExtendedRight:Send-To" in permissions
        ):
            return

        permissions = [
            permission
            for permission in permissions
            if permission != "ExtendedRight:Apply-Group-Policy"
        ]

        if not permissions:
            return

        object_guid = self._get_object_guid(
            ace,
            access_mask,
        )

        self._print_finding(
            source,
            target,
            target_type,
            target_dn,
            permissions,
            object_guid,
        )

        self.findings += 1

    def _get_raw_object_guid(self, ace):
        if ace["TypeName"] != "ACCESS_ALLOWED_OBJECT_ACE":
            return None

        flags = ace["Ace"]["Flags"]

        if not (
            flags
            & ldaptypes.ACCESS_ALLOWED_OBJECT_ACE.ACE_OBJECT_TYPE_PRESENT
        ):
            return None

        try:
            return bin_to_string(ace["Ace"]["ObjectType"]).strip("{}").lower()
        except Exception:
            return None

    def _get_interesting_permissions(self, access_mask, ace):
        permissions = []
        raw_guid = self._get_raw_object_guid(ace)

        if (
            access_mask & GENERIC_ALL
            or (access_mask & GENERIC_ALL_MASK) == GENERIC_ALL_MASK
        ):
            return ["GenericAll"]

        specific_write = raw_guid in (
            SELF_MEMBERSHIP_GUID,
            SERVICE_PRINCIPAL_NAME_GUID,
            WRITE_ACCOUNT_RESTRICTIONS_GUID,
        )

        generic_write = (
            bool(access_mask & GENERIC_WRITE)
            or (access_mask & GENERIC_WRITE_MASK) == GENERIC_WRITE_MASK
            or (
                not specific_write
                and (access_mask & GENERIC_WRITE_COMPAT_MASK) == GENERIC_WRITE_COMPAT_MASK
            )
        )

        if generic_write:
            permissions.append("GenericWrite")

        if access_mask & WRITE_DACL_MASK:
            permissions.append("WriteDACL")

        if access_mask & WRITE_OWNER_MASK:
            permissions.append("WriteOwner")

        if access_mask & ADS_RIGHT_DS_CONTROL_ACCESS:
            if raw_guid == FORCE_CHANGE_PASSWORD_GUID:
                permissions.append("ForceChangePassword")
            elif not raw_guid:
                permissions.append("AllExtendedRights")
            elif raw_guid != USER_CHANGE_PASSWORD_GUID and raw_guid in EXTENDED_RIGHTS_GUIDS:
                right_name = OBJECT_TYPES_GUID.get(raw_guid)
                if right_name:
                    permissions.append("ExtendedRight:{}".format(right_name))

        if raw_guid == WRITE_ACCOUNT_RESTRICTIONS_GUID and access_mask & ADS_RIGHT_DS_WRITE_PROP:
            permissions.append("WriteAccountRestrictions")

        if raw_guid == SELF_MEMBERSHIP_GUID:
            if access_mask & ADS_RIGHT_DS_SELF:
                permissions.append("AddSelf")
            if access_mask & ADS_RIGHT_DS_WRITE_PROP:
                permissions.append("AddMember")

        if raw_guid == SERVICE_PRINCIPAL_NAME_GUID and access_mask & ADS_RIGHT_DS_WRITE_PROP:
            permissions.append("WriteSPN")

        return sorted(set(permissions))

    def _get_object_guid(self, ace, access_mask):
        raw_guid = self._get_raw_object_guid(ace)

        if not raw_guid:
            return None

        return OBJECT_TYPES_GUID.get(raw_guid, raw_guid)

    def _resolve_sid(self, sid):
        sid = self._normalize_sid(sid)

        if sid in self.sid_cache:
            return self.sid_cache[sid]

        if sid in WELL_KNOWN_SIDS:
            return WELL_KNOWN_SIDS[sid]

        return sid or "UNKNOWN"

    def _is_privileged(self, sid):
        sid = self._normalize_sid(sid)

        if sid in (
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-5-32-548",
            "S-1-5-32-549",
            "S-1-5-32-551",
        ):
            return True

        if self.domain_sid:
            prefix = self.domain_sid + "-"

            if sid.startswith(prefix):
                rid = sid[len(prefix):]

                if rid in PRIVILEGED_DOMAIN_RIDS:
                    return True

        return False

    def _is_ignored_source(self, sid, source=None):
        sid = self._normalize_sid(sid)

        if not sid:
            return True

        name = str(source or self._resolve_sid(sid)).strip().casefold()
        name = name.split("\\")[-1]

        return name in IGNORED_SOURCE_NAMES

    def _print_finding(
        self,
        source,
        target,
        target_type,
        target_dn,
        permissions,
        object_guid,
    ):
        self.context.log.highlight("")
        self.context.log.highlight("[+] Interesting Permission Found")
        self.context.log.highlight("")
        self.context.log.highlight(f"    Source      : {source}")
        self.context.log.highlight(f"    Target      : {target}")
        self.context.log.highlight(f"    Target Type : {target_type}")
        self.context.log.highlight(f"    Permission  : {', '.join(permissions)}")

        if object_guid:
            self.context.log.highlight(f"    Object      : {object_guid}")

        self.context.log.highlight("    Access      : Allow")
        self.context.log.highlight("    Inherited   : No")
        self.context.log.highlight(f"    DN          : {target_dn}")
