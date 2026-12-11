import time
from impacket.ldap import ldaptypes
from impacket.ldap.ldapasn1 import SDFlagsControl, SimplePagedResultsControl
from impacket.uuid import bin_to_string

from nxc.helpers.misc import CATEGORY
from nxc.parsers.ldap_results import parse_result_attributes


ADS_RIGHT_DS_SELF = 0x00000008
ADS_RIGHT_DS_WRITE_PROP = 0x00000020
ADS_RIGHT_DS_CONTROL_ACCESS = 0x00000100

GENERIC_ALL = 0x10000000
GENERIC_WRITE = 0x40000000

GENERIC_ALL_MASK = 0x000F01FF
GENERIC_WRITE_MASK = 0x00020028
GENERIC_WRITE_COMPAT_MASK = 0x00000028

WRITE_DACL_MASK = 0x00040000
WRITE_OWNER_MASK = 0x00080000

FORCE_CHANGE_PASSWORD_GUID = "00299570-246d-11d0-a768-00aa006e0529"
SELF_MEMBERSHIP_GUID = "bf9679c0-0de6-11d0-a285-00aa003049e2"
SERVICE_PRINCIPAL_NAME_GUID = "f3a64788-5306-11d1-a9c5-0000f80367c1"

PRIVILEGED_DOMAIN_RIDS = {
    "500", "502", "512", "516", "518", "519",
    "520", "521", "522", "526", "527",
}

PRIVILEGED_BUILTIN_SIDS = {
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-32-548",
    "S-1-5-32-549",
    "S-1-5-32-550",
    "S-1-5-32-551",
}

IGNORED_SOURCE_SIDS = {
    "S-1-0-0",
    "S-1-1-0",
    "S-1-5-7",
    "S-1-5-9",
    "S-1-5-10",
    "S-1-5-11",
    "S-1-5-18",
    "S-1-5-19",
    "S-1-5-20",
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
    "S-1-5-32-555": "Remote Desktop Users",
    "S-1-5-32-556": "Network Configuration Operators",
    "S-1-5-32-561": "Terminal Server License Servers",
    "S-1-5-32-562": "Distributed COM Users",
    "S-1-5-32-568": "IIS_IUSRS",
    "S-1-5-32-569": "Cryptographic Operators",
    "S-1-5-32-573": "Event Log Readers",
    "S-1-5-32-574": "Cert Publishers",
    "S-1-5-32-575": "RDS Remote Access Servers",
    "S-1-5-32-576": "RDS Endpoint Servers",
    "S-1-5-32-577": "RDS Management Servers",
    "S-1-5-32-578": "Hyper-V Administrators",
    "S-1-5-32-579": "Access Control Assistance Operators",
    "S-1-5-32-580": "Remote Management Users",
}

PRIVILEGED_GROUP_NAMES = {
    "domain admins",
    "enterprise admins",
    "schema admins",
    "administrators",
    "account operators",
    "server operators",
    "backup operators",
    "print operators",
    "group policy creator owners",
    "key admins",
    "enterprise key admins",
}

PRIVILEGED_EXCHANGE_GROUPS = {
    "organization management",
    "exchange trusted subsystem",
    "exchange windows permissions",
    "exchange servers",
    "delegated setup",
}

SID_BATCH_SIZE = 40
DN_BATCH_SIZE = 100


class NXCModule:
    name = "interesting_acls"
    description = "Enumerate interesting Active Directory ACLs"
    supported_protocols = ["ldap"]
    category = CATEGORY.ENUMERATION

    def __init__(self, context=None, module_options=None):
        self.context = context
        self.connection = None

        self.base_dn = None
        self.configuration_dn = None
        self.domain_sid = None

        self.include_configuration = True
        self.show_privileged = False
        self.ignore_principals = set()

        self.objects = []
        self.directory_entries = {}

        self.sid_cache = {}
        self.sid_dn_cache = {}
        self.sid_class_cache = {}
        self.sid_memberof_cache = {}
        self.dn_sid_cache = {}

        self.sid_parent_groups = {}

        self.privileged_sid_cache = set()
        self.privileged_result_cache = {}

        self.finding_cache = {}
        self.owner_cache = {}

        self.security_descriptor_cache = {}

        self.objects_analyzed = 0

        self.sids_discovered = set()
        self.sids_resolved = set()
        self.sids_unresolved = set()

        self.phase_times = {}

    def options(self, context, module_options):
        ignored = module_options.get("IGNORE")

        if ignored:
            self.ignore_principals = {
                item.strip().lower()
                for item in ignored.split(",")
                if item.strip()
            }

        self.show_privileged = str(
            module_options.get("SHOWPRIVILEGED", "false")
        ).lower() in ("true", "1", "yes", "on")

        self.include_configuration = str(
            module_options.get("CONFIGURATION", "true")
        ).lower() not in ("false", "0", "no", "off")

    def _log_time(self, name, start):
        elapsed = time.time() - start
        self.phase_times[name] = elapsed

        self.context.log.highlight(
            "[*] {} completed in {:.2f}s".format(name, elapsed)
        )

    def _timed(self, name, function):
        start = time.time()
        result = function()
        self._log_time(name, start)
        return result

    def on_login(self, context, connection):
        self.context = context
        self.connection = connection

        self.context.log.highlight(
            "[*] Interesting ACLs - Active Directory"
        )

        try:
            start = time.time()
            self._initialize_directory()
            self._log_time("Directory initialization", start)

            start = time.time()
            self.objects = self._enumerate_objects()
            self._log_time("LDAP object collection", start)

            self.context.log.highlight(
                "[*] Retrieved {} directory objects.".format(
                    len(self.objects)
                )
            )

            start = time.time()

            self._timed("Object indexing", self._index_objects)
            self._timed("Domain SID discovery", self._get_domain_sid)
            self._timed(
                "Descriptor SID collection",
                self._collect_descriptor_sids
            )
            self._timed("SID resolution", self._resolve_sids_in_batches)
            self._timed(
                "Membership DN resolution",
                self._resolve_missing_membership_dns
            )
            self._timed(
                "Membership graph construction",
                self._build_membership_graph
            )
            self._timed(
                "Privileged group identification",
                self._load_privileged_groups
            )

            self._log_time(
                "Directory indexing and SID resolution",
                start
            )

            start = time.time()
            self._analyze_objects()
            self._log_time("Security descriptor analysis", start)

            start = time.time()
            self._print_findings()
            self._print_owners()
            self._log_time("Output generation", start)

            self._print_summary()

        except Exception as e:
            self.context.log.fail(
                "LDAP enumeration failed: {}".format(e)
            )
            self.context.log.debug(
                "Exception: {}".format(e)
            )

    def _initialize_directory(self):
        self.base_dn = getattr(self.connection, "baseDN", None)
        self.configuration_dn = getattr(
            self.connection, "configuration_context", None
        )

        if not self.base_dn or not self.configuration_dn:
            try:
                response = self.connection.search(
                    searchFilter="(objectClass=*)",
                    attributes=[
                        "defaultNamingContext",
                        "configurationNamingContext",
                    ],
                    baseDN="",
                    sizeLimit=1,
                )

                entries = parse_result_attributes(response)

                if entries:
                    root = entries[0]

                    if not self.base_dn:
                        self.base_dn = root.get(
                            "defaultNamingContext"
                        )

                    if not self.configuration_dn:
                        self.configuration_dn = root.get(
                            "configurationNamingContext"
                        )

            except Exception as e:
                self.context.log.debug(
                    "RootDSE lookup failed: {}".format(e)
                )

        if self.base_dn:
            self.context.log.debug(
                "Domain naming context: {}".format(self.base_dn)
            )

        if self.configuration_dn:
            self.context.log.debug(
                "Configuration naming context: {}".format(
                    self.configuration_dn
                )
            )

    def _get_search_bases(self):
        bases = []

        if self.base_dn:
            bases.append(self.base_dn)

        if (
            self.include_configuration
            and self.configuration_dn
            and self.configuration_dn.lower()
            not in [item.lower() for item in bases]
        ):
            bases.append(self.configuration_dn)

        if not bases:
            bases.append(None)

        return bases

    def _enumerate_objects(self):
        attributes = [
            "sAMAccountName",
            "name",
            "cn",
            "distinguishedName",
            "objectSid",
            "objectClass",
            "memberOf",
            "adminCount",
            "nTSecurityDescriptor",
        ]

        all_entries = {}

        for base_dn in self._get_search_bases():
            try:
                kwargs = {
                    "searchFilter": "(objectClass=*)",
                    "attributes": attributes,
                    "searchControls": [
                        SDFlagsControl(
                            criticality=False,
                            flags=0x05,
                        ),
                        SimplePagedResultsControl(
                            criticality=True,
                            size=1000,
                        ),
                    ],
                    "sizeLimit": 0,
                }

                if base_dn:
                    kwargs["baseDN"] = base_dn

                response = self.connection.search(**kwargs)
                entries = parse_result_attributes(response)

                self.context.log.debug(
                    "Objects returned from {}: {}".format(
                        base_dn or "default naming context",
                        len(entries),
                    )
                )

                for entry in entries:
                    dn = entry.get("distinguishedName")

                    if dn:
                        all_entries[str(dn).lower()] = entry

            except Exception as e:
                self.context.log.debug(
                    "Search failed for {}: {}".format(
                        base_dn or "default naming context",
                        e,
                    )
                )

        return list(all_entries.values())

    def _normalize_sid(self, value):
        if value is None:
            return ""

        if isinstance(value, str):
            text = value.strip()
            return text if text.startswith("S-") else ""

        if isinstance(value, bytearray):
            value = bytes(value)

        if isinstance(value, bytes):
            try:
                return ldaptypes.LDAP_SID(
                    data=value
                ).formatCanonical()
            except Exception:
                return ""

        if isinstance(value, ldaptypes.LDAP_SID):
            try:
                return value.formatCanonical()
            except Exception:
                return ""

        try:
            if hasattr(value, "asOctets"):
                raw = value.asOctets()
                return ldaptypes.LDAP_SID(
                    data=raw
                ).formatCanonical()
        except Exception:
            pass

        try:
            if hasattr(value, "formatCanonical"):
                return value.formatCanonical()
        except Exception:
            pass

        return ""

    def _sid_to_bytes(self, sid):
        parts = sid.split("-")

        if len(parts) < 4 or parts[0] != "S":
            raise ValueError("Invalid SID")

        revision = int(parts[1])
        authority = int(parts[2])
        sub_authorities = [int(item) for item in parts[3:]]

        if len(sub_authorities) > 255:
            raise ValueError("Invalid SID")

        result = bytearray()
        result.append(revision)
        result.append(len(sub_authorities))
        result.extend(authority.to_bytes(6, byteorder="big"))

        for sub_authority in sub_authorities:
            result.extend(
                sub_authority.to_bytes(4, byteorder="little")
            )

        return bytes(result)

    def _sid_ldap_filter(self, sid):
        return "".join(
            "\\{:02x}".format(byte)
            for byte in self._sid_to_bytes(sid)
        )

    def _escape_filter_value(self, value):
        value = str(value)
        value = value.replace("\\", "\\5c")
        value = value.replace("*", "\\2a")
        value = value.replace("(", "\\28")
        value = value.replace(")", "\\29")
        value = value.replace("\x00", "\\00")
        return value

    def _as_list(self, value):
        if value is None:
            return []

        if isinstance(value, (list, tuple)):
            return list(value)

        return [value]

    def _cache_object(self, entry):
        sid = self._normalize_sid(
            entry.get("objectSid")
        )

        dn = entry.get("distinguishedName")

        if dn:
            dn = str(dn)
            self.directory_entries[dn.lower()] = entry

            if sid:
                self.dn_sid_cache[dn.lower()] = sid

        if not sid:
            return

        name = (
            entry.get("sAMAccountName")
            or entry.get("cn")
            or entry.get("name")
            or dn
            or sid
        )

        self.sid_cache[sid] = str(name)

        if dn:
            self.sid_dn_cache[sid] = str(dn)

        classes = self._as_list(
            entry.get("objectClass")
        )

        if classes:
            self.sid_class_cache[sid] = [
                str(item).lower() for item in classes
            ]

        member_of = self._as_list(
            entry.get("memberOf")
        )

        self.sid_memberof_cache[sid] = [
            str(item) for item in member_of
        ]

    def _index_objects(self):
        for entry in self.objects:
            self._cache_object(entry)

    def _get_domain_sid(self):
        for entry in self.objects:
            classes = [
                str(item).lower()
                for item in self._as_list(
                    entry.get("objectClass")
                )
            ]

            if "domaindns" not in classes:
                continue

            sid = self._normalize_sid(
                entry.get("objectSid")
            )

            if sid:
                self.domain_sid = sid
                self.context.log.debug(
                    "Domain SID: {}".format(sid)
                )
                return

        self.context.log.debug(
            "Domain SID was not found in collected objects."
        )

    def _descriptor_cache_key(self, entry):
        dn = entry.get("distinguishedName")

        if dn:
            return str(dn).lower()

        return str(id(entry))

    def _get_security_descriptor(self, entry):
        raw_sd = entry.get("nTSecurityDescriptor")

        if not raw_sd:
            return None

        cache_key = self._descriptor_cache_key(entry)

        if cache_key in self.security_descriptor_cache:
            return self.security_descriptor_cache[cache_key]

        try:
            descriptor = ldaptypes.SR_SECURITY_DESCRIPTOR(
                data=raw_sd
            )
        except Exception:
            self.security_descriptor_cache[cache_key] = None
            raise

        self.security_descriptor_cache[cache_key] = descriptor
        return descriptor

    def _collect_descriptor_sids(self):
        discovered = set()
        descriptors_processed = 0
        aces_processed = 0

        for entry in self.objects:
            raw_sd = entry.get("nTSecurityDescriptor")

            if not raw_sd:
                continue

            try:
                sd = self._get_security_descriptor(entry)

                if not sd:
                    continue

                descriptors_processed += 1

                owner_sid = self._get_owner_sid(sd)

                if owner_sid:
                    discovered.add(owner_sid)

                dacl = sd["Dacl"]

                if not dacl:
                    continue

                for ace in dacl["Data"]:
                    aces_processed += 1

                    try:
                        if ace["TypeName"] not in (
                            "ACCESS_ALLOWED_ACE",
                            "ACCESS_ALLOWED_OBJECT_ACE",
                        ):
                            continue

                        if ace.hasFlag(
                            ldaptypes.ACE.INHERITED_ACE
                        ):
                            continue

                        sid = self._get_sid_from_ace(ace)

                        if sid:
                            discovered.add(sid)

                    except Exception:
                        continue

            except Exception as e:
                self.context.log.debug(
                    "SID extraction failed for {}: {}".format(
                        entry.get(
                            "distinguishedName", "UNKNOWN"
                        ),
                        e,
                    )
                )

        self.sids_discovered = discovered

        self.context.log.debug(
            "Descriptor processing: {} descriptors, {} ACEs, {} unique SIDs.".format(
                descriptors_processed,
                aces_processed,
                len(discovered),
            )
        )

    def _get_sid_from_ace(self, ace):
        try:
            return ace["Ace"]["Sid"].formatCanonical()
        except Exception:
            return self._normalize_sid(
                ace["Ace"]["Sid"]
            )

    def _get_owner_sid(self, security_descriptor):
        try:
            owner = security_descriptor["OwnerSid"]

            if not owner:
                return ""

            return self._normalize_sid(owner)

        except Exception:
            return ""

    def _search_sids_batch(self, sids):
        filters = []

        for sid in sids:
            try:
                filters.append(
                    "(objectSid={})".format(
                        self._sid_ldap_filter(sid)
                    )
                )
            except Exception:
                continue

        if not filters:
            return []

        response = self.connection.search(
            searchFilter="(|{})".format(
                "".join(filters)
            ),
            attributes=[
                "objectSid",
                "sAMAccountName",
                "name",
                "cn",
                "distinguishedName",
                "objectClass",
                "memberOf",
            ],
            sizeLimit=0,
        )

        return parse_result_attributes(response)

    def _resolve_sids_in_batches(self):
        pending = []

        for sid in self.sids_discovered:
            if sid in self.sid_cache:
                self.sids_resolved.add(sid)
                continue

            if sid in WELL_KNOWN_SIDS:
                self.sid_cache[sid] = WELL_KNOWN_SIDS[sid]
                self.sids_resolved.add(sid)
                continue

            pending.append(sid)

        total_batches = (
            (len(pending) + SID_BATCH_SIZE - 1)
            // SID_BATCH_SIZE
        )

        self.context.log.highlight(
            "[*] Resolving {} unknown SIDs in {} batches...".format(
                len(pending), total_batches
            )
        )

        for offset in range(0, len(pending), SID_BATCH_SIZE):
            batch = pending[
                offset:offset + SID_BATCH_SIZE
            ]

            try:
                entries = self._search_sids_batch(batch)

                for entry in entries:
                    self._cache_object(entry)

            except Exception as e:
                self.context.log.debug(
                    "SID batch lookup failed: {}".format(e)
                )

        for sid in self.sids_discovered:
            if sid in self.sid_cache:
                self.sids_resolved.add(sid)
            else:
                self.sids_unresolved.add(sid)

    def _resolve_missing_membership_dns(self):
        missing = set()

        for member_of in self.sid_memberof_cache.values():
            for group_dn in member_of:
                if str(group_dn).lower() not in self.dn_sid_cache:
                    missing.add(str(group_dn))

        if not missing:
            self.context.log.debug(
                "No unresolved membership DNs."
            )
            return

        dns = sorted(missing)

        total_batches = (
            (len(dns) + DN_BATCH_SIZE - 1)
            // DN_BATCH_SIZE
        )

        self.context.log.highlight(
            "[*] Resolving {} missing group DNs in {} batches...".format(
                len(dns), total_batches
            )
        )

        for offset in range(0, len(dns), DN_BATCH_SIZE):
            batch = dns[
                offset:offset + DN_BATCH_SIZE
            ]

            filters = []

            for dn in batch:
                filters.append(
                    "(distinguishedName={})".format(
                        self._escape_filter_value(dn)
                    )
                )

            try:
                response = self.connection.search(
                    searchFilter="(|{})".format(
                        "".join(filters)
                    ),
                    attributes=[
                        "objectSid",
                        "sAMAccountName",
                        "name",
                        "cn",
                        "distinguishedName",
                        "objectClass",
                        "memberOf",
                    ],
                    sizeLimit=0,
                )

                entries = parse_result_attributes(response)

                for entry in entries:
                    self._cache_object(entry)

            except Exception as e:
                self.context.log.debug(
                    "Group DN batch lookup failed: {}".format(e)
                )

    def _build_membership_graph(self):
        self.sid_parent_groups = {}

        for sid, member_of in self.sid_memberof_cache.items():
            parents = set()

            for group_dn in member_of:
                group_sid = self.dn_sid_cache.get(
                    str(group_dn).lower()
                )

                if group_sid:
                    parents.add(group_sid)

            self.sid_parent_groups[sid] = parents

    def _is_group_entry(self, entry):
        classes = [
            str(item).lower()
            for item in self._as_list(
                entry.get("objectClass")
            )
        ]

        return "group" in classes

    def _entry_names(self, entry):
        names = []

        for attribute in (
            "name",
            "cn",
            "sAMAccountName",
        ):
            value = entry.get(attribute)

            if value:
                names.append(str(value).strip().lower())

        return names

    def _load_privileged_groups(self):
        self.privileged_sid_cache.update(
            PRIVILEGED_BUILTIN_SIDS
        )

        if self.domain_sid:
            for rid in PRIVILEGED_DOMAIN_RIDS:
                self.privileged_sid_cache.add(
                    "{}-{}".format(
                        self.domain_sid, rid
                    )
                )

        for entry in self.directory_entries.values():
            if not self._is_group_entry(entry):
                continue

            sid = self._normalize_sid(
                entry.get("objectSid")
            )

            if not sid:
                continue

            names = self._entry_names(entry)

            if any(
                name in PRIVILEGED_GROUP_NAMES
                for name in names
            ):
                self.privileged_sid_cache.add(sid)

            if any(
                name in PRIVILEGED_EXCHANGE_GROUPS
                for name in names
            ):
                self.privileged_sid_cache.add(sid)

    def _is_privileged(self, sid):
        sid = self._normalize_sid(sid)

        if not sid:
            return False

        if self.show_privileged:
            return False

        if sid in self.privileged_result_cache:
            return self.privileged_result_cache[sid]

        if sid in self.privileged_sid_cache:
            self.privileged_result_cache[sid] = True
            return True

        visited = set()
        pending = [sid]
        result = False

        while pending:
            current = pending.pop()

            if current in visited:
                continue

            visited.add(current)

            if current in self.privileged_sid_cache:
                result = True
                break

            for parent_sid in self.sid_parent_groups.get(
                current, set()
            ):
                if parent_sid not in visited:
                    pending.append(parent_sid)

        self.privileged_result_cache[sid] = result

        return result

    def _resolve_sid(self, sid):
        sid = self._normalize_sid(sid)

        if not sid:
            return "UNKNOWN"

        if sid in self.sid_cache:
            return self.sid_cache[sid]

        if sid in WELL_KNOWN_SIDS:
            return WELL_KNOWN_SIDS[sid]

        return sid

    def _is_ignored_source(self, sid, source):
        sid = self._normalize_sid(sid)

        if sid in IGNORED_SOURCE_SIDS:
            return True

        # Filter applies only to the ACE trustee / owner (Source).
        # Never apply this check to the target directory object.
        # All BUILTIN domain principals use the S-1-5-32 namespace.
        if sid and sid.upper().startswith("S-1-5-32-"):
            return True

        if source:
            normalized_name = str(source).strip().lower()

            if normalized_name in self.ignore_principals:
                return True

        return False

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
            return bin_to_string(
                ace["Ace"]["ObjectType"]
            ).strip("{}").lower()

        except Exception:
            return None

    def _is_mask_present(self, access_mask, required_mask):
        return (
            access_mask & required_mask
        ) == required_mask

    def _get_interesting_permissions(self, access_mask, ace):
        permissions = []
        raw_guid = self._get_raw_object_guid(ace)

        if (
            access_mask & GENERIC_ALL
            or self._is_mask_present(
                access_mask,
                GENERIC_ALL_MASK,
            )
        ):
            return ["GenericAll"]

        generic_write = bool(
            access_mask & GENERIC_WRITE
        ) or self._is_mask_present(
            access_mask,
            GENERIC_WRITE_MASK,
        ) or self._is_mask_present(
            access_mask,
            GENERIC_WRITE_COMPAT_MASK,
        )

        if generic_write:
            permissions.append("GenericWrite")

        if access_mask & WRITE_DACL_MASK:
            permissions.append("WriteDacl")

        if access_mask & WRITE_OWNER_MASK:
            permissions.append("WriteOwner")

        if access_mask & ADS_RIGHT_DS_CONTROL_ACCESS:
            if raw_guid == FORCE_CHANGE_PASSWORD_GUID:
                permissions.append("ForceChangePassword")

            elif not raw_guid:
                permissions.append("AllExtendedRights")

        if not generic_write:
            if (
                raw_guid == SELF_MEMBERSHIP_GUID
                and access_mask & ADS_RIGHT_DS_SELF
            ):
                permissions.append("AddSelf")

            if (
                raw_guid == SELF_MEMBERSHIP_GUID
                and access_mask & ADS_RIGHT_DS_WRITE_PROP
            ):
                permissions.append("AddMember")

            if (
                raw_guid == SERVICE_PRINCIPAL_NAME_GUID
                and access_mask & ADS_RIGHT_DS_WRITE_PROP
            ):
                permissions.append("WriteSPN")

            if (
                access_mask & ADS_RIGHT_DS_WRITE_PROP
                and raw_guid not in (
                    SELF_MEMBERSHIP_GUID,
                    SERVICE_PRINCIPAL_NAME_GUID,
                )
            ):
                permissions.append("WriteProperty")

        return sorted(set(permissions))

    def _get_finding_object_name(self, guid, permissions):
        if "WriteSPN" in permissions:
            return "servicePrincipalName"

        if "AddMember" in permissions or "AddSelf" in permissions:
            return "member"

        if "ForceChangePassword" in permissions:
            return "User-Force-Change-Password"

        if "AllExtendedRights" in permissions:
            return "All Extended Rights"

        if not guid:
            return None

        return str(guid)

    def _analyze_objects(self):
        for entry in self.objects:
            try:
                self._analyze_object(entry)

            except Exception as e:
                self.context.log.debug(
                    "Object analysis failed for {}: {}".format(
                        entry.get(
                            "distinguishedName", "UNKNOWN"
                        ),
                        e,
                    )
                )

    def _analyze_object(self, entry):
        raw_sd = entry.get("nTSecurityDescriptor")

        if not raw_sd:
            return

        target = (
            entry.get("sAMAccountName")
            or entry.get("cn")
            or entry.get("name")
            or "UNKNOWN"
        )

        target_dn = entry.get(
            "distinguishedName", "UNKNOWN"
        )

        target_sid = self._normalize_sid(
            entry.get("objectSid")
        )

        security_descriptor = self._get_security_descriptor(entry)

        if not security_descriptor:
            return

        self.objects_analyzed += 1

        owner_sid = self._get_owner_sid(
            security_descriptor
        )

        if owner_sid and owner_sid != target_sid:
            self._add_owner(
                owner_sid,
                target,
                target_dn,
            )

        dacl = security_descriptor["Dacl"]

        if not dacl:
            return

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
                    "ACE parsing failed on {}: {}".format(
                        target, e
                    )
                )

    def _add_owner(self, owner_sid, target, target_dn):
        owner_sid = self._normalize_sid(owner_sid)

        if not owner_sid:
            return

        if self._is_privileged(owner_sid):
            return

        source = self._resolve_sid(owner_sid)

        if self._is_ignored_source(owner_sid, source):
            return

        key = (owner_sid, target_dn)

        self.owner_cache[key] = {
            "source": source,
            "target": target,
            "target_dn": target_dn,
            "sid": owner_sid,
        }

    def _analyze_ace(
        self,
        ace,
        target,
        target_dn,
        target_sid,
    ):
        if ace["TypeName"] not in (
            "ACCESS_ALLOWED_ACE",
            "ACCESS_ALLOWED_OBJECT_ACE",
        ):
            return

        if ace.hasFlag(
            ldaptypes.ACE.INHERITED_ACE
        ):
            return

        trustee_sid = self._get_sid_from_ace(ace)

        if not trustee_sid:
            return

        if trustee_sid == target_sid:
            return

        if self._is_privileged(trustee_sid):
            return

        source = self._resolve_sid(trustee_sid)

        if self._is_ignored_source(trustee_sid, source):
            return

        access_mask = ace["Ace"]["Mask"]["Mask"]

        permissions = self._get_interesting_permissions(
            access_mask,
            ace,
        )

        if not permissions:
            return

        object_guid = self._get_raw_object_guid(ace)
        object_name = self._get_finding_object_name(
            object_guid,
            permissions,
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
                "object": object_name,
                "sid": trustee_sid,
            }

        self.finding_cache[key]["permissions"].update(
            permissions
        )

    def _print_findings(self):
        findings = sorted(
            self.finding_cache.values(),
            key=lambda item: (
                item["source"].lower(),
                item["target"].lower(),
                ",".join(sorted(item["permissions"])),
            ),
        )

        for finding in findings:
            permissions = sorted(
                finding["permissions"]
            )

            self.context.log.highlight("")
            self.context.log.highlight(
                "[+] Interesting Permission Found"
            )
            self.context.log.highlight("")

            self.context.log.highlight(
                "    Source      : {}".format(
                    finding["source"]
                )
            )

            self.context.log.highlight(
                "    Target      : {}".format(
                    finding["target"]
                )
            )

            self.context.log.highlight(
                "    Permission  : {}".format(
                    ", ".join(permissions)
                )
            )

            if finding["object"]:
                self.context.log.highlight(
                    "    Object      : {}".format(
                        finding["object"]
                    )
                )

            self.context.log.highlight(
                "    Access      : Allow"
            )

            self.context.log.highlight(
                "    Inherited   : No"
            )

            self.context.log.highlight(
                "    DN          : {}".format(
                    finding["target_dn"]
                )
            )

    def _print_owners(self):
        findings = sorted(
            self.owner_cache.values(),
            key=lambda item: (
                item["source"].lower(),
                item["target"].lower(),
            ),
        )

        for finding in findings:
            self.context.log.highlight("")
            self.context.log.highlight(
                "[+] Interesting Owner Relationship"
            )
            self.context.log.highlight("")

            self.context.log.highlight(
                "    Source      : {}".format(
                    finding["source"]
                )
            )

            self.context.log.highlight(
                "    Target      : {}".format(
                    finding["target"]
                )
            )

            self.context.log.highlight(
                "    Permission  : Owns"
            )

            self.context.log.highlight(
                "    Owner SID   : {}".format(
                    finding["sid"]
                )
            )

            self.context.log.highlight(
                "    DN          : {}".format(
                    finding["target_dn"]
                )
            )

    def _print_summary(self):
        self.context.log.highlight("")
        self.context.log.highlight(
            "[*] Scan completed."
        )

        self.context.log.highlight(
            "    Directory objects : {}".format(
                len(self.objects)
            )
        )

        self.context.log.highlight(
            "    Objects analyzed  : {}".format(
                self.objects_analyzed
            )
        )

        self.context.log.highlight(
            "    ACL findings      : {}".format(
                len(self.finding_cache)
            )
        )

        self.context.log.highlight(
            "    Owner relations   : {}".format(
                len(self.owner_cache)
            )
        )

        self.context.log.highlight(
            "    SIDs discovered   : {}".format(
                len(self.sids_discovered)
            )
        )

        self.context.log.highlight(
            "    SIDs resolved     : {}".format(
                len(self.sids_resolved)
            )
        )

        self.context.log.highlight(
            "    SIDs unresolved   : {}".format(
                len(self.sids_unresolved)
            )
        )

        if self.sids_unresolved:
            self.context.log.highlight(
                "    Unresolved SID examples:"
            )

            for sid in sorted(
                self.sids_unresolved
            )[:15]:
                self.context.log.highlight(
                    "        {}".format(sid)
                )

        self.context.log.highlight("")
        self.context.log.highlight(
            "[*] Phase timings:"
        )

        for phase, elapsed in self.phase_times.items():
            self.context.log.highlight(
                "    {:34} {:.2f}s".format(
                    phase, elapsed
                )
            )
