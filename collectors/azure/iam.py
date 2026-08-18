from collectors.base import BaseCollector
from collectors.azure.util import arm_get, enum_val, graph_get

try:
    from azure.mgmt.authorization import AuthorizationManagementClient
except ImportError:
    pass


GLOBAL_ADMIN_TEMPLATE_ID = "62e90394-69f5-4237-9190-012177145e10"


class AzureIAMCollector(BaseCollector):
    def __init__(self, credential, subscription_id: str, collect_entra: bool = True):
        super().__init__()
        self.credential = credential
        self.subscription_id = subscription_id
        self.collect_entra = collect_entra
        self.category = "iam"

    def collect(self) -> dict:
        try:
            auth_client = AuthorizationManagementClient(self.credential, self.subscription_id)

            try:
                assignments = list(auth_client.role_assignments.list_for_subscription())
                self.results["role_assignments"] = [
                    {
                        "id": a.id,
                        "name": a.name,
                        "role_definition_id": a.role_definition_id,
                        "principal_id": a.principal_id,
                        "principal_type": enum_val(a.principal_type),
                        "scope": a.scope,
                    }
                    for a in assignments
                ]
            except Exception as e:
                self.errors.append({"action": "role_assignments", "error": str(e)})

            try:
                role_defs = list(auth_client.role_definitions.list(
                    scope=f"/subscriptions/{self.subscription_id}"
                ))
                self.results["role_definitions"] = [
                    {
                        "id": r.id,
                        "name": r.name,
                        "role_name": r.role_name,
                        "description": r.description,
                        "role_type": enum_val(r.role_type),
                        "permissions": [
                            {
                                "actions": list(p.actions or []),
                                "not_actions": list(p.not_actions or []),
                                "data_actions": list(p.data_actions or []),
                                "not_data_actions": list(p.not_data_actions or []),
                            }
                            for p in (r.permissions or [])
                        ],
                    }
                    for r in role_defs
                ]
            except Exception as e:
                self.errors.append({"action": "role_definitions", "error": str(e)})

            try:
                self.results["classic_administrators"] = [
                    {
                        "email": enum_val(getattr(c, "email_address", None))
                        or ((c.additional_properties or {}).get("emailAddress") if hasattr(c, "additional_properties") else None)
                        or (c.as_dict().get("properties", {}).get("emailAddress") if hasattr(c, "as_dict") else None),
                        "role": enum_val(getattr(c, "role", None))
                        or (c.as_dict().get("properties", {}).get("role") if hasattr(c, "as_dict") else None),
                    }
                    for c in auth_client.classic_administrators.list()
                ]
            except Exception as e:
                self.errors.append({"action": "classic_administrators", "error": str(e)})

        except Exception as e:
            self.errors.append({"action": "azure_iam_init", "error": str(e)})

        if self.collect_entra:
            self._collect_entra()
        return self.results

    def _collect_entra(self):
        try:
            registrations = graph_get(
                self.credential,
                "/reports/authenticationMethods/userRegistrationDetails",
                {"$select": "id,userPrincipalName,userType,isMfaRegistered,isAdmin"},
            )
            self.results["users"] = [
                {
                    "id": u.get("id"),
                    "name": u.get("userPrincipalName"),
                    "UserName": u.get("userPrincipalName"),
                    "userType": u.get("userType"),
                    "MFAEnabled": u.get("isMfaRegistered"),
                    "isAdmin": u.get("isAdmin"),
                }
                for u in registrations
            ]
        except Exception as e:
            self.errors.append({"action": "entra_mfa_registration", "error": str(e)})
            try:
                users = graph_get(
                    self.credential,
                    "/users",
                    {"$select": "id,userPrincipalName,userType,accountEnabled"},
                )
                self.results["users"] = [
                    {
                        "id": u.get("id"),
                        "name": u.get("userPrincipalName"),
                        "UserName": u.get("userPrincipalName"),
                        "userType": u.get("userType"),
                        "MFAEnabled": None,
                        "accountEnabled": u.get("accountEnabled"),
                    }
                    for u in users
                    if u.get("accountEnabled") is not False
                ]
            except Exception as e2:
                self.errors.append({"action": "entra_users", "error": str(e2)})

        try:
            roles = graph_get(
                self.credential,
                "/directoryRoles",
                {"$select": "id,displayName,roleTemplateId"},
            )
            directory_roles = []
            for role in roles:
                template = str(role.get("roleTemplateId") or "")
                name = role.get("displayName") or ""
                if template != GLOBAL_ADMIN_TEMPLATE_ID and name.lower() != "global administrator":
                    continue
                role_id = role.get("id")
                members = graph_get(
                    self.credential,
                    f"/directoryRoles/{role_id}/members",
                    {"$select": "id,userPrincipalName,displayName"},
                )
                directory_roles.append({
                    "role_name": name or "Global Administrator",
                    "role_template_id": template,
                    "member_count": len(members),
                    "members": [m.get("userPrincipalName") or m.get("id") for m in members],
                })
            self.results["directory_roles"] = directory_roles
        except Exception as e:
            self.errors.append({"action": "entra_directory_roles", "error": str(e)})

        try:
            policies = graph_get(
                self.credential,
                "/identity/conditionalAccess/policies",
                {"$select": "id,displayName,state,grantControls"},
            )
            self.results["conditional_access_policies"] = [
                {
                    "name": p.get("displayName"),
                    "state": p.get("state"),
                    "grant_mfa": "mfa" in [
                        str(c).lower()
                        for c in ((p.get("grantControls") or {}).get("builtInControls") or [])
                    ],
                }
                for p in policies
            ]
        except Exception as e:
            self.errors.append({"action": "entra_conditional_access", "error": str(e)})

        try:
            apps = graph_get(
                self.credential,
                "/applications",
                {"$select": "id,displayName,passwordCredentials,keyCredentials"},
            )
            creds = []
            for app in apps:
                name = app.get("displayName") or app.get("id")
                for c in (app.get("passwordCredentials") or []):
                    creds.append({
                        "app": name,
                        "type": "password",
                        "start": c.get("startDateTime"),
                        "end": c.get("endDateTime"),
                    })
                for c in (app.get("keyCredentials") or []):
                    creds.append({
                        "app": name,
                        "type": "certificate",
                        "start": c.get("startDateTime"),
                        "end": c.get("endDateTime"),
                    })
            self.results["app_credentials"] = creds
        except Exception as e:
            self.errors.append({"action": "entra_app_credentials", "error": str(e)})

        self._collect_password_policy()

        try:
            pim = arm_get(
                self.credential,
                f"/subscriptions/{self.subscription_id}/providers"
                "/Microsoft.Authorization/roleEligibilityScheduleInstances",
                "2020-10-01",
            )
            self.results["pim_eligibility"] = [
                {
                    "role_definition_id": (p.get("properties") or {}).get("roleDefinitionId"),
                    "principal_id": (p.get("properties") or {}).get("principalId"),
                    "scope": (p.get("properties") or {}).get("scope"),
                }
                for p in (pim if isinstance(pim, list) else [])
            ]
        except Exception as e:
            self.errors.append({"action": "pim_eligibility", "error": str(e)})

    def _collect_password_policy(self):
        never = 2147483647
        try:
            domains = graph_get(
                self.credential,
                "/domains",
                {"$select": (
                    "id,isVerified,isDefault,authenticationType,"
                    "passwordValidityPeriodInDays,passwordNotificationWindowInDays"
                )},
            )
        except Exception as e:
            self.errors.append({"action": "entra_password_policy", "error": str(e)})
            return

        policy = {
            "platform": "entra",
            "MinimumPasswordLength": 8,
            "PasswordReusePrevention": 1,
            "RequireSymbols": True,
            "RequireNumbers": True,
            "RequireUppercaseCharacters": True,
            "RequireLowercaseCharacters": True,
            "complexity_rule": "3_of_4",
        }
        ages = []
        slim = []
        for d in domains if isinstance(domains, list) else []:
            if not d.get("isVerified"):
                continue
            auth = str(d.get("authenticationType") or "Managed")
            days = d.get("passwordValidityPeriodInDays")
            slim.append({
                "id": d.get("id"),
                "authentication_type": auth,
                "password_validity_days": days,
            })
            if auth.lower() == "federated":
                continue
            try:
                n_days = int(days) if days is not None else never
            except (TypeError, ValueError):
                n_days = never
            if n_days <= 0 or n_days >= never:
                ages.append(never)
            else:
                ages.append(n_days)
        policy["domains"] = slim
        policy["managed_domain_count"] = len(ages)
        if ages:
            policy["MaxPasswordAge"] = max(ages)

        try:
            settings = graph_get(self.credential, "/groupSettings")
            banned = None
            for s in settings if isinstance(settings, list) else []:
                display = str(s.get("displayName") or "").lower()
                template = str(s.get("templateId") or "")
                if "password" not in display and template != "5cf42378-d67d-4f36-ba46-e8b86229381d":
                    continue
                for v in s.get("values") or []:
                    if str(v.get("name") or "") != "EnableBannedPasswordCheck":
                        continue
                    banned = str(v.get("value") or "").lower() == "true"
            policy["banned_password_check"] = True if banned is None else banned
        except Exception as e:
            self.errors.append({"action": "entra_password_protection", "error": str(e)})

        try:
            users = graph_get(
                self.credential,
                "/users",
                {"$select": "id,passwordPolicies", "$filter": "accountEnabled eq true"},
            )
            n = 0
            for u in users if isinstance(users, list) else []:
                raw = u.get("passwordPolicies")
                blob = " ".join(raw) if isinstance(raw, list) else str(raw or "")
                if "disablepasswordexpiration" in blob.lower():
                    n += 1
            policy["never_expire_user_count"] = n
        except Exception as e:
            self.errors.append({"action": "entra_password_never_expire", "error": str(e)})

        self.results["password_policy"] = policy
