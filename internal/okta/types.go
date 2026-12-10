// Package okta provides Okta API client functionality.
package okta

import (
	"encoding/json"
	"strconv"
	"time"
)

// User represents an Okta user.
type User struct {
	ID              string      `json:"id"`
	Status          string      `json:"status"` // STAGED, PROVISIONED, ACTIVE, RECOVERY, LOCKED_OUT, PASSWORD_EXPIRED, SUSPENDED, DEPROVISIONED
	Created         time.Time   `json:"created"`
	Activated       time.Time   `json:"activated"`
	StatusChanged   time.Time   `json:"statusChanged"`
	LastLogin       time.Time   `json:"lastLogin"`
	LastUpdated     time.Time   `json:"lastUpdated"`
	PasswordChanged time.Time   `json:"passwordChanged"`
	Profile         UserProfile `json:"profile"`
	Credentials     struct {
		Provider struct {
			Type string `json:"type"` // OKTA, ACTIVE_DIRECTORY, LDAP, FEDERATION, SOCIAL, IMPORT
			Name string `json:"name"`
		} `json:"provider"`
	} `json:"credentials"`
}

// UserProfile contains user profile information.
type UserProfile struct {
	Login     string `json:"login"`
	Email     string `json:"email"`
	FirstName string `json:"firstName"`
	LastName  string `json:"lastName"`
	UserType  string `json:"userType"`
}

// Factor represents an MFA factor enrolled by a user.
type Factor struct {
	ID         string    `json:"id"`
	FactorType string    `json:"factorType"` // sms, call, email, token:software:totp, token:hotp, push, u2f, webauthn, token:hardware, question
	Provider   string    `json:"provider"`   // OKTA, GOOGLE, RSA, SYMANTEC, YUBICO, etc.
	VendorName string    `json:"vendorName"`
	Status     string    `json:"status"` // ACTIVE, PENDING_ACTIVATION, ENROLLED, INACTIVE, NOT_SETUP
	Created    time.Time `json:"created"`
}

// RoleAssignedUser represents a user that has at least one role assignment.
type RoleAssignedUser struct {
	ID  string `json:"id"`
	ORN string `json:"orn"`
}

// RoleAssignment represents a role assigned to a user.
type RoleAssignment struct {
	ID             string `json:"id"`
	Label          string `json:"label"`
	Type           string `json:"type"`
	Role           string `json:"role"` // the custom role's ID, for type CUSTOM
	Status         string `json:"status"`
	AssignmentType string `json:"assignmentType"` // USER or GROUP
}

// IAMRole represents a custom administrator role (Okta Identity Governance feature).
type IAMRole struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Description string `json:"description"`
}

// IAMRolesResponse is the paginated response for custom admin roles.
type IAMRolesResponse struct {
	Roles *[]IAMRole `json:"roles"`
	Links struct {
		Next *struct {
			Href string `json:"href"`
		} `json:"next,omitempty"`
	} `json:"_links,omitempty"`
}

// RolePermissionsResponse is the response for a custom role's permissions.
type RolePermissionsResponse struct {
	Permissions *[]struct {
		Label string `json:"label"`
	} `json:"permissions"`
}

// RoleAssignedUsersResponse is the paginated response for users with roles.
type RoleAssignedUsersResponse struct {
	Value *[]RoleAssignedUser `json:"value"`
	Links struct {
		Next *struct {
			Href string `json:"href"`
		} `json:"next,omitempty"`
	} `json:"_links,omitempty"`
}

// Application represents an Okta application.
type Application struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Label       string         `json:"label"`
	Status      string         `json:"status"`     // ACTIVE, INACTIVE
	SignOnMode  string         `json:"signOnMode"` // SAML_2_0, OPENID_CONNECT, WS_FEDERATION, BROWSER_PLUGIN, etc.
	Created     time.Time      `json:"created"`
	LastUpdated time.Time      `json:"lastUpdated"`
	Features    []string       `json:"features"` // PUSH_NEW_USERS, PUSH_USER_DEACTIVATION, etc.
	Visibility  AppVisibility  `json:"visibility"`
	Settings    AppSettings    `json:"settings"`
	Credentials AppCredentials `json:"credentials"`
	Links       AppLinks       `json:"_links,omitzero"`
}

// AppLinks contains the app links the collector reads.
type AppLinks struct {
	// AccessPolicy links the app sign-in policy assigned to the app, in an
	// Identity Engine org.
	AccessPolicy *Link `json:"accessPolicy,omitempty"`
}

// Link is a HAL link to another Okta resource.
type Link struct {
	Href string `json:"href"`
}

// AppSettings contains the app settings the collector reads.
type AppSettings struct {
	OAuthClient AppOAuthClient `json:"oauthClient"`
}

// AppOAuthClient contains an OpenID Connect app's client settings. Okta's
// own apps send none.
type AppOAuthClient struct {
	GrantTypes []string `json:"grant_types"` // authorization_code, client_credentials, etc.
}

// AppCredentials contains the app credentials the collector reads.
type AppCredentials struct {
	// OAuthClient is set for an OpenID Connect app made in the org, which
	// is the kind that sends client settings.
	OAuthClient *struct {
		ClientID string `json:"client_id"`
	} `json:"oauthClient"`
}

// AppVisibility contains application visibility settings.
type AppVisibility struct {
	AutoSubmitToolbar bool `json:"autoSubmitToolbar"`
	Hide              struct {
		IOS bool `json:"iOS"`
		Web bool `json:"web"`
	} `json:"hide"`
}

// Policy represents an Okta policy.
type Policy struct {
	ID         string           `json:"id"`
	Name       string           `json:"name"`
	Type       string           `json:"type"`   // OKTA_SIGN_ON, PASSWORD, MFA_ENROLL, ACCESS_POLICY
	Status     string           `json:"status"` // ACTIVE, INACTIVE
	Priority   int              `json:"priority"`
	System     bool             `json:"system"` // Is this a system policy?
	Conditions PolicyConditions `json:"conditions"`
	Settings   PolicySettings   `json:"settings"`
}

// PolicyConditions contains policy conditions.
type PolicyConditions struct {
	People *PolicyPeopleCondition `json:"people,omitempty"`
}

// PolicyPeopleCondition specifies which users/groups a policy applies to.
type PolicyPeopleCondition struct {
	Groups *struct {
		Include []string `json:"include,omitempty"`
		Exclude []string `json:"exclude,omitempty"`
	} `json:"groups,omitempty"`
	Users *struct {
		Include []string `json:"include,omitempty"`
		Exclude []string `json:"exclude,omitempty"`
	} `json:"users,omitempty"`
}

// includesGroups reports whether the condition includes any group.
func (p *PolicyPeopleCondition) includesGroups() bool {
	return p != nil && p.Groups != nil && len(p.Groups.Include) > 0
}

// PolicySettings contains policy settings.
type PolicySettings struct {
	// Password policy settings
	Password *PasswordPolicySettings `json:"password,omitempty"`

	// Recovery settings
	Recovery *RecoverySettings `json:"recovery,omitempty"`

	// Delegation settings
	Delegation *DelegationSettings `json:"delegation,omitempty"`
}

// PasswordPolicySettings contains password policy configuration.
type PasswordPolicySettings struct {
	Complexity *PasswordComplexity `json:"complexity,omitempty"`
	Age        *PasswordAge        `json:"age,omitempty"`
	Lockout    *PasswordLockout    `json:"lockout,omitempty"`
}

// PasswordComplexity defines password complexity requirements.
type PasswordComplexity struct {
	MinLength         int      `json:"minLength"`
	MinLowerCase      int      `json:"minLowerCase"`
	MinUpperCase      int      `json:"minUpperCase"`
	MinNumber         int      `json:"minNumber"`
	MinSymbol         int      `json:"minSymbol"`
	ExcludeUsername   bool     `json:"excludeUsername"`
	ExcludeAttributes []string `json:"excludeAttributes"`
}

// PasswordAge defines password age requirements.
type PasswordAge struct {
	MaxAgeDays     int `json:"maxAgeDays"`
	ExpireWarnDays int `json:"expireWarnDays"`
	MinAgeMinutes  int `json:"minAgeMinutes"`
	HistoryCount   int `json:"historyCount"`
}

// PasswordLockout defines lockout settings.
type PasswordLockout struct {
	MaxAttempts         int  `json:"maxAttempts"`
	AutoUnlockMinutes   int  `json:"autoUnlockMinutes"`
	ShowLockoutFailures bool `json:"showLockoutFailures"`
}

// RecoverySettings contains account recovery settings.
type RecoverySettings struct {
	Factors *RecoveryFactors `json:"factors,omitempty"`
}

// RecoveryFactors defines allowed recovery factors.
type RecoveryFactors struct {
	RecoveryQuestion *RecoveryQuestionSettings `json:"recovery_question,omitempty"`
	OktaEmail        *RecoveryEmailSettings    `json:"okta_email,omitempty"`
	OktaSMS          *RecoverySMSSettings      `json:"okta_sms,omitempty"`
	OktaCall         *RecoveryCallSettings     `json:"okta_call,omitempty"`
}

// RecoveryQuestionSettings for recovery question factor.
type RecoveryQuestionSettings struct {
	Status     string `json:"status"` // ACTIVE, INACTIVE
	Properties struct {
		Complexity struct {
			MinLength int `json:"minLength"`
		} `json:"complexity"`
	} `json:"properties"`
}

// RecoveryEmailSettings for email recovery factor.
type RecoveryEmailSettings struct {
	Status     string `json:"status"`
	Properties struct {
		RecoveryToken struct {
			TokenLifetimeMinutes int `json:"tokenLifetimeMinutes"`
		} `json:"recoveryToken"`
	} `json:"properties"`
}

// RecoverySMSSettings for SMS recovery factor.
type RecoverySMSSettings struct {
	Status string `json:"status"`
}

// RecoveryCallSettings for voice call recovery factor.
type RecoveryCallSettings struct {
	Status string `json:"status"`
}

// DelegationSettings contains delegation settings.
type DelegationSettings struct {
	Options struct {
		SkipUnlock bool `json:"skipUnlock"`
	} `json:"options"`
}

// PolicyRule represents a rule within a policy.
type PolicyRule struct {
	ID         string               `json:"id"`
	Name       string               `json:"name"`
	Status     string               `json:"status"`   // ACTIVE, INACTIVE
	Priority   *int                 `json:"priority"` // nil when Okta sends none, which it evaluates last
	System     bool                 `json:"system"`
	Type       string               `json:"type"`
	Conditions PolicyRuleConditions `json:"conditions"`
	Actions    PolicyRuleActions    `json:"actions"`
}

// PolicyRuleConditions contains rule conditions.
type PolicyRuleConditions struct {
	People  *PolicyPeopleCondition `json:"people,omitempty"`
	Network *struct {
		Connection string   `json:"connection"` // ANYWHERE, ZONE, ON_NETWORK
		Include    []string `json:"include,omitempty"`
		Exclude    []string `json:"exclude,omitempty"`
	} `json:"network,omitempty"`
	Device *DeviceCondition `json:"device,omitempty"`

	// Conditions a sign-on rule can set on how the person signs in.
	AuthContext *struct {
		AuthType string `json:"authType"` // ANY, RADIUS, LDAP_INTERFACE
	} `json:"authContext,omitempty"`
	IdentityProvider *struct {
		Provider string `json:"provider"` // ANY, OKTA, SPECIFIC_IDP
	} `json:"identityProvider,omitempty"`

	// Conditions of an IdP routing rule.
	UserIdentifier *UserIdentifierCondition `json:"userIdentifier,omitempty"`
	Platform       *struct {
		Include []RoutingPlatform `json:"include"`
		Exclude []RoutingPlatform `json:"exclude"`
	} `json:"platform,omitempty"`
	App *struct {
		Include []struct {
			ID string `json:"id"`
		} `json:"include"`
		Exclude []struct {
			ID string `json:"id"`
		} `json:"exclude"`
	} `json:"app,omitempty"`
	Risk *struct {
		Behaviors []string `json:"behaviors,omitempty"`
	} `json:"risk,omitempty"`
	RiskScore *struct {
		Level string `json:"level"` // ANY, LOW, MEDIUM, HIGH
	} `json:"riskScore,omitempty"`
}

// DeviceCondition specifies device requirements for a policy rule.
type DeviceCondition struct {
	Managed    string              `json:"managed,omitempty"`    // "true", "false"
	Registered string              `json:"registered,omitempty"` // "true", "false"
	Assurance  *AssuranceCondition `json:"assurance,omitempty"`
}

// UnmarshalJSON accepts managed and registered as JSON booleans or as the
// strings "true" and "false". Okta sends booleans.
func (d *DeviceCondition) UnmarshalJSON(data []byte) error {
	var raw struct {
		Managed    json.RawMessage     `json:"managed"`
		Registered json.RawMessage     `json:"registered"`
		Assurance  *AssuranceCondition `json:"assurance"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	managed, err := boolText(raw.Managed)
	if err != nil {
		return err
	}
	registered, err := boolText(raw.Registered)
	if err != nil {
		return err
	}
	*d = DeviceCondition{Managed: managed, Registered: registered, Assurance: raw.Assurance}
	return nil
}

// boolText returns a JSON boolean or string as text. It returns "" for null
// or an absent value.
func boolText(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", nil
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return strconv.FormatBool(b), nil
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return "", err
	}
	return text, nil
}

// AssuranceCondition specifies which device assurance policies must be satisfied.
type AssuranceCondition struct {
	Include []string `json:"include,omitempty"` // Device assurance policy IDs
}

// PolicyRuleActions contains rule actions.
type PolicyRuleActions struct {
	Signon *SignonActions `json:"signon,omitempty"`
	Enroll *EnrollActions `json:"enroll,omitempty"`

	// Password policy rules.
	SelfServicePasswordReset *RuleAccess `json:"selfServicePasswordReset,omitempty"`
	SelfServiceUnlock        *RuleAccess `json:"selfServiceUnlock,omitempty"`

	// IdP routing rules.
	IDP *RoutingAction `json:"idp,omitempty"`
}

// RoutingAction is where an IdP routing rule sends the sign-ins it matches.
type RoutingAction struct {
	Providers        []RoutingProvider `json:"providers"`
	IdpSelectionType string            `json:"idpSelectionType"` // SPECIFIC, DYNAMIC
}

// RoutingProvider is a provider a routing rule sends sign-ins to.
type RoutingProvider struct {
	Type string `json:"type"` // OKTA, IWA, AgentlessDSSO, X509, SAML2, OIDC, GOOGLE, ...
	ID   string `json:"id"`
	Name string `json:"name"`
}

// UserIdentifierCondition limits an IdP routing rule to the users whose
// login, or a profile attribute, matches one of its patterns.
type UserIdentifierCondition struct {
	Type      string                  `json:"type"` // IDENTIFIER, ATTRIBUTE
	Attribute string                  `json:"attribute"`
	Patterns  []UserIdentifierPattern `json:"patterns"`
}

// UserIdentifierPattern is one pattern of a user identifier condition.
type UserIdentifierPattern struct {
	MatchType string `json:"matchType"` // EQUALS, STARTS_WITH, CONTAINS, SUFFIX, EXPRESSION (a regular expression)
	Value     string `json:"value"`
}

// RoutingPlatform is a platform an IdP routing rule names.
type RoutingPlatform struct {
	Type string `json:"type"` // ANY, MOBILE, DESKTOP
	OS   struct {
		Type string `json:"type"` // ANY, IOS, ANDROID, WINDOWS, OSX, OTHER
	} `json:"os"`
}

// SignonActions for sign-on policy rules.
type SignonActions struct {
	Access                  string `json:"access"` // ALLOW, DENY
	RequireFactor           bool   `json:"requireFactor"`
	FactorPromptMode        string `json:"factorPromptMode"` // ALWAYS, DEVICE, SESSION
	RememberDeviceByDefault bool   `json:"rememberDeviceByDefault"`
	FactorLifetime          int    `json:"factorLifetime"` // Minutes
	Session                 struct {
		UsePersistentCookie       bool `json:"usePersistentCookie"`
		MaxSessionIdleMinutes     int  `json:"maxSessionIdleMinutes"`
		MaxSessionLifetimeMinutes int  `json:"maxSessionLifetimeMinutes"`
	} `json:"session"`
}

// EnrollActions for MFA enrollment policy rules.
type EnrollActions struct {
	Self string `json:"self"` // CHALLENGE, LOGIN, NEVER
}

// RuleAccess is whether a password policy rule allows one self-service action.
type RuleAccess struct {
	Access string `json:"access"` // ALLOW, DENY
}

// Authenticator represents an org-level authenticator from the authenticator
// catalog (GET /api/v1/authenticators). It records which factor types are
// enabled for the org, independent of per-user enrollment.
type Authenticator struct {
	ID     string `json:"id"`
	Key    string `json:"key"`  // e.g. okta_verify, webauthn, phone_number, google_otp
	Type   string `json:"type"` // e.g. app, security_key, phone, email
	Name   string `json:"name"`
	Status string `json:"status"` // ACTIVE, INACTIVE
}

// Group represents an Okta group.
type Group struct {
	ID       string         `json:"id"`
	Created  time.Time      `json:"created"`
	Profile  GroupProfile   `json:"profile"`
	Type     string         `json:"type"` // OKTA_GROUP, APP_GROUP, BUILT_IN, IDP_GROUP
	Embedded *GroupEmbedded `json:"_embedded,omitempty"`
	// StatsErr is why the group's member count is unknown: the list sent no
	// member statistics for it.
	StatsErr error `json:"-"`
}

// GroupEmbedded holds expanded group data (member count via ?expand=stats).
type GroupEmbedded struct {
	Stats *GroupStats `json:"stats,omitempty"`
}

// GroupStats holds the statistics ?expand=stats adds to a group.
type GroupStats struct {
	UsersCount *int `json:"usersCount"`
}

// GroupProfile contains group profile information.
type GroupProfile struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// OrgSettings represents Okta organization settings.
type OrgSettings struct {
	ID          string    `json:"id"`
	Subdomain   string    `json:"subdomain"`
	CompanyName string    `json:"companyName"`
	Status      string    `json:"status"`
	Created     time.Time `json:"created"`
}

// DeviceAssurancePolicy represents an Okta device assurance policy.
type DeviceAssurancePolicy struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Platform    string    `json:"platform"` // IOS, ANDROID, MACOS, WINDOWS, CHROMEOS
	Status      string    `json:"status"`
	CreatedDate time.Time `json:"createdDate"`
	LastUpdate  time.Time `json:"lastUpdate"`

	OSVersion *struct {
		Minimum string `json:"minimum"`
	} `json:"osVersion,omitempty"`
	DiskEncryptionType *struct {
		Include []string `json:"include"`
	} `json:"diskEncryptionType,omitempty"`
	ScreenLockType *struct {
		Include []string `json:"include"`
	} `json:"screenLockType,omitempty"`
	Jailbreak *bool `json:"jailbreak,omitempty"`
}
