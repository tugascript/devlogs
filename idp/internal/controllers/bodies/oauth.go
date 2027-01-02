package bodies

type OAuthCodeLoginBody struct {
	ClientID     string `json:"client_id" validate:"required,oneof=apple facebook github google microsoft"`
	GrantType    string `json:"grant_type" validate:"required,eq=authorization_code"`
	Code         string `json:"code" validate:"required,min=1"`
	CodeVerifier string `json:"code_verifier" validate:"required,min=1"`
}

type UserOAuthPasswordBody struct {
	GrantType       string `json:"grant_type" validate:"required,eq=password"`
	UsernameOrEmail string `json:"username_or_email" validate:"required,min=3,max=255"`
	Password        string `json:"password" validate:"required,min=1"`
}

type UserOAuthCodeLoginBody struct {
	ClientID            string `json:"client_id" validate:"required,min=1,max=2048"`
	GrantType           string `json:"grant_type" validate:"required,eq=authorization_code"`
	Code                string `json:"code" validate:"required,min=1"`
	CodeVerifier        string `json:"code_verifier" validate:"required,min=1"`
	RedirectURI         string `json:"redirect_uri" validate:"required,uri"`
	ClientAssertionType string `json:"client_assertion_type" validate:"omitempty,min=1"`
	ClientAssertion     string `json:"client_assertion" validate:"omitempty,min=1"`
}

type UserOAuthRefreshBody struct {
	ClientID            string `json:"client_id" validate:"omitempty,min=1,max=2048"`
	GrantType           string `json:"grant_type" validate:"required,eq=refresh_token"`
	RefreshToken        string `json:"refresh_token" validate:"required,jwt"`
	ClientAssertionType string `json:"client_assertion_type" validate:"omitempty,min=1"`
	ClientAssertion     string `json:"client_assertion" validate:"omitempty,min=1"`
}
