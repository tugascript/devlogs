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
