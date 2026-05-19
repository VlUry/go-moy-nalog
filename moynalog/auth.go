package moynalog

import (
	"context"
	"net/http"
	"time"
)

var authHeaders = map[string]string{
	"Referrer":        "https://lknpd.nalog.ru/",
	"Referrer-Policy": "strict-origin-when-cross-origin",
}

type AuthSerive service

type AccessToken struct {
	RefreshToken          string    `json:"refreshToken"`
	RefreshTokenExpiresIn time.Time `json:"refreshTokenExpiresIn,omitempty"`
	Token                 string    `json:"token"`
	TokenExpireIn         time.Time `json:"tokenExpireIn"`
	Profile               User      `json:"profile,omitempty"`
}

type LoginByInnRequest struct {
}

type LoginByPhoneRequest struct {
	Phone               string `json:"phone"`
	RequireTpToBeActive bool   `json:"requireTpToBeActive"`
}

type LoginByPhoneResponse struct {
	ChallengeToken string    `json:"challengeToken"`
	ExpireDate     time.Time `json:"expireDate"`
	ExpireIn       int       `json:"expireIn"`
}

type VerifyPhoneCodeRequest struct {
	Phone          string      `json:"phone"`
	Code           string      `json:"code"`
	ChallengeToken string      `json:"challengeToken"`
	DeviceInfo     *DeviceInfo `json:"deviceInfo"`
}

type VerifyPhoneCodeResponse struct {
	RefreshToken string `json:"refreshToken"`
}

func (t *AccessToken) IsExpired() bool {
	return t.TokenExpireIn.After(time.Now())
}

func setAuthHeaders(req *http.Request) {
	for k, v := range authHeaders {
		req.Header.Set(k, v)
	}
}

func (s *AuthSerive) CreateAccessToken(ctx context.Context, username, password string) (*AccessToken, error) {
	di := NewDeviceInfo(generateDeviceID())
	di.MetaDetails.UserAgent = s.client.UserAgent
	reqBody := struct {
		Username   string      `json:"username"`
		Password   string      `json:"password"`
		DeviceInfo *DeviceInfo `json:"deviceInfo"`
	}{
		Username:   username,
		Password:   password,
		DeviceInfo: di,
	}

	req, err := s.client.NewRequest(http.MethodPost, "auth/lkfl", reqBody)
	if err != nil {
		return nil, err
	}

	setAuthHeaders(req)

	atResp := new(AccessToken)
	_, err = s.client.Do(ctx, req, atResp)
	if err != nil {
		return nil, err
	}

	return atResp, err
}

func (s *AuthSerive) LoginByPhone(ctx context.Context, reqBody *LoginByPhoneRequest) (*LoginByPhoneResponse, error) {
	req, err := s.client.NewRequest(http.MethodPost, "https://lknpd.nalog.ru/api/v2/auth/challenge/sms/start", reqBody)
	if err != nil {
		return nil, err
	}

	setAuthHeaders(req)

	phoneResp := new(LoginByPhoneResponse)
	_, err = s.client.Do(ctx, req, phoneResp)
	if err != nil {
		return nil, err
	}

	return phoneResp, nil
}

func (s *AuthSerive) VerifyPhoneCode(ctx context.Context, reqBody *VerifyPhoneCodeRequest) (*VerifyPhoneCodeResponse, error) {
	if reqBody.DeviceInfo == nil {
		reqBody.DeviceInfo = NewDeviceInfo(generateDeviceID())
		reqBody.DeviceInfo.MetaDetails.UserAgent = s.client.UserAgent
	}

	req, err := s.client.NewRequest(http.MethodPost, "auth/challenge/sms/verify", reqBody)
	if err != nil {
		return nil, err
	}

	setAuthHeaders(req)

	verifyResp := new(VerifyPhoneCodeResponse)
	_, err = s.client.Do(ctx, req, verifyResp)
	if err != nil {
		return nil, err
	}

	return verifyResp, nil
}

func (s *AuthSerive) RefreshToken(ctx context.Context, token *AccessToken) (*AccessToken, error) {
	if token == nil {
		return nil, errAccessTokenIsEmpty
	}
	if token.IsExpired() {
		return token, nil
	}
	if token.RefreshTokenExpiresIn.After(time.Now()) {
		return nil, errRefreshTokenIsExpired
	}
	di := NewDeviceInfo(generateDeviceID())
	di.MetaDetails.UserAgent = s.client.UserAgent
	reqBody := struct {
		RefreshToken string      `json:"refreshToken"`
		DeviceInfo   *DeviceInfo `json:"deviceInfo"`
	}{
		DeviceInfo:   di,
		RefreshToken: token.RefreshToken,
	}

	req, err := s.client.NewRequest(http.MethodPost, "auth/token", reqBody)
	if err != nil {
		return nil, err
	}

	setAuthHeaders(req)

	atResp := new(AccessToken)
	_, err = s.client.Do(ctx, req, atResp)
	if err != nil {
		return nil, err
	}

	return atResp, err
}
