package interaction

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"auth-service/internal/domain"
)

type HTTPClient struct {
	baseURL     string
	internalKey string
	httpClient  *http.Client
}

func NewHTTPClient(baseURL, internalKey string) *HTTPClient {
	return &HTTPClient{
		baseURL:     baseURL,
		internalKey: internalKey,
		httpClient: &http.Client{
			Timeout: 5 * time.Second,
		},
	}
}

func (c *HTTPClient) CreateProfile(ctx context.Context, reqPayload domain.CreateProfileRequest) error {
	body, err := json.Marshal(reqPayload)
	if err != nil {
		return fmt.Errorf("marshal profile request: %w", err)
	}

	url := fmt.Sprintf("%s/api/v1/interaction/internal/users/profile", c.baseURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Internal-Key", c.internalKey)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("interaction service request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("interaction service returned unexpected status: %d", resp.StatusCode)
	}

	return nil
}
