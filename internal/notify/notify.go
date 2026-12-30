// Package notify sends short alerts to a chat webhook.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/JamesLovie/fluffy/internal/secret"
)

// Send posts {"text": ...}, which Slack, Mattermost and similar tools accept. The
// address is a secret, so errors never include it.
func Send(ctx context.Context, hook secret.Value, text string) error {
	u, err := url.Parse(hook.Reveal())
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("the alert webhook must be an https address")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	b, _ := json.Marshal(map[string]string{"text": text})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(b))
	if err != nil {
		return errors.New("the alert webhook is not valid")
	}
	req.Header.Set("Content-Type", "application/json")
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		return errors.New("the alert webhook could not be reached")
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("the alert webhook answered with status %d", resp.StatusCode)
	}
	return nil
}
