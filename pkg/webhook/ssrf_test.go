package webhook

import (
	"context"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/charmbracelet/soft-serve/pkg/config"
	"github.com/charmbracelet/soft-serve/pkg/db/models"
	"github.com/charmbracelet/soft-serve/pkg/ssrf"
	"github.com/matryer/is"
)

// TestSSRFProtection is an integration test verifying the webhook send path
// blocks private IPs end-to-end (models.Webhook -> secureHTTPClient -> ssrf).
func TestSSRFProtection(t *testing.T) {
	is := is.New(t)

	hostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}

	cfg := config.DefaultConfig()
	cfg.Outbound.Webhook.HTTPAllowedHosts = []string{hostname, "10.0.0.0/8"}
	cfg.Outbound.Webhook.HTTPSAllowedHosts = []string{hostname, "172.16.0.0/12"}
	is.NoErr(cfg.Validate())
	secureHTTPClient := cfg.Outbound.Webhook.Policy.NewClient()

	tests := []struct {
		name        string
		webhookURL  string
		shouldBlock bool
	}{
		{"block loopback", "http://127.0.0.1:8080/webhook", true},
		{"block metadata", "http://169.254.169.254/latest/meta-data/", true},
		{"blocked http by ip", "http://172.16.0.1/webhook", true},
		{"blocked https by ip", "https://10.0.0.1/webhook", true},

		{"Allowed http by name", "http://" + hostname + "/webhook", false},
		{"allowed https by name", "https://" + hostname + "/webhook", false},
		{"allowed http by ip", "http://10.0.0.1/webhook", false},
		{"allowed https by ip", "https://172.16.0.1/webhook", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := models.Webhook{
				URL:         tt.webhookURL,
				ContentType: int(ContentTypeJSON),
			}

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			req, err := http.NewRequestWithContext(ctx, "POST", w.URL, nil)
			if err != nil {
				t.Fatalf("failed to create request: %v", err)
			}

			resp, err := secureHTTPClient.Do(req)
			if resp != nil {
				resp.Body.Close()
			}

			if tt.shouldBlock {
				if err == nil {
					t.Errorf("%s: expected error but got none", tt.name)
				}
			} else {
				if err != nil && errors.Is(err, ssrf.ErrHostNotAllowed) {
					t.Errorf("%s: should not block public IPs, got: %v", tt.name, err)
				}
			}
		})
	}
}
