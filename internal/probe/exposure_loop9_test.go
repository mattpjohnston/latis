package probe_test

import (
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/probe"
)

// TestLoop9_Nit3_NginxNestedLocationRedirectDiscovery verifies that a parent
// `location / { return 301 https://...; ... }` does NOT suppress port-80
// cleartext discovery when any nested `location` serves unredirected HTTP,
// while continuing to suppress port-80 discovery when every nested location
// also redirects to HTTPS or is a safe ACME HTTP-01 challenge location.
func TestLoop9_Nit3_NginxNestedLocationRedirectDiscovery(t *testing.T) {
	t.Parallel()
	root := t.TempDir()

	// Build a deeply nested (>64 levels) redirecting location block to ensure
	// recursion depth limits fail closed (discover as cleartext rather than stack overflow).
	var deepNested strings.Builder
	deepNested.WriteString("  server {\n    listen 80;\n    server_name deep-nested.example.com;\n")
	for i := range 70 {
		deepNested.WriteString(strings.Repeat("  ", i+2))
		if i == 0 {
			deepNested.WriteString("location / {\n")
		} else {
			deepNested.WriteString("location /l {\n")
		}
		deepNested.WriteString(strings.Repeat("  ", i+3))
		deepNested.WriteString("return 301 https://$host$request_uri;\n")
	}
	for i := 69; i >= 0; i-- {
		deepNested.WriteString(strings.Repeat("  ", i+2))
		deepNested.WriteString("}\n")
	}
	deepNested.WriteString("  }\n")

	writeDiscoverFixture(t, root, "nginx/nit3-nested-redirects.conf", `
http {
  # Direct nested cleartext location inside redirecting location / -> MUST discover.
  server {
    listen 80;
    server_name nested-cleartext.example.com;
    location / {
      return 301 https://$host$request_uri;
      location /api {
        proxy_pass http://app:3000;
      }
    }
  }

  # Multi-level nested cleartext location -> MUST discover.
  server {
    listen 80;
    server_name deep-cleartext.example.com;
    location / {
      return 301 https://$host$request_uri;
      location /v1 {
        return 301 https://$host$request_uri;
        location /v1/api {
          proxy_pass http://app:3000;
        }
      }
    }
  }

  # Sibling redirecting location /app containing unredirected nested /app/api -> MUST discover.
  server {
    listen 80;
    server_name sibling-nested-cleartext.example.com;
    location / {
      return 301 https://$host$request_uri;
    }
    location /app {
      return 301 https://$host$request_uri;
      location /app/api {
        proxy_pass http://app:3000;
      }
    }
  }

  # Nested location with only a path-scoped rewrite -> MUST discover.
  server {
    listen 80;
    server_name nested-scoped-rewrite.example.com;
    location / {
      return 301 https://$host$request_uri;
      location /auth {
        rewrite ^/auth/login$ https://$host/auth/login permanent;
        proxy_pass http://app:3000;
      }
    }
  }

  # Nested non-ACME cleartext location inside ACME challenge location -> MUST discover.
  server {
    listen 80;
    server_name acme-nested-leak.example.com;
    location / {
      return 301 https://$host$request_uri;
    }
    location /.well-known/acme-challenge/ {
      root /var/www/certbot;
      location ~ /leak {
        proxy_pass http://app:3000;
      }
    }
  }

  # Parent location / without direct redirect (only nested location redirects) -> MUST discover.
  server {
    listen 80;
    server_name parent-no-direct-redir.example.com;
    location / {
      location /api {
        return 301 https://$host$request_uri;
      }
    }
  }

  # All nested locations also redirect to HTTPS -> MUST remain suppressed.
  server {
    listen 80;
    server_name nested-all-redirect.example.com;
    location / {
      return 301 https://$host$request_uri;
      location /legacy {
        return 308 https://legacy.example.com$request_uri;
        location /legacy/v2 {
          rewrite ^ https://v2.example.com$request_uri permanent;
        }
      }
    }
  }

  # Nested ACME HTTP-01 challenge inside redirecting location / -> MUST remain suppressed.
  server {
    listen 80;
    server_name nested-acme-safe.example.com;
    location / {
      return 301 https://$host$request_uri;
      location ^~ /.well-known/acme-challenge/ {
        root /var/www/certbot;
      }
    }
  }
`+deepNested.String()+`
}
`)

	// Default PQC pack continues to ignore HTTP-only port-80 Nginx blocks.
	pqcTargets, err := probe.Discover(root)
	if err != nil {
		t.Fatalf("Discover(default): %v", err)
	}
	if len(pqcTargets) != 0 {
		t.Fatalf("default PackPQC discovery should ignore HTTP-only servers, got %+v", pqcTargets)
	}

	hardTargets, err := (probe.DiscoverOptions{Pack: model.PackHardening}).Discover(root)
	if err != nil {
		t.Fatalf("DiscoverOptions(hardening).Discover: %v", err)
	}
	got := make(map[string]probe.DiscoveredTarget, len(hardTargets))
	for _, dt := range hardTargets {
		got[dt.Target.String()] = dt
	}

	mustDiscover := []string{
		"tls://nested-cleartext.example.com:80",
		"tls://deep-cleartext.example.com:80",
		"tls://sibling-nested-cleartext.example.com:80",
		"tls://nested-scoped-rewrite.example.com:80",
		"tls://acme-nested-leak.example.com:80",
		"tls://parent-no-direct-redir.example.com:80",
		"tls://deep-nested.example.com:80",
	}
	for _, want := range mustDiscover {
		dt, ok := got[want]
		if !ok {
			t.Errorf("expected unredirected/fail-closed nested location server %s to be discovered as cleartext (got=%v)", want, got)
			continue
		}
		if !dt.DeclaredCleartext {
			t.Errorf("expected %s to have DeclaredCleartext=true, got %+v", want, dt)
		}
	}

	mustSuppress := []string{
		"tls://nested-all-redirect.example.com:80",
		"tls://nested-acme-safe.example.com:80",
	}
	for _, excluded := range mustSuppress {
		if _, exists := got[excluded]; exists {
			t.Errorf("fully redirecting nested location server %s should remain suppressed from cleartext discovery", excluded)
		}
	}
}
