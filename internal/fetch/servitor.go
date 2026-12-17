package fetch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/romunac/cargo-unblock/internal/store"
)

// incidentPage is the most incidents Servitor returns for one request.
const incidentPage = 200

// ServitorLogin is who to sign in to Servitor as, and where.
type ServitorLogin struct {
	URL, Email, Password string
}

type servitorSession struct {
	http                      *http.Client
	base                      string
	accessToken, refreshToken string
}

// Fleet signs in to Servitor, reads every host and unresolved incident the user
// can see, and signs out. It prints a warning to warnings when the list of
// incidents may be incomplete or signing out fails. Nothing is cached.
func (c Client) Fleet(ctx context.Context, login ServitorLogin, warnings io.Writer) (hosts []store.Host, incidents []store.Incident, err error) {
	base, err := servitorBase(login.URL)
	if err != nil {
		return nil, nil, err
	}
	client := *c.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return errors.New("refusing to follow a redirect, which could send the password elsewhere")
	}
	session := servitorSession{http: &client, base: base}
	if err := session.signIn(ctx, login); err != nil {
		return nil, nil, err
	}
	defer func() {
		// Sign out even if the user has pressed Ctrl+C.
		body := map[string]string{"refreshToken": session.refreshToken}
		if err := session.call(context.WithoutCancel(ctx), http.MethodPost, "/v1/auth/logout", body, nil); err != nil {
			fmt.Fprintln(warnings, "cargo unblock: could not sign out of Servitor:", err)
		}
	}()

	var me struct {
		Tenants []struct{ ID, Name string }
	}
	if err := session.get(ctx, "/v1/me", &me); err != nil {
		return nil, nil, err
	}
	if len(me.Tenants) == 0 {
		return nil, nil, errors.New("this Servitor user belongs to no tenant")
	}
	for _, tenant := range me.Tenants {
		path := "/v1/tenants/" + url.PathEscape(tenant.ID)
		var fleet struct {
			Hosts []struct{ ID, Name, Health string }
		}
		if err := session.get(ctx, path+"/fleet", &fleet); err != nil {
			return nil, nil, err
		}
		for _, h := range fleet.Hosts {
			hosts = append(hosts, store.Host{ID: hostID(h.ID), Name: printable(h.Name), Health: printable(h.Health)})
		}
		for _, status := range []string{"open", "in_progress"} {
			var page struct {
				Incidents []struct{ HostID, Severity string }
			}
			if err := session.get(ctx, path+"/incidents?status="+status, &page); err != nil {
				return nil, nil, err
			}
			if len(page.Incidents) >= incidentPage {
				fmt.Fprintf(warnings, "cargo unblock: Servitor returned only the newest %d %s incidents of %s, so a host may have one that is not shown\n",
					incidentPage, status, printable(tenant.Name))
			}
			for _, i := range page.Incidents {
				incidents = append(incidents, store.Incident{HostID: hostID(i.HostID), Critical: i.Severity == "critical"})
			}
		}
	}
	return hosts, incidents, nil
}

// hostID writes a host ID as hosts.toml entries are compared: host IDs are
// UUIDs, which mean the same in either case.
func hostID(id string) string { return strings.ToLower(printable(id)) }

// servitorBase checks the address before a password is sent to it.
func servitorBase(address string) (string, error) {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" {
		return "", errors.New("SERVITOR_URL is not a web address such as https://servitor.example.com")
	}
	host := u.Hostname()
	local := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return "", errors.New("SERVITOR_URL has to start with https, because your password is sent to it (http works for localhost only)")
	}
	return strings.TrimRight(address, "/"), nil
}

func (s *servitorSession) signIn(ctx context.Context, login ServitorLogin) error {
	var tokens struct{ AccessToken, RefreshToken string }
	err := s.call(ctx, http.MethodPost, "/v1/auth/login", map[string]string{"email": login.Email, "password": login.Password}, &tokens)
	if errors.Is(err, errUnauthorized) {
		return errors.New("Servitor did not accept SERVITOR_EMAIL or SERVITOR_PASSWORD")
	}
	s.accessToken, s.refreshToken = tokens.AccessToken, tokens.RefreshToken
	return err
}

var errUnauthorized = errors.New("not signed in")

func (s *servitorSession) get(ctx context.Context, path string, answer any) error {
	return s.call(ctx, http.MethodGet, path, nil, answer)
}

// call sends body as JSON, if there is one, and reads the reply into answer.
// Errors never contain a request or reply body: those hold passwords and tokens.
func (s *servitorSession) call(ctx context.Context, method, path string, body, answer any) error {
	var content io.Reader
	if body != nil {
		text, err := json.Marshal(body)
		if err != nil {
			return err
		}
		content = bytes.NewReader(text)
	}
	request, err := http.NewRequestWithContext(ctx, method, s.base+path, content)
	if err != nil {
		return err
	}
	request.Header.Set("User-Agent", "cargo-unblock")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if s.accessToken != "" {
		request.Header.Set("Authorization", "Bearer "+s.accessToken)
	}
	response, err := s.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("%s %s: %w", method, path, errUnauthorized)
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%s %s: Servitor answered %s", method, path, response.Status)
	}
	if answer == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, maxDownloadBytes)).Decode(answer); err != nil {
		return fmt.Errorf("%s %s: unreadable reply: %w", method, path, err)
	}
	return nil
}
