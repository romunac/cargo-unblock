package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const testPassword = "correct horse"

// fakeServitor answers like Servitor's API and records the requests it gets.
// Paths in replies replace the usual answers.
func fakeServitor(t *testing.T, replies map[string]string) *[]string {
	t.Helper()
	all := map[string]string{
		"POST /v1/auth/login":  `{"user":{"id":"u1","email":"ops@example.com"},"accessToken":"access","refreshToken":"refresh","expiresIn":900}`,
		"POST /v1/auth/logout": `{"revoked":true}`,
		"GET /v1/me":           `{"user":{"id":"u1","email":"ops@example.com"},"tenants":[{"id":"t1","name":"Acme","role":"read_only_manager"}]}`,
		"GET /v1/tenants/t1/fleet": `{"tenantId":"t1","hosts":[
			{"id":"h-offline","name":"db-1","health":"offline","lastSeenAt":"2026-12-16T10:00:00.000Z"},
			{"id":"h-incident","name":"web-2","health":"healthy"},
			{"id":"h-unmapped","name":"new\u001b[31m-1","health":"healthy"},
			{"id":"h-nosensor","name":null,"health":"sensor_missing"}]}`,
		"GET /v1/tenants/t1/incidents?status=open":        `{"incidents":[{"id":"i1","hostId":"h-incident","severity":"critical","status":"open"}]}`,
		"GET /v1/tenants/t1/incidents?status=in_progress": `{"incidents":[{"id":"i2","hostId":"h-incident","severity":"warning","status":"in_progress"}]}`,
	}
	for path, reply := range replies {
		all[path] = reply
	}
	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request := r.Method + " " + r.URL.RequestURI()
		requests = append(requests, request)
		var body map[string]string
		if r.Method == http.MethodPost {
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("%s: %v", request, err)
			}
		}
		allowed := r.Header.Get("Authorization") == "Bearer access"
		switch r.URL.Path {
		case "/v1/auth/login":
			allowed = body["email"] == "ops@example.com" && body["password"] == testPassword
		case "/v1/auth/logout":
			allowed = body["refreshToken"] == "refresh"
		}
		reply, known := all[request]
		switch {
		case !allowed:
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		case !known || reply == "":
			http.Error(w, `{"error":"internal"}`, http.StatusInternalServerError)
		case strings.HasPrefix(reply, "http"):
			http.Redirect(w, r, reply, http.StatusTemporaryRedirect)
		default:
			fmt.Fprint(w, reply)
		}
	}))
	t.Cleanup(server.Close)
	t.Setenv("SERVITOR_URL", server.URL+"/")
	t.Setenv("SERVITOR_EMAIL", "ops@example.com")
	t.Setenv("SERVITOR_PASSWORD", testPassword)
	return &requests
}

// hostsFile writes a hosts.toml next to the saved robigus lockfile.
func hostsFile(t *testing.T, text string) string {
	t.Helper()
	dir := filepath.Dir(project(t, "testdata/robigus/Cargo.lock", map[string]string{
		"rust-toolchain.toml": "[toolchain]\nchannel = \"1.95.0\"\n",
		"clean.lock":          "version = 4\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
		"hosts.toml":          text,
	}))
	return filepath.Join(dir, "hosts.toml")
}

func entry(id, lockfile, extra string) string {
	return fmt.Sprintf("[[host]]\nid = %q\nlockfile = %q\n%s\n", id, lockfile, extra)
}

func TestHostsAreListedInUpdateOrder(t *testing.T) {
	requests := fakeServitor(t, nil)
	path := hostsFile(t, entry("h-offline", "Cargo.lock", "")+entry("h-incident", "Cargo.lock", "")+
		entry("H-NOSENSOR", "Cargo.lock", "")+entry("h-gone", "clean.lock", ""))
	var out, errs bytes.Buffer
	code := run([]string{"unblock", "hosts", "--file", path}, robigusClient(t), &out, &errs)
	if code != exitFindings {
		t.Fatalf("exit code %d, want %d; stderr: %s", code, exitFindings, errs.String())
	}
	want := `Update now
  h-nosensor (sensor_missing): EDIT heapless 0.8.0

Update after the host has recovered
  db-1 (offline): EDIT heapless 0.8.0
  web-2 (healthy, 2 unresolved incidents, 1 critical): EDIT heapless 0.8.0

No advisories
  h-gone (not in Servitor)

Not checked, because hosts.toml does not list them
  new[31m-1 (healthy), id h-unmapped
`
	if !strings.HasPrefix(out.String(), want) {
		t.Errorf("output:\n%s\nwant it to start with:\n%s", out.String(), want)
	}
	if last := (*requests)[len(*requests)-1]; last != "POST /v1/auth/logout" {
		t.Errorf("last request was %s, want a logout", last)
	}
}

func TestHostIDsMatchInAnyCase(t *testing.T) {
	fakeServitor(t, map[string]string{
		"GET /v1/tenants/t1/fleet":                 `{"hosts":[{"id":"H-UPPER","name":"api-1","health":"offline"}]}`,
		"GET /v1/tenants/t1/incidents?status=open": `{"incidents":[{"hostId":"H-Upper","severity":"critical"}]}`,
	})
	path := hostsFile(t, entry("h-upper", "Cargo.lock", ""))
	var out, errs bytes.Buffer
	run([]string{"hosts", "--file", path}, robigusClient(t), &out, &errs)
	want := "Update after the host has recovered\n  api-1 (offline, 1 unresolved incident, 1 critical): EDIT heapless 0.8.0\n"
	if !strings.HasPrefix(out.String(), want) {
		t.Errorf("output:\n%s%s\nwant it to start with:\n%s", out.String(), errs.String(), want)
	}
}

func TestBlockedHostsHaveNothingToInstall(t *testing.T) {
	fakeServitor(t, nil)
	path := hostsFile(t, entry("h-nosensor", "Cargo.lock", `rust = "1.93.1"`))
	var out, errs bytes.Buffer
	run([]string{"hosts", "--file", path}, robigusClient(t), &out, &errs)
	want := "Nothing to install yet\n  h-nosensor (sensor_missing): BLOCKED heapless 0.8.0\n"
	if !strings.HasPrefix(out.String(), want) {
		t.Errorf("output:\n%s%s\nwant it to start with:\n%s", out.String(), errs.String(), want)
	}
}

func TestHostsCanIgnoreAnAdvisory(t *testing.T) {
	fakeServitor(t, nil)
	path := hostsFile(t, entry("h-nosensor", "Cargo.lock", ""))
	var out, errs bytes.Buffer
	code := run([]string{"hosts", "--ignore", "RUSTSEC-2026-0576", "--file", path}, robigusClient(t), &out, &errs)
	if code != exitClean || !strings.Contains(out.String(), "No advisories\n  h-nosensor") ||
		!strings.Contains(out.String(), "Left out as asked: RUSTSEC-2026-0576.\n") {
		t.Errorf("exit code %d, output:\n%s%s", code, out.String(), errs.String())
	}
}

func TestCleanHostsExitWithZero(t *testing.T) {
	fakeServitor(t, nil)
	path := hostsFile(t, entry("h-nosensor", "clean.lock", ""))
	var out, errs bytes.Buffer
	if code := run([]string{"hosts", "--file", path}, robigusClient(t), &out, &errs); code != exitClean {
		t.Errorf("exit code %d, output:\n%s%s", code, out.String(), errs.String())
	}
}

func TestAFullIncidentPageIsReported(t *testing.T) {
	page := `{"incidents":[` + strings.Repeat(`{"hostId":"x","severity":"warning"},`, 199) + `{"hostId":"x","severity":"warning"}]}`
	fakeServitor(t, map[string]string{"GET /v1/tenants/t1/incidents?status=open": page})
	path := hostsFile(t, entry("h-nosensor", "clean.lock", ""))
	var out, errs bytes.Buffer
	run([]string{"hosts", "--file", path}, robigusClient(t), &out, &errs)
	if !strings.Contains(errs.String(), "only the newest 200 open incidents of Acme") {
		t.Errorf("stderr: %s", errs.String())
	}
}

func TestHostsErrors(t *testing.T) {
	good := entry("h-nosensor", "Cargo.lock", "")
	for name, test := range map[string]struct {
		file    string
		env     map[string]string
		replies map[string]string
		want    string
	}{
		"no password":     {file: good, env: map[string]string{"SERVITOR_PASSWORD": ""}, want: "SERVITOR_PASSWORD"},
		"wrong password":  {file: good, env: map[string]string{"SERVITOR_PASSWORD": "wrong-secret"}, want: "SERVITOR_EMAIL or SERVITOR_PASSWORD"},
		"plain http":      {file: good, env: map[string]string{"SERVITOR_URL": "http://servitor.example.com"}, want: "https"},
		"lookalike host":  {file: good, env: map[string]string{"SERVITOR_URL": "http://localhost.example.com"}, want: "https"},
		"redirected":      {file: good, replies: map[string]string{"POST /v1/auth/login": "http://127.0.0.1:1/steal"}, want: "redirect"},
		"server error":    {file: good, replies: map[string]string{"GET /v1/tenants/t1/fleet": ""}, want: "500"},
		"no tenants":      {file: good, replies: map[string]string{"GET /v1/me": `{"tenants":[]}`}, want: "no tenant"},
		"no hosts":        {file: "", want: "no [[host]]"},
		"misspelled key":  {file: entry("h-nosensor", "Cargo.lock", `rusty = "1"`), want: "rusty"},
		"no lockfile key": {file: "[[host]]\nid = \"a\"\n", want: "lockfile"},
		"same host twice": {file: good + entry("H-nosensor", "clean.lock", ""), want: "h-nosensor twice"},
		"missing lock":    {file: entry("h-nosensor", "none.lock", ""), want: "none.lock"},
	} {
		t.Run(name, func(t *testing.T) {
			requests := fakeServitor(t, test.replies)
			for key, value := range test.env {
				t.Setenv(key, value)
			}
			var out, errs bytes.Buffer
			code := run([]string{"hosts", "--file", hostsFile(t, test.file)}, robigusClient(t), &out, &errs)
			if code != exitError || !strings.Contains(errs.String(), test.want) {
				t.Errorf("exit code %d, stderr: %s\nwant it to contain %q", code, errs.String(), test.want)
			}
			if password := os.Getenv("SERVITOR_PASSWORD"); password != "" && strings.Contains(out.String()+errs.String(), password) {
				t.Error("the password was printed")
			}
			if slices.Contains(*requests, "GET /v1/me") && !slices.Contains(*requests, "POST /v1/auth/logout") {
				t.Error("stayed signed in after an error")
			}
		})
	}
}
