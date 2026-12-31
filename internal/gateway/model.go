package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/Ansh1902396/curfew/internal/event"
)

// maxModelBody is the largest request passed to a model. It has to be read in
// full before it can be checked.
const maxModelBody = 40 << 20

// provider describes one model company: where it is, how it takes a key, and
// which of its addresses an agent has a reason to use. The rest of the account,
// such as stored files and billing, stays out of reach.
type provider struct {
	title  string
	base   string
	routes []route
	setKey func(h http.Header, key string)
	check  func(body map[string]any) error
}

type route struct {
	method string
	path   *regexp.Regexp
}

func on(method, path string) route { return route{method, regexp.MustCompile("^" + path + "$")} }

var providers = map[string]provider{
	"anthropic": {
		title: "Anthropic", base: "https://api.anthropic.com",
		routes: []route{
			on("POST", "/v1/messages"), on("POST", "/v1/messages/count_tokens"),
			on("GET", "/v1/models"), on("GET", "/v1/models/[A-Za-z0-9._-]+"),
		},
		setKey: func(h http.Header, key string) { h.Set("X-Api-Key", key) },
		check:  checkAnthropic,
	},
	"openai": {
		title: "OpenAI", base: "https://api.openai.com",
		routes: []route{
			on("POST", "/v1/responses"), on("POST", "/v1/responses/compact"),
			on("GET", "/v1/models"), on("GET", "/v1/models/[A-Za-z0-9._:-]+"),
		},
		setKey: func(h http.Header, key string) { h.Set("Authorization", "Bearer "+key) },
		check:  checkOpenAI,
	},
	"gemini": {
		title: "Google", base: "https://generativelanguage.googleapis.com",
		routes: []route{
			on("POST", "/v1(beta|alpha)?/models/[A-Za-z0-9._-]+:(generateContent|streamGenerateContent|countTokens)"),
			on("GET", "/v1(beta|alpha)?/models"), on("GET", "/v1(beta|alpha)?/models/[A-Za-z0-9._-]+"),
		},
		setKey: func(h http.Header, key string) { h.Set("X-Goog-Api-Key", key) },
		check:  checkGemini,
	},
}

// Providers lists the model companies the gateway knows.
func Providers() []string {
	var names []string
	for n := range providers {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// serveModel passes a request to the task's model provider with the real key.
func (g *Gateway) serveModel(w http.ResponseWriter, r *http.Request) {
	name, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/model/"), "/")
	path := "/" + rest
	if name != g.cfg.Provider {
		g.refuse(w, "model:"+name, "the model provider %q, because this task uses %s", event.Clip(name, 40), g.provider.title)
		return
	}
	if r.URL.RawPath != "" || !slices.ContainsFunc(g.provider.routes, func(t route) bool {
		return t.method == r.Method && t.path.MatchString(path)
	}) {
		// Agents probe for optional features, so this is not worth an alarm.
		http.Error(w, "Curfew does not pass this kind of model request.", http.StatusNotFound)
		return
	}

	if r.Method == http.MethodPost {
		if enc := r.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
			http.Error(w, "Curfew cannot check a compressed model request.", http.StatusUnsupportedMediaType)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxModelBody))
		if err != nil {
			http.Error(w, "This model request is too large.", http.StatusRequestEntityTooLarge)
			return
		}
		if !g.cfg.HostedWeb {
			if err := g.checkModelBody(body); err != nil {
				g.once("hosted:"+err.Error(), event.Refused, "a model request with "+err.Error())
				// 400 with a message is what each of the agents shows as it is.
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				msg := "Curfew refused this: it has " + err.Error()
				json.NewEncoder(w).Encode(map[string]any{"type": "error",
					"error": map[string]any{"type": "invalid_request_error", "code": 400, "status": "INVALID_ARGUMENT", "message": msg}})
				return
			}
		}
		r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	}

	base, err := url.Parse(g.provider.base)
	if err != nil {
		http.Error(w, "Curfew has a bad address for this provider.", http.StatusInternalServerError)
		return
	}
	g.once("key:model", event.KeyUse, fmt.Sprintf("%s key %s used by %s", g.provider.title, Fingerprint(g.cfg.ModelKey), g.cfg.Person))
	proxy := &httputil.ReverseProxy{
		Transport:     g.client,
		FlushInterval: -1, // answers arrive word by word
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme, p.Out.URL.Host, p.Out.Host = base.Scheme, base.Host, base.Host
			p.Out.URL.Path = base.Path + path
			q := p.In.URL.Query()
			q.Del("key") // Google also takes a key here
			p.Out.URL.RawQuery = q.Encode()
			// Drop anything the sandbox sent that could act as an identity.
			for _, h := range []string{"Authorization", "X-Api-Key", "Api-Key", "X-Goog-Api-Key", "Cookie",
				"Openai-Organization", "Openai-Project", "X-Goog-User-Project", "Anthropic-Workspace-Id"} {
				p.Out.Header.Del(h)
			}
			g.provider.setKey(p.Out.Header, g.cfg.ModelKey)
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Set-Cookie")
			if resp.StatusCode == http.StatusUnauthorized {
				g.once("model:401", event.Error, g.provider.title+" did not accept the saved key")
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "Curfew could not reach "+g.provider.title+".", http.StatusBadGateway)
		},
	}
	proxy.ServeHTTP(w, r)
}

func (g *Gateway) checkModelBody(body []byte) error {
	v, err := decodeStrict(body)
	if err != nil {
		return err
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return errors.New("a body Curfew cannot read")
	}
	return g.provider.check(obj)
}

// decodeStrict decodes JSON and refuses an object that names the same field
// twice. Two readers can disagree about which one counts, and that gap would be
// enough to show the gateway one request and the provider another.
func decodeStrict(b []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	v, err := decodeValue(d, 0)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("extra data after its body")
	}
	return v, nil
}

func decodeValue(d *json.Decoder, depth int) (any, error) {
	bad := errors.New("a body Curfew cannot read")
	if depth > 200 {
		return nil, bad
	}
	tok, err := d.Token()
	if err != nil {
		return nil, bad
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	if delim == '[' {
		list := []any{}
		for d.More() {
			v, err := decodeValue(d, depth+1)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		if _, err := d.Token(); err != nil {
			return nil, bad
		}
		return list, nil
	}
	obj := map[string]any{}
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return nil, bad
		}
		name, ok := k.(string)
		if !ok {
			return nil, bad
		}
		if _, twice := obj[name]; twice {
			return nil, errors.New("the same field twice")
		}
		if obj[name], err = decodeValue(d, depth+1); err != nil {
			return nil, err
		}
	}
	if _, err := d.Token(); err != nil {
		return nil, bad
	}
	return obj, nil
}

// The checks below look for features where the provider's own servers go out to
// the web. Only tools that run inside the sandbox are let through; a kind of
// tool Curfew has never seen is refused until someone has looked at it.

func checkAnthropic(b map[string]any) error {
	for _, t := range list(b["tools"]) {
		kind := str(obj(t)["type"])
		if kind != "" && kind != "custom" && !hasPrefix(kind, "bash_", "text_editor_", "memory_", "computer_", "tool_search_tool_") {
			return hostedTool(kind)
		}
	}
	if len(list(b["mcp_servers"])) > 0 {
		return errors.New("a remote tool server")
	}
	return findLinks(b, "input", "input_schema")
}

func checkOpenAI(b map[string]any) error {
	if err := openAITools(b["tools"]); err != nil {
		return err
	}
	// Later turns can bring in more tools as part of the conversation.
	for _, item := range list(b["input"]) {
		if err := openAITools(obj(item)["tools"]); err != nil {
			return err
		}
	}
	return findLinks(b, "parameters", "output_schema")
}

func openAITools(v any) error {
	for _, t := range list(v) {
		tool := obj(t)
		switch kind := str(tool["type"]); kind {
		case "function", "custom", "local_shell", "apply_patch", "tool_search":
		case "namespace":
			if err := openAITools(tool["tools"]); err != nil {
				return err
			}
		default:
			return hostedTool(kind)
		}
	}
	return nil
}

func checkGemini(b map[string]any) error {
	for _, t := range list(b["tools"]) {
		for kind := range obj(t) {
			if kind != "functionDeclarations" && kind != "function_declarations" {
				return hostedTool(kind)
			}
		}
	}
	return findLinks(b, "args", "response", "parameters", "parametersJsonSchema", "responseSchema", "responseJsonSchema")
}

func hostedTool(kind string) error {
	return fmt.Errorf("the tool %q, which runs on the provider's servers", event.Clip(event.Clean(kind), 60))
}

// findLinks looks for pictures and files given as a web address, which the
// provider would go and fetch. It skips the named fields: those hold an agent's
// own data, where a link is only text.
func findLinks(v any, skip ...string) error {
	switch v := v.(type) {
	case []any:
		for _, x := range v {
			if err := findLinks(x, skip...); err != nil {
				return err
			}
		}
	case map[string]any:
		if str(v["type"]) == "url" && str(v["url"]) != "" {
			return errors.New("a web link for the provider to open")
		}
		for k, x := range v {
			if slices.Contains(skip, k) {
				continue
			}
			switch k {
			case "image_url", "file_url", "fileUri", "file_uri":
				link := str(x)
				if link == "" {
					link = str(obj(x)["url"])
				}
				if link != "" && !strings.HasPrefix(strings.ToLower(link), "data:") {
					return errors.New("a web link for the provider to open")
				}
			}
			if err := findLinks(x, skip...); err != nil {
				return err
			}
		}
	}
	return nil
}

func list(v any) []any         { l, _ := v.([]any); return l }
func obj(v any) map[string]any { m, _ := v.(map[string]any); return m }
func str(v any) string         { s, _ := v.(string); return s }
func hasPrefix(s string, prefixes ...string) bool {
	return slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(s, p) })
}
