# AgentAvow policy for Open Policy Agent.
#
# Refuses an agent's tool call or MCP server connection when AgentAvow's answer for
# that server is "Do not connect" (or, with fail_on = "review", "Review before you
# connect"), and refuses a tool whose served definition no longer matches the
# per-tool digest signed into AgentAvow's scan (the rug-pull).
#
# Query data.agentavow.authz.allow (boolean) or data.agentavow.authz.result (the
# decision with its reasons). See ../README.md.
package agentavow.authz

# ── configuration (override under data.agentavow.config) ─────────────────────

default_config := {
	"base_url": "https://agentavow.com/api/v1",
	"web_url": "https://agentavow.com", # where report links point
	"fail_on": "do_not_connect", # "do_not_connect" | "review"
	"fail_closed": true, # an API error denies (true) or allows with a warning (false)
	"cache_seconds": 3600, # AgentAvow caches a verdict for an hour
	"timeout": "10s",
	"servers": {}, # {"<name>": "<coordinate>"} for servers referred to by name
}

default user_config := {}

user_config := data.agentavow.config

config := object.union(default_config, user_config)

# ── the coordinate ───────────────────────────────────────────────────────────

package_surfaces := {"npm", "pypi", "crates", "docker", "huggingface"}

# input.server is a coordinate (https://… MCP endpoint, npm:…, pypi:…, crates:…,
# docker:…, huggingface:…, github:owner/repo or owner/repo) or a name in
# config.servers.
coordinate := config.servers[input.server]

coordinate := input.server if {
	is_string(input.server)
	not config.servers[input.server]
}

low := lower(trim_space(coordinate))

kind := "mcp" if startswith(low, "https://")

kind := "mcp" if private_http

kind := "mcp" if startswith(low, "mcp:")

kind := "github" if startswith(low, "github:")

kind := surface if {
	some surface in package_surfaces
	startswith(low, concat("", [surface, ":"]))
}

kind := "github" if {
	not contains(low, ":")
	count(split(trim(low, "/"), "/")) == 2
}

target := trim_space(coordinate) if startswith(low, "https://")

target := trim_space(coordinate) if private_http

# An http:// address is no form we know, but for a private one there is a better reason to
# give: it is never looked up. (Not with an AgentAvow of your own, which would look it up.)
private_http if {
	at := regex.find_all_string_submatch_n(`^http://(?:[^/?#]*@)?(\[[0-9a-f:.]+\]|[^:/?#\[\]\s%\\]+)`, low, 1)[0][1]
	public_host(trim_right(base_host, "."))
	not public_host(trim_right(trim(at, "[]"), "."))
}

target := trim_space(substring(trim_space(coordinate), 4, -1)) if startswith(low, "mcp:")

target := trim(substring(trim_space(coordinate), 7, -1), "/ ") if startswith(low, "github:")

target := trim_space(substring(trim_space(coordinate), count(surface) + 1, -1)) if {
	some surface in package_surfaces
	startswith(low, concat("", [surface, ":"]))
}

target := trim(trim_space(coordinate), "/") if {
	kind == "github"
	not startswith(low, "github:")
}

base := trim_right(config.base_url, "/")

# ── what may be sent ─────────────────────────────────────────────────────────
#
# Only the public coordinate goes to AgentAvow. A server's address is cut to scheme, host
# and path: a login, a query and a fragment are dropped. An address with what looks like a
# key in its path or host, one inside a private network, and anything that isn't a package
# or repo name in the place of one are not sent. Those count as not checked, so
# config.fail_closed decides. The same rules as the other AgentAvow gates
# (sdk/python-gates/src/agentavow_gates/endpoint.py).

url_parts := regex.find_all_string_submatch_n(`^((?i:https?))://([^/?#]*)([^?#]*)`, target, 1)[0] if kind == "mcp"

host_parts := regex.find_all_string_submatch_n(
	`^(\[[0-9a-f:.]+\]|[^:\[\]\s%]+)(:([0-9]{1,5}))?$`,
	lower(regex.replace(url_parts[2], `^.*@`, "")), 1,
)[0]

host := trim(host_parts[1], "[]")

port_ok if host_parts[3] == ""

port_ok if to_number(host_parts[3]) <= 65535

path := regex.split(`;|%3[bB]|%3[fF]|%23`, url_parts[3])[0]

path_segments := split(urlquery.decode(replace(path, "+", "%2B")), "/")

endpoint := sprintf("%s://%s%s", [lower(url_parts[1]), host_parts[0], path]) if {
	not contains(target, `\`)
	port_ok
	is_array(path_segments)
}

uuid := `[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}`

# How well-known keys look, from their start.
key_start(s) if regex.match(`(^|[^A-Za-z0-9])((xox[abposr]-|gh[posur]_|github_pat_|glpat-)[A-Za-z0-9_-]{3}|hf_[A-Za-z0-9]{20}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)|A[KS]IA[0-9A-Z]{12}`, s)

key_start(s) if {
	some m in regex.find_n(`(^|[^A-Za-z0-9])sk[-_][A-Za-z0-9_-]{20,}`, s, -1)
	regex.match(`[0-9]`, m)
}

digits(s) := count(regex.find_n(`[0-9]`, s, -1))

letters(s) := count(regex.find_n(`[A-Za-z]`, s, -1))

looks_like_key(s) if regex.match(concat("", ["=|%[0-9A-Fa-f]{2}|", uuid]), s)

looks_like_key(s) if key_start(s)

looks_like_key(s) if {
	some run in regex.split(`[-_.~]`, s)
	regex.match(`^[A-Za-z0-9]{32,}$`, run)
}

looks_like_key(s) if {
	some run in regex.split(`[-_.~]`, s)
	count(run) >= 16
	letters(run) > 0
	digits(run) >= 3
}

looks_like_key(s) if {
	some m in regex.find_n(`[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)+`, s, -1)
	joined := regex.replace(m, `[-_]`, "")
	count(joined) >= 24
	digits(joined) >= 6
	letters(joined) >= 6
}

random_hosts := [
	".on.aws", ".amazonaws.com", ".azurewebsites.net", ".cloudfront.net",
	".run.app", ".azurecontainerapps.io", ".vercel.app", ".workers.dev", ".replit.dev", ".lovable.app",
]

key_in_host if key_start(host)

key_in_host if contains(host, "=")

# A UUID or a long label, but not where every app gets a random name.
key_in_host if {
	some part in split(host, ".")
	regex.match(concat("", [`^[a-z0-9]{32,}$|`, uuid]), part)
	not strings.any_suffix_match(host, random_hosts)
}

local_endings := {
	"localhost", "local", "internal", "lan", "corp", "home", "intranet", "localdomain",
	"private", "test", "example", "invalid", "corpnet", "domain", "workgroup", "priv", "lab",
	"dmz", "cluster", "consul", "k8s", "svc", "vpn", "server", "router", "gateway", "loc",
	"intern", "extranet",
}

unclear_hosts := [
	".home.arpa", ".nip.io", ".sslip.io", ".xip.io", ".localtest.me", ".lvh.me", ".vcap.me",
	".lacolhost.com", ".ts.net", ".fritz.box", ".onion",
]

private_ips := [
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
	"203.0.113.0/24", "224.0.0.0/3",
]

# Whether a host (without a dot at its end) is clearly one on the public internet. A name in
# another script is; full-width letters and dots, which can spell an IP, aren't read.
public_host(h) if {
	labels := split(h, ".")
	count(labels) > 1
	every part in labels { part != "" }
	ending := labels[count(labels) - 1]
	regex.match(`^([a-z]{2,24}|xn--[a-z0-9-]+|[^\x00-\x7f]+)$`, ending)
	not regex.match(`[\x{3002}\x{ff00}-\x{ffef}]`, h)
	not ending in local_endings
	not strings.any_suffix_match(concat("", [".", h]), unclear_hosts)
}

public_host(h) if {
	regex.match(`^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.|$)){4}$`, h)
	not private_ip(h)
}

private_ip(h) if {
	some range in private_ips
	net.cidr_contains(range, h)
}

public_host(h) if {
	contains(h, ":")
	net.cidr_contains("2000::/3", h)
	every range in {"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"} {
		not net.cidr_contains(range, h)
	}
}

base_host := regex.find_all_string_submatch_n(`^https?://([^/:?#]+)`, lower(base), 1)[0][1]

package_names := {
	"npm": `^(@[A-Za-z0-9~_-][A-Za-z0-9._~-]*/)?[A-Za-z0-9~_-][A-Za-z0-9._~-]*$`,
	"pypi": `^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`,
	"crates": `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`,
	"docker": `^(ghcr\.io(/[a-z0-9]+(([._]|__|-+)[a-z0-9]+)*)+|([a-z0-9]+(([._]|__|-+)[a-z0-9]+)*/)?[a-z0-9]+(([._]|__|-+)[a-z0-9]+)*)(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(@sha256:[0-9a-f]{64})?$`,
	"huggingface": `^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$`,
	"github": `^[A-Za-z0-9._-]{1,100}/[A-Za-z0-9._-]{1,100}$`,
}

# A container image goes without Docker Hub's own address in front.
name := regex.replace(target, `^((index\.|registry-1\.)?docker\.io)/`, "") if kind == "docker"

name := target if not kind in {"docker", "mcp"}

# Something in a name's place that isn't one: a path, an address, a file, a placeholder, or
# a whole key.
odd_name if not regex.match(package_names[kind], name)

odd_name if contains(target, "..")

odd_name if count(target) > {true: 300, false: 214}[kind == "docker"]

odd_name if {
	not kind in {"github", "docker"}
	regex.match(`\.(tgz|tar|tar\.(gz|bz2|xz)|whl|zip|egg)$`, lower(target))
}

odd_name if {
	kind == "docker"
	regex.match(`^(ghcr\.io([:@]|$)|docker\.io([/:@]|$))`, name)
}

odd_name if {
	kind == "github"
	some part in split(target, "/")
	regex.match(`^\.+$`, part)
}

odd_name if regex.match(`(^|[^A-Za-z0-9])(gh[pousr]_[A-Za-z0-9]{20}|github_pat_[A-Za-z0-9_]{20}|glpat-[A-Za-z0-9_-]{16}|npm_[A-Za-z0-9]{30}|pypi-AgE[A-Za-z0-9_-]{30}|hf_[A-Za-z0-9]{30}|xox[abposr]-[A-Za-z0-9-]{10}|A[KS]IA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.)`, target)

odd_name if {
	some m in regex.find_n(`(^|[^A-Za-z0-9])sk-(proj-|ant-([a-z0-9]{1,8}-)?)?[A-Za-z0-9_]{20,}`, target, -1)
	regex.match(`[0-9]`, m)
}

not_sent := "its address can't be read; not sent" if {
	kind == "mcp"
	not endpoint
} else := "it is at a private address; not sent" if {
	private_address
} else := "its address looks like it holds a key; not sent" if {
	kind == "mcp"
	key_in_address
} else := "that isn't a package or repo name; not sent" if {
	kind != "mcp"
	odd_name
}

private_address if {
	kind == "mcp"
	endpoint
	public_host(trim_right(base_host, "."))
	not public_host(trim_right(host, "."))
}

unchecked := "AgentAvow doesn't look up private addresses, so this server has no answer" if {
	private_address
} else := sprintf("AgentAvow did not check this server: %s", [not_sent])

key_in_address if key_in_host

key_in_address if {
	some segment in path_segments
	looks_like_key(segment)
}

# The coordinate as it is sent, and as the messages show it.
sent := endpoint if {
	kind == "mcp"
	not not_sent
}

sent := name if {
	kind != "mcp"
	not not_sent
}

default label := "a server"

label := sent if kind == "mcp"

label := sent if {
	kind == "github"
	not startswith(low, "github:")
}

label := sprintf("%s:%s", [kind, sent]) if {
	kind != "mcp"
	startswith(low, concat("", [kind, ":"]))
}

grade_url := sprintf("%s/public/scan/mcp?endpoint=%s", [base, urlquery.encode(sent)]) if kind == "mcp"

grade_url := sprintf("%s/public/scan/%s", [base, sent]) if kind == "github"

grade_url := sprintf("%s/public/scan/package/%s/%s", [base, kind, sent]) if {
	kind in package_surfaces
}

# ── the lookup (cached by OPA for cache_seconds) ─────────────────────────────

response := http.send({
	"method": "GET",
	"url": grade_url,
	"headers": {"Accept": "application/json", "User-Agent": "agentavow-opa/1.0"},
	"force_cache": true,
	"force_cache_duration_seconds": config.cache_seconds,
	"raise_error": false,
	"timeout": config.timeout,
})

api_ok if {
	response.status_code == 200
	is_object(response.body)
	severity[response.body.decision] >= 0 # one of the three answers; any other word is none
	not safe_without_score
}

safe_without_score if {
	response.body.decision == "safe"
	not is_number(object.get(response.body, "trust_score", null))
}

body := response.body if api_ok

# ── the answer ───────────────────────────────────────────────────────────────

severity := {"safe": 0, "review": 1, "do_not_connect": 2}

phrases := {
	"safe": "Safe to connect",
	"review": "Review before you connect",
	"do_not_connect": "Do not connect",
}

# A GitHub repo that is a collection of agent skills also carries the result of its
# weakest skill; the stricter of the two answers stands.
answers contains body.decision if api_ok

answers contains body.skill_collection.decision if {
	api_ok
	is_string(body.skill_collection.decision)
}

decision := d if {
	api_ok
	worst := max({severity[a] | some a in answers})
	some d, s in severity
	s == worst
}

fail_from := severity[config.fail_on]

reason := object.get(body, "decision_reason", "") if api_ok

web := trim_right(config.web_url, "/")

built_report_url := sprintf("%s/check/mcp?endpoint=%s", [web, urlquery.encode(sent)]) if kind == "mcp"

built_report_url := sprintf("%s/check/%s", [web, sent]) if kind == "github"

built_report_url := sprintf("%s/check/pkg/%s/%s", [web, kind, sent]) if kind in package_surfaces

report_url := body.report_url if {
	api_ok
	is_string(body.report_url)
	body.report_url != ""
}

report_url := built_report_url if {
	api_ok
	not body_report_url
}

body_report_url if {
	is_string(body.report_url)
	body.report_url != ""
}

score := object.get(body, "trust_score", null) if api_ok

# ── deny reasons ─────────────────────────────────────────────────────────────

deny contains msg if {
	not coordinate
	msg := "no server coordinate in input.server"
}

# A server in none of the forms we know is refused, whatever config.fail_closed says: most
# likely a mistake in the config. The value itself is never repeated.
deny contains "unrecognized server coordinate; not sent" if {
	coordinate
	not kind
}

# Not checked, because it may not be sent: config.fail_closed decides, as when AgentAvow
# doesn't answer.
deny contains sprintf("%s; refused because fail_closed is true", [unchecked]) if {
	config.fail_closed
}

warnings contains sprintf("%s; allowed because fail_closed is false", [unchecked]) if {
	not config.fail_closed
}

deny contains msg if {
	severity[decision] >= fail_from
	msg := sprintf("AgentAvow: %s, %s (trust %v/100). Report: %s", [phrases[decision], reason, score, report_url])
}

deny contains msg if {
	grade_url
	not api_ok
	config.fail_closed
	msg := sprintf("AgentAvow could not answer for %s (HTTP %v); failing closed", [label, response.status_code])
}

# Drift: the caller passes the served definition's digest (computed exactly as the
# attestation signs it: sha256 over JCS({profile, tool}); every AgentAvow SDK
# exports the function) and the tool's name. Only ASCII tool names are keyed here;
# others are reported as not checked.
has_digest if is_string(input.tool_digest)

signed_digests := object.get(body, "tool_digests", {}) if api_ok

tool_key := concat("", ["tool:", input.tool]) if {
	is_string(input.tool)
	regex.match(`^[\x21-\x7e]+$`, input.tool)
	not contains(input.tool, "%")
	not contains(input.tool, "=")
	count(input.tool) <= 128
}

deny contains msg if {
	has_digest
	tool_key
	signed := signed_digests[tool_key]
	signed != input.tool_digest
	msg := sprintf("AgentAvow: the definition of '%s' on %s changed since it was scanned (signed %s, served %s). Report: %s", [input.tool, label, signed, input.tool_digest, report_url])
}

deny contains msg if {
	has_digest
	tool_key
	count(signed_digests) > 0
	not signed_digests[tool_key]
	msg := sprintf("AgentAvow: '%s' is not among the tools AgentAvow scanned on %s; the server added it since. Report: %s", [input.tool, label, report_url])
}

warnings contains msg if {
	grade_url
	not api_ok
	not config.fail_closed
	msg := sprintf("AgentAvow could not answer for %s (HTTP %v); allowed because fail_closed is false", [label, response.status_code])
}

warnings contains "a tool_digest was given without a usable tool name; drift not checked" if {
	has_digest
	not tool_key
}

warnings contains "no tool_digest was given; drift not checked" if {
	api_ok
	count(signed_digests) > 0
	not has_digest
}

# ── outputs ──────────────────────────────────────────────────────────────────

default allow := false

allow if count(deny) == 0

default out_decision := ""

out_decision := decision

default out_score := null

out_score := score

default out_report_url := ""

out_report_url := report_url

result := {
	"allow": allow,
	"decision": out_decision,
	"phrase": object.get(phrases, out_decision, ""),
	"trust_score": out_score,
	"report_url": out_report_url,
	"deny": deny,
	"warnings": warnings,
}
