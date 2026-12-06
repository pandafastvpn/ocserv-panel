package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"log"
	"math/bits"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ============================================================
// Data Structures
// ============================================================

type AppConfig struct {
	PanelPort     int    `json:"panel_port"`
	PanelUser     string `json:"panel_user"`
	PanelPass     string `json:"panel_pass"`
	PanelSecret   string `json:"panel_secret"`
	OcservConf    string `json:"ocserv_conf"`
	RadiusConf    string `json:"radius_conf"`
	RadiusServ    string `json:"radius_servers"`
	AuthMode      string `json:"auth_mode"`
	LocalPasswd   string `json:"local_passwd"`
	GroupDir      string `json:"group_dir"`
	CertDir       string `json:"cert_dir"`
	NasIdentifier string `json:"nas_identifier"`
	DefaultIF     string `json:"default_if"`
	VPNNetwork    string `json:"vpn_network"`
	VPNNetmask    string `json:"vpn_netmask"`
	TunDevice     string `json:"tun_device"`

	// ShowDefaultGroup controls whether the fixed "default[默认组]" entry is
	// written as the first select-group line. Off = only group files appear
	// in the client dropdown.
	ShowDefaultGroup bool `json:"show_default_group"`

	// Let's Encrypt integration (driven through acme.sh). The panel issues and
	// renews certificates, then installs them where ocserv expects them
	// ({cert_dir}/server-cert.pem + server-key.pem). External ports: HTTP-01
	// needs port 80 free; DNS-01 needs provider API credentials.
	AcmeScript      string            `json:"acme_script"` // path to acme.sh
	AcmeDomain      string            `json:"acme_domain"`
	AcmeEmail       string            `json:"acme_email"`
	AcmeChallenge   string            `json:"acme_challenge"`    // "http" | "dns"
	AcmeDNSProvider string            `json:"acme_dns_provider"` // dns_cf | dns_ali | dns_dp
	AcmeDNSEnv      map[string]string `json:"acme_dns_env"`      // DNS API credentials by env name
	AcmeAutoRenew   bool              `json:"acme_auto_renew"`
	AcmeRenewDays   int               `json:"acme_renew_days"` // renew when this many days remain
	AcmeIssued      bool              `json:"acme_issued"`     // cert was issued by the panel
}

type GroupConfig struct {
	Name           string `json:"name"`
	DisplayName    string `json:"display_name"`
	RxDataPerSec   int    `json:"rx_data_per_sec"`
	TxDataPerSec   int    `json:"tx_data_per_sec"`
	SessionTimeout int    `json:"session_timeout"`
	IdleTimeout    int    `json:"idle_timeout"`
	DNS            string `json:"dns"`
	Routes         string `json:"routes"`
	NoRoutes       string `json:"no_routes"`
	MaxSameClients int    `json:"max_same_clients"`
	// CNDirect marks groups carrying the auto-managed China routing block.
	// CNMode selects how it is applied: "exclude" pushes no-route entries
	// (desktop/iOS only), "whitelist" pushes the complement as route
	// entries (works on Android too).
	CNDirect      bool   `json:"cn_direct"`
	CNMode        string `json:"cn_mode"`
	CNDirectCount int    `json:"cn_direct_count"`
}

const (
	CNModeExclude   = "exclude"
	CNModeWhitelist = "whitelist"
)

type RadiusServer struct {
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Secret        string `json:"secret"`
	AcctPort      int    `json:"acct_port"`
	NasIdentifier string `json:"nas_identifier"`
}

type SessionInfo struct {
	Username string `json:"username"`
	ID       string `json:"id"`
	IP       string `json:"ip"`
	VPNIP    string `json:"vpn_ip"`
	Since    string `json:"since"`
	RxBytes  string `json:"rx_bytes"`
	TxBytes  string `json:"tx_bytes"`
	Duration string `json:"duration"`
	State    string `json:"state"`
}

type ServerStatus struct {
	Status     string `json:"status"`
	TotalUsers int    `json:"total_users"`
	TotalRx    string `json:"total_rx"`
	TotalTx    string `json:"total_tx"`
	Uptime     string `json:"uptime"`
	CPUUsage   string `json:"cpu_usage"`
	MemUsage   string `json:"mem_usage"`
}

type OcservSettings struct {
	TcpPort            int    `json:"tcp_port"`
	UdpPort            int    `json:"udp_port"`
	MaxClients         int    `json:"max_clients"`
	MaxSameClients     int    `json:"max_same_clients"`
	VPNNetwork         string `json:"vpn_network"`
	VPNNetmask         string `json:"vpn_netmask"`
	DNS                string `json:"dns"`
	Route              string `json:"route"`
	Device             string `json:"device"`
	XmlConfigFile      string `json:"xml_config_file"`
	StatsReport        int    `json:"stats_report"`
	TunnelAllDNS       bool   `json:"tunnel_all_dns"`
	AuthTimeout        int    `json:"auth_timeout"`
	CookieTimeout      int    `json:"cookie_timeout"`
	DPD                int    `json:"dpd"`
	MobileDPD          int    `json:"mobile_dpd"`
	RekeyTime          int    `json:"rekey_time"`
	SwitchToTCPTimeout int    `json:"switch_to_tcp_timeout"`
	Keepalive          int    `json:"keepalive"`
	MaxBanScore        int    `json:"max_ban_score"`
	BanResetTime       int    `json:"ban_reset_time"`
}

// ============================================================
// Application State
// ============================================================

var (
	config    *AppConfig
	configMu  sync.RWMutex
	sessionMu sync.Mutex
	sessions  = make(map[string]string)
	tplMux    sync.RWMutex
	tplCache  = make(map[string]*template.Template)
)

const configPath = "/opt/ocserv-panel/data/config.json"
const templateDir = "/opt/ocserv-panel/templates"

// ============================================================
// Config Loading
// ============================================================

func loadConfig() (*AppConfig, error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, err
	}
	var cfg AppConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func saveConfig(cfg *AppConfig) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(configPath, data, 0600)
}

func getConfig() *AppConfig {
	configMu.RLock()
	defer configMu.RUnlock()
	return config
}

func setConfig(cfg *AppConfig) {
	configMu.Lock()
	config = cfg
	configMu.Unlock()
	_ = saveConfig(cfg)
}

// ============================================================
// Template rendering — each page is a complete standalone template
// ============================================================

var tplFuncs = template.FuncMap{
	"htmlattr":   func(s string) template.HTMLAttr { return template.HTMLAttr(s) },
	"rawhtml":    func(s string) template.HTML { return template.HTML(s) },
	"splitLines": func(s string) []string { return strings.Split(s, "\n") },
	"splitColon": func(s string) []string { return strings.SplitN(s, ":", 3) },
}

func renderPage(w http.ResponseWriter, page string, data interface{}) {
	// Always re-parse templates (no cache) to ensure latest version is used
	t, err := template.New(page).Funcs(tplFuncs).ParseFiles(filepath.Join(templateDir, page))
	if err != nil {
		http.Error(w, "Template error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	t.ExecuteTemplate(w, page, data)
}

// ============================================================
// Auth Middleware
// ============================================================

func authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("ocserv_panel_session")
		if err != nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		sessionMu.Lock()
		username, ok := sessions[cookie.Value]
		sessionMu.Unlock()
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		_ = username
		next(w, r)
	}
}

func generateToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}

// ============================================================
// Main
// ============================================================

func main() {
	var err error

	config, err = loadConfig()
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	ensureHostNetworking()
	go startCNZoneRefresher()
	go startCertRenewer()

	mux := http.NewServeMux()

	mux.HandleFunc("/static/", serveStatic)
	mux.HandleFunc("/login", handleLogin)
	mux.HandleFunc("/logout", handleLogout)

	mux.HandleFunc("/", authMiddleware(handleDashboard))
	mux.HandleFunc("/ocserv", authMiddleware(handleOcservSettings))
	mux.HandleFunc("/ocserv/save", authMiddleware(handleOcservSave))
	mux.HandleFunc("/groups", authMiddleware(handleGroups))
	mux.HandleFunc("/groups/save", authMiddleware(handleGroupSave))
	mux.HandleFunc("/groups/delete", authMiddleware(handleGroupDelete))
	mux.HandleFunc("/groups/cnzone", authMiddleware(handleCNZoneUpdate))
	mux.HandleFunc("/radius", authMiddleware(handleRadius))
	mux.HandleFunc("/radius/save", authMiddleware(handleRadiusSave))
	mux.HandleFunc("/radius/test", authMiddleware(handleRadiusTest))
	mux.HandleFunc("/sessions", authMiddleware(handleSessions))
	mux.HandleFunc("/sessions/disconnect", authMiddleware(handleSessionDisconnect))
	mux.HandleFunc("/sessions/json", authMiddleware(handleSessionsJSON))
	mux.HandleFunc("/certs", authMiddleware(handleCerts))
	mux.HandleFunc("/certs/upload", authMiddleware(handleCertUpload))
	mux.HandleFunc("/certs/acme/save", authMiddleware(handleAcmeSave))
	mux.HandleFunc("/certs/acme/check", authMiddleware(handleAcmeCheck))
	mux.HandleFunc("/certs/acme/issue", authMiddleware(handleAcmeIssue))
	mux.HandleFunc("/certs/acme/renew", authMiddleware(handleAcmeRenew))
	mux.HandleFunc("/certs/acme/status", authMiddleware(handleAcmeStatus))
	mux.HandleFunc("/monitor", authMiddleware(handleMonitor))
	mux.HandleFunc("/monitor/json", authMiddleware(handleMonitorJSON))
	mux.HandleFunc("/settings", authMiddleware(handleSettings))
	mux.HandleFunc("/settings/save", authMiddleware(handleSettingsSave))
	mux.HandleFunc("/users", authMiddleware(handleLocalUsers))
	mux.HandleFunc("/users/save", authMiddleware(handleLocalUserSave))
	mux.HandleFunc("/users/delete", authMiddleware(handleLocalUserDelete))
	mux.HandleFunc("/logs", authMiddleware(handleLogs))
	mux.HandleFunc("/logs/json", authMiddleware(handleLogsJSON))
	mux.HandleFunc("/ocserv/start", authMiddleware(handleOcservStart))
	mux.HandleFunc("/ocserv/stop", authMiddleware(handleOcservStop))
	mux.HandleFunc("/ocserv/restart", authMiddleware(handleOcservRestart))
	mux.HandleFunc("/ocserv/reload", authMiddleware(handleOcservReload))

	cfg := getConfig()
	addr := fmt.Sprintf(":%d", cfg.PanelPort)

	log.Printf("ocserv-panel 启动在 %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

// ============================================================
// Host networking (ip_forward + NAT)
// ============================================================

// ensureHostNetworking re-applies IP forwarding and the VPN NAT rule.
// iptables rules live in kernel memory, so a VPS reboot wipes them even
// though sysctl.conf keeps ip_forward enabled; without MASQUERADE clients
// can connect but reach nothing outside the server.
// startCNZoneRefresher refreshes the China zone list weekly and syncs all
// CN-enabled groups. The first refresh happens shortly after startup unless
// a fresh cache already exists.
func startCNZoneRefresher() {
	needInitial := true
	if st, err := os.Stat(cnZonePath()); err == nil {
		needInitial = time.Since(st.ModTime()) > 7*24*time.Hour
	}
	if needInitial {
		time.Sleep(30 * time.Second)
		if n, err := downloadCNZone(); err != nil {
			log.Printf("CN zone refresh: %v", err)
		} else {
			log.Printf("CN zone refreshed: %d routes", n)
			syncCNDirect()
		}
	}
	ticker := time.NewTicker(7 * 24 * time.Hour)
	defer ticker.Stop()
	for range ticker.C {
		if n, err := downloadCNZone(); err != nil {
			log.Printf("CN zone refresh: %v", err)
		} else {
			log.Printf("CN zone refreshed: %d routes", n)
			syncCNDirect()
		}
	}
}

func ensureHostNetworking() {
	cfg := getConfig()

	exec.Command("sysctl", "-w", "net.ipv4.ip_forward=1").Run()

	vpnCIDR := vpnCIDR(cfg)
	if vpnCIDR == "" {
		log.Printf("ensureHostNetworking: 无效的 vpn_network %q，跳过 NAT 配置", cfg.VPNNetwork)
		return
	}

	outIF := defaultInterface()
	if outIF == "" {
		outIF = strings.TrimSpace(cfg.DefaultIF)
	}
	if outIF == "" {
		log.Printf("ensureHostNetworking: 未找到默认出口网卡，跳过 NAT 配置")
		return
	}

	// Idempotent: -C checks for an existing rule, -A only runs when missing.
	check := exec.Command("iptables", "-t", "nat", "-C", "POSTROUTING", "-s", vpnCIDR, "-o", outIF, "-j", "MASQUERADE")
	if err := check.Run(); err == nil {
		return
	}
	add := exec.Command("iptables", "-t", "nat", "-A", "POSTROUTING", "-s", vpnCIDR, "-o", outIF, "-j", "MASQUERADE")
	if output, err := add.CombinedOutput(); err != nil {
		log.Printf("ensureHostNetworking: 添加 NAT 规则失败: %v: %s", err, strings.TrimSpace(string(output)))
		return
	}
	log.Printf("ensureHostNetworking: 已恢复 NAT 规则 (%s -> %s)", vpnCIDR, outIF)
}

// vpnCIDR converts vpn_network/vpn_netmask into a CIDR string, accepting
// either 10.0.0.0 + 255.255.255.0 or a bare 10.0.0.0/24.
func vpnCIDR(cfg *AppConfig) string {
	network := strings.TrimSpace(cfg.VPNNetwork)
	if network == "" {
		return ""
	}
	if _, _, err := net.ParseCIDR(network); err == nil {
		return network
	}
	mask := strings.TrimSpace(cfg.VPNNetmask)
	ip := net.ParseIP(network)
	if ip == nil || (mask != "" && net.ParseIP(mask) == nil) {
		return ""
	}
	if mask == "" {
		return network + "/24"
	}
	size, _ := net.IPMask(net.ParseIP(mask).To4()).Size()
	if size == 0 {
		return ""
	}
	return fmt.Sprintf("%s/%d", network, size)
}

func defaultInterface() string {
	output, err := exec.Command("ip", "route", "show", "default").Output()
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(output))
	for i, f := range fields {
		if f == "dev" && i+1 < len(fields) {
			return fields[i+1]
		}
	}
	return ""
}

// ============================================================
// Static Files
// ============================================================

func serveStatic(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path[len("/static/"):]
	fullPath := filepath.Join(templateDir, "static", path)
	http.ServeFile(w, r, fullPath)
}

// ============================================================
// Login / Logout
// ============================================================

func handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		renderPage(w, "login.html", nil)
		return
	}
	r.ParseForm()
	username := r.FormValue("username")
	password := r.FormValue("password")

	cfg := getConfig()
	userMatch := subtle.ConstantTimeCompare([]byte(username), []byte(cfg.PanelUser)) == 1
	passMatch := subtle.ConstantTimeCompare([]byte(password), []byte(cfg.PanelPass)) == 1

	if !userMatch || !passMatch {
		renderPage(w, "login.html", map[string]string{"Error": "用户名或密码错误"})
		return
	}

	token := generateToken()
	sessionMu.Lock()
	sessions[token] = username
	sessionMu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     "ocserv_panel_session",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		MaxAge:   86400,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func handleLogout(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("ocserv_panel_session")
	if err == nil {
		sessionMu.Lock()
		delete(sessions, cookie.Value)
		sessionMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:   "ocserv_panel_session",
		Value:  "",
		Path:   "/",
		MaxAge: -1,
	})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ============================================================
// Dashboard
// ============================================================

func handleDashboard(w http.ResponseWriter, r *http.Request) {
	status := getOcservStatus()
	userCount := getOnlineUserCount()
	cfg := getConfig()

	var ocservLog string
	if status != "running" {
		ocservLog = getOcservErrorLog()
	}

	data := map[string]interface{}{
		"Active":        "dashboard",
		"Status":        status,
		"UserCount":     userCount,
		"Config":        cfg,
		"OcservRunning": isOcservRunning(),
		"PanelPort":     cfg.PanelPort,
		"OcservLog":     ocservLog,
	}
	renderPage(w, "dashboard.html", data)
}

func getOcservErrorLog() string {
	var parts []string

	// Config test
	cmd := exec.Command("ocserv", "-c", "/etc/ocserv/ocserv.conf", "-t")
	output, err := cmd.CombinedOutput()
	if err != nil || len(output) > 0 {
		parts = append(parts, "=== 配置检测 ===\n"+string(output))
	}

	// Journalctl
	cmd = exec.Command("journalctl", "-u", "ocserv", "--no-pager", "-n", "30")
	output, err = cmd.CombinedOutput()
	if err == nil && len(output) > 0 {
		parts = append(parts, "=== ocserv 日志 ===\n"+string(output))
	}

	// Systemctl status
	cmd = exec.Command("systemctl", "status", "ocserv", "--no-pager", "-l")
	output, err = cmd.CombinedOutput()
	if err == nil && len(output) > 0 {
		parts = append(parts, "=== 服务状态 ===\n"+string(output))
	}

	return strings.Join(parts, "\n\n")
}

// ============================================================
// Ocserv Settings
// ============================================================

func handleOcservSettings(w http.ResponseWriter, r *http.Request) {
	cfg := getConfig()
	settings := readOcservSettings()
	data := map[string]interface{}{
		"Active":        "ocserv",
		"Settings":      settings,
		"NasIdentifier": cfg.NasIdentifier,
	}
	renderPage(w, "ocserv.html", data)
}

func handleOcservSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Redirect(w, r, "/ocserv", http.StatusSeeOther)
		return
	}
	r.ParseForm()
	settings := OcservSettings{
		TcpPort:            atoiDefault(r.FormValue("tcp_port"), 443),
		UdpPort:            atoiDefault(r.FormValue("udp_port"), 443),
		MaxClients:         atoiDefault(r.FormValue("max_clients"), 1024),
		MaxSameClients:     atoiDefault(r.FormValue("max_same_clients"), 2),
		VPNNetwork:         r.FormValue("vpn_network"),
		VPNNetmask:         r.FormValue("vpn_netmask"),
		DNS:                r.FormValue("dns"),
		Route:              r.FormValue("route"),
		Device:             r.FormValue("device"),
		XmlConfigFile:      strings.TrimSpace(r.FormValue("xml_config_file")),
		StatsReport:        atoiDefault(r.FormValue("stats_report"), 300),
		TunnelAllDNS:       r.FormValue("tunnel_all_dns") == "on",
		AuthTimeout:        atoiDefault(r.FormValue("auth_timeout"), 240),
		CookieTimeout:      atoiDefault(r.FormValue("cookie_timeout"), 60),
		DPD:                atoiDefault(r.FormValue("dpd"), 60),
		MobileDPD:          atoiDefault(r.FormValue("mobile_dpd"), 180),
		RekeyTime:          atoiDefault(r.FormValue("rekey_time"), 172800),
		SwitchToTCPTimeout: atoiDefault(r.FormValue("switch_to_tcp_timeout"), 25),
		Keepalive:          atoiDefault(r.FormValue("keepalive"), 32400),
		MaxBanScore:        atoiDefault(r.FormValue("max_ban_score"), 80),
		BanResetTime:       atoiDefault(r.FormValue("ban_reset_time"), 1200),
	}
	writeOcservSettings(settings)

	// Verify the values written back are consistent with what was submitted.
	verify := readOcservSettings()
	if verify.StatsReport != settings.StatsReport ||
		verify.Keepalive != settings.Keepalive ||
		verify.DPD != settings.DPD ||
		verify.MobileDPD != settings.MobileDPD ||
		verify.CookieTimeout != settings.CookieTimeout ||
		verify.AuthTimeout != settings.AuthTimeout ||
		verify.RekeyTime != settings.RekeyTime ||
		verify.MaxBanScore != settings.MaxBanScore ||
		verify.BanResetTime != settings.BanResetTime {
		http.Error(w, "配置写入后回读不一致，请检查 ocserv.conf 是否被其他进程修改", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/ocserv", http.StatusSeeOther)
}

func readOcservSettings() OcservSettings {
	cfg := getConfig()
	data, _ := os.ReadFile(cfg.OcservConf)
	content := string(data)
	return OcservSettings{
		TcpPort:            getIntFromConfig(content, "tcp-port", 443),
		UdpPort:            getIntFromConfig(content, "udp-port", 443),
		MaxClients:         getIntFromConfig(content, "max-clients", 1024),
		MaxSameClients:     getIntFromConfig(content, "max-same-clients", 2),
		VPNNetwork:         getStrFromConfig(content, "ipv4-network", "10.0.0.0"),
		VPNNetmask:         getStrFromConfig(content, "ipv4-netmask", "255.255.255.0"),
		DNS:                getStrFromConfig(content, "dns", "8.8.8.8"),
		Route:              getStrFromConfig(content, "route", "default"),
		Device:             getStrFromConfig(content, "device", "vpns"),
		XmlConfigFile:      getStrFromConfig(content, "user-profile", ""),
		StatsReport:        getIntFromConfig(content, "stats-report-time", 300),
		TunnelAllDNS:       strings.Contains(content, "tunnel-all-dns = true"),
		AuthTimeout:        getIntFromConfig(content, "auth-timeout", 240),
		CookieTimeout:      getIntFromConfig(content, "cookie-timeout", 60),
		DPD:                getIntFromConfig(content, "dpd", 60),
		MobileDPD:          getIntFromConfig(content, "mobile-dpd", 180),
		RekeyTime:          getIntFromConfig(content, "rekey-time", 172800),
		SwitchToTCPTimeout: getIntFromConfig(content, "switch-to-tcp-timeout", 25),
		Keepalive:          getIntFromConfig(content, "keepalive", 32400),
		MaxBanScore:        getIntFromConfig(content, "max-ban-score", 80),
		BanResetTime:       getIntFromConfig(content, "ban-reset-time", 1200),
	}
}

func writeOcservSettings(s OcservSettings) {
	cfg := getConfig()
	// No groupconfig=true: with it, ocserv switches supplemental config to
	// 'radius' and ignores (or refuses to start with) local config-per-group
	// files. Without it, RADIUS Class only selects the group and the local
	// group file (rate limits, DNS, routes) still applies.
	authMethod := fmt.Sprintf("radius[config=%s,nas-identifier=%s]", cfg.RadiusConf, cfg.NasIdentifier)
	if cfg.AuthMode == "local" {
		authMethod = fmt.Sprintf("plain[passwd=%s]", localPasswdPath(cfg))
	}
	tunnelDNS := "false"
	if s.TunnelAllDNS {
		tunnelDNS = "true"
	}
	routeValue := strings.TrimSpace(s.Route)
	if routeValue == "" {
		routeValue = "default"
	}
	// Local group files apply in both modes: RADIUS Class picks the group,
	// config-per-group supplies its policy.
	groupConfig := fmt.Sprintf("config-per-group = %s", cfg.GroupDir)
	profileConfig := ""
	if s.XmlConfigFile != "" {
		profileConfig = fmt.Sprintf("user-profile = %s", s.XmlConfigFile)
	}
	content := fmt.Sprintf(`# ocserv configuration - managed by ocserv-panel
# Last updated: %s

# RADIUS 认证（FreeRADIUS）
auth = "%s"
acct = "radius[config=%s,nas-identifier=%s]"
# Send Interim-Update records regularly; FreeRADIUS uses these for live usage.
stats-report-time = %d

# === Server ===
tcp-port = %d
udp-port = %d
run-as-user = nobody
run-as-group = daemon
socket-file = /var/run/ocserv-socket
isolate-workers = true
max-clients = %d
max-same-clients = %d
rate-limit-ms = 100
try-mtu-discovery = true
keepalive = %d
dpd = %d
mobile-dpd = %d
switch-to-tcp-timeout = %d

# === TLS ===
server-cert = %s/server-cert.pem
server-key = %s/server-key.pem
tls-priorities = "NORMAL:%%SERVER_PRECEDENCE:%%COMPAT:-VERS-SSL3.0:-VERS-TLS1.0:-VERS-TLS1.1"

# === Timeouts ===
auth-timeout = %d
cookie-timeout = %d
deny-roaming = false
rekey-time = %d
rekey-method = ssl

# === Banning ===
max-ban-score = %d
ban-reset-time = %d

# === Network ===
device = %s
predictable-ips = true
default-domain = vpn.local
ipv4-network = %s
ipv4-netmask = %s
ping-leases = false
tunnel-all-dns = %s
dns = %s
%s

# === Routes ===
route = %s

# === Per-group config ===
%s

# === Cisco compat ===
cisco-client-compat = true
dtls-legacy = true

# === Logging ===
log-level = 2
use-occtl = true
server-stats-reset-time = 604800
`,
		time.Now().Format("2006-01-02 15:04:05"),
		authMethod, cfg.RadiusConf, cfg.NasIdentifier, s.StatsReport,
		s.TcpPort, s.UdpPort, s.MaxClients, s.MaxSameClients,
		s.Keepalive, s.DPD, s.MobileDPD, s.SwitchToTCPTimeout,
		cfg.CertDir, cfg.CertDir,
		s.AuthTimeout, s.CookieTimeout, s.RekeyTime,
		s.MaxBanScore, s.BanResetTime,
		s.Device, s.VPNNetwork, s.VPNNetmask, tunnelDNS, s.DNS,
		profileConfig, routeValue, groupConfig,
	)

	content = strings.ReplaceAll(content, "display-name =", "# display-name =")

	_ = os.WriteFile(cfg.OcservConf, []byte(content), 0644)
	updateSelectGroup()
}

// ============================================================
// Groups
// ============================================================

func handleGroups(w http.ResponseWriter, r *http.Request) {
	cfg := getConfig()
	groups := listGroups(cfg.GroupDir)

	// ?edit=<name> preloads a group into the form below the table.
	var edit *GroupConfig
	editName := r.URL.Query().Get("edit")
	if editName != "" {
		if !isValidName(editName) {
			http.Error(w, "Invalid group name", http.StatusBadRequest)
			return
		}
		for i := range groups {
			if groups[i].Name == editName {
				edit = &groups[i]
				break
			}
		}
		if edit == nil {
			http.Redirect(w, r, "/groups", http.StatusSeeOther)
			return
		}
	}

	data := map[string]interface{}{
		"Active":       "groups",
		"Groups":       groups,
		"AuthMode":     cfg.AuthMode,
		"Edit":         edit,
		"CNCached":     cnZoneCIDRs() != nil,
		"CNCount":      len(cnZoneCIDRs()),
		"CNInfoSource": cnZoneSource,
	}
	renderPage(w, "groups.html", data)
}

func cnZoneSource() string {
	data, err := os.ReadFile(cnZonePath())
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "# China IPv4 aggregated zone, fetched ") {
			return strings.TrimPrefix(line, "# China IPv4 aggregated zone, fetched ")
		}
	}
	return ""
}

func handleCNZoneUpdate(w http.ResponseWriter, r *http.Request) {
	n, err := downloadCNZone()
	if err != nil {
		http.Error(w, "下载中国路由列表失败: "+err.Error(), http.StatusInternalServerError)
		return
	}
	syncCNDirect()
	renderPage(w, "groups.html", map[string]interface{}{
		"Active":   "groups",
		"Groups":   listGroups(getConfig().GroupDir),
		"AuthMode": getConfig().AuthMode,
		"CNMsg":    fmt.Sprintf("已更新中国路由列表（%d 条），已同步到所有启用国内直连的组", n),
		"CNCached": true,
		"CNCount":  n,
	})
}

func handleGroupSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Redirect(w, r, "/groups", http.StatusSeeOther)
		return
	}
	r.ParseForm()
	name := r.FormValue("name")
	if !isValidName(name) {
		http.Error(w, "Invalid group name", http.StatusBadRequest)
		return
	}
	// Editing an existing group must not silently rename it: user-to-group
	// membership lives in ocpasswd / RADIUS Class attributes and would break.
	if orig := r.FormValue("orig_name"); orig != "" && orig != name {
		http.Error(w, "不支持重命名用户组，请删除后重建", http.StatusBadRequest)
		return
	}
	mode := r.FormValue("cn_mode")
	if mode != "" && mode != CNModeExclude && mode != CNModeWhitelist {
		http.Error(w, "无效的分流模式", http.StatusBadRequest)
		return
	}
	if mode != "" && cnZoneCIDRs() == nil {
		http.Error(w, "中国路由列表尚未下载或无效，请先在用户组页面点击“立即更新”", http.StatusBadRequest)
		return
	}
	cfg := getConfig()
	groupPath := filepath.Join(cfg.GroupDir, name)
	content, err := buildGroupFileContent(name, r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = os.WriteFile(groupPath, []byte(content), 0644)
	updateSelectGroup()
	http.Redirect(w, r, "/groups", http.StatusSeeOther)
}

func handleGroupDelete(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if !isValidName(name) {
		http.Error(w, "Invalid name", http.StatusBadRequest)
		return
	}
	cfg := getConfig()
	_ = os.Remove(filepath.Join(cfg.GroupDir, name))
	updateSelectGroup()
	http.Redirect(w, r, "/groups", http.StatusSeeOther)
}

func listGroups(dir string) []GroupConfig {
	var groups []GroupConfig
	entries, err := os.ReadDir(dir)
	if err != nil {
		return groups
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		g := parseGroupConfig(name, string(data))
		groups = append(groups, g)
	}
	return groups
}

func parseGroupConfig(name, content string) GroupConfig {
	g := GroupConfig{Name: name, DisplayName: name}
	displayNameRe := regexp.MustCompile(`(?m)^\s*#\s*display-name\s*=\s*(.+)$`)
	if m := displayNameRe.FindStringSubmatch(content); m != nil {
		g.DisplayName = strings.TrimSpace(m[1])
	}
	g.RxDataPerSec = getIntFromConfig(content, "rx-data-per-sec", 0)
	g.TxDataPerSec = getIntFromConfig(content, "tx-data-per-sec", 0)
	g.SessionTimeout = getIntFromConfig(content, "session-timeout", 0)
	g.IdleTimeout = getIntFromConfig(content, "idle-timeout", 0)
	g.DNS = getStrFromConfig(content, "dns", "")
	g.MaxSameClients = getIntFromConfig(content, "max-same-clients", 0)
	// Managed CN block: counted for display, stripped before parsing so it
	// neither floods the edit form's fields nor mixes with manual entries
	// (regardless of where hand-added lines sit in the file).
	if begin := byteOffsetOfLine(content, cnBlockBegin); begin >= 0 {
		g.CNDirect = true
		g.CNMode = CNModeExclude
		after := content[begin+len(cnBlockBegin):]
		block := after
		rest := ""
		if endOff := byteOffsetOfLine(after, cnBlockEnd); endOff >= 0 {
			block = after[:endOff]
			rest = after[endOff+len(cnBlockEnd):]
		}
		for _, line := range strings.Split(block, "\n") {
			trimmed := strings.TrimSpace(line)
			if m := cnModeLineRe.FindStringSubmatch(trimmed); m != nil {
				g.CNMode = m[1]
				continue
			}
			if strings.HasPrefix(trimmed, "no-route =") || strings.HasPrefix(trimmed, "route =") {
				g.CNDirectCount++
			}
		}
		content = content[:begin] + rest
	}
	routeRe := regexp.MustCompile(`(?m)^route\s*=\s*(.+)$`)
	noRouteRe := regexp.MustCompile(`(?m)^no-route\s*=\s*(.+)$`)
	var routes, noRoutes []string
	for _, m := range routeRe.FindAllStringSubmatch(content, -1) {
		routes = append(routes, strings.TrimSpace(m[1]))
	}
	for _, m := range noRouteRe.FindAllStringSubmatch(content, -1) {
		noRoutes = append(noRoutes, strings.TrimSpace(m[1]))
	}
	g.Routes = strings.Join(routes, " ")
	g.NoRoutes = strings.Join(noRoutes, " ")
	return g
}

const cnBlockBegin = "# cn-direct begin (managed by ocserv-panel)"
const cnBlockEnd = "# cn-direct end"

// The managed block starts with a mode marker so the panel can tell the two
// routing strategies apart when regenerating it.
var cnModeLineRe = regexp.MustCompile(`^#\s*cn-mode\s*=\s*(exclude|whitelist)$`)

func cnZonePath() string { return "/etc/ocserv/cn-aggregated.zone" }

// ipRange is an inclusive IPv4 interval [start, end].
type ipRange struct{ start, end uint32 }

func cidrToRange(cidr string) (ipRange, bool) {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return ipRange{}, false
	}
	if ipnet.IP.To4() == nil {
		return ipRange{}, false
	}
	start := binary.BigEndian.Uint32(ipnet.IP.To4())
	ones, _ := ipnet.Mask.Size()
	end := start
	if ones < 32 {
		end = start | (0xFFFFFFFF >> uint(ones))
	}
	return ipRange{start, end}, true
}

func uint32ToIP(v uint32) string {
	return net.IP{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}.String()
}

func mergeIPRanges(rs []ipRange) []ipRange {
	var out []ipRange
	for _, r := range rs {
		if n := len(out); n > 0 && uint64(r.start) <= uint64(out[n-1].end)+1 {
			if r.end > out[n-1].end {
				out[n-1].end = r.end
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

// complementRanges returns the free space in [0, 2^32-1] outside cuts.
// cuts must be sorted and non-overlapping.
func complementRanges(cuts []ipRange) []ipRange {
	var out []ipRange
	cur := uint64(0)
	for _, c := range cuts {
		if uint64(c.start) > cur {
			out = append(out, ipRange{uint32(cur), uint32(c.start - 1)})
		}
		if uint64(c.end)+1 > cur {
			cur = uint64(c.end) + 1
		}
	}
	if cur <= 0xFFFFFFFF {
		out = append(out, ipRange{uint32(cur), 0xFFFFFFFF})
	}
	return out
}

func rangesToCIDRs(rs []ipRange) []string {
	var out []string
	for _, r := range rs {
		s := uint64(r.start)
		for s <= uint64(r.end) {
			tz := 32
			if s != 0 {
				tz = bits.TrailingZeros64(s)
			}
			size := uint64(1) << uint(tz)
			avail := uint64(r.end) - s + 1
			for size > avail {
				size >>= 1
			}
			prefix := 32 - int(bits.Len64(size)-1)
			out = append(out, fmt.Sprintf("%s/%d", uint32ToIP(uint32(s)), prefix))
			s += size
		}
	}
	return out
}

// Ranges that must stay outside the whitelist: local, private, CGNAT,
// multicast and reserved space. Tunneling them would break LAN access and
// carrier-grade NAT clients.
var cnReservedCIDRs = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
	"192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
	"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
}

// Whitelist compaction: official AnyConnect clients parse the CSTP config
// headers with a small buffer and SILENTLY DROP everything beyond it
// (observed on Android: only the first ~200 routes / ~7KB survive). The full
// complement of the CN zone is ~12000 CIDRs, so it must be compacted:
// largest blocks first, until the byte budget is exhausted. The dropped tail
// is small APNIC-area fragments whose traffic simply goes direct (same as
// the old exclude-mode behavior).
const (
	whitelistHeaderPrefix = "X-CSTP-Split-Include: "
	maxWhitelistBytes     = 6500
	maxWhitelistRoutes    = 220
)

func compactWhitelistCIDRs(full []string) []string {
	type cand struct {
		cidr  string
		start uint32
		pref  int
		bytes int
	}
	entries := make([]cand, 0, len(full))
	for _, c := range full {
		pref := 32
		if i := strings.LastIndexByte(c, '/'); i >= 0 {
			if v, err := strconv.Atoi(c[i+1:]); err == nil {
				pref = v
			}
		}
		r, _ := cidrToRange(c)
		entries = append(entries, cand{c, r.start, pref, len(whitelistHeaderPrefix) + len(c) + 2})
	}
	// Largest blocks first so the coarsest coverage survives the budget.
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].pref != entries[j].pref {
			return entries[i].pref < entries[j].pref
		}
		return entries[i].start < entries[j].start
	})
	out := make([]string, 0, maxWhitelistRoutes)
	var used int
	for _, e := range entries {
		if len(out) >= maxWhitelistRoutes || used+e.bytes > maxWhitelistBytes {
			break
		}
		used += e.bytes
		out = append(out, e.cidr)
	}
	if n := len(full); n > len(out) {
		log.Printf("whitelist compacted: kept %d of %d CIDRs (%d bytes of CSTP config headers)", len(out), n, used)
	}
	return out
}

// cnWhitelistCIDRs builds the "everything except China" route list used by
// whitelist-mode groups: the complement of the CN zone in the whole IPv4
// space, minus local/private/reserved ranges and the VPN pool itself.
func cnWhitelistCIDRs() ([]string, error) {
	zone := cnZoneCIDRs()
	if len(zone) == 0 {
		return nil, fmt.Errorf("中国路由列表尚未下载或无效")
	}
	cuts := make([]ipRange, 0, len(zone)+len(cnReservedCIDRs)+1)
	for _, cidr := range zone {
		if r, ok := cidrToRange(cidr); ok {
			cuts = append(cuts, r)
		}
	}
	for _, cidr := range cnReservedCIDRs {
		if r, ok := cidrToRange(cidr); ok {
			cuts = append(cuts, r)
		}
	}
	if cidr := vpnCIDR(getConfig()); cidr != "" {
		if r, ok := cidrToRange(cidr); ok {
			cuts = append(cuts, r)
		}
	}
	sort.Slice(cuts, func(i, j int) bool { return cuts[i].start < cuts[j].start })
	merged := mergeIPRanges(cuts)
	free := complementRanges(merged)
	full := rangesToCIDRs(free)
	if len(full) == 0 {
		return nil, fmt.Errorf("白名单计算结果为空")
	}
	return compactWhitelistCIDRs(full), nil
}

// downloadCNZone fetches the aggregated China IPv4 list with validation and a
// fallback mirror, keeping the previous cache untouched on any failure.
func downloadCNZone() (int, error) {
	sources := []string{
		"https://www.ipdeny.com/ipblocks/data/aggregated/cn-aggregated.zone",
		"https://cdn.jsdelivr.net/gh/zengfr/rgn@main/cn-aggregated.zone",
	}
	client := &http.Client{Timeout: 60 * time.Second}
	var lastErr error
	for _, url := range sources {
		resp, err := client.Get(url)
		if err != nil {
			lastErr = err
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != 200 {
			lastErr = fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
			continue
		}
		cidrs, err := validateCIDRList(string(body))
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", url, err)
			continue
		}
		if len(cidrs) < 4000 {
			lastErr = fmt.Errorf("%s: suspiciously small list (%d entries), keeping cache", url, len(cidrs))
			continue
		}
		var buf bytes.Buffer
		buf.WriteString("# China IPv4 aggregated zone, fetched " + time.Now().Format("2006-01-02 15:04:05") + "\n")
		buf.WriteString(strings.Join(cidrs, "\n"))
		buf.WriteString("\n")
		if err := os.WriteFile(cnZonePath(), buf.Bytes(), 0644); err != nil {
			return 0, err
		}
		return len(cidrs), nil
	}
	return 0, lastErr
}

func validateCIDRList(content string) ([]string, error) {
	var out []string
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, _, err := net.ParseCIDR(line); err != nil {
			return nil, fmt.Errorf("invalid CIDR line %q", line)
		}
		out = append(out, line)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty list")
	}
	return out, nil
}

// cnZoneCIDRs returns the cached China list; nil when there is none.
func cnZoneCIDRs() []string {
	data, err := os.ReadFile(cnZonePath())
	if err != nil {
		return nil
	}
	cidrs, err := validateCIDRList(string(data))
	if err != nil {
		return nil
	}
	return cidrs
}

// managedCNCIDRs returns the entry list for the given routing mode; nil means
// the mode cannot be applied right now.
func managedCNCIDRs(mode string) ([]string, error) {
	if mode == CNModeWhitelist {
		return cnWhitelistCIDRs()
	}
	if mode == CNModeExclude {
		cidrs := cnZoneCIDRs()
		if cidrs == nil {
			return nil, fmt.Errorf("中国路由列表尚未下载或无效")
		}
		return cidrs, nil
	}
	return nil, nil
}

// syncCNDirect rewrites the managed routing block of every CN-enabled group
// from the current zone cache, honoring each group's routing mode. Called
// after each zone refresh.
func syncCNDirect() {
	zone := cnZoneCIDRs()
	if zone == nil {
		return
	}
	var whitelist []string
	wlReady := false
	entries, err := os.ReadDir(getConfig().GroupDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		path := filepath.Join(getConfig().GroupDir, entry.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		g := parseGroupConfig(entry.Name(), string(data))
		if !g.CNDirect {
			continue
		}
		var cidrs []string
		if g.CNMode == CNModeWhitelist {
			if !wlReady {
				whitelist, err = cnWhitelistCIDRs()
				wlReady = true
				if err != nil {
					log.Printf("syncCNDirect: whitelist build failed: %v", err)
				}
			}
			if whitelist == nil {
				continue
			}
			cidrs = whitelist
		} else {
			cidrs = zone
		}
		updated := writeCNBlock(string(data), g.CNMode, cidrs)
		if updated != string(data) {
			if err := os.WriteFile(path, []byte(updated), 0644); err != nil {
				log.Printf("syncCNDirect: cannot update %s: %v", path, err)
			} else {
				log.Printf("syncCNDirect: updated %s block in %s (%d routes)", g.CNMode, entry.Name(), len(cidrs))
			}
		}
	}
}

// writeCNBlock replaces (or appends) the managed CN routing block in a group
// file, preserving everything outside the markers. In exclude mode the block
// holds no-route entries; in whitelist mode it holds route entries.
func writeCNBlock(content string, mode string, cidrs []string) string {
	begin := byteOffsetOfLine(content, cnBlockBegin)
	var head, tail string
	if begin >= 0 {
		// Malformed file (begin without end): drop from begin to EOF so the
		// rewritten block stays the only managed section.
		head = content[:begin]
		rest := content[begin+len(cnBlockBegin):]
		if e := byteOffsetOfLine(rest, cnBlockEnd); e >= 0 {
			tail = strings.TrimLeft(strings.TrimPrefix(rest[e:], cnBlockEnd), "\r")
			tail = strings.TrimPrefix(tail, "\n")
		}
	} else {
		if content != "" && !strings.HasSuffix(content, "\n") {
			content += "\n"
		}
		head = content
	}
	prefix := "no-route = "
	if mode == CNModeWhitelist {
		prefix = "route = "
	}
	var buf strings.Builder
	buf.WriteString(head)
	buf.WriteString(cnBlockBegin + "\n")
	buf.WriteString(fmt.Sprintf("# cn-mode = %s\n", mode))
	for _, c := range cidrs {
		buf.WriteString(prefix + c + "\n")
	}
	buf.WriteString(cnBlockEnd + "\n")
	buf.WriteString(tail)
	return buf.String()
}

// byteOffsetOfLine returns the byte offset where the given (trimmed) line
// starts, or -1 if absent.
func byteOffsetOfLine(content, line string) int {
	offset := 0
	for _, l := range strings.Split(content, "\n") {
		if strings.TrimSpace(l) == line {
			return offset
		}
		offset += len(l) + 1
	}
	return -1
}

// buildGroupFileContent assembles a group file from form fields plus the
// managed CN routing block when enabled.
func buildGroupFileContent(name string, r *http.Request) (string, error) {
	var lines []string
	displayName := strings.TrimSpace(r.FormValue("display_name"))
	if displayName != "" {
		// Metadata is kept in a comment so ocserv does not parse it as an option.
		lines = append(lines, fmt.Sprintf("# display-name = %s", displayName))
	}
	rx := atoiDefault(r.FormValue("rx_data_per_sec"), 0)
	tx := atoiDefault(r.FormValue("tx_data_per_sec"), 0)
	st := atoiDefault(r.FormValue("session_timeout"), 0)
	it := atoiDefault(r.FormValue("idle_timeout"), 0)
	dns := r.FormValue("dns")
	routes := r.FormValue("routes")
	noRoutes := r.FormValue("no_routes")
	msc := atoiDefault(r.FormValue("max_same_clients"), 0)
	if rx > 0 {
		lines = append(lines, fmt.Sprintf("rx-data-per-sec = %d", rx))
	}
	if tx > 0 {
		lines = append(lines, fmt.Sprintf("tx-data-per-sec = %d", tx))
	}
	if st > 0 {
		lines = append(lines, fmt.Sprintf("session-timeout = %d", st))
	}
	if it > 0 {
		lines = append(lines, fmt.Sprintf("idle-timeout = %d", it))
	}
	if dns != "" {
		for _, d := range strings.Fields(dns) {
			lines = append(lines, fmt.Sprintf("dns = %s", d))
		}
	}
	for _, route := range strings.Fields(routes) {
		lines = append(lines, fmt.Sprintf("route = %s", route))
	}
	for _, route := range strings.Fields(noRoutes) {
		lines = append(lines, fmt.Sprintf("no-route = %s", route))
	}
	if msc > 0 {
		lines = append(lines, fmt.Sprintf("max-same-clients = %d", msc))
	}
	content := fmt.Sprintf("# Group: %s\n# Generated: %s\n%s\n", name, time.Now().Format("2006-01-02 15:04:05"), strings.Join(lines, "\n"))
	mode := r.FormValue("cn_mode")
	if mode == CNModeExclude || mode == CNModeWhitelist {
		cidrs, err := managedCNCIDRs(mode)
		if err != nil {
			return "", err
		}
		content = writeCNBlock(content, mode, cidrs)
	}
	return content, nil
}

// ============================================================
// RADIUS Settings
// ============================================================

func handleRadius(w http.ResponseWriter, r *http.Request) {
	srv := readRadiusServer()
	data := map[string]interface{}{
		"Active": "radius",
		"Radius": srv,
	}
	renderPage(w, "radius.html", data)
}

func handleRadiusSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Redirect(w, r, "/radius", http.StatusSeeOther)
		return
	}
	r.ParseForm()
	host := r.FormValue("host")
	port := atoiDefault(r.FormValue("port"), 1812)
	secret := r.FormValue("secret")
	acctPort := atoiDefault(r.FormValue("acct_port"), 1813)
	if !isValidIP(host) && !isValidDomain(host) {
		http.Error(w, "Invalid RADIUS server address", http.StatusBadRequest)
		return
	}
	writeRadiusServer(host, port, secret, acctPort)
	http.Redirect(w, r, "/radius", http.StatusSeeOther)
}

func handleRadiusTest(w http.ResponseWriter, r *http.Request) {
	srv := readRadiusServer()
	testUser := r.URL.Query().Get("user")
	if testUser == "" {
		testUser = "testuser"
	}
	testPass := r.URL.Query().Get("pass")
	if testPass == "" {
		testPass = "testpass"
	}
	result := testRadiusConnection(srv.Host, srv.Port, srv.Secret, testUser, testPass)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"result": result})
}

func readRadiusServer() RadiusServer {
	cfg := getConfig()
	srv := RadiusServer{Port: 1812, AcctPort: 1813}

	// Read host and port from radiusclient.conf
	data, _ := os.ReadFile(cfg.RadiusConf)
	content := string(data)
	authServer := getStrFromConfig(content, "authserver", "localhost:1812")
	if strings.Contains(authServer, ":") {
		parts := strings.Split(authServer, ":")
		srv.Host = parts[0]
		srv.Port, _ = strconv.Atoi(parts[1])
	} else {
		srv.Host = authServer
	}

	// Read secret from servers file
	// Format: hostname secret (no port)
	serversData, _ := os.ReadFile(cfg.RadiusServ)
	serversContent := string(serversData)
	re := regexp.MustCompile(`(?m)^(\S+)\s+(\S+)$`)
	for _, line := range strings.Split(serversContent, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := re.FindStringSubmatch(line)
		if m != nil && len(m) >= 3 {
			srv.Host = m[1]
			srv.Secret = m[2]
			break
		}
	}

	return srv
}

func writeRadiusServer(host string, port int, secret string, acctPort int) {
	cfg := getConfig()
	radiusConf := fmt.Sprintf(`# RADIUS client configuration - managed by ocserv-panel
# 注意: secret 不写在这里，写在 servers 文件里
authserver %s:%d
acctserver %s:%d
servers /etc/radiusclient/servers
dictionary /etc/radiusclient/dictionary
radius_timeout 5
radius_retries 3
# Keep accounting enabled even if the authentication server is slow.
`, host, port, host, acctPort)
	serversConf := fmt.Sprintf(`# RADIUS server definitions - managed by ocserv-panel
# Format: hostname secret  (no port number)
%s    %s
`, host, secret)
	_ = os.WriteFile(cfg.RadiusConf, []byte(radiusConf), 0644)
	_ = os.WriteFile(cfg.RadiusServ, []byte(serversConf), 0644)
	exec.Command("systemctl", "restart", "ocserv").Run()
}

func testRadiusConnection(host string, port int, secret string, testUser string, testPass string) string {
	if host == "" || host == "localhost" {
		return "未配置远程 RADIUS 服务器，请先在上方设置服务器地址。"
	}
	cmd := exec.Command("radtest", testUser, testPass, host, fmt.Sprintf("%d", port), secret)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Sprintf("连接失败: %v\n输出: %s", err, string(output))
	}
	out := string(output)
	if strings.Contains(out, "Access-Accept") {
		return fmt.Sprintf("RADIUS 服务器可达，认证成功 (Access-Accept)。\n\n测试账号: %s\n\n完整响应:\n%s", testUser, out)
	}
	if strings.Contains(out, "Access-Reject") {
		return fmt.Sprintf("RADIUS 服务器可达。认证被拒绝 (Access-Reject)。\n\n测试账号: %s\n如果使用的是真实账号密码，请检查账号状态。\n\n完整响应:\n%s", testUser, out)
	}
	return fmt.Sprintf("RADIUS 服务器响应:\n\n%s", out)
}

// ============================================================
// Sessions
// ============================================================

func handleSessions(w http.ResponseWriter, r *http.Request) {
	data := map[string]interface{}{"Active": "sessions"}
	renderPage(w, "sessions.html", data)
}

func handleSessionsJSON(w http.ResponseWriter, r *http.Request) {
	users := getOnlineUsers()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(users)
}

func handleSessionDisconnect(w http.ResponseWriter, r *http.Request) {
	username := r.URL.Query().Get("user")
	if username == "" {
		http.Error(w, "Missing username", http.StatusBadRequest)
		return
	}
	cmd := exec.Command("occtl", "disconnect", "user", username)
	_ = cmd.Run()
	http.Redirect(w, r, "/sessions", http.StatusSeeOther)
}

func getOnlineUsers() []SessionInfo {
	cmd := exec.Command("occtl", "-j", "show", "users")
	output, err := cmd.Output()
	if err != nil {
		return getOnlineUsersText()
	}

	var records []map[string]interface{}
	if err := json.Unmarshal(output, &records); err != nil {
		return getOnlineUsersText()
	}

	users := make([]SessionInfo, 0, len(records))
	for _, record := range records {
		user := SessionInfo{
			Username: sessionField(record, "Username", "username", "user"),
			ID:       sessionField(record, "ID", "id"),
			IP:       sessionField(record, "Remote IP", "remote_ip", "IP", "ip"),
			VPNIP:    sessionField(record, "IPv4", "vpn_ip", "VPNIP"),
			Since:    sessionField(record, "Last connected at", "since", "Since", "Session started at"),
			RxBytes:  sessionField(record, "RX", "rx_bytes", "RxBytes", "rx"),
			TxBytes:  sessionField(record, "TX", "tx_bytes", "TxBytes", "tx"),
			Duration: sessionField(record, "_Last connected at", "duration", "Duration"),
			State:    sessionField(record, "State", "state"),
		}
		if user.Username == "" && user.ID == "" {
			continue
		}
		users = append(users, user)
	}
	return users
}

func sessionField(record map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		for actual, value := range record {
			if strings.EqualFold(actual, key) {
				return fmt.Sprint(value)
			}
		}
	}
	return ""
}

func getOnlineUsersText() []SessionInfo {
	cmd := exec.Command("occtl", "-n", "show", "users")
	output, err := cmd.Output()
	if err != nil {
		return []SessionInfo{}
	}
	lines := strings.Split(string(output), "\n")
	var users []SessionInfo
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Username") || strings.HasPrefix(line, "-") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || (len(fields) >= 3 && fields[0] == "id" && fields[1] == "user" && fields[2] == "vhost") {
			continue
		}
		if len(fields) >= 3 {
			user := SessionInfo{
				ID:       fields[0],
				Username: fields[1],
			}
			if len(fields) >= 4 {
				user.IP = fields[3]
			}
			if len(fields) >= 5 {
				user.VPNIP = fields[4]
			}
			if len(fields) >= 7 {
				user.Since = fields[6]
			}
			if len(fields) >= 9 {
				user.State = fields[8]
			}
			users = append(users, user)
		}
	}
	return users
}

func getOnlineUserCount() int {
	return len(getOnlineUsers())
}

// ============================================================
// Certificates + Let's Encrypt (acme.sh)
// ============================================================

// certInfo summarises the certificate ocserv is currently serving.
type certInfo struct {
	CN           string
	Issuer       string
	SANs         []string
	NotBeforeStr string
	NotAfterStr  string
	DaysLeft     int
	IsLE         bool
	Err          string
}

func describeCert(path string) *certInfo {
	data, err := os.ReadFile(path)
	if err != nil {
		return &certInfo{Err: "读取失败: " + err.Error()}
	}
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		crt, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return &certInfo{Err: "解析失败: " + err.Error()}
		}
		info := &certInfo{
			CN:           crt.Subject.CommonName,
			Issuer:       crt.Issuer.CommonName,
			SANs:         crt.DNSNames,
			NotBeforeStr: crt.NotBefore.Format("2006-01-02 15:04:05"),
			NotAfterStr:  crt.NotAfter.Format("2006-01-02 15:04:05"),
			DaysLeft:     int(time.Until(crt.NotAfter).Hours() / 24),
			IsLE:         strings.Contains(crt.Issuer.String(), "Let's Encrypt"),
		}
		if info.CN == "" && len(crt.DNSNames) > 0 {
			info.CN = crt.DNSNames[0]
		}
		return info
	}
	return &certInfo{Err: "文件中未找到 PEM 证书"}
}

type dnsField struct {
	Env   string // environment variable name read by the acme.sh DNS hook
	Label string
}

type dnsProvider struct {
	ID     string // value passed to `acme.sh --dns`
	Name   string
	Fields []dnsField
}

var dnsProviders = []dnsProvider{
	{ID: "dns_cf", Name: "Cloudflare", Fields: []dnsField{
		{Env: "CF_Token", Label: "API Token（需 Zone.DNS 编辑权限）"},
		{Env: "CF_Account_ID", Label: "Account ID（可选）"},
	}},
	{ID: "dns_ali", Name: "阿里云 DNS", Fields: []dnsField{
		{Env: "Ali_Key", Label: "AccessKey ID"},
		{Env: "Ali_Secret", Label: "AccessKey Secret"},
	}},
	{ID: "dns_dp", Name: "DNSPod", Fields: []dnsField{
		{Env: "DP_Id", Label: "Token ID"},
		{Env: "DP_Key", Label: "Token 密钥"},
	}},
}

func findDNSProvider(id string) *dnsProvider {
	for i := range dnsProviders {
		if dnsProviders[i].ID == id {
			return &dnsProviders[i]
		}
	}
	return nil
}

func acmeScriptPath(cfg *AppConfig) string {
	if s := strings.TrimSpace(cfg.AcmeScript); s != "" {
		return s
	}
	return "/root/.acme.sh/acme.sh"
}

func acmeRenewDays(cfg *AppConfig) int {
	d := cfg.AcmeRenewDays
	if d <= 0 {
		d = 30
	}
	if d > 60 {
		d = 60
	}
	return d
}

func acmeChallenge(cfg *AppConfig) string {
	if cfg.AcmeChallenge == "dns" {
		return "dns"
	}
	return "http"
}

// normalizeDomain accepts pasted values like "https://vpn.example.com/" and
// reduces them to the bare hostname.
func normalizeDomain(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if i := strings.IndexAny(s, "/:?# \t"); i >= 0 {
		s = s[:i]
	}
	return s
}

type domainCheck struct {
	Domain   string
	Resolved []string
	ServerIP string
	Match    bool
	Err      string
}

// doDomainCheck resolves the domain and compares it with the machine's public
// IP. A mismatch is a warning for the user, not a hard failure (CDNs and
// multi-record setups legitimately differ).
func doDomainCheck(domain string) domainCheck {
	res := domainCheck{Domain: domain}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupHost(ctx, domain)
	if err != nil {
		res.Err = "DNS 解析失败: " + err.Error()
	} else {
		sort.Strings(ips)
		res.Resolved = ips
	}
	res.ServerIP = detectServerIP()
	for _, ip := range res.Resolved {
		if ip == res.ServerIP {
			res.Match = true
			break
		}
	}
	return res
}

// detectServerIP returns the machine's public IPv4 address, falling back to
// the local outbound interface address.
func detectServerIP() string {
	client := &http.Client{Timeout: 6 * time.Second}
	for _, u := range []string{"https://api.ipify.org", "https://ifconfig.me/ip"} {
		resp, err := client.Get(u)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
		resp.Body.Close()
		if ip := strings.TrimSpace(string(body)); net.ParseIP(ip) != nil {
			return ip
		}
	}
	if conn, err := net.Dial("udp", "223.5.5.5:53"); err == nil {
		defer conn.Close()
		if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
			return addr.IP.String()
		}
	}
	return ""
}

// acmeTaskState tracks the single in-flight acme.sh operation so the UI can
// poll it and concurrent submissions are rejected.
type acmeTaskState struct {
	mu       sync.Mutex
	running  bool
	action   string
	output   string
	success  bool
	started  time.Time
	finished time.Time
}

var acmeTask acmeTaskState

func (t *acmeTaskState) isRunning() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.running
}

func (t *acmeTaskState) begin(action string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.running {
		return false
	}
	t.running = true
	t.action = action
	t.output = ""
	t.success = false
	t.started = time.Now()
	t.finished = time.Time{}
	return true
}

func (t *acmeTaskState) finish(output string, success bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.running = false
	t.output = output
	t.success = success
	t.finished = time.Now()
}

func (t *acmeTaskState) snapshot() map[string]interface{} {
	t.mu.Lock()
	defer t.mu.Unlock()
	m := map[string]interface{}{
		"Running": t.running,
		"Action":  t.action,
		"Output":  t.output,
		"Success": t.success,
	}
	if !t.started.IsZero() {
		m["Started"] = t.started.Format("15:04:05")
	}
	if !t.finished.IsZero() {
		m["Finished"] = t.finished.Format("2006-01-02 15:04:05")
	}
	return m
}

func startAcmeTask(action string, fn func() (string, error)) bool {
	if !acmeTask.begin(action) {
		return false
	}
	go func() {
		out, err := fn()
		if err != nil {
			out = strings.TrimSpace(out + "\n\n[失败] " + err.Error())
		}
		acmeTask.finish(out, err == nil)
	}()
	return true
}

// runAcmeCmd executes acme.sh with every configured DNS credential exported as
// an environment variable.
func runAcmeCmd(script string, cfg *AppConfig, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, script, args...)
	env := os.Environ()
	for k, v := range cfg.AcmeDNSEnv {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			env = append(env, k+"="+v)
		}
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		err = fmt.Errorf("acme.sh 执行超过 5 分钟，已终止")
	}
	return strings.TrimSpace(string(out)), err
}

// buildIssueArgs turns the panel settings into `acme.sh --issue` arguments.
// acme.sh's --days counts days since issue, so renew-before-expiry N maps to
// 90-N (Let's Encrypt certificates are valid for 90 days).
func buildIssueArgs(cfg *AppConfig) ([]string, string, error) {
	days := 90 - acmeRenewDays(cfg)
	args := []string{"--issue", "-d", cfg.AcmeDomain, "--server", "letsencrypt", "--days", strconv.Itoa(days)}
	if email := strings.TrimSpace(cfg.AcmeEmail); email != "" {
		args = append(args, "--accountemail", email)
	}
	if acmeChallenge(cfg) == "dns" {
		p := findDNSProvider(cfg.AcmeDNSProvider)
		if p == nil {
			return nil, "", fmt.Errorf("未知的 DNS 服务商: %s", cfg.AcmeDNSProvider)
		}
		args = append(args, "--dns", p.ID)
		return args, "DNS-01（" + p.Name + "）", nil
	}
	args = append(args, "--standalone")
	return args, "HTTP-01（80 端口）", nil
}

func installCertToOcserv(cfg *AppConfig) (string, error) {
	certPath := filepath.Join(cfg.CertDir, "server-cert.pem")
	keyPath := filepath.Join(cfg.CertDir, "server-key.pem")
	out, err := runAcmeCmd(acmeScriptPath(cfg), cfg,
		"--install-cert", "-d", cfg.AcmeDomain,
		"--key-file", keyPath,
		"--fullchain-file", certPath,
		"--reloadcmd", "systemctl reload ocserv || systemctl restart ocserv",
	)
	// Belt and braces: make sure ocserv picks up the new files even if the
	// saved reloadcmd path failed.
	exec.Command("systemctl", "reload", "ocserv").Run()
	return out, err
}

func acmeIssueFlow(cfg *AppConfig) (string, error) {
	script := acmeScriptPath(cfg)
	if !fileExists(script) {
		return "", fmt.Errorf("未找到 acme.sh（%s），请重新运行 install.sh", script)
	}
	args, modeDesc, err := buildIssueArgs(cfg)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "== 通过 %s 为 %s 申请证书（Let's Encrypt）==\n\n", modeDesc, cfg.AcmeDomain)
	out, err := runAcmeCmd(script, cfg, args...)
	b.WriteString(out)
	if err != nil {
		// acme.sh exits 2 when the existing certificate is still valid and not
		// due for renewal yet; that is not a failure.
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 2 {
			b.WriteString("\n\n证书仍在有效期内，acme.sh 跳过了申请（如需强制重签请点「立即续期」）。已重新安装现有证书并重载 ocserv。")
			instOut, instErr := installCertToOcserv(cfg)
			b.WriteString("\n" + instOut)
			return b.String(), instErr
		}
		return b.String(), err
	}
	b.WriteString("\n\n== 安装证书并重载 ocserv ==\n")
	instOut, err := installCertToOcserv(cfg)
	b.WriteString(instOut)
	return b.String(), err
}

func acmeRenewFlow(cfg *AppConfig, force bool) (string, error) {
	script := acmeScriptPath(cfg)
	if !fileExists(script) {
		return "", fmt.Errorf("未找到 acme.sh（%s），请重新运行 install.sh", script)
	}
	args := []string{"--renew", "-d", cfg.AcmeDomain}
	if force {
		args = append(args, "--force")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "== 续期证书: %s ==\n\n", cfg.AcmeDomain)
	out, err := runAcmeCmd(script, cfg, args...)
	b.WriteString(out)
	if err != nil {
		return b.String(), err
	}
	b.WriteString("\n\n== 安装证书并重载 ocserv ==\n")
	instOut, err := installCertToOcserv(cfg)
	b.WriteString(instOut)
	return b.String(), err
}

// startCertRenewer checks the certificate twice a day (and shortly after
// startup) and renews it via acme.sh when it is within AcmeRenewDays of
// expiry. acme.sh's own cron is intentionally not used: the panel is the
// single scheduler so the renewal threshold is authoritative.
func startCertRenewer() {
	time.Sleep(time.Minute)
	tryAutoRenewCert()
	ticker := time.NewTicker(12 * time.Hour)
	defer ticker.Stop()
	for range ticker.C {
		tryAutoRenewCert()
	}
}

func tryAutoRenewCert() {
	cfg := getConfig()
	if !cfg.AcmeAutoRenew || cfg.AcmeDomain == "" || !cfg.AcmeIssued {
		return
	}
	if acmeTask.isRunning() {
		return
	}
	info := describeCert(filepath.Join(cfg.CertDir, "server-cert.pem"))
	if info.Err != "" {
		return
	}
	threshold := acmeRenewDays(cfg)
	if info.DaysLeft > threshold {
		return
	}
	log.Printf("ACME 自动续期: %s 剩余 %d 天（阈值 %d 天），开始续期", cfg.AcmeDomain, info.DaysLeft, threshold)
	taskCfg := *cfg
	if !startAcmeTask("auto-renew", func() (string, error) {
		out, err := acmeRenewFlow(&taskCfg, true)
		if err != nil {
			log.Printf("ACME 自动续期失败: %v\n%s", err, out)
			return out, err
		}
		log.Printf("ACME 自动续期成功: %s", taskCfg.AcmeDomain)
		c := *getConfig()
		c.AcmeIssued = true
		setConfig(&c)
		return out, nil
	}) {
		log.Printf("ACME 自动续期: 上一个任务仍在执行，跳过本轮")
	}
}

// buildCertsData assembles the template view model for /certs.
func buildCertsData(cfg *AppConfig, r *http.Request) map[string]interface{} {
	certPath := filepath.Join(cfg.CertDir, "server-cert.pem")
	keyPath := filepath.Join(cfg.CertDir, "server-key.pem")
	certExists := fileExists(certPath)
	keyExists := fileExists(keyPath)
	var certSize, keySize int64
	var certTime, keyTime string
	if certExists {
		if stat, err := os.Stat(certPath); err == nil {
			certSize = stat.Size()
			certTime = stat.ModTime().Format("2006-01-02 15:04:05")
		}
	}
	if keyExists {
		if stat, err := os.Stat(keyPath); err == nil {
			keySize = stat.Size()
			keyTime = stat.ModTime().Format("2006-01-02 15:04:05")
		}
	}

	var providers []map[string]interface{}
	for _, p := range dnsProviders {
		fields := make([]map[string]string, 0, len(p.Fields))
		for _, f := range p.Fields {
			fields = append(fields, map[string]string{
				"Env": f.Env, "Label": f.Label, "Value": cfg.AcmeDNSEnv[f.Env],
			})
		}
		providers = append(providers, map[string]interface{}{
			"ID": p.ID, "Name": p.Name, "Fields": fields,
		})
	}

	q := r.URL.Query()
	return map[string]interface{}{
		"Active":     "certs",
		"CertPath":   certPath,
		"KeyPath":    keyPath,
		"CertExists": certExists,
		"KeyExists":  keyExists,
		"CertSize":   certSize,
		"KeySize":    keySize,
		"CertTime":   certTime,
		"KeyTime":    keyTime,
		"Cert":       describeCert(certPath),

		"AcmeScript":    acmeScriptPath(cfg),
		"AcmeScriptOK":  fileExists(acmeScriptPath(cfg)),
		"AcmeDomain":    cfg.AcmeDomain,
		"AcmeEmail":     cfg.AcmeEmail,
		"AcmeChallenge": acmeChallenge(cfg),
		"AcmeProvider":  cfg.AcmeDNSProvider,
		"AcmeAutoRenew": cfg.AcmeAutoRenew,
		"AcmeRenewDays": acmeRenewDays(cfg),
		"AcmeIssued":    cfg.AcmeIssued,
		"Providers":     providers,
		"Task":          acmeTask.snapshot(),

		"Saved":   q.Get("saved") == "1",
		"Started": q.Get("started") == "1",
		"ErrMsg":  q.Get("err"),
	}
}

func handleCerts(w http.ResponseWriter, r *http.Request) {
	renderPage(w, "certs.html", buildCertsData(getConfig(), r))
}

func handleCertUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Redirect(w, r, "/certs", http.StatusSeeOther)
		return
	}
	cfg := getConfig()
	r.ParseMultipartForm(32 << 20)

	certFile, certHeader, err := r.FormFile("cert")
	if err != nil {
		http.Error(w, "证书文件必填: "+err.Error(), http.StatusBadRequest)
		return
	}
	defer certFile.Close()

	keyFile, keyHeader, err := r.FormFile("key")
	if err != nil {
		http.Error(w, "密钥文件必填: "+err.Error(), http.StatusBadRequest)
		return
	}
	defer keyFile.Close()

	certPath := filepath.Join(cfg.CertDir, "server-cert.pem")
	keyPath := filepath.Join(cfg.CertDir, "server-key.pem")

	// Write cert
	certOut, err := os.Create(certPath)
	if err != nil {
		http.Error(w, "写入证书失败: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if _, err := io.Copy(certOut, certFile); err != nil {
		certOut.Close()
		http.Error(w, "复制证书数据失败: "+err.Error(), http.StatusInternalServerError)
		return
	}
	certOut.Close()
	os.Chmod(certPath, 0644)

	// Write key
	keyOut, err := os.Create(keyPath)
	if err != nil {
		http.Error(w, "写入密钥失败: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if _, err := io.Copy(keyOut, keyFile); err != nil {
		keyOut.Close()
		http.Error(w, "复制密钥数据失败: "+err.Error(), http.StatusInternalServerError)
		return
	}
	keyOut.Close()
	os.Chmod(keyPath, 0600)

	// Verify files
	certStat, _ := os.Stat(certPath)
	keyStat, _ := os.Stat(keyPath)
	if certStat == nil || certStat.Size() == 0 {
		http.Error(w, "证书文件写入后为空，上传可能失败", http.StatusInternalServerError)
		return
	}
	if keyStat == nil || keyStat.Size() == 0 {
		http.Error(w, "密钥文件写入后为空，上传可能失败", http.StatusInternalServerError)
		return
	}

	log.Printf("证书已上传: cert=%s (%d bytes), key=%s (%d bytes)",
		certHeader.Filename, certStat.Size(), keyHeader.Filename, keyStat.Size())

	// A manually uploaded certificate pauses ACME auto-renewal; re-issuing
	// through the Let's Encrypt section re-enables it.
	c := *getConfig()
	c.AcmeIssued = false
	setConfig(&c)

	// Reload ocserv to pick up new cert
	exec.Command("systemctl", "restart", "ocserv").Run()
	time.Sleep(2 * time.Second)

	http.Redirect(w, r, "/certs", http.StatusSeeOther)
}

// saveAcmeSettingsFromForm persists the Let's Encrypt form fields and returns
// the validated domain.
func saveAcmeSettingsFromForm(r *http.Request) (string, error) {
	cfg := getConfig()
	domain := normalizeDomain(r.FormValue("domain"))
	if domain != "" && !isValidDomain(domain) {
		return "", fmt.Errorf("域名格式无效: %s", domain)
	}
	cfg.AcmeDomain = domain
	cfg.AcmeEmail = strings.TrimSpace(r.FormValue("email"))

	mode := r.FormValue("challenge")
	if mode != "dns" {
		mode = "http"
	}
	cfg.AcmeChallenge = mode

	provider := r.FormValue("provider")
	if findDNSProvider(provider) == nil {
		provider = dnsProviders[0].ID
	}
	cfg.AcmeDNSProvider = provider

	creds := make(map[string]string)
	for _, p := range dnsProviders {
		for _, f := range p.Fields {
			if v := strings.TrimSpace(r.FormValue("env_" + f.Env)); v != "" {
				creds[f.Env] = v
			}
		}
	}
	cfg.AcmeDNSEnv = creds

	days := atoiDefault(r.FormValue("renew_days"), 30)
	if days < 1 {
		days = 1
	}
	if days > 60 {
		days = 60
	}
	cfg.AcmeRenewDays = days
	cfg.AcmeAutoRenew = r.FormValue("auto_renew") == "on"
	setConfig(cfg)
	return domain, nil
}

func handleAcmeSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Redirect(w, r, "/certs", http.StatusSeeOther)
		return
	}
	r.ParseForm()
	if _, err := saveAcmeSettingsFromForm(r); err != nil {
		http.Redirect(w, r, "/certs?err="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/certs?saved=1", http.StatusSeeOther)
}

func handleAcmeCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Redirect(w, r, "/certs", http.StatusSeeOther)
		return
	}
	r.ParseForm()
	domain, err := saveAcmeSettingsFromForm(r)
	if err == nil && domain == "" {
		err = fmt.Errorf("请先填写域名")
	}
	data := buildCertsData(getConfig(), r)
	if err != nil {
		data["Check"] = map[string]interface{}{"Err": err.Error()}
	} else {
		res := doDomainCheck(domain)
		data["Check"] = map[string]interface{}{
			"Domain":   res.Domain,
			"Resolved": strings.Join(res.Resolved, ", "),
			"ServerIP": res.ServerIP,
			"Match":    res.Match,
			"Err":      res.Err,
		}
	}
	renderPage(w, "certs.html", data)
}

func handleAcmeIssue(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Redirect(w, r, "/certs", http.StatusSeeOther)
		return
	}
	r.ParseForm()
	domain, err := saveAcmeSettingsFromForm(r)
	if err == nil && domain == "" {
		err = fmt.Errorf("请先填写域名")
	}
	cfg := getConfig()
	if err == nil && acmeChallenge(cfg) == "dns" && len(cfg.AcmeDNSEnv) == 0 {
		err = fmt.Errorf("DNS-01 模式需要填写 DNS 服务商 API 凭据")
	}
	if err == nil && !fileExists(acmeScriptPath(cfg)) {
		err = fmt.Errorf("未找到 acme.sh（%s），请重新运行 install.sh", acmeScriptPath(cfg))
	}
	if err == nil {
		taskCfg := *cfg
		if !startAcmeTask("issue", func() (string, error) {
			out, err := acmeIssueFlow(&taskCfg)
			if err == nil {
				c := *getConfig()
				c.AcmeIssued = true
				setConfig(&c)
			}
			return out, err
		}) {
			err = fmt.Errorf("已有证书任务正在执行，请稍候")
		}
	}
	if err != nil {
		http.Redirect(w, r, "/certs?err="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/certs?started=1", http.StatusSeeOther)
}

func handleAcmeRenew(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Redirect(w, r, "/certs", http.StatusSeeOther)
		return
	}
	r.ParseForm()
	domain, err := saveAcmeSettingsFromForm(r)
	if err == nil && domain == "" {
		err = fmt.Errorf("请先填写域名")
	}
	cfg := getConfig()
	if err == nil && !fileExists(acmeScriptPath(cfg)) {
		err = fmt.Errorf("未找到 acme.sh（%s），请重新运行 install.sh", acmeScriptPath(cfg))
	}
	if err == nil {
		taskCfg := *cfg
		if !startAcmeTask("renew", func() (string, error) {
			out, err := acmeRenewFlow(&taskCfg, true)
			if err == nil {
				c := *getConfig()
				c.AcmeIssued = true
				setConfig(&c)
			}
			return out, err
		}) {
			err = fmt.Errorf("已有证书任务正在执行，请稍候")
		}
	}
	if err != nil {
		http.Redirect(w, r, "/certs?err="+url.QueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/certs?started=1", http.StatusSeeOther)
}

func handleAcmeStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(acmeTask.snapshot())
}

// ============================================================
// Node Monitor
// ============================================================

func handleMonitor(w http.ResponseWriter, r *http.Request) {
	data := map[string]interface{}{"Active": "monitor"}
	renderPage(w, "monitor.html", data)
}

func handleMonitorJSON(w http.ResponseWriter, r *http.Request) {
	status := getNodeStatus()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(status)
}

func getNodeStatus() ServerStatus {
	s := ServerStatus{}
	if isOcservRunning() {
		s.Status = "running"
	} else {
		s.Status = "stopped"
	}
	s.TotalUsers = getOnlineUserCount()
	if rx, tx, ok := getOcservTraffic(); ok {
		s.TotalRx = rx
		s.TotalTx = tx
	} else {
		rx, tx := getSystemTraffic()
		s.TotalRx = rx
		s.TotalTx = tx
	}
	s.CPUUsage = getCPUUsage()
	s.MemUsage = getMemUsage()
	uptimeCmd := exec.Command("uptime")
	uptimeOut, err := uptimeCmd.Output()
	if err == nil {
		s.Uptime = strings.TrimSpace(string(uptimeOut))
	}
	return s
}

func getCPUUsage() string {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return "N/A"
	}
	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		if strings.HasPrefix(line, "cpu ") {
			fields := strings.Fields(line)
			if len(fields) < 5 {
				break
			}
			var vals []int64
			for _, f := range fields[1:] {
				v, err := strconv.ParseInt(f, 10, 64)
				if err != nil {
					vals = nil
					break
				}
				vals = append(vals, v)
			}
			if len(vals) < 4 {
				break
			}
			idle := vals[3]
			total := int64(0)
			for _, v := range vals {
				total += v
			}
			if total <= 0 {
				break
			}
			used := float64(total-idle) / float64(total) * 100
			return fmt.Sprintf("%.0f%%", used)
		}
	}
	return "N/A"
}

func getMemUsage() string {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return "N/A"
	}
	var totalKB, availKB int64
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fmt.Sscanf(line, "MemTotal: %d kB", &totalKB)
		}
		if strings.HasPrefix(line, "MemAvailable:") {
			fmt.Sscanf(line, "MemAvailable: %d kB", &availKB)
		}
	}
	if totalKB <= 0 {
		return "N/A"
	}
	usedKB := totalKB - availKB
	usedPct := float64(usedKB) / float64(totalKB) * 100
	return fmt.Sprintf("%dMB / %dMB (%.0f%%)", usedKB/1024, totalKB/1024, usedPct)
}

func getOcservTraffic() (string, string, bool) {
	cmd := exec.Command("occtl", "-n", "show", "status")
	output, err := cmd.Output()
	if err != nil {
		return "", "", false
	}
	lines := strings.Split(string(output), "\n")
	var rx, tx string
	for _, line := range lines {
		lower := strings.ToLower(line)
		if strings.Contains(lower, "bytes") && strings.Contains(lower, "rx") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				rx = strings.TrimSpace(parts[1])
			}
		}
		if strings.Contains(lower, "bytes") && strings.Contains(lower, "tx") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				tx = strings.TrimSpace(parts[1])
			}
		}
	}
	if rx == "" && tx == "" {
		return "", "", false
	}
	return rx, tx, true
}

func getSystemTraffic() (string, string) {
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return "N/A", "N/A"
	}
	var rxBytes, txBytes int64
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Inter-") || strings.HasPrefix(line, "face") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) != 2 {
			continue
		}
		fields := strings.Fields(parts[1])
		if len(fields) < 16 {
			continue
		}
		iface := strings.TrimSpace(parts[0])
		if iface == "lo" {
			continue
		}
		rx, _ := strconv.ParseInt(fields[0], 10, 64)
		tx, _ := strconv.ParseInt(fields[8], 10, 64)
		rxBytes += rx
		txBytes += tx
	}
	return humanBytes(rxBytes), humanBytes(txBytes)
}

func humanBytes(v int64) string {
	const unit = 1024
	if v < unit {
		return fmt.Sprintf("%dB", v)
	}
	d := float64(v)
	exp := 0
	for d >= unit && exp < 5 {
		d /= unit
		exp++
	}
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	return fmt.Sprintf("%.1f%s", d, units[exp])
}

// ============================================================
// Logs
// ============================================================

func handleLogs(w http.ResponseWriter, r *http.Request) {
	data := map[string]interface{}{"Active": "logs"}
	renderPage(w, "logs.html", data)
}

func handleLogsJSON(w http.ResponseWriter, r *http.Request) {
	logType := r.URL.Query().Get("type")
	cfg := getConfig()
	var output string

	switch logType {
	case "configtest":
		cmd := exec.Command("ocserv", "-c", cfg.OcservConf, "-t")
		out, _ := cmd.CombinedOutput()
		output = string(out)
		if output == "" {
			output = "配置检测通过，无错误。"
		}
	case "logs":
		cmd := exec.Command("journalctl", "-u", "ocserv", "--no-pager", "-n", "50")
		out, err := cmd.Output()
		if err != nil {
			output = "无法读取日志: " + err.Error()
		} else {
			output = string(out)
		}
	case "conf":
		data, err := os.ReadFile(cfg.OcservConf)
		if err != nil {
			output = "无法读取配置文件: " + err.Error()
		} else {
			output = string(data)
		}
	case "radius":
		data, err := os.ReadFile(cfg.RadiusConf)
		if err != nil {
			output = "无法读取 RADIUS 配置: " + err.Error()
		} else {
			output = string(data)
		}
	case "radius_servers":
		data, err := os.ReadFile(cfg.RadiusServ)
		if err != nil {
			output = "无法读取 servers 文件: " + err.Error()
		} else {
			output = string(data)
		}
	case "dictionary":
		data, err := os.ReadFile("/etc/radiusclient/dictionary")
		if err != nil {
			output = "无法读取字典文件: " + err.Error()
		} else {
			output = string(data)
		}
	case "config_json":
		data, err := os.ReadFile(configPath)
		if err != nil {
			output = "无法读取 config.json: " + err.Error()
		} else {
			output = string(data)
		}
	default:
		output = "Unknown type"
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"output": output})
}

// ============================================================
// Local ocserv users
// ============================================================

func handleLocalUsers(w http.ResponseWriter, r *http.Request) {
	cfg := getConfig()
	data, _ := os.ReadFile(localPasswdPath(cfg))
	groups := listGroups(cfg.GroupDir)
	renderPage(w, "users.html", map[string]interface{}{
		"Active": "users",
		"Users":  strings.TrimSpace(string(data)),
		"Groups": groups,
	})
}

func groupNameExists(cfg *AppConfig, name string) bool {
	if name == "default" {
		return true
	}
	for _, g := range listGroups(cfg.GroupDir) {
		if g.Name == name {
			return true
		}
	}
	return false
}

func handleLocalUserSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Redirect(w, r, "/users", http.StatusSeeOther)
		return
	}
	r.ParseForm()
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	var selectedGroups []string
	for _, g := range r.Form["group"] {
		g = strings.TrimSpace(g)
		if g != "" {
			selectedGroups = append(selectedGroups, g)
		}
	}
	if !isValidName(username) || password == "" {
		http.Error(w, "Invalid username or empty password", http.StatusBadRequest)
		return
	}
	cfg := getConfig()
	if len(selectedGroups) == 0 {
		selectedGroups = []string{"default"}
	}
	for _, g := range selectedGroups {
		if !groupNameExists(cfg, g) {
			http.Error(w, "Group does not exist: "+g, http.StatusBadRequest)
			return
		}
	}
	groupValue := strings.Join(selectedGroups, ",")
	path := localPasswdPath(cfg)
	os.MkdirAll(filepath.Dir(path), 0755)
	// Note: ocpasswd 1.5.0 has no -u <username> option (-u means --unlock).
	// The username is a positional argument, e.g.:
	//   ocpasswd -c <file> -g <group> <username>
	cmd := exec.Command("ocpasswd", "-c", path, "-g", groupValue, username)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	// ocpasswd reads a single password line from stdin when not a tty.
	cmd.Stdin = strings.NewReader(password + "\n")
	if err := cmd.Run(); err != nil {
		http.Error(w, "Failed to create local user: "+strings.TrimSpace(stderr.String()), http.StatusInternalServerError)
		return
	}
	// ocserv workers run as an unprivileged user (run-as-user = nobody) and
	// must be able to read the passwd file for plain auth.
	os.Chmod(path, 0644)
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

func handleLocalUserDelete(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.URL.Query().Get("username"))
	if !isValidName(username) {
		http.Error(w, "Invalid username", http.StatusBadRequest)
		return
	}
	cfg := getConfig()
	path := localPasswdPath(cfg)
	data, _ := os.ReadFile(path)
	var kept []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, username+":") {
			continue
		}
		kept = append(kept, line)
	}
	_ = os.WriteFile(path, []byte(strings.Join(kept, "\n")), 0644)
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

// ============================================================
// Panel Settings
// ============================================================

func handleSettings(w http.ResponseWriter, r *http.Request) {
	cfg := getConfig()
	data := map[string]interface{}{
		"Active":           "settings",
		"User":             cfg.PanelUser,
		"Pass":             cfg.PanelPass,
		"Port":             cfg.PanelPort,
		"NasIdentifier":    cfg.NasIdentifier,
		"AuthMode":         cfg.AuthMode,
		"ShowDefaultGroup": cfg.ShowDefaultGroup,
		"Saved":            r.URL.Query().Get("saved") == "1",
	}
	renderPage(w, "settings.html", data)
}

func handleSettingsSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
		return
	}
	r.ParseForm()
	cfg := getConfig()
	cfg.PanelUser = r.FormValue("username")
	cfg.PanelPass = r.FormValue("password")
	cfg.PanelPort = atoiDefault(r.FormValue("port"), 8443)
	cfg.NasIdentifier = strings.TrimSpace(r.FormValue("nas_identifier"))
	if cfg.NasIdentifier == "" {
		cfg.NasIdentifier = strings.TrimSpace(cfg.DefaultIF)
	}
	mode := r.FormValue("auth_mode")
	if mode != "local" {
		mode = "radius"
	}
	cfg.AuthMode = mode
	cfg.ShowDefaultGroup = r.FormValue("show_default_group") == "on"
	if cfg.LocalPasswd == "" {
		cfg.LocalPasswd = "/etc/ocserv/ocpasswd"
	}
	setConfig(cfg)
	writeOcservAuthMode(cfg.AuthMode)

	// Restart panel in background
	go func() {
		time.Sleep(1 * time.Second)
		exec.Command("systemctl", "restart", "ocserv-panel").Run()
	}()

	http.Redirect(w, r, "/settings?saved=1", http.StatusSeeOther)
}

// ============================================================
// Ocserv Control
// ============================================================

func handleOcservStart(w http.ResponseWriter, r *http.Request) {
	exec.Command("systemctl", "start", "ocserv").Run()
	time.Sleep(1 * time.Second)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func handleOcservStop(w http.ResponseWriter, r *http.Request) {
	exec.Command("systemctl", "stop", "ocserv").Run()
	time.Sleep(1 * time.Second)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func handleOcservRestart(w http.ResponseWriter, r *http.Request) {
	exec.Command("systemctl", "restart", "ocserv").Run()
	time.Sleep(2 * time.Second)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func handleOcservReload(w http.ResponseWriter, r *http.Request) {
	reloadOcserv()
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func reloadOcserv() {
	exec.Command("occtl", "reload").Run()
}

func localPasswdPath(cfg *AppConfig) string {
	if cfg.LocalPasswd != "" {
		return cfg.LocalPasswd
	}
	return "/etc/ocserv/ocpasswd"
}

func writeOcservAuthMode(mode string) {
	cfg := getConfig()
	if mode != "local" {
		mode = "radius"
	}
	data, err := os.ReadFile(cfg.OcservConf)
	if err != nil {
		return
	}
	content := string(data)
	var newAuth string
	if mode == "local" {
		newAuth = fmt.Sprintf("plain[passwd=%s]", localPasswdPath(cfg))
	} else {
		// No groupconfig=true — see writeOcservSettings: it would switch
		// supplemental config to 'radius' and disable local group files.
		newAuth = fmt.Sprintf("radius[config=%s,nas-identifier=%s]", cfg.RadiusConf, cfg.NasIdentifier)
	}
	// Replace whatever auth line exists (exact-match replacement is fragile:
	// e.g. install.sh writes radius without groupconfig/nas-identifier, so the
	// old string-replace silently did nothing and the mode never switched).
	authLineRe := regexp.MustCompile(`(?m)^[ \t]*auth[ \t]*=[ \t]*"[^"\r\n]*"[ \t]*\r?\n`)
	if authLineRe.MatchString(content) {
		content = authLineRe.ReplaceAllString(content, fmt.Sprintf("auth = \"%s\"\n", newAuth))
	} else {
		content = fmt.Sprintf("auth = \"%s\"\n%s", newAuth, content)
	}
	configPerGroupLine := fmt.Sprintf("config-per-group = %s", cfg.GroupDir)
	if !strings.Contains(content, configPerGroupLine) {
		content += "\n" + configPerGroupLine + "\n"
	}
	_ = os.WriteFile(cfg.OcservConf, []byte(content), 0644)
	// Regenerate the select-group block (honours ShowDefaultGroup) and restart
	// ocserv so both the auth mode and dropdown changes take effect.
	updateSelectGroup()
}

// updateSelectGroup writes group config files and updates ocserv.conf
// to include all available groups in select-group lines. The RADIUS Class
// attribute (OU=group) picks the group; select-group is still needed for
// the client to show the group dropdown.
func updateSelectGroup() {
	cfg := getConfig()
	groups := listGroups(cfg.GroupDir)

	// Build select-group lines. The fixed "default[默认组]" entry is optional
	// (panel setting); group files always appear.
	var lines []string
	if cfg.ShowDefaultGroup {
		lines = append(lines, "select-group = default[默认组]")
	}
	for _, g := range groups {
		if g.Name == "default" && cfg.ShowDefaultGroup {
			// avoid a duplicate entry next to the fixed one
			continue
		}
		lines = append(lines, fmt.Sprintf("select-group = %s[%s]", g.Name, g.DisplayName))
	}

	selectGroupBlock := strings.Join(lines, "\n")

	// Read current ocserv.conf
	confPath := cfg.OcservConf
	data, err := os.ReadFile(confPath)
	if err != nil {
		log.Printf("updateSelectGroup: cannot read %s: %v", confPath, err)
		return
	}
	content := string(data)

	// Remove existing select-group lines
	var newLines []string
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "select-group =") ||
			strings.HasPrefix(strings.TrimSpace(line), "default-select-group") ||
			strings.HasPrefix(strings.TrimSpace(line), "auto-select-group") {
			continue
		}
		newLines = append(newLines, line)
	}
	content = strings.Join(newLines, "\n")

	// Insert select-group block after config-per-group line
	configPerGroupLine := fmt.Sprintf("config-per-group = %s", cfg.GroupDir)
	if selectGroupBlock != "" {
		if strings.Contains(content, configPerGroupLine) {
			content = strings.Replace(content, configPerGroupLine, configPerGroupLine+"\n"+selectGroupBlock, 1)
		} else {
			// Fallback: insert before Cisco compat section
			content = strings.Replace(content, "# === Cisco compat ===", selectGroupBlock+"\n\n# === Cisco compat ===", 1)
		}
	}

	// Write updated config
	if err := os.WriteFile(confPath, []byte(content), 0644); err != nil {
		log.Printf("updateSelectGroup: cannot write %s: %v", confPath, err)
		return
	}

	log.Printf("select-group updated: %d groups", len(lines))

	// Restart ocserv to apply changes
	exec.Command("systemctl", "restart", "ocserv").Run()
}

func isOcservRunning() bool {
	cmd := exec.Command("systemctl", "is-active", "ocserv")
	output, err := cmd.Output()
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(output)) == "active"
}

func getOcservStatus() string {
	if isOcservRunning() {
		return "running"
	}
	return "stopped"
}

// ============================================================
// Helpers
// ============================================================

func atoiDefault(s string, def int) int {
	s = strings.TrimSpace(s)
	if s == "" {
		return def
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return v
}

func getIntFromConfig(content, key string, def int) int {
	re := regexp.MustCompile(fmt.Sprintf(`(?m)^%s\s*=\s*(\d+)`, regexp.QuoteMeta(key)))
	m := re.FindStringSubmatch(content)
	if m != nil {
		v, err := strconv.Atoi(m[1])
		if err == nil {
			return v
		}
	}
	return def
}

func getStrFromConfig(content, key, def string) string {
	re := regexp.MustCompile(fmt.Sprintf(`(?m)^%s\s*=\s*(.+)`, regexp.QuoteMeta(key)))
	m := re.FindStringSubmatch(content)
	if m != nil {
		val := strings.TrimSpace(m[1])
		val = strings.Trim(val, `"`)
		return val
	}
	return def
}

func isValidName(name string) bool {
	matched, _ := regexp.MatchString(`^[a-zA-Z0-9_-]+$`, name)
	return matched
}

func isValidIP(ip string) bool {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 || v > 255 {
			return false
		}
	}
	return true
}

func isValidDomain(domain string) bool {
	matched, _ := regexp.MatchString(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`, domain)
	return matched
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// avoid unused import
var _ = html.EscapeString
