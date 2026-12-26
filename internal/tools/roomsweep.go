package tools

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type RoomSweepRequest struct {
	Subnet string `json:"subnet"`
}

type OpenPort struct {
	Port    int    `json:"port"`
	Service string `json:"service"`
	Risk    string `json:"risk"`
}

type LANHost struct {
	IP        string     `json:"ip"`
	Hostname  string     `json:"hostname,omitempty"`
	MAC       string     `json:"mac,omitempty"`
	Vendor    string     `json:"vendor,omitempty"`
	IsLocal   bool       `json:"isLocal"`
	IsGateway bool       `json:"isGateway"`
	OpenPorts []OpenPort `json:"openPorts"`
	Alerts    []string   `json:"alerts,omitempty"`
}

type RouterCheck struct {
	Label  string `json:"label"`
	Status string `json:"status"` // "ok" | "warn" | "high"
	Detail string `json:"detail"`
}

type RoomSweepReport struct {
	Subnet       string        `json:"subnet"`
	LocalIP      string        `json:"localIP"`
	GatewayIP    string        `json:"gatewayIP,omitempty"`
	DurationMs   int64         `json:"durationMs"`
	Hosts        []LANHost     `json:"hosts"`
	RouterChecks []RouterCheck `json:"routerChecks"`
}

type portSpec struct {
	port    int
	service string
	risk    string
}

var sweepPorts = []portSpec{
	{22, "SSH", "info"},
	{23, "Telnet", "high"},
	{53, "DNS", "info"},
	{80, "HTTP", "warn"},
	{443, "HTTPS", "info"},
	{445, "SMB", "warn"},
	{548, "AFP", "info"},
	{554, "RTSP Camera", "warn"},
	{1900, "UPnP", "warn"},
	{3389, "RDP", "high"},
	{5000, "NAS / Admin", "info"},
	{8080, "HTTP Alt", "warn"},
	{8443, "HTTPS Alt", "info"},
}

var ouiVendors = map[string]string{
	"00:1A:11": "Google",
	"3C:5A:B4": "Google",
	"F4:F5:D8": "Google",
	"00:03:93": "Apple",
	"28:CF:DA": "Apple",
	"3C:07:54": "Apple",
	"A4:83:E7": "Apple",
	"D0:25:98": "Apple",
	"F0:18:98": "Apple",
	"B8:27:EB": "Raspberry Pi",
	"DC:A6:32": "Raspberry Pi",
	"E4:5F:01": "Raspberry Pi",
	"00:15:5D": "Microsoft",
	"18:E8:29": "Ubiquiti",
	"78:8A:20": "Ubiquiti",
	"F0:9F:C2": "Ubiquiti",
	"50:C7:BF": "TP-Link",
	"C0:25:E9": "TP-Link",
	"A0:63:91": "Netgear",
	"C4:04:15": "Netgear",
	"04:D4:C4": "ASUS",
	"2C:FD:A1": "ASUS",
	"44:65:0D": "Amazon",
	"FC:65:DE": "Amazon",
	"8C:F5:A3": "Samsung",
	"CC:07:AB": "Samsung",
	"00:1B:21": "Intel",
	"A4:4C:C8": "Dell",
}

type SweepProgress struct {
	Stage     string `json:"stage"`
	Detail    string `json:"detail"`
	Probed    int    `json:"probed"`
	Total     int    `json:"total"`
	Found     int    `json:"found"`
	ElapsedMs int64  `json:"elapsedMs"`
}

func DetectLocalNetwork() (string, string) {
	return detectLocalSubnet()
}

func RunRoomSweep(ctx context.Context, req RoomSweepRequest) (*RoomSweepReport, error) {
	return RunRoomSweepWithProgress(ctx, req, nil)
}

func RunRoomSweepWithProgress(ctx context.Context, req RoomSweepRequest, onProgress func(SweepProgress)) (*RoomSweepReport, error) {
	start := time.Now()
	localIP, defaultSubnet := detectLocalSubnet()

	targetSubnet := strings.TrimSpace(req.Subnet)
	if targetSubnet == "" {
		targetSubnet = defaultSubnet
	}
	if targetSubnet == "" {
		return nil, errors.New("no active local IPv4 network interface detected")
	}

	ip, ipNet, err := net.ParseCIDR(targetSubnet)
	if err != nil {
		// Allow plain IP input and treat as /24
		parsed := net.ParseIP(targetSubnet)
		if parsed == nil || parsed.To4() == nil {
			return nil, errors.New("enter a valid LAN subnet such as 192.168.1.0/24")
		}
		v4 := parsed.To4()
		targetSubnet = fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
		ip, ipNet, err = net.ParseCIDR(targetSubnet)
		if err != nil {
			return nil, err
		}
	}
	if ip.To4() == nil {
		return nil, errors.New("only IPv4 local subnets are supported")
	}
	if !isLocalLANIP(ip) {
		return nil, errors.New("Room Sweep only scans local LAN ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)")
	}

	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones < 24 {
		v4 := ip.To4()
		targetSubnet = fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
		_, ipNet, _ = net.ParseCIDR(targetSubnet)
	}

	emit := func(stage, detail string, probed, total, found int) {
		if onProgress != nil {
			onProgress(SweepProgress{
				Stage:     stage,
				Detail:    detail,
				Probed:    probed,
				Total:     total,
				Found:     found,
				ElapsedMs: time.Since(start).Milliseconds(),
			})
		}
	}

	ips := expandSubnetIPs(ipNet)
	totalIPs := len(ips)
	emit("arp", "Reading local ARP neighbor table", 0, totalIPs, 0)
	arpMap := readARPTable(ctx)
	emit("probe", fmt.Sprintf("Probing %d hosts across %d ports", totalIPs, len(sweepPorts)), 0, totalIPs, 0)

	// Cap concurrency for fast, gentle local probing
	const workers = 48
	type probeResult struct {
		ip        string
		mac       string
		openPorts []OpenPort
	}

	jobs := make(chan string, len(ips))
	for _, addr := range ips {
		jobs <- addr
	}
	close(jobs)

	var (
		mu          sync.Mutex
		progressMu  sync.Mutex
		results     []probeResult
		wg          sync.WaitGroup
		probedCount int32
		foundCount  int32
	)

	scanCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for targetIP := range jobs {
				if scanCtx.Err() != nil {
					return
				}
				mac := arpMap[targetIP]
				ports := probeHostPorts(scanCtx, targetIP)
				hit := false
				if len(ports) > 0 || mac != "" || targetIP == localIP {
					mu.Lock()
					results = append(results, probeResult{
						ip:        targetIP,
						mac:       mac,
						openPorts: ports,
					})
					mu.Unlock()
					atomic.AddInt32(&foundCount, 1)
					hit = true
				}
				p := int(atomic.AddInt32(&probedCount, 1))
				if onProgress != nil && (hit || p%8 == 0 || p == totalIPs) {
					f := int(atomic.LoadInt32(&foundCount))
					progressMu.Lock()
					emit("probe", fmt.Sprintf("Probed %d / %d hosts (%d live)", p, totalIPs, f), p, totalIPs, f)
					progressMu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	emit("resolve", "Resolving hostnames & router checks", totalIPs, totalIPs, len(results))

	// Refresh ARP after probes in case OS learned new neighbors
	freshARP := readARPTable(ctx)
	for k, v := range freshARP {
		if _, ok := arpMap[k]; !ok {
			arpMap[k] = v
		}
	}

	// Pick likely gateway (.1 or .254 in subnet)
	gatewayIP := ""
	netBase := ipNet.IP.To4()
	cand1 := fmt.Sprintf("%d.%d.%d.1", netBase[0], netBase[1], netBase[2])
	cand254 := fmt.Sprintf("%d.%d.%d.254", netBase[0], netBase[1], netBase[2])

	hosts := make([]LANHost, 0, len(results))
	for _, r := range results {
		mac := r.mac
		if mac == "" {
			mac = arpMap[r.ip]
		}
		isGw := r.ip == cand1 || (gatewayIP == "" && r.ip == cand254)
		if isGw && gatewayIP == "" {
			gatewayIP = r.ip
		}
		var alerts []string
		for _, p := range r.openPorts {
			switch p.Port {
			case 23:
				alerts = append(alerts, "Telnet (23) exposed — disable legacy plaintext admin")
			case 3389:
				alerts = append(alerts, "RDP (3389) open on LAN")
			case 445:
				alerts = append(alerts, "SMB (445) file sharing open")
			case 554:
				alerts = append(alerts, "RTSP (554) camera stream port open")
			case 1900:
				alerts = append(alerts, "UPnP (1900) active")
			}
		}
		hosts = append(hosts, LANHost{
			IP:        r.ip,
			Hostname:  reverseLookupShort(r.ip),
			MAC:       mac,
			Vendor:    lookupVendor(mac),
			IsLocal:   r.ip == localIP,
			IsGateway: isGw,
			OpenPorts: r.openPorts,
			Alerts:    alerts,
		})
	}

	sort.Slice(hosts, func(i, j int) bool {
		return ipToUint32(hosts[i].IP) < ipToUint32(hosts[j].IP)
	})

	routerChecks := buildRouterChecks(hosts, gatewayIP)

	return &RoomSweepReport{
		Subnet:       ipNet.String(),
		LocalIP:      localIP,
		GatewayIP:    gatewayIP,
		DurationMs:   time.Since(start).Milliseconds(),
		Hosts:        hosts,
		RouterChecks: routerChecks,
	}, nil
}

func detectLocalSubnet() (string, string) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || !isLocalLANIP(v4) {
				continue
			}
			subnet := fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
			return v4.String(), subnet
		}
	}
	return "", ""
}

func isLocalLANIP(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	if v4[0] == 10 {
		return true
	}
	if v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31 {
		return true
	}
	if v4[0] == 192 && v4[1] == 168 {
		return true
	}
	return false
}

func expandSubnetIPs(ipNet *net.IPNet) []string {
	base := ipNet.IP.To4()
	if base == nil {
		return nil
	}
	ones, _ := ipNet.Mask.Size()
	hostCount := 1 << uint(32-ones)
	if hostCount > 256 {
		hostCount = 256
	}
	start := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	ips := make([]string, 0, hostCount)
	for i := 1; i < hostCount-1; i++ {
		val := start + uint32(i)
		ips = append(ips, fmt.Sprintf("%d.%d.%d.%d", byte(val>>24), byte(val>>16), byte(val>>8), byte(val)))
	}
	return ips
}

func probeHostPorts(ctx context.Context, ip string) []OpenPort {
	var open []OpenPort
	dialer := net.Dialer{Timeout: 180 * time.Millisecond}
	for _, spec := range sweepPorts {
		if ctx.Err() != nil {
			break
		}
		conn, err := dialer.DialContext(ctx, "tcp", fmt.Sprintf("%s:%d", ip, spec.port))
		if err == nil {
			_ = conn.Close()
			open = append(open, OpenPort{
				Port:    spec.port,
				Service: spec.service,
				Risk:    spec.risk,
			})
		}
	}
	return open
}

func buildRouterChecks(hosts []LANHost, gatewayIP string) []RouterCheck {
	var gw *LANHost
	for i := range hosts {
		if hosts[i].IP == gatewayIP {
			gw = &hosts[i]
			break
		}
	}
	if gw == nil {
		return []RouterCheck{
			{Label: "Gateway status", Status: "ok", Detail: "No exposed gateway ports detected on this subnet"},
		}
	}

	portSet := make(map[int]bool, len(gw.OpenPorts))
	for _, p := range gw.OpenPorts {
		portSet[p.Port] = true
	}

	var checks []RouterCheck
	if portSet[23] {
		checks = append(checks, RouterCheck{Label: "Telnet admin", Status: "high", Detail: "Port 23 open on " + gw.IP + " — disable immediately"})
	} else {
		checks = append(checks, RouterCheck{Label: "Telnet admin", Status: "ok", Detail: "Closed on " + gw.IP})
	}
	if portSet[1900] {
		checks = append(checks, RouterCheck{Label: "UPnP discovery", Status: "warn", Detail: "Port 1900 open — disable UPnP if unused"})
	} else {
		checks = append(checks, RouterCheck{Label: "UPnP discovery", Status: "ok", Detail: "Not responding on TCP 1900"})
	}
	if portSet[80] && !portSet[443] {
		checks = append(checks, RouterCheck{Label: "Admin console TLS", Status: "warn", Detail: "HTTP (80) open without HTTPS (443)"})
	} else if portSet[443] {
		checks = append(checks, RouterCheck{Label: "Admin console TLS", Status: "ok", Detail: "HTTPS (443) available on " + gw.IP})
	}
	if portSet[445] {
		checks = append(checks, RouterCheck{Label: "Router SMB share", Status: "warn", Detail: "Port 445 exposed on router"})
	}
	return checks
}

var macRegex = regexp.MustCompile(`(?i)([0-9a-f]{1,2}[:-]){5}[0-9a-f]{1,2}`)
var ipRegex = regexp.MustCompile(`(d{1,3}.d{1,3}.d{1,3}.d{1,3})`)

func readARPTable(ctx context.Context) map[string]string {
	out := make(map[string]string)
	if runtime.GOOS == "linux" {
		if f, err := os.Open("/proc/net/arp"); err == nil {
			defer f.Close()
			sc := bufio.NewScanner(f)
			first := true
			for sc.Scan() {
				if first {
					first = false
					continue
				}
				fields := strings.Fields(sc.Text())
				if len(fields) >= 4 && fields[3] != "00:00:00:00:00:00" {
					out[fields[0]] = normalizeMAC(fields[3])
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}

	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "arp", "-a")
	b, err := cmd.Output()
	if err != nil {
		return out
	}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		line := sc.Text()
		ip := ipRegex.FindString(line)
		mac := macRegex.FindString(line)
		if ip != "" && mac != "" {
			norm := normalizeMAC(mac)
			if norm != "00:00:00:00:00:00" && norm != "FF:FF:FF:FF:FF:FF" {
				out[ip] = norm
			}
		}
	}
	return out
}

func normalizeMAC(mac string) string {
	mac = strings.ReplaceAll(strings.ToUpper(strings.TrimSpace(mac)), "-", ":")
	parts := strings.Split(mac, ":")
	if len(parts) != 6 {
		return mac
	}
	for i, p := range parts {
		if len(p) == 1 {
			parts[i] = "0" + p
		}
	}
	return strings.Join(parts, ":")
}

func lookupVendor(mac string) string {
	if len(mac) < 8 {
		return ""
	}
	if v, ok := ouiVendors[mac[:8]]; ok {
		return v
	}
	return ""
}

func reverseLookupShort(ip string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}

func ipToUint32(s string) uint32 {
	ip := net.ParseIP(s).To4()
	if ip == nil {
		return 0
	}
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}
