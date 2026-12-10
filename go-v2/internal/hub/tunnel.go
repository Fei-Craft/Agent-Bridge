package hub

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/config"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/proc"
)

var (
	tunnelNameRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	tryCloudflareRe = regexp.MustCompile(`https://([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.trycloudflare\.com)(?:$|[\s|/"'])`)
)

func extractTryCloudflareURL(line string) string {
	m := tryCloudflareRe.FindStringSubmatch(line)
	if len(m) < 2 {
		return ""
	}
	host := strings.ToLower(m[1])
	if host == "api.trycloudflare.com" {
		return ""
	}
	return "https://" + m[1]
}

// RunTunnel launches the official `cloudflared` binary pointing ONLY at the separate
// Remote Gateway loopback port and registers the discovered HTTPS public URL with the Hub.
func RunTunnel(ctx context.Context, client *Client, name, publicURL string, out io.Writer) error {
	exe := proc.ResolveExecutable("cloudflared")
	if exe == "" {
		return errors.New("cloudflared is not installed; install the official Cloudflare release binary first")
	}
	status := client.Call(ctx, "get_remote_status", nil)
	if ok, _ := status["ok"].(bool); !ok || !optBool(status["enabled"]) {
		return errors.New("enable the separate remote gateway before starting a tunnel")
	}
	rawHost, _ := status["host"].(string)
	if !config.IsLoopbackHost(rawHost) {
		return errors.New("remote gateway host must be loopback before starting a tunnel")
	}
	port := int(toFloat(status["port"]))
	if port < 1 || port > 65535 {
		return errors.New("remote gateway port is invalid")
	}
	host := rawHost
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	args := []string{"tunnel", "--url", fmt.Sprintf("http://%s:%d", host, port)}
	if name != "" {
		if !tunnelNameRe.MatchString(name) {
			return errors.New("invalid tunnel name")
		}
		args = append(args, "run", name)
	}
	cmd := exec.Command(exe, args...)
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw
	mp, err := proc.StartManaged(cmd)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return err
	}
	go func() {
		<-mp.Done()
		_ = pw.Close()
	}()
	stopWatch := context.AfterFunc(ctx, func() {
		mp.Reap(5 * time.Second)
	})
	configured := false
	defer func() {
		stopWatch()
		if !mp.Exited() {
			mp.Reap(5 * time.Second)
		}
		_ = pr.Close()
		if configured {
			clearCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = client.Call(clearCtx, "clear_remote_public_url", nil)
			cancel()
		}
	}()

	if publicURL != "" {
		res := client.Call(ctx, "set_remote_public_url", map[string]any{"public_url": publicURL})
		if ok, _ := res["ok"].(bool); !ok {
			return errors.New("hub rejected tunnel public_url")
		}
		configured = true
		if out != nil {
			fmt.Fprintf(out, "Remote gateway tunnel URL configured: %s\n", res["public_url"])
		}
	}

	br := bufio.NewReader(pr)
	for {
		line, rerr := proc.ReadLineUnlimited(br)
		// M13: only scrape quick-tunnel trycloudflare URLs when no named tunnel is used.
		if len(line) > 0 && !configured && name == "" {
			if m := extractTryCloudflareURL(string(line)); m != "" {
				res := client.Call(ctx, "set_remote_public_url", map[string]any{"public_url": m})
				if ok, _ := res["ok"].(bool); !ok {
					return errors.New("hub rejected tunnel public_url")
				}
				configured = true
				if out != nil {
					fmt.Fprintf(out, "Remote gateway tunnel URL configured: %s\n", m)
				}
			}
		}
		if rerr != nil {
			break
		}
	}
	<-mp.Done()
	if ctx.Err() != nil {
		return nil
	}
	code := mp.ExitCode()
	if (code != nil && *code != 0) || !configured {
		return errors.New("cloudflared exited or did not publish a tunnel URL; named tunnels may need --public-url")
	}
	return nil
}
