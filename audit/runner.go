package audit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const RunnerVersion = "artex-http-local/v1"
const MaxResponseBytes = 256 << 10
const MaxRequestBytes = 128 << 10

type Exchange struct {
	Role       string      `json:"role"`
	Request    Request     `json:"request"`
	Status     int         `json:"status"`
	Headers    http.Header `json:"headers"`
	BodyBase64 string      `json:"body_base64"`
	BodySHA256 string      `json:"body_sha256"`
	Truncated  bool        `json:"truncated"`
	Error      string      `json:"error,omitempty"`
}

type Execution struct {
	Runner        string     `json:"runner"`
	CaseHash      string     `json:"case_sha256"`
	PoCHash       string     `json:"poc_sha256"`
	Target        string     `json:"target"`
	TargetBinding string     `json:"target_source_binding"`
	StartedAt     string     `json:"started_at"`
	FinishedAt    string     `json:"finished_at"`
	Outcome       string     `json:"outcome"`
	Reason        string     `json:"reason"`
	Exchanges     []Exchange `json:"exchanges"`
	Limitations   []string   `json:"limitations"`
	Signature     string     `json:"signature,omitempty"`
}

// RunHTTP is called by the operator's CLI, never exposed as an agent tool or
// server action. It contacts only an explicitly provided loopback IP origin.
func RunHTTP(ctx context.Context, c *Case, target string) (*Execution, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if c.Assess().State != "poc_generated" {
		return nil, fmt.Errorf("证据或 PoC 不完整，请先修复质量缺口")
	}
	if c.PoC == nil || c.PoC.Kind != "http" || c.PoC.HTTP == nil {
		return nil, fmt.Errorf("本地运行器仅支持结构化 HTTP PoC")
	}
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("目标必须是明确的本地 HTTP origin")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("本地验证只允许回环 IP，不解析域名")
	}
	p := c.PoC.HTTP
	if !validHTTPContract(p) {
		return nil, fmt.Errorf("HTTP PoC 的请求或成功判据无效")
	}
	for _, r := range []Request{p.Baseline, p.Attack} {
		var size = len(r.Body) + len(r.Path)
		for k, v := range r.Headers {
			size += len(k) + len(v)
		}
		if size > MaxRequestBytes {
			return nil, fmt.Errorf("PoC 请求及头部超过大小上限")
		}
		parsed, err := url.Parse(r.Path)
		if err != nil || !strings.HasPrefix(r.Path, "/") || strings.HasPrefix(r.Path, "//") || parsed.IsAbs() || parsed.Host != "" || parsed.Fragment != "" || strings.TrimSpace(r.Method) == "" {
			return nil, fmt.Errorf("PoC 请求必须使用当前 origin 内的绝对路径和明确方法")
		}
		for k := range r.Headers {
			if strings.EqualFold(k, "Host") {
				return nil, fmt.Errorf("PoC 不可覆盖目标 Host")
			}
		}
	}
	e := &Execution{Runner: RunnerVersion, CaseHash: Digest(c), PoCHash: Digest(c.PoC), Target: strings.TrimSuffix(target, "/"), StartedAt: time.Now().UTC().Format(time.RFC3339Nano), Exchanges: []Exchange{}, Limitations: []string{"只验证显式成功判据与阴性对照；漏洞语义仍需独立复核", "请求由操作员在本地复现环境执行；未证明生产部署同样受影响"}}
	e.TargetBinding = "unverified"
	e.Limitations = append(e.Limitations, "未核验此端口的运行进程是否由该源码构建；契约摘要仅绑定被引用的源码和 PoC")
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, DisableCompression: true, MaxResponseHeaderBytes: 32 << 10}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	for i, r := range []Request{p.Baseline, p.Attack} {
		x := Exchange{Role: []string{"baseline", "proof"}[i], Request: r, Headers: http.Header{}}
		req, err := http.NewRequestWithContext(ctx, r.Method, e.Target+r.Path, strings.NewReader(r.Body))
		if err == nil {
			for k, v := range r.Headers {
				req.Header.Set(k, v)
			}
			var resp *http.Response
			resp, err = client.Do(req)
			if err == nil {
				x.Status = resp.StatusCode
				x.Headers = resp.Header.Clone()
				var body []byte
				body, err = io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
				resp.Body.Close()
				x.Truncated = len(body) > MaxResponseBytes
				if x.Truncated {
					body = body[:MaxResponseBytes]
				}
				x.BodyBase64 = base64.StdEncoding.EncodeToString(body)
				h := sha256.Sum256(body)
				x.BodySHA256 = hex.EncodeToString(h[:])
			}
		}
		if err != nil {
			x.Error = err.Error()
		}
		e.Exchanges = append(e.Exchanges, x)
		if err != nil || x.Truncated {
			break
		}
	}
	e.FinishedAt = time.Now().UTC().Format(time.RFC3339Nano)
	e.Outcome, e.Reason = Evaluate(p, e.Exchanges)
	return e, nil
}

func Evaluate(p *HTTPPoC, xs []Exchange) (string, string) {
	if p == nil || len(xs) != 2 {
		return "blocked", "缺少完整的基线和攻击观测"
	}
	for _, x := range xs {
		if x.Error != "" || x.Truncated {
			return "blocked", "请求失败或原始响应被截断，不能确认复现"
		}
		raw, err := base64.StdEncoding.DecodeString(x.BodyBase64)
		h := sha256.Sum256(raw)
		if err != nil || hex.EncodeToString(h[:]) != x.BodySHA256 {
			return "blocked", "原始响应正文缺失或摘要不一致"
		}
	}
	if xs[0].Role != "baseline" || xs[1].Role != "proof" || !validResponseOracle(p) {
		return "blocked", "观测顺序或成功判据无效"
	}
	baseline, _ := base64.StdEncoding.DecodeString(xs[0].BodyBase64)
	proof, _ := base64.StdEncoding.DecodeString(xs[1].BodyBase64)
	baselineMatch, baselineErr := responseMatches(p, baseline)
	proofMatch, proofErr := responseMatches(p, proof)
	if baselineErr != nil || proofErr != nil {
		return "blocked", "响应无法按指定结构化判据解析，不能确认复现"
	}
	if xs[0].Status == p.BaselineStatus && xs[1].Status == p.AttackStatus && !baselineMatch && proofMatch {
		return "oracle_matched", "攻击观测满足指定判据且阴性对照未出现成功标记；漏洞语义仍需独立复核"
	}
	return "not_reproduced", "观测未同时满足成功判据与阴性对照；不代表漏洞不存在"
}

func SignExecution(e *Execution, key string) error {
	if len(key) < 32 {
		return errors.New("执行签名密钥至少需要 32 字节")
	}
	e.Signature = ""
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(Digest(e)))
	e.Signature = hex.EncodeToString(mac.Sum(nil))
	return nil
}

// VerifyExecution accepts only operator-signed observations for this exact case.
// Model tools cannot import execution records or supply a signing key.
func VerifyExecution(e Execution, c *Case, key string) error {
	sig, err := hex.DecodeString(e.Signature)
	if err != nil || len(key) < 32 {
		return errors.New("未配置执行签名密钥或签名无效")
	}
	e.Signature = ""
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(Digest(e)))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return errors.New("执行记录签名不匹配")
	}
	if e.Runner != RunnerVersion || e.TargetBinding != "unverified" || e.CaseHash != Digest(c) || e.PoCHash != Digest(c.PoC) || c.PoC == nil || c.PoC.HTTP == nil {
		return errors.New("执行记录与当前漏洞、源码或 PoC 版本不匹配")
	}
	start, a := time.Parse(time.RFC3339Nano, e.StartedAt)
	end, b := time.Parse(time.RFC3339Nano, e.FinishedAt)
	if a != nil || b != nil || end.Before(start) {
		return errors.New("执行时间无效")
	}
	if len(e.Exchanges) == 2 && (Digest(e.Exchanges[0].Request) != Digest(c.PoC.HTTP.Baseline) || Digest(e.Exchanges[1].Request) != Digest(c.PoC.HTTP.Attack)) {
		return errors.New("执行请求与 PoC 不一致")
	}
	outcome, reason := Evaluate(c.PoC.HTTP, e.Exchanges)
	if e.Outcome != outcome || e.Reason != reason {
		return errors.New("执行结论与原始观测不一致")
	}
	return nil
}
