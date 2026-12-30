package certs

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-acme/lego/v4/challenge/dns01"
)

// InternalDNSProvider fulfills ACME DNS-01 challenges (including *.wildcard domains) directly
// through UltraPanel's own authoritative DNS zone engine.
type InternalDNSProvider struct {
	SetTXT func(ctx context.Context, fqdn, value string, remove bool) error
}

func challengeTXTInfo(domain, keyAuth string) dns01.ChallengeInfo {
	clean := strings.TrimPrefix(strings.TrimSpace(domain), "*.")
	return dns01.GetChallengeInfo(clean, keyAuth)
}

func (p InternalDNSProvider) Present(domain, _, keyAuth string) error {
	if p.SetTXT == nil {
		return errors.New("certs: InternalDNSProvider.SetTXT is nil")
	}
	info := challengeTXTInfo(domain, keyAuth)
	return p.SetTXT(context.Background(), info.EffectiveFQDN, info.Value, false)
}

func (p InternalDNSProvider) CleanUp(domain, _, keyAuth string) error {
	if p.SetTXT == nil {
		return nil
	}
	info := challengeTXTInfo(domain, keyAuth)
	return p.SetTXT(context.Background(), info.EffectiveFQDN, info.Value, true)
}

// CloudflareProvider fulfills ACME DNS-01 wildcard challenges using the Cloudflare API v4
// with a scoped Zone DNS Edit API Token and pure Go net/http (zero third-party SDK).
type CloudflareProvider struct {
	APIToken   string
	BaseURL    string // empty defaults to https://api.cloudflare.com/client/v4
	HTTPClient *http.Client
}

func (p CloudflareProvider) baseURL() string {
	if p.BaseURL != "" {
		return strings.TrimRight(p.BaseURL, "/")
	}
	return "https://api.cloudflare.com/client/v4"
}

func (p CloudflareProvider) client() *http.Client {
	if p.HTTPClient != nil {
		return p.HTTPClient
	}
	return &http.Client{Timeout: 15 * time.Second}
}

func (p CloudflareProvider) cfReq(ctx context.Context, method, path string, body any, dst any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.baseURL()+path, r)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.APIToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("cloudflare %s %s: status %d: %s", method, path, resp.StatusCode, string(raw))
	}
	if dst != nil {
		return json.Unmarshal(raw, dst)
	}
	return nil
}

func (p CloudflareProvider) findZoneID(ctx context.Context, fqdn string) (string, error) {
	labels := strings.Split(strings.TrimSuffix(fqdn, "."), ".")
	for i := 0; i <= len(labels)-2; i++ {
		zone := strings.Join(labels[i:], ".")
		var res struct {
			Success bool `json:"success"`
			Result  []struct {
				ID string `json:"id"`
			} `json:"result"`
		}
		if err := p.cfReq(ctx, http.MethodGet, "/zones?name="+url.QueryEscape(zone), nil, &res); err != nil {
			return "", err
		}
		if len(res.Result) > 0 {
			return res.Result[0].ID, nil
		}
	}
	return "", fmt.Errorf("cloudflare: zone not found for %s", fqdn)
}

func (p CloudflareProvider) Present(domain, _, keyAuth string) error {
	if p.APIToken == "" {
		return errors.New("cloudflare: APIToken is required")
	}
	info := challengeTXTInfo(domain, keyAuth)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	zid, err := p.findZoneID(ctx, info.EffectiveFQDN)
	if err != nil {
		return err
	}
	payload := map[string]any{
		"type":    "TXT",
		"name":    strings.TrimSuffix(info.EffectiveFQDN, "."),
		"content": info.Value,
		"ttl":     120,
	}
	return p.cfReq(ctx, http.MethodPost, "/zones/"+url.PathEscape(zid)+"/dns_records", payload, nil)
}

func (p CloudflareProvider) CleanUp(domain, _, keyAuth string) error {
	if p.APIToken == "" {
		return nil
	}
	info := challengeTXTInfo(domain, keyAuth)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	zid, err := p.findZoneID(ctx, info.EffectiveFQDN)
	if err != nil {
		return err
	}
	name := strings.TrimSuffix(info.EffectiveFQDN, ".")
	var res struct {
		Result []struct {
			ID      string `json:"id"`
			Content string `json:"content"`
		} `json:"result"`
	}
	if err := p.cfReq(ctx, http.MethodGet, "/zones/"+url.PathEscape(zid)+"/dns_records?type=TXT&name="+url.QueryEscape(name), nil, &res); err != nil {
		return err
	}
	for _, r := range res.Result {
		if strings.Trim(r.Content, `"`) == info.Value {
			if err := p.cfReq(ctx, http.MethodDelete, "/zones/"+url.PathEscape(zid)+"/dns_records/"+url.PathEscape(r.ID), nil, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// Route53Provider fulfills ACME DNS-01 challenges via Amazon Route 53 using pure Go AWS SigV4.
type Route53Provider struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	HostedZoneID    string
	Endpoint        string // empty defaults to https://route53.amazonaws.com
	HTTPClient      *http.Client
}

func (p Route53Provider) endpoint() string {
	if p.Endpoint != "" {
		return strings.TrimRight(p.Endpoint, "/")
	}
	return "https://route53.amazonaws.com"
}

func (p Route53Provider) client() *http.Client {
	if p.HTTPClient != nil {
		return p.HTTPClient
	}
	return &http.Client{Timeout: 15 * time.Second}
}

func (p Route53Provider) Present(domain, _, keyAuth string) error {
	return p.changeTXT(domain, keyAuth, "UPSERT")
}

func (p Route53Provider) CleanUp(domain, _, keyAuth string) error {
	return p.changeTXT(domain, keyAuth, "DELETE")
}

type route53ChangeReq struct {
	XMLName     xml.Name `xml:"ChangeResourceRecordSetsRequest"`
	Xmlns       string   `xml:"xmlns,attr"`
	ChangeBatch struct {
		Changes struct {
			Change struct {
				Action            string `xml:"Action"`
				ResourceRecordSet struct {
					Name            string `xml:"Name"`
					Type            string `xml:"Type"`
					TTL             int    `xml:"TTL"`
					ResourceRecords struct {
						ResourceRecord struct {
							Value string `xml:"Value"`
						} `xml:"ResourceRecord"`
					} `xml:"ResourceRecords"`
				} `xml:"ResourceRecordSet"`
			} `xml:"Change"`
		} `xml:"Changes"`
	} `xml:"ChangeBatch"`
}

func (p Route53Provider) changeTXT(domain, keyAuth, action string) error {
	if p.AccessKeyID == "" || p.SecretAccessKey == "" || p.HostedZoneID == "" {
		return errors.New("route53: AccessKeyID, SecretAccessKey, and HostedZoneID are required")
	}
	info := challengeTXTInfo(domain, keyAuth)
	var body route53ChangeReq
	body.Xmlns = "https://route53.amazonaws.com/doc/2013-04-01/"
	c := &body.ChangeBatch.Changes.Change
	c.Action = action
	c.ResourceRecordSet.Name = dns01.ToFqdn(strings.TrimSuffix(info.EffectiveFQDN, "."))
	c.ResourceRecordSet.Type = "TXT"
	c.ResourceRecordSet.TTL = 60
	c.ResourceRecordSet.ResourceRecords.ResourceRecord.Value = `"` + info.Value + `"`

	rawXML, err := xml.Marshal(body)
	if err != nil {
		return err
	}
	zoneID := strings.TrimPrefix(p.HostedZoneID, "/hostedzone/")
	reqURL := p.endpoint() + "/2013-04-01/hostedzone/" + url.PathEscape(zoneID) + "/rrset/"

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(rawXML))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/xml")
	signAWSv4(req, rawXML, p.AccessKeyID, p.SecretAccessKey, p.SessionToken, "us-east-1", "route53", time.Now().UTC())

	resp, err := p.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		out, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("route53 %s: status %d: %s", action, resp.StatusCode, string(out))
	}
	return nil
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

func signAWSv4(req *http.Request, payload []byte, accessKey, secretKey, sessionToken, region, service string, now time.Time) {
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	payloadSum := sha256.Sum256(payload)
	payloadHash := hex.EncodeToString(payloadSum[:])

	req.Header.Set("Host", req.URL.Host)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", sessionToken)
	}

	signedHdrs := "host;x-amz-content-sha256;x-amz-date"
	canonicalHdrs := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n",
		req.URL.Host, payloadHash, amzDate)
	if sessionToken != "" {
		signedHdrs += ";x-amz-security-token"
		canonicalHdrs += fmt.Sprintf("x-amz-security-token:%s\n", sessionToken)
	}
	canonicalReq := strings.Join([]string{
		req.Method,
		req.URL.EscapedPath(),
		req.URL.RawQuery,
		canonicalHdrs,
		signedHdrs,
		payloadHash,
	}, "\n")
	reqSum := sha256.Sum256([]byte(canonicalReq))
	scope := dateStamp + "/" + region + "/" + service + "/aws4_request"
	strToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(reqSum[:])

	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(kSigning, strToSign))

	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, scope, signedHdrs, sig))
}
