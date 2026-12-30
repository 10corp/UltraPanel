package webstack

import (
	"strings"
	"testing"
)

func TestSupportedPHPVersionsAndPHPIni(t *testing.T) {
	for _, v := range []string{"7.4", "8.0", "8.1", "8.2", "8.3", "8.4", "8.5", "8.6"} {
		if !ValidPHP(v) {
			t.Errorf("expected ValidPHP(%q) = true", v)
		}
		if got := OpenPanelPHPImage(v); got != "docker.io/openpanel/php-fpm:"+v {
			t.Errorf("OpenPanelPHPImage(%q) = %q", v, got)
		}
	}
	for _, v := range []string{"5.6", "7.0", "7.3", "8.7", "9.0"} {
		if ValidPHP(v) {
			t.Errorf("expected ValidPHP(%q) = false", v)
		}
	}

	p := DefaultPaths()
	off := false
	a := Account{
		ID:       "0190aaaa-0000-7000-8000-000000000001",
		UID:      100001,
		MemoryMB: 1024,
		PHPIni: PHPSettings{
			MemoryLimitMB:    512,
			MaxExecutionTime: 300,
			MaxInputVars:     5000,
			DisplayErrors:    true,
			Timezone:         "Asia/Dhaka",
			AllowURLFopen:    &off,
			EnableExec:       true,
		},
	}
	out, err := p.RenderPHPConf(a, "7.4")
	if err != nil {
		t.Fatalf("RenderPHPConf: %v", err)
	}
	s := string(out)
	for _, want := range []string{
		"php_admin_value[memory_limit] = 512M",
		"php_admin_value[max_execution_time] = 300",
		"php_admin_value[max_input_vars] = 5000",
		"php_admin_flag[display_errors] = On",
		"php_admin_value[date.timezone] = Asia/Dhaka",
		"php_admin_flag[allow_url_fopen] = Off",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("PHPConf missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "proc_open,") {
		t.Errorf("expected proc_open allowed when EnableExec=true")
	}

	a.PHPIni.MemoryLimitMB = 2048 // exceeds plan MemoryMB 1024
	if err := a.Validate(); err == nil {
		t.Fatal("expected Validate error when memory_limit_mb > MemoryMB")
	}
	a.PHPIni.MemoryLimitMB = 256
	a.PHPIni.Timezone = "UTC\nevil=1"
	if err := a.Validate(); err == nil {
		t.Fatal("expected Validate error on newline in timezone")
	}
}

func TestMultiScopePHPIniAndValidation(t *testing.T) {
	p := DefaultPaths()
	p.MySQLSocketDir = "/run/mysqld"
	a := Account{
		ID:       "0190aaaa-0000-7000-8000-000000000001",
		UID:      100001,
		MemoryMB: 1024,
		PlatformPHPGlobal: map[string]string{
			"default_socket_timeout": "90",
			"date.timezone":          "America/New_York",
		},
		PlatformPHPCLI: map[string]string{
			"opcache.enable_cli": "On",
		},
		PHPIni: PHPSettings{
			MemoryLimitMB: 256,
			Directives: map[string]string{
				"short_open_tag":  "On",
				"error_reporting": "E_ALL & ~E_DEPRECATED",
			},
		},
		PHPCLISettings: PHPSettings{
			MemoryLimitMB: 768,
			Directives: map[string]string{
				"max_execution_time": "0",
				"default_charset":    "UTF-8",
			},
		},
	}
	site := Site{
		ID:         "0190bbbb-0000-7000-8000-000000000002",
		AccountID:  a.ID,
		UID:        100002,
		Name:       "shop.example.com",
		Docroot:    "public_html",
		PHPVersion: "8.4",
		PHPIni: PHPSettings{
			MemoryLimitMB: 512,
			Directives: map[string]string{
				"upload_max_filesize": "200M",
				"post_max_size":       "210M",
				"short_open_tag":      "Off",
			},
		},
	}

	fpmConf, err := p.RenderPHPConfForSite(a, &site, "8.4")
	if err != nil {
		t.Fatalf("RenderPHPConfForSite: %v", err)
	}
	fpmStr := string(fpmConf)
	for _, want := range []string{
		"php_admin_value[memory_limit] = 512M\n",
		"php_admin_value[upload_max_filesize] = 200M\n",
		"php_admin_value[post_max_size] = 210M\n",
		"php_admin_value[date.timezone] = America/New_York\n",
		"php_admin_value[default_socket_timeout] = 90\n",
		"php_admin_flag[short_open_tag] = Off\n",
		"php_admin_value[error_reporting] = E_ALL & ~E_DEPRECATED\n",
	} {
		if !strings.Contains(fpmStr, want) {
			t.Errorf("fpmConf missing %q:\n%s", want, fpmStr)
		}
	}
	// CLI-only directives must NEVER leak into Web php-fpm.conf.
	for _, forbid := range []string{"opcache.enable_cli", "default_charset = UTF-8", "768M", "max_execution_time] = 0\n"} {
		if strings.Contains(fpmStr, forbid) {
			t.Errorf("CLI directive %q leaked into php-fpm.conf:\n%s", forbid, fpmStr)
		}
	}

	cliINI, fpmINI, err := p.RenderPHPINIFiles(a, &site, "8.4", nil)
	if err != nil {
		t.Fatalf("RenderPHPINIFiles: %v", err)
	}
	cliStr := string(cliINI)
	for _, want := range []string{
		"memory_limit = 768M\n",
		"max_execution_time = 0\n",
		"default_charset = UTF-8\n",
		"opcache.enable_cli = On\n",
		"default_socket_timeout = 90\n",
		"short_open_tag = On\n",
	} {
		if !strings.Contains(cliStr, want) {
			t.Errorf("cliINI missing %q:\n%s", want, cliStr)
		}
	}
	// Website-specific overrides (upload_max_filesize=200M, short_open_tag=Off) must stay scoped to Web, not CLI.
	if strings.Contains(cliStr, "upload_max_filesize = 200M") || strings.Contains(cliStr, "short_open_tag = Off") {
		t.Errorf("site-specific directive leaked into cliINI:\n%s", cliStr)
	}
	if !strings.Contains(string(fpmINI), "upload_max_filesize = 200M\n") {
		t.Errorf("fpmINI missing site override:\n%s", string(fpmINI))
	}

	// Safety rejections: blocked directives, plan memory cap, and newline injection.
	for _, badRaw := range []string{
		"extension = evil.so",
		"open_basedir = /",
		"disable_functions =",
		"sendmail_path = /bin/sh",
		"memory_limit = 2048M", // exceeds 1024M plan limit
		"date.timezone = UTC;evil=1",
		"unknown_arbitrary_key = 123",
	} {
		if _, err := ParseDirectivesText(badRaw, PHPScopeSite, 1024, false); err == nil {
			t.Errorf("expected ParseDirectivesText to reject %q", badRaw)
		}
	}
}
