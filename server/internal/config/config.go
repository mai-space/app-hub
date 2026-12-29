// Paket config liest die Einstellungen aus Umgebungsvariablen (HUB_*).
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config sind alle Server-Einstellungen.
type Config struct {
	Addr         string
	DataDir      string
	PublicURL    string
	Registration string // invite | open
	SetupCode    string
	TokenTTL     time.Duration
	MaxBlobBytes int64
	RecordBytes  int
	Batch        int

	AIEnabled    bool
	AIBackend    string // ollama | openai
	AIURL        string
	AIKey        string
	AIModel      string
	AIModels     []string
	AIVision     bool
	AIApps       []string // "*" = alle
	AIRatePerMin int
	AITimeout    time.Duration
}

// FromEnv liest die Konfiguration; getenv ist austauschbar für Tests.
func FromEnv(getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	str := func(k, def string) string {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			return v
		}
		return def
	}
	var firstErr error
	num := func(k string, def int) int {
		v := strings.TrimSpace(getenv(k))
		if v == "" {
			return def
		}
		n, err := strconv.Atoi(v)
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("%s: %w", k, err)
		}
		return n
	}
	boolean := func(k string, def bool) bool {
		switch strings.ToLower(strings.TrimSpace(getenv(k))) {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		}
		return def
	}
	list := func(k, def string) []string {
		var out []string
		for _, p := range strings.Split(str(k, def), ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	c := Config{
		Addr:         str("HUB_ADDR", ":8080"),
		DataDir:      str("HUB_DATA_DIR", "./data"),
		PublicURL:    strings.TrimRight(str("HUB_PUBLIC_URL", ""), "/"),
		Registration: str("HUB_REGISTRATION", "invite"),
		SetupCode:    str("HUB_SETUP_CODE", ""),
		TokenTTL:     time.Duration(num("HUB_TOKEN_TTL_HOURS", 720)) * time.Hour,
		MaxBlobBytes: int64(num("HUB_MAX_BLOB_MB", 50)) << 20,
		RecordBytes:  num("HUB_MAX_RECORD_KB", 256) << 10,
		Batch:        num("HUB_MAX_BATCH", 500),

		AIEnabled:    boolean("HUB_AI_ENABLED", false),
		AIBackend:    str("HUB_AI_BACKEND", "ollama"),
		AIURL:        str("HUB_AI_URL", "http://ollama:11434"),
		AIKey:        str("HUB_AI_KEY", ""),
		AIModel:      str("HUB_AI_MODEL", "gemma4"),
		AIVision:     boolean("HUB_AI_VISION", true),
		AIApps:       list("HUB_AI_APPS", "*"),
		AIRatePerMin: num("HUB_AI_RATE_PER_MIN", 30),
		AITimeout:    time.Duration(num("HUB_AI_TIMEOUT_SEC", 600)) * time.Second,
	}
	c.AIModels = list("HUB_AI_MODELS", c.AIModel)
	if firstErr != nil {
		return c, firstErr
	}
	if c.Registration != "invite" && c.Registration != "open" {
		return c, fmt.Errorf("HUB_REGISTRATION muss invite oder open sein, nicht %q", c.Registration)
	}
	return c, nil
}

// AIAppAllowed meldet, ob der Server KI für eine App zulässt.
func (c Config) AIAppAllowed(app string) bool {
	for _, a := range c.AIApps {
		if a == "*" || a == app {
			return true
		}
	}
	return false
}
