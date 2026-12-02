package discovery

import (
	"bufio"
	"encoding/json"
	"strings"
)

// SSHObservation contains parsed OpenSSH configuration parameters.
type SSHObservation struct {
	ConfigType               string   `json:"config_type"`
	KexAlgorithms            []string `json:"kex_algorithms"`
	HostKeyAlgorithms        []string `json:"host_key_algorithms"`
	PubkeyAcceptedAlgorithms []string `json:"pubkey_accepted_algorithms"`
	Ciphers                  []string `json:"ciphers"`
	MACs                     []string `json:"macs"`
}

// ParseSSHConfig parses OpenSSH configuration text purely offline without network operations.
func ParseSSHConfig(content string, configType string) *SSHObservation {
	if configType != "sshd_config" && configType != "ssh_config" {
		configType = "sshd_config"
	}

	obs := &SSHObservation{
		ConfigType:               configType,
		KexAlgorithms:            []string{},
		HostKeyAlgorithms:        []string{},
		PubkeyAcceptedAlgorithms: []string{},
		Ciphers:                  []string{},
		MACs:                     []string{},
	}

	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Directives in ssh config can be separated by spaces or '='
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}

		directive := strings.ToLower(parts[0])
		values := parseAlgorithmList(strings.Join(parts[1:], " "))

		switch directive {
		case "kexalgorithms":
			obs.KexAlgorithms = append(obs.KexAlgorithms, values...)
		case "hostkeyalgorithms":
			obs.HostKeyAlgorithms = append(obs.HostKeyAlgorithms, values...)
		case "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes":
			obs.PubkeyAcceptedAlgorithms = append(obs.PubkeyAcceptedAlgorithms, values...)
		case "ciphers":
			obs.Ciphers = append(obs.Ciphers, values...)
		case "macs":
			obs.MACs = append(obs.MACs, values...)
		}
	}

	obs.KexAlgorithms = deduplicate(obs.KexAlgorithms)
	obs.HostKeyAlgorithms = deduplicate(obs.HostKeyAlgorithms)
	obs.PubkeyAcceptedAlgorithms = deduplicate(obs.PubkeyAcceptedAlgorithms)
	obs.Ciphers = deduplicate(obs.Ciphers)
	obs.MACs = deduplicate(obs.MACs)

	return obs
}

// ToJSON helpers for SQLite storage
func (o *SSHObservation) KexAlgorithmsJSON() string {
	b, _ := json.Marshal(o.KexAlgorithms)
	return string(b)
}

func (o *SSHObservation) HostKeyAlgorithmsJSON() string {
	b, _ := json.Marshal(o.HostKeyAlgorithms)
	return string(b)
}

func (o *SSHObservation) CiphersJSON() string {
	b, _ := json.Marshal(o.Ciphers)
	return string(b)
}

func (o *SSHObservation) MACsJSON() string {
	b, _ := json.Marshal(o.MACs)
	return string(b)
}

func parseAlgorithmList(raw string) []string {
	var result []string
	raw = strings.Trim(raw, `"'`)
	for _, item := range strings.Split(raw, ",") {
		clean := strings.TrimSpace(item)
		// Strip OpenSSH modifier prefixes: +, -, ^
		clean = strings.TrimPrefix(clean, "+")
		clean = strings.TrimPrefix(clean, "-")
		clean = strings.TrimPrefix(clean, "^")
		if clean != "" {
			result = append(result, clean)
		}
	}
	return result
}

func deduplicate(items []string) []string {
	seen := make(map[string]bool)
	var result []string
	for _, item := range items {
		if !seen[item] {
			seen[item] = true
			result = append(result, item)
		}
	}
	return result
}
