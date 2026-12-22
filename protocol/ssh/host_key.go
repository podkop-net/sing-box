package ssh

import (
	"encoding/base64"
	"slices"

	"golang.org/x/crypto/ssh"
)

// warnHostKey says, once for each key, that the server is taken at its word: without host_key every
// key passes, and whoever stands on the way can show one of his own and is then sent the password.
func (s *Outbound) warnHostKey(key ssh.PublicKey) {
	fingerprint := ssh.FingerprintSHA256(key)
	s.access.Lock()
	known := slices.Contains(s.hostKeysSeen, fingerprint)
	changed := len(s.hostKeysSeen) > 0
	if !known {
		s.hostKeysSeen = append(s.hostKeysSeen, fingerprint)
	}
	s.access.Unlock()
	if known {
		return
	}
	showed := "It showed "
	if changed {
		showed = "It showed another key than before: "
	}
	s.logger.Warn("host_key is not set: the server is not verified, and anyone on the way can pose as it. ",
		showed, key.Type(), " ", fingerprint, "; to accept only this key set host_key to \"",
		key.Type(), " ", base64.StdEncoding.EncodeToString(key.Marshal()), "\"")
}
