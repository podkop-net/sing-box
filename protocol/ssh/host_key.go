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

// hostKeyTypes are the types of keys in the order in which x/crypto asks for them by default.
var hostKeyTypes = []string{
	ssh.CertAlgoRSAv01, ssh.InsecureCertAlgoDSAv01,
	ssh.CertAlgoECDSA256v01, ssh.CertAlgoECDSA384v01, ssh.CertAlgoECDSA521v01, ssh.CertAlgoED25519v01,
	ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSA, ssh.InsecureKeyAlgoDSA, ssh.KeyAlgoED25519,
}

// hostKeyAlgorithms are the algorithms to ask the server for when host_key is set and
// host_key_algorithms is not: those of the keys in it. A server has keys of several types and shows the
// one the client asks for first, ECDSA by default; with only its Ed25519 key in host_key the right
// server was refused for the key it showed.
//
// They stay in the default order, not in that of host_key: a list with an old key of one type and the
// present one of another then gets the same key of the server as with the default, and what was
// accepted with it still is.
func hostKeyAlgorithms(hostKey []ssh.PublicKey) (algorithms []string) {
	for _, keyType := range hostKeyTypes {
		if !slices.ContainsFunc(hostKey, func(key ssh.PublicKey) bool { return key.Type() == keyType }) {
			continue
		}
		switch keyType {
		case ssh.KeyAlgoRSA:
			algorithms = append(algorithms, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSA)
		case ssh.CertAlgoRSAv01:
			algorithms = append(algorithms, ssh.CertAlgoRSASHA256v01, ssh.CertAlgoRSASHA512v01, ssh.CertAlgoRSAv01)
		default:
			algorithms = append(algorithms, keyType)
		}
	}
	return
}
