package dns

import (
	mDNS "github.com/miekg/dns"
)

const (
	RcodeSuccess       RcodeError = mDNS.RcodeSuccess
	RcodeServerFailure RcodeError = mDNS.RcodeServerFailure
	RcodeFormatError   RcodeError = mDNS.RcodeFormatError
	RcodeNameError     RcodeError = mDNS.RcodeNameError
	RcodeRefused       RcodeError = mDNS.RcodeRefused
)

type RcodeError int

func (e RcodeError) Error() string {
	return mDNS.RcodeToString[int(e)]
}

// Rcode is the response code. By this method a package that this one imports tells an error
// with a response code (podkop-engine: common/dialer/resolve.go).
func (e RcodeError) Rcode() int {
	return int(e)
}
