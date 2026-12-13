//go:build podkop_slim

package locale

// podkop_slim (podkop-engine) has English only: the translations and the matcher of
// golang.org/x/text/language, which was built at every start, are left out. Every locale
// selects English, as an unknown language does in the other builds; sing-box run never sets a
// locale (only the graphical clients and the daemon's gRPC calls do).
func match(string) (string, bool) {
	return "en", true
}
