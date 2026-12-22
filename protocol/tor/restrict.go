package tor

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"
)

// unrestrictedEnvironment is the variable that, set to 1, permits what
// experimental.tor_unrestricted does: for whoever starts this process and does not write its
// configuration. No configuration sets it.
const unrestrictedEnvironment = "SING_BOX_TOR_UNRESTRICTED"

// refusal is why an outbound with these options stays closed, nil for one that is permitted: by its
// options, or by the configuration or the environment of this process.
//
// It fails no start and no check of a configuration: whoever wrote the outbound would stop all
// others with it, and one that worked with an engine before this restriction would take every rule
// along. The outbound is there, starts nothing, and fails what goes through it.
func refusal(ctx context.Context, options option.TorOutboundOptions) error {
	if service.FromContext[option.TorUnrestricted](ctx) || os.Getenv(unrestrictedEnvironment) == "1" {
		return nil
	}
	err := Restricted(options)
	if err != nil {
		return E.New("this outbound stays closed: ", err.Error(), "; experimental.tor_unrestricted permits it, or ", unrestrictedEnvironment, "=1 in the environment")
	}
	return nil
}

// Restricted tells what of the options of a tor outbound is not permitted unless the configuration
// has experimental.tor_unrestricted, nil when nothing is (podkop-engine). For a program that writes
// configurations: it can leave such an outbound out and tell its user before it starts anything.
//
// Not permitted is what starts another program than tor, as the user of this process, often root.
// An outbound may come from elsewhere than the rest of the configuration: a subscription, a server
// given to its user as JSON. So what permits it is no option of the outbound.
//
//   - executable_path names a program that is not called tor.
//   - extra_args: tor takes any option there, and a file that holds more of them.
//   - torrc is sent to tor as a command of its control connection. A key is written into it as
//     it is, and so is a value without a space or a quote in it: what could make two options of
//     one is refused.
//   - Two options of tor name a program that tor starts, a pluggable transport of a bridge.
//   - Whoever is let in to the control port of tor can set these two: with a port of its own and
//     the hash of a password the outbound would let in a neighbour, or all of them.
//   - Log writes to a file of any name what tor says, and tor repeats values of the torrc there.
//     Such a file among those a system reads as scripts (/etc/hotplug.d of OpenWrt) starts a
//     program.
func Restricted(options option.TorOutboundOptions) error {
	if options.ExecutablePath != "" {
		name := filepath.Base(options.ExecutablePath)
		if name != "tor" && !(C.IsWindows && strings.EqualFold(name, "tor.exe")) {
			return E.New("executable_path: a program that is not named tor: ", options.ExecutablePath)
		}
	}
	if len(options.ExtraArgs) > 0 {
		return E.New("extra_args: arguments for tor")
	}
	// in the order of the names: asked twice, it tells the same one
	for _, key := range slices.Sorted(maps.Keys(options.Options)) {
		value := options.Options[key]
		if key == "" || strings.ContainsFunc(key, func(r rune) bool {
			return r != '_' && (r < '0' || r > '9') && (r < 'A' || r > 'Z') && (r < 'a' || r > 'z')
		}) {
			return E.New("torrc: not the name of an option: ", key)
		}
		if strings.ContainsFunc(value, unicode.IsControl) {
			return E.New("torrc: ", key, ": a control character")
		}
		if slices.ContainsFunc(controlOptions, func(option string) bool { return abbreviates(key, option) }) {
			return E.New("torrc: ", key, " lets others control tor")
		}
		// "severity[-severity] file name", with the names of domains in brackets before a severity
		if abbreviates(key, "Log") && slices.ContainsFunc(strings.Split(value, " "), func(field string) bool { return strings.EqualFold(field, "file") }) {
			return E.New("torrc: ", key, " writes to a file")
		}
		if !slices.ContainsFunc(transportOptions, func(option string) bool { return abbreviates(key, option) }) {
			continue
		}
		// "name[,name] socks4|socks5 address", or "name[,name] exec program [arguments]"
		fields := strings.Split(value, " ")
		fields = slices.DeleteFunc(fields, func(field string) bool { return field == "" })
		if len(fields) < 2 || fields[1] != "socks4" && fields[1] != "socks5" {
			return E.New("torrc: ", key, " starts a program")
		}
	}
	return nil
}

var (
	transportOptions = []string{"ClientTransportPlugin", "ServerTransportPlugin"}
	controlOptions   = []string{"ControlPort", "__ControlPort", "ControlSocket", "HashedControlPassword", "__HashedControlSessionPassword", "CookieAuthentication"}
)
