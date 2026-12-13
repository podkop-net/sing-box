//go:build (!linux && !darwin) || (linux && podkop_slim && !podkop_full)

package libbox

import "os"

func SubscribeNeighborTable(_ NeighborUpdateListener) (*NeighborSubscription, error) {
	return nil, os.ErrInvalid
}
