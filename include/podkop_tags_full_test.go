//go:build podkop_slim && podkop_full

package include

import (
	"testing"

	"github.com/stretchr/testify/require"
)

const podkopFull = true

func TestPodkopFullFeaturesLoad(t *testing.T) {
	for _, testCase := range podkopFullFeatures {
		require.NoError(t, newBox(testCase.config), testCase.config)
	}
}
