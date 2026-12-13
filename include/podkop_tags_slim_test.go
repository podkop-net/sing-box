//go:build podkop_slim && !podkop_full

package include

import (
	"testing"

	"github.com/stretchr/testify/require"
)

const podkopFull = false

func TestPodkopFullFeaturesRefused(t *testing.T) {
	for _, testCase := range podkopFullFeatures {
		err := newBox(testCase.config)
		require.ErrorContains(t, err, testCase.feature+notIncludedFull, testCase.config)
	}
}
