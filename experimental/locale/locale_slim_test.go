//go:build podkop_slim

package locale

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPodkopSlimEnglishOnly(t *testing.T) {
	defer current.Store(defaultLocale)
	for _, localeID := range []string{"ru-RU", "zh_CN.UTF-8", "fa", "en-US", "C"} {
		require.True(t, Set(localeID), localeID)
		require.Equal(t, "en", Current().Locale, localeID)
		ctx, loaded := ContextWithLocale(context.Background(), localeID)
		require.True(t, loaded, localeID)
		require.Equal(t, "en", FromContext(ctx).Locale, localeID)
	}
	require.Len(t, localeRegistry, 1)
}
