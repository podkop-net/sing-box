//go:build !podkop_slim

package locale

import (
	"strings"

	"golang.org/x/text/language"
)

var (
	localeMatcher = language.NewMatcher(
		[]language.Tag{
			language.English,
			language.SimplifiedChinese,
			language.TraditionalChinese,
			language.Persian,
			language.Russian,
		},
		language.PreferSameScript(true),
	)
	localeNames = []string{"en", "zh-Hans", "zh-Hant", "fa", "ru"}
)

func match(localeID string) (string, bool) {
	localeEntries := strings.Split(localeID, ",")
	for i, localeEntry := range localeEntries {
		languageID, options, hasOptions := strings.Cut(localeEntry, ";")
		languageID, _, _ = strings.Cut(strings.TrimSpace(languageID), "@")
		languageID = strings.ReplaceAll(languageID, "_", "-")
		if !hasOptions {
			languageID, _, _ = strings.Cut(languageID, ".")
		}
		switch {
		case strings.EqualFold(languageID, "C"), strings.EqualFold(languageID, "POSIX"):
			languageID = "en"
		case strings.EqualFold(languageID, "zh-CHS"):
			languageID = "zh-Hans"
		case strings.EqualFold(languageID, "zh-CHT"):
			languageID = "zh-Hant"
		}
		localeEntries[i] = languageID
		if hasOptions {
			localeEntries[i] += ";" + options
		}
	}
	localeID = strings.Join(localeEntries, ",")
	tags, _, err := language.ParseAcceptLanguage(localeID)
	if err != nil || len(tags) == 0 {
		return "", false
	}
	for i, tag := range tags {
		base, script, region := tag.Raw()
		if base.String() != "zh" && base.String() != "cmn" {
			continue
		}
		if script.String() == "Hans" || script.String() == "Hant" {
			continue
		}
		languageID := "zh-Hans"
		if region.String() == "TW" || region.String() == "HK" || region.String() == "MO" {
			languageID = "zh-Hant"
		}
		if region.String() != "ZZ" {
			languageID += "-" + region.String()
		}
		tags[i] = language.MustParse(languageID)
	}
	_, localeIndex, _ := localeMatcher.Match(tags...)
	return localeNames[localeIndex], true
}
