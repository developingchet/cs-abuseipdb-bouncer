package decision

import "regexp"

// ManualReason is the scenario reported for a manual cscli decision that
// carries the reason cscli generates when none is given.
const ManualReason = "manual decision"

// cscliDefaultReason matches the reason `cscli decisions add` records when it
// runs without -R/--reason: "manual '<type>' from '<machine login>'"
// (crowdsec cmd/crowdsec-cli/clidecision/decisions.go). The machine login is
// the name the LAPI machine was registered under and can embed a host name
// or the host's machine ID.
var cscliDefaultReason = regexp.MustCompile(`(?s)^manual '.*' from '.*'$`)

// ScrubDefaultReason returns ManualReason when scenario has the form of
// cscli's generated default reason, and scenario unchanged otherwise.
func ScrubDefaultReason(scenario string) string {
	if cscliDefaultReason.MatchString(scenario) {
		return ManualReason
	}
	return scenario
}

// PublicScenario returns the scenario to report for a decision of the given
// origin. For origin cscli, cscli's generated default reason is replaced by
// ManualReason so the machine login never reaches the public report comment.
// A reason the operator passed with -R/--reason, and every scenario of other
// origins, is returned unchanged.
func PublicScenario(origin, scenario string) string {
	if origin != "cscli" {
		return scenario
	}
	return ScrubDefaultReason(scenario)
}
