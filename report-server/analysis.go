package main

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
)

// passed says whether a message passed DMARC, which takes DKIM or SPF passing for its From domain.
func passed(dkim, spf string) bool { return dkim == "pass" || spf == "pass" }

// A tally counts the messages or the TLS sessions that passed and that failed.
type tally struct{ Passed, Failed uint64 }

func (counted *tally) add(success bool, count uint32) {
	if success {
		counted.Passed += uint64(count)
	} else {
		counted.Failed += uint64(count)
	}
}

func (counted tally) Total() uint64 { return counted.Passed + counted.Failed }

// Rate is the share that passed, rounded down so that one failure keeps it under 100%, or nil for an
// empty tally.
func (counted tally) Rate() *string {
	if counted.Total() == 0 {
		return nil
	}
	rate := fmt.Sprintf("%.1f%%", float64(counted.Passed*1000/counted.Total())/10)
	return &rate
}

type domainSummary struct {
	Domain, Policy string
	Messages       tally
}

// A sourceSummary is the mail that one source address sent under one From domain. DKIM and SPF count the
// messages that each passed for that domain.
type sourceSummary struct {
	Source, From    string
	Messages        tally
	DKIM, SPF       uint64
	AuthenticatedAs []string
	forwarded       bool
}

// Advice says what the source's results mean and what to do about them.
func (entry sourceSummary) Advice() string {
	switch {
	case entry.Messages.Failed == 0 && entry.DKIM == 0:
		return "It passes by SPF alone, which forwarding breaks. Have this sender sign with your domain's DKIM key."
	case entry.Messages.Failed == 0:
		return "It passes DMARC."
	case entry.forwarded:
		return "The reporter judged it forwarded or sent through a mailing list, which breaks SPF and can break DKIM."
	case entry.Messages.Passed > 0:
		return "Some of its messages fail. A forwarder or a mailing list may have changed them."
	case len(entry.AuthenticatedAs) > 0:
		return "It authenticates only as another domain. A service that sends for you needs a DKIM key of your domain."
	}
	return "Nothing authenticates it. It forges your domain, or it is a sender of yours that SPF and DKIM leave out."
}

// tlsMeanings explains the result types of RFC 8460 section 4.3.
var tlsMeanings = map[string]string{
	"starttls-not-supported":    "The receiving server withheld STARTTLS, or something on the path removed the offer.",
	"certificate-host-mismatch": "The certificate is for another name than the receiving server's.",
	"certificate-expired":       "The certificate has expired.",
	"certificate-not-trusted":   "The sender distrusts the certificate's issuer.",
	"validation-failure":        "The TLS handshake failed for a reason that the other types leave out.",
	"tlsa-invalid":              "The TLSA record differs from the certificate.",
	"dnssec-invalid":            "DNSSEC validation of the records failed.",
	"dane-required":             "The sender requires DANE, and the TLSA records were unusable or absent.",
	"sts-policy-fetch-error":    "The sender failed to fetch the MTA-STS policy.",
	"sts-policy-invalid":        "The MTA-STS policy is malformed.",
	"sts-webpki-invalid":        "The MTA-STS policy's HTTPS certificate failed validation.",
}

type tlsFailure struct {
	Domain, Result, Source, Receiver string
	Sessions                         uint64
}

func (failure tlsFailure) Meaning() string { return tlsMeanings[failure.Result] }

// A summary is what the reports of the last Days days hold. Unsigned counts those whose message carried no
// verified DKIM signature.
type summary struct {
	Days         int
	Messages     tally
	Sessions     tally
	Unsigned     int
	Domains      []domainSummary
	Sources      []sourceSummary
	Failures     []tlsFailure
	MailChart    chart
	SessionChart chart
	Reports      []storedReport
}

// summarize counts the reports whose period starts within the days that end on now's day, in UTC.
func summarize(reports []storedReport, days int, now time.Time) summary {
	result := summary{Days: days}
	today := now.UTC().Truncate(24 * time.Hour)
	first := today.AddDate(0, 0, 1-days)
	mail, sessions := make([]tally, days), make([]tally, days)
	domains := map[string]*domainSummary{}
	sources := map[[2]string]*sourceSummary{}
	failures := map[tlsFailure]uint64{}
	for _, stored := range reports {
		var start time.Time
		if stored.DMARC != nil {
			start = stored.DMARC.Begin.Time
		} else {
			start = stored.TLS.Range.Start
		}
		start = start.UTC()
		if start.Before(first) || !start.Before(today.AddDate(0, 0, 1)) {
			continue
		}
		day := int(start.Sub(first) / (24 * time.Hour))
		result.Reports = append(result.Reports, stored)
		if stored.DKIMDomains == "" {
			result.Unsigned++
		}
		if report := stored.DMARC; report != nil {
			domain := domains[report.Domain]
			if domain == nil {
				// The reports come newest first, so the first one holds the domain's latest policy.
				domain = &domainSummary{Domain: report.Domain, Policy: report.Policy}
				domains[report.Domain] = domain
			}
			for _, record := range report.Records {
				success := passed(record.DKIM, record.SPF)
				result.Messages.add(success, record.Count)
				mail[day].add(success, record.Count)
				domain.Messages.add(success, record.Count)
				key := [2]string{record.Source, record.From}
				entry := sources[key]
				if entry == nil {
					entry = &sourceSummary{Source: record.Source, From: record.From}
					sources[key] = entry
				}
				entry.Messages.add(success, record.Count)
				if record.DKIM == "pass" {
					entry.DKIM += uint64(record.Count)
				}
				if record.SPF == "pass" {
					entry.SPF += uint64(record.Count)
				}
				entry.forwarded = entry.forwarded || slices.ContainsFunc(record.Reasons, func(reason string) bool {
					return reason == "forwarded" || reason == "trusted_forwarder" || reason == "mailing_list"
				})
				for method, checks := range map[string][]authResult{"DKIM": record.Signatures, "SPF": record.SPFChecks} {
					for _, check := range checks {
						if name := method + " " + check.Domain; check.Result == "pass" && !slices.Contains(entry.AuthenticatedAs, name) {
							entry.AuthenticatedAs = append(entry.AuthenticatedAs, name)
						}
					}
				}
			}
			continue
		}
		for _, policy := range stored.TLS.Policies {
			counted := tally{uint64(policy.Summary.Successes), uint64(policy.Summary.Failures)}
			result.Sessions.Passed += counted.Passed
			result.Sessions.Failed += counted.Failed
			sessions[day].Passed += counted.Passed
			sessions[day].Failed += counted.Failed
			for _, detail := range policy.FailureDetails {
				failures[tlsFailure{Domain: policy.Policy.Domain, Result: detail.Result, Source: detail.Source, Receiver: detail.Receiver}] += uint64(detail.Sessions)
			}
		}
	}
	for _, domain := range domains {
		result.Domains = append(result.Domains, *domain)
	}
	slices.SortFunc(result.Domains, func(a, b domainSummary) int { return strings.Compare(a.Domain, b.Domain) })
	for _, entry := range sources {
		slices.Sort(entry.AuthenticatedAs)
		result.Sources = append(result.Sources, *entry)
	}
	slices.SortFunc(result.Sources, func(a, b sourceSummary) int {
		return cmp.Or(cmp.Compare(b.Messages.Failed, a.Messages.Failed), cmp.Compare(b.Messages.Total(), a.Messages.Total()),
			strings.Compare(a.Source, b.Source), strings.Compare(a.From, b.From))
	})
	for failure, count := range failures {
		failure.Sessions = count
		result.Failures = append(result.Failures, failure)
	}
	slices.SortFunc(result.Failures, func(a, b tlsFailure) int {
		return cmp.Or(cmp.Compare(b.Sessions, a.Sessions), strings.Compare(a.Domain, b.Domain), strings.Compare(a.Result, b.Result),
			strings.Compare(a.Source, b.Source), strings.Compare(a.Receiver, b.Receiver))
	})
	result.MailChart = dailyChart(mail, first)
	result.SessionChart = dailyChart(sessions, first)
	return result
}
