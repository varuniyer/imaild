package main

import (
	"strings"
	"testing"
)

func TestSummarize(t *testing.T) {
	found, err := readMessage(attachment([]byte(`<feedback><report_metadata><org_name>reporter.example</org_name><date_range><begin>1798070400</begin></date_range></report_metadata>
<policy_published><domain>example.org</domain><p>none</p></policy_published>
<record><row><source_ip>192.0.2.1</source_ip><count>7</count><policy_evaluated><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row>
<identifiers><header_from>example.org</header_from></identifiers></record>
<record><row><source_ip>192.0.2.2</source_ip><count>2</count><policy_evaluated><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row>
<identifiers><header_from>example.org</header_from></identifiers>
<auth_results><dkim><domain>other.example</domain><result>pass</result></dkim><spf><domain>broken.example</domain><result>fail</result></spf></auth_results></record>
<record><row><source_ip>192.0.2.3</source_ip><count>1</count><policy_evaluated><dkim>fail</dkim><spf>pass</spf></policy_evaluated></row>
<identifiers><header_from>example.org</header_from></identifiers></record>
</feedback>`)))
	if err != nil {
		t.Fatal(err)
	}
	reports := []storedReport{{report: found}}
	result := summarize(reports, 7, clock())
	if result.Messages != (tally{8, 2}) || *result.Messages.Rate() != "80.0%" || result.Unsigned != 1 || result.Domains[0].Policy != "none" {
		t.Errorf("%+v", result)
	}
	for index, expected := range []struct{ source, advice, authenticated string }{
		{"192.0.2.2", "only as another domain", "DKIM other.example"},
		{"192.0.2.1", "It passes DMARC.", ""},
		{"192.0.2.3", "by SPF alone", ""},
	} {
		entry := result.Sources[index]
		if entry.Source != expected.source || !strings.Contains(entry.Advice(), expected.advice) || strings.Join(entry.AuthenticatedAs, ",") != expected.authenticated {
			t.Errorf("%+v: %s", entry, entry.Advice())
		}
	}
	chart := result.MailChart
	if chart.Peak != 10 || len(chart.Bars) != 7 || chart.First != "2026-12-20" || chart.Last != "2026-12-26" {
		t.Errorf("%+v", chart)
	}
	if day := chart.Bars[4]; day.PassedPath == nil || day.FailedPath == nil || day.Title != "2026-12-24: 8 passed, 2 failed" {
		t.Errorf("%+v", day)
	}
	if later := summarize(reports, 7, clock().AddDate(0, 0, 30)); later.Messages.Total() != 0 || len(later.Reports) != 0 {
		t.Errorf("an old report counts: %+v", later)
	}
}
