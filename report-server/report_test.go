package main

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

const dmarcXML = `<?xml version="1.0" encoding="UTF-8"?>
<feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0">
<report_metadata><org_name>reporter.example</org_name><report_id>1</report_id>
<date_range><begin>1798070400</begin><end>1798156799</end></date_range></report_metadata>
<policy_published><domain>example.org</domain><p>reject</p></policy_published>
<record><row><source_ip>192.0.2.7</source_ip><count>3</count>
<policy_evaluated><disposition>reject</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row>
<identifiers><header_from>&lt;script&gt;.example.org</header_from></identifiers></record>
</feedback>`

const tlsJSON = `{"organization-name":"sender.example","report-id":"2",
"date-range":{"start-datetime":"2026-12-25T00:00:00Z","end-datetime":"2026-12-25T23:59:59Z"},
"policies":[{"policy":{"policy-type":"sts","policy-domain":"example.net"},
"summary":{"total-successful-session-count":41,"total-failure-session-count":2},
"failure-details":[{"result-type":"certificate-expired","sending-mta-ip":"198.51.100.9","failed-session-count":2}]}]}`

func gzipped(content string) []byte {
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	writer.Write([]byte(content))
	writer.Close()
	return compressed.Bytes()
}

func zipped(content string) []byte {
	var compressed bytes.Buffer
	writer := zip.NewWriter(&compressed)
	file, _ := writer.Create("report.xml")
	file.Write([]byte(content))
	writer.Close()
	return compressed.Bytes()
}

// attachment is a message whose body is the content, as Google and Microsoft send a report.
func attachment(content []byte) []byte {
	return []byte("From: reports@reporter.example\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		base64.StdEncoding.EncodeToString(content) + "\r\n")
}

// multipartReport is a message in the form of RFC 8460 section 3.
func multipartReport(content []byte) []byte {
	return []byte("From: tls@sender.example\r\nContent-Type: multipart/report; report-type=tlsrpt; boundary=part\r\n\r\n" +
		"--part\r\nContent-Type: text/plain\r\n\r\nA report.\r\n" +
		"--part\r\nContent-Type: application/tlsrpt+gzip\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		base64.StdEncoding.EncodeToString(content) + "\r\n--part--\r\n")
}

func TestReadMessage(t *testing.T) {
	for name, content := range map[string][]byte{"gzip": gzipped(dmarcXML), "zip": zipped(dmarcXML), "plain": []byte(dmarcXML)} {
		found, err := readMessage(attachment(content))
		if err != nil || found.DMARC == nil || found.DMARC.Domain != "example.org" || found.DMARC.Records[0].Count != 3 {
			t.Errorf("%s: %+v, %v", name, found.DMARC, err)
		}
	}
	found, err := readMessage(multipartReport(gzipped(tlsJSON)))
	if err != nil || found.TLS == nil || found.TLS.Policies[0].Summary.Successes != 41 || found.TLS.Policies[0].FailureDetails[0].Result != "certificate-expired" {
		t.Errorf("%+v, %v", found.TLS, err)
	}
	for name, content := range map[string][]byte{
		"text":           []byte("Subject: hello\r\n\r\nA line of text.\r\n"),
		"another XML":    attachment([]byte("<html></html>")),
		"another JSON":   attachment([]byte("{}")),
		"empty zip":      attachment([]byte("PK\x03\x04")),
		"above the size": attachment(gzipped(dmarcXML + strings.Repeat(" ", reportBytes))),
	} {
		if _, err := readMessage(content); err != errNoReport {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func serve(handler http.Handler, method, path string, body []byte) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, bytes.NewReader(body))
	request.Header.Set(dkimDomainsField, "reporter.example")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

// clock is the day after the newest of the test reports.
func clock() time.Time { return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) }

func TestDeliveryAndPage(t *testing.T) {
	directory := t.TempDir()
	reports, err := openReportStore(directory, 2)
	if err != nil {
		t.Fatal(err)
	}
	delivery := deliveryHandler(reports)
	for _, sent := range []struct {
		content []byte
		status  int
	}{
		{attachment(gzipped(dmarcXML)), http.StatusOK},
		{attachment(gzipped(dmarcXML)), http.StatusOK},
		{multipartReport(gzipped(tlsJSON)), http.StatusOK},
		{[]byte("Subject: hello\r\n\r\ntext\r\n"), http.StatusUnprocessableEntity},
		{make([]byte, messageBytes+1), http.StatusRequestEntityTooLarge},
	} {
		if response := serve(delivery, "POST", "/messages", sent.content); response.Code != sent.status {
			t.Errorf("status %d, want %d: %s", response.Code, sent.status, response.Body)
		}
	}
	if entries, err := os.ReadDir(directory); err != nil || len(entries) != 2 {
		t.Fatalf("%d files, %v", len(entries), err)
	}

	reopened, err := openReportStore(directory, 2)
	if err != nil {
		t.Fatal(err)
	}
	body := serve(pageHandler(reopened, clock), "GET", "/", nil).Body.String()
	for _, text := range []string{"reporter.example", "192.0.2.7", "&lt;script&gt;.example.org", "2026-12-24", "sender.example", "certificate-expired", "198.51.100.9", "The certificate has expired.", "95.3%", "Nothing authenticates it.", "2026-12-25"} {
		if !strings.Contains(body, text) {
			t.Errorf("the page leaves out %q", text)
		}
	}
	if strings.Contains(body, "<script>") {
		t.Error("the page holds a report's text as markup")
	}
	if response := serve(pageHandler(reopened, clock), "POST", "/messages", attachment(gzipped(dmarcXML))); response.Code == http.StatusOK {
		t.Error("the page's handler took a delivery")
	}

	serve(deliveryHandler(reopened), "POST", "/messages", attachment(zipped(dmarcXML)))
	if entries, err := os.ReadDir(directory); err != nil || len(entries) != 2 || len(reopened.newestFirst()) != 2 {
		t.Fatalf("%d files past the capacity of 2, %v", len(entries), err)
	}
}

func TestKeptReportsStayWithinTheirTotalSize(t *testing.T) {
	directory := t.TempDir()
	reports, err := openReportStore(directory, 100)
	if err != nil {
		t.Fatal(err)
	}
	// Four reports of just under 10 MiB each pass a total of 32 MiB.
	for count := range 4 {
		large := dmarcXML + strings.Repeat(" ", reportBytes-len(dmarcXML)-count) + "<!-- -->"
		large = strings.Replace(large, strings.Repeat(" ", 8), "", 1)
		if err := reports.add(attachment(gzipped(large)), ""); err != nil {
			t.Fatal(err)
		}
	}
	if entries, err := os.ReadDir(directory); err != nil || len(entries) != 3 {
		t.Errorf("%d files, %v", len(entries), err)
	}
}

func FuzzReadMessage(f *testing.F) {
	f.Add(attachment(gzipped(dmarcXML)))
	f.Add(attachment(zipped(dmarcXML)))
	f.Add(multipartReport(gzipped(tlsJSON)))
	f.Fuzz(func(t *testing.T, content []byte) {
		if found, err := readMessage(content); err == nil && (found.DMARC == nil) == (found.TLS == nil) {
			t.Error("a message without an error holds other than one report")
		}
	})
}
