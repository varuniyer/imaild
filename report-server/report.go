package main

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

// reportBytes is the largest size of a report after decompression, which bounds what a compressed
// attachment can make the server hold.
const reportBytes = 10 << 20

// keptBytes is the largest total size, after decompression, of the reports that the server holds in memory.
const keptBytes = 32 << 20

// A unixTime is a time that XML holds as seconds since 1970.
type unixTime struct{ time.Time }

func (moment *unixTime) UnmarshalText(text []byte) error {
	seconds, err := strconv.ParseInt(string(text), 10, 64)
	moment.Time = time.Unix(seconds, 0)
	return err
}

// A dmarcReport is an aggregate report (RFC 9990), with the fields that the page shows. A record's Reasons
// say why its disposition differs from the policy's, and its Signatures and SPFChecks name the domains it
// authenticated as, aligned with the From domain or not.
type dmarcReport struct {
	Organization string   `xml:"report_metadata>org_name"`
	Begin        unixTime `xml:"report_metadata>date_range>begin"`
	Domain       string   `xml:"policy_published>domain"`
	Policy       string   `xml:"policy_published>p"`
	Records      []struct {
		Source      string       `xml:"row>source_ip"`
		Count       uint32       `xml:"row>count"`
		Disposition string       `xml:"row>policy_evaluated>disposition"`
		DKIM        string       `xml:"row>policy_evaluated>dkim"`
		SPF         string       `xml:"row>policy_evaluated>spf"`
		From        string       `xml:"identifiers>header_from"`
		Reasons     []string     `xml:"row>policy_evaluated>reason>type"`
		Signatures  []authResult `xml:"auth_results>dkim"`
		SPFChecks   []authResult `xml:"auth_results>spf"`
	} `xml:"record"`
}

type authResult struct {
	Domain string `xml:"domain"`
	Result string `xml:"result"`
}

// A tlsReport is an SMTP TLS report (RFC 8460), with the fields that the page shows.
type tlsReport struct {
	Organization string `json:"organization-name"`
	Range        struct {
		Start time.Time `json:"start-datetime"`
	} `json:"date-range"`
	Policies []struct {
		Policy struct {
			Type   string `json:"policy-type"`
			Domain string `json:"policy-domain"`
		} `json:"policy"`
		Summary struct {
			Successes uint32 `json:"total-successful-session-count"`
			Failures  uint32 `json:"total-failure-session-count"`
		} `json:"summary"`
		FailureDetails []struct {
			Result   string `json:"result-type"`
			Source   string `json:"sending-mta-ip"`
			Receiver string `json:"receiving-mx-hostname"`
			Sessions uint32 `json:"failed-session-count"`
		} `json:"failure-details"`
	} `json:"policies"`
}

// A report is a DMARC or a TLS report, the other being nil, with its size after decompression and its
// message's dkimDomainsField.
type report struct {
	DMARC       *dmarcReport
	TLS         *tlsReport
	size        int
	DKIMDomains string
}

var errNoReport = errors.New("The message holds no DMARC or TLS report.")

// readMessage returns the first report of the message's body or of its parts.
func readMessage(content []byte) (report, error) {
	message, err := mail.ReadMessage(bytes.NewReader(content))
	if err != nil {
		return report{}, errNoReport
	}
	found, err := readPart(textproto.MIMEHeader(message.Header), message.Body, 0)
	found.DKIMDomains = message.Header.Get(dkimDomainsField)
	return found, err
}

// readPart reads one MIME entity. It follows multiparts four deep, which covers the
// multipart/report of RFC 8460 inside a forwarder's multipart/mixed.
func readPart(header textproto.MIMEHeader, body io.Reader, depth int) (report, error) {
	mediaType, parameters, _ := mime.ParseMediaType(header.Get("Content-Type"))
	if strings.HasPrefix(mediaType, "multipart/") {
		parts := multipart.NewReader(body, parameters["boundary"])
		for depth < 4 {
			// NextRawPart leaves the transfer encoding for this function to decode.
			part, err := parts.NextRawPart()
			if err != nil {
				break
			}
			if found, err := readPart(part.Header, part, depth+1); err == nil {
				return found, nil
			}
		}
		return report{}, errNoReport
	}
	switch strings.ToLower(header.Get("Content-Transfer-Encoding")) {
	case "base64":
		body = base64.NewDecoder(base64.StdEncoding, body)
	case "quoted-printable":
		body = quotedprintable.NewReader(body)
	}
	content, err := io.ReadAll(body)
	if err != nil {
		return report{}, errNoReport
	}
	return readAttachment(content)
}

// readAttachment reads a report as XML or JSON, plain or as a gzip file or the first file of a
// zip archive. It goes by the content, because reporters label attachments in several ways.
func readAttachment(content []byte) (report, error) {
	var compressed io.Reader
	var err error
	switch {
	case bytes.HasPrefix(content, []byte{0x1f, 0x8b}):
		compressed, err = gzip.NewReader(bytes.NewReader(content))
	case bytes.HasPrefix(content, []byte("PK\x03\x04")):
		var archive *zip.Reader
		if archive, err = zip.NewReader(bytes.NewReader(content), int64(len(content))); err == nil {
			if len(archive.File) == 0 {
				return report{}, errNoReport
			}
			compressed, err = archive.File[0].Open()
		}
	}
	if compressed != nil && err == nil {
		content, err = io.ReadAll(io.LimitReader(compressed, reportBytes+1))
	}
	if err != nil || len(content) > reportBytes {
		return report{}, errNoReport
	}
	switch trimmed := bytes.TrimSpace(bytes.TrimPrefix(content, []byte("\xef\xbb\xbf"))); {
	case bytes.HasPrefix(trimmed, []byte("<")):
		parsed := &dmarcReport{}
		decoder := xml.NewDecoder(bytes.NewReader(trimmed))
		// US-ASCII is a subset of UTF-8, the one encoding that the decoder reads by itself.
		decoder.CharsetReader = func(charset string, text io.Reader) (io.Reader, error) {
			if !strings.EqualFold(charset, "us-ascii") {
				return nil, errNoReport
			}
			return text, nil
		}
		if decoder.Decode(parsed) == nil && parsed.Organization != "" && parsed.Domain != "" {
			return report{DMARC: parsed, size: len(content)}, nil
		}
	case bytes.HasPrefix(trimmed, []byte("{")):
		parsed := &tlsReport{}
		if json.Unmarshal(trimmed, parsed) == nil && parsed.Organization != "" && len(parsed.Policies) > 0 {
			return report{TLS: parsed, size: len(content)}, nil
		}
	}
	return report{}, errNoReport
}
