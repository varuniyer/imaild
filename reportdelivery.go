package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// errNotReport is the report server's lasting refusal of a message.
var errNotReport = errors.New("The report server refused the message.")

// A reportServer takes the messages of the report addresses, which are in lower case, over the Unix
// socket of report-server.
type reportServer struct {
	addresses map[string]bool
	client    *http.Client
}

func newReportServer(deliverySocket, addresses string) *reportServer {
	reports := &reportServer{addresses: map[string]bool{}, client: &http.Client{Timeout: time.Minute, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", deliverySocket)
		},
		DisableKeepAlives: true,
	}}}
	for _, address := range strings.FieldsFunc(addresses, listSeparator) {
		reports.addresses[strings.ToLower(address)] = true
	}
	return reports
}

// deliver hands over the message with the domains whose DKIM signatures passed, and returns once
// the report server has stored it.
func (reports *reportServer) deliver(content []byte, dkimDomains []string) error {
	request, err := http.NewRequest(http.MethodPost, "http://report-server/messages", bytes.NewReader(content))
	if err != nil {
		return err
	}
	request.Header.Set("Solomail-Dkim-Domains", strings.Join(dkimDomains, " "))
	response, err := reports.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(response.Body, 1000))
	switch {
	case response.StatusCode == http.StatusOK:
		return err
	case response.StatusCode/100 == 4:
		return errNotReport
	}
	return errors.New("The report server answered " + response.Status + ": " + string(answer))
}
